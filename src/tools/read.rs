use std::io;
use std::path::Path;

use grep_regex::RegexMatcher;
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkContext, SinkMatch};
use ignore::overrides::OverrideBuilder;
use tokio_util::sync::CancellationToken;

use super::args::{CodeSearchArgs, ReadArgs};
use super::helpers::{clip_chars, problem, read_lossy, read_text, walk};
use super::{AgentTools, GitDiffArgs, MAX_FILE_BYTES, TRUNCATED, ToolResult, ToolText};
use crate::guard::truncate_utf8;
use crate::redact::{TextKind, text_kind_for_path};
use crate::sandbox::ReadablePath;

impl AgentTools {
    fn resolve_walk_entry(&self, path: &Path, output: &mut String) -> Option<ReadablePath> {
        match self.sandbox.resolve_existing_readable(path) {
            Ok(path) => Some(path),
            Err(error) => {
                output.push_str(&format!(
                    "[walk warning] {}: {error}\n",
                    self.relative(path)
                ));
                None
            }
        }
    }

    pub fn code_search(&self, args: CodeSearchArgs) -> String {
        self.bounded_text(self.code_search_inner(args, &CancellationToken::new()))
            .text
    }

    pub(super) fn code_search_inner(
        &self,
        args: CodeSearchArgs,
        cancel: &CancellationToken,
    ) -> ToolResult<ToolText> {
        let resolved = self.resolve_read_path(args.subpath.as_deref().unwrap_or("."))?;
        let path = resolved.path.as_path();
        let matcher = RegexMatcher::new(&args.pattern)?;
        let context = usize::from(args.context.unwrap_or(2));
        let max_hits = args.max_hits.unwrap_or(60);
        let filter = if let Some(glob) = &args.glob {
            if glob.starts_with('!') || glob.is_empty() {
                return Err(problem("glob must be a nonempty positive glob"));
            }
            // Globs are relative to the workspace root, or to the search
            // subpath when it lives outside it (extra read roots, unrestricted).
            let override_root = if path.starts_with(self.sandbox.root()) {
                self.sandbox.root()
            } else if path.is_file() {
                path.parent().unwrap_or(path)
            } else {
                path
            };
            let mut builder = OverrideBuilder::new(override_root);
            builder.add(glob)?;
            Some(builder.build()?)
        } else {
            None
        };
        let mut output = String::new();
        let mut hits = 0;
        let mut redacted = 0usize;
        let mut limited = max_hits == 0;
        let mut searcher = SearcherBuilder::new()
            .line_number(true)
            .before_context(context)
            .after_context(context)
            .binary_detection(BinaryDetection::quit(b'\0'))
            .heap_limit(Some(MAX_FILE_BYTES as usize))
            .build();
        for entry in walk(path, &self.sandbox).build() {
            if cancel.is_cancelled() {
                return Err(problem("execution was cancelled"));
            }
            if hits >= max_hits || output.len() >= self.response_bytes {
                limited = true;
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    output.push_str(&format!("[walk warning] {error}\n"));
                    continue;
                }
            };
            if !entry.file_type().is_some_and(|kind| kind.is_file()) {
                continue;
            }
            if filter
                .as_ref()
                .is_some_and(|filter| !filter.matched(entry.path(), false).is_whitelist())
            {
                continue;
            }
            let Some(safe_path) = self.resolve_walk_entry(entry.path(), &mut output) else {
                continue;
            };
            if self.redactor.is_sensitive_file(&safe_path.path) {
                continue;
            }
            let relative = safe_path.display_path;
            let source = match read_lossy(&safe_path.path) {
                Ok(Some(source)) => source,
                Ok(None) => continue,
                Err(error) => {
                    output.push_str(&format!("{relative}: [search warning] {error}\n"));
                    continue;
                }
            };
            // Probe the same bytes and line semantics, retaining no raw rows.
            // Only candidates need full-file redaction (including PEM blocks
            // starting outside the context window) and a second, safe search.
            let mut candidate = false;
            let probe = grep_searcher::sinks::Bytes(|_, _| {
                candidate = true;
                Ok(false)
            });
            if let Err(error) = searcher.search_slice(&matcher, source.as_bytes(), probe) {
                output.push_str(&format!("{relative}: [search warning] {error}\n"));
                continue;
            }
            if !candidate {
                continue;
            }
            let (source, secrets) = self
                .redactor
                .redact_counted(text_kind_for_path(&safe_path.path), &source);
            let mut sink = SearchSink::new(max_hits - hits, context, self.response_bytes);
            if let Err(error) = searcher.search_slice(&matcher, source.as_bytes(), &mut sink) {
                output.push_str(&format!("{relative}: [search warning] {error}\n"));
                continue;
            }
            if sink.binary || sink.hits == 0 {
                continue;
            }
            redacted += secrets;
            for (line, text) in sink.rows {
                output.push_str(&format!("{relative}:{line}: {text}\n"));
                if output.len() >= self.response_bytes {
                    limited = true;
                    break;
                }
            }
            hits += sink.hits;
            limited |= sink.limited;
        }
        if limited {
            output.push_str("[hits/output limited; narrow pattern or subpath]\n");
        }
        if hits == 0 && output.is_empty() {
            output.push_str("(no matches)\n");
        }
        let (text, additional) = self.redactor.redact_counted(TextKind::Source, &output);
        Ok(ToolText {
            text,
            redacted: redacted + additional,
        })
    }

    pub fn read(&self, args: ReadArgs) -> String {
        self.bounded_text(self.read_inner(args, &CancellationToken::new()))
            .text
    }

    pub(super) fn read_inner(
        &self,
        args: ReadArgs,
        cancel: &CancellationToken,
    ) -> ToolResult<ToolText> {
        if args.items.len() > 8 {
            return Err(problem("read accepts at most 8 fragments"));
        }
        let mut fragments = Vec::new();
        let mut redacted = 0usize;
        for item in args.items {
            if cancel.is_cancelled() {
                return Err(problem("execution was cancelled"));
            }
            let resolved = self.resolve_read_path(&item.path)?;
            let (path, path_hits) = self
                .redactor
                .redact_counted(TextKind::Source, &resolved.display_path);
            redacted += path_hits;
            let text = read_text(&resolved.path)?;
            // The hash covers the raw bytes on disk, never the redacted view:
            // edit/write compare it against the file they are about to replace.
            let sha256 = crate::read_output::sha256_hex(text.as_bytes());
            let total = text.lines().count();
            let start = item.start_line.unwrap_or(1);
            if start == 0 || item.end_line.is_some_and(|end| end < start) {
                return Err(problem(
                    "line ranges must be 1-based with end_line >= start_line",
                ));
            }
            let end = item.end_line.unwrap_or(total).min(total);
            let (text, secrets) = self
                .redactor
                .redact_counted(text_kind_for_path(&resolved.path), &text);
            redacted += secrets;
            fragments.push(crate::read_output::Fragment {
                path,
                text,
                start,
                end,
                sha256: sha256[..16].to_owned(),
                total,
            });
        }
        Ok(ToolText {
            text: crate::read_output::render(&fragments, self.response_bytes, cancel)?,
            redacted,
        })
    }

    pub async fn git_diff(&self, args: GitDiffArgs, cancel: CancellationToken) -> String {
        // git_diff applies its own per-call limit and structured footer; it is
        // never re-truncated through the generic read-only output wrapper.
        self.git_diff_inner(args, cancel).await.text
    }

    pub(super) async fn git_diff_inner(
        &self,
        args: GitDiffArgs,
        cancel: CancellationToken,
    ) -> ToolText {
        let max_bytes = args.max_bytes.unwrap_or(self.response_bytes);
        match crate::git_diff::diff(
            &self.sandbox,
            args,
            self.response_bytes,
            &self.redactor,
            cancel,
        )
        .await
        {
            Ok((text, redacted)) => ToolText { text, redacted },
            Err(error) => {
                let (text, redacted) = self
                    .redactor
                    .redact_counted(TextKind::Source, &format!("[ERROR] {error}"));
                ToolText {
                    text: truncate_utf8(&text, max_bytes.max(256), TRUNCATED),
                    redacted,
                }
            }
        }
    }
}

struct SearchSink {
    rows: Vec<(u64, String)>,
    hits: usize,
    max_hits: usize,
    context: usize,
    last_hit: u64,
    binary: bool,
    limited: bool,
    bytes: usize,
    max_bytes: usize,
}

impl SearchSink {
    fn new(max_hits: usize, context: usize, max_bytes: usize) -> Self {
        Self {
            rows: Vec::new(),
            hits: 0,
            max_hits,
            context,
            last_hit: 0,
            binary: false,
            limited: false,
            bytes: 0,
            max_bytes,
        }
    }

    fn push(&mut self, line: u64, bytes: &[u8]) -> bool {
        if self.rows.last().is_some_and(|(last, _)| *last == line) {
            return true;
        }
        if self.bytes >= self.max_bytes {
            self.limited = true;
            return false;
        }
        let text = clip_chars(
            String::from_utf8_lossy(bytes).trim_end_matches(['\n', '\r']),
            200,
        );
        self.bytes += text.len() + 32;
        self.rows.push((line, text));
        true
    }
}

impl Sink for SearchSink {
    type Error = io::Error;

    fn matched(&mut self, _: &Searcher, found: &SinkMatch<'_>) -> io::Result<bool> {
        let line = found.line_number().unwrap_or(1);
        if self.hits >= self.max_hits {
            self.limited = true;
            if line > self.last_hit.saturating_add(self.context as u64) {
                return Ok(false);
            }
        } else {
            self.hits += 1;
            self.last_hit = line;
        }
        Ok(self.push(line, found.bytes()))
    }

    fn context(&mut self, _: &Searcher, context: &SinkContext<'_>) -> io::Result<bool> {
        let line = context.line_number().unwrap_or(1);
        if self.hits >= self.max_hits && line > self.last_hit.saturating_add(self.context as u64) {
            self.limited = true;
            return Ok(false);
        }
        Ok(self.push(line, context.bytes()))
    }

    fn binary_data(&mut self, _: &Searcher, _: u64) -> io::Result<bool> {
        self.binary = true;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn walk_entry_removed_after_listing_warns_and_leaves_other_entries_readable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let tools = AgentTools::new(&root, &allowlist).unwrap();
        let removed = root.join("a_removed.rs");
        fs::write(&removed, "fn removed() {}\n").unwrap();
        fs::write(root.join("z_valid.rs"), "fn valid() {}\n").unwrap();
        let entries = walk(tools.root(), tools.sandbox())
            .build()
            .skip(1)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 2);
        fs::remove_file(&removed).unwrap();

        let mut output = String::new();
        let readable = entries
            .iter()
            .filter_map(|entry| tools.resolve_walk_entry(entry.path(), &mut output))
            .collect::<Vec<_>>();
        assert_eq!(readable.len(), 1);
        assert_eq!(readable[0].display_path, "z_valid.rs");
        assert!(
            output.starts_with("[walk warning] a_removed.rs: "),
            "{output}"
        );
    }
}

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use similar::TextDiff;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

use super::args::{EditArgs, EditOp, WriteArgs};
use super::helpers::{poisoned, problem, read_text, reject_reserved_with_mode};
use super::{AgentTools, MAX_FILE_BYTES, MUTATION_RESPONSE_BYTES, ToolError, ToolResult, ToolText};
use crate::guard::truncate_utf8;
use crate::read_output::sha256_hex;
use crate::redact::introduces_placeholder;
use crate::sandbox::SandboxPath;
use crate::write_fence::{WriteFence, normalize_relative};

impl AgentTools {
    pub async fn edit(&self, args: EditArgs, cancel: CancellationToken) -> String {
        self.bounded_mutation_text(self.edit_inner(args, cancel).await)
            .text
    }

    pub(super) async fn edit_inner(
        &self,
        args: EditArgs,
        cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        self.mutate(&cancel, |fences| {
            self.prepare_edits(args.edits, fences, &cancel)
        })
        .await
    }

    pub async fn write(&self, args: WriteArgs, cancel: CancellationToken) -> String {
        self.bounded_mutation_text(self.write_inner(args, cancel).await)
            .text
    }

    pub(super) async fn write_inner(
        &self,
        args: WriteArgs,
        cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        self.mutate(&cancel, |fences| self.prepare_write(args, fences))
            .await
    }

    /// Shared edit/write pipeline: one mutation at a time, gateway and task write
    /// fences, an in-memory preflight, then an atomic, compensated commit.
    async fn mutate(
        &self,
        cancel: &CancellationToken,
        prepare: impl FnOnce(&[&WriteFence]) -> ToolResult<Vec<PreparedFile>>,
    ) -> ToolResult<ToolText> {
        let _operation = self.mutation.lock().await;
        self.check_mutation()?;
        if cancel.is_cancelled() {
            return Err(problem("write cancelled; no files changed"));
        }
        // No await inside preflight/commit: dropping a cancelled MCP future
        // cannot strand a partially applied batch between rename operations.
        let task_fence = self
            .task_bus
            .as_ref()
            .map(|bus| bus.active_write_fence())
            .transpose()?;
        let mut fences = vec![&self.fence];
        if let Some(fence) = &task_fence {
            fences.push(fence);
        }
        let files = prepare(&fences)?;
        let (snapshot_id, diff) = self.commit_files(files, cancel)?;
        let (diff, redacted) = self.redactor.redact_diff(&diff);
        let header = snapshot_id.map_or_else(
            || "[NO CHANGES]\n".to_owned(),
            |id| format!("[SNAPSHOT] {id}\n"),
        );
        let budget = MUTATION_RESPONSE_BYTES.saturating_sub(header.len());
        Ok(ToolText {
            text: format!(
                "{header}{}",
                truncate_utf8(&diff, budget, "\n[diff truncated; narrow edits]")
            ),
            redacted,
        })
    }

    fn prepare_write(
        &self,
        args: WriteArgs,
        fences: &[&WriteFence],
    ) -> ToolResult<Vec<PreparedFile>> {
        if args.content.len() as u64 > MAX_FILE_BYTES {
            return Err(problem("file exceeds 8MiB safety limit; no files changed"));
        }
        if let Some(expected) = &args.expected_sha256 {
            validate_sha_prefix(expected)?;
        }
        let unrestricted = self.sandbox.is_unrestricted();
        reject_reserved_with_mode(Path::new(&args.path), unrestricted)?;
        let candidate = self.sandbox.resolve_for_write(&args.path)?;
        let exists = match fs::symlink_metadata(&candidate) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if !exists {
            if args.expected_sha256.is_some() {
                return Err(problem(format!(
                    "{}: expected_sha256 was given but the file does not exist; no files changed",
                    self.relative(&candidate)
                )));
            }
            if introduces_placeholder("", &args.content) {
                return Err(problem(
                    "write cannot write back redaction placeholders; no files changed",
                ));
            }
            let path = self.resolve_path_for_create(&args.path)?;
            self.check_write_fence(&path, fences)?;
            return Ok(vec![PreparedFile {
                relative: self.relative(&path),
                path,
                original: String::new(),
                updated: args.content,
                permissions: None,
                existed: false,
            }]);
        }
        let path = self.resolve_path(&args.path)?;
        self.check_write_fence(&path, fences)?;
        let original = read_text(&path)?;
        let relative = self.relative(&path);
        if let Some(expected) = &args.expected_sha256 {
            check_sha_prefix(&relative, &original, expected)?;
        }
        if introduces_placeholder(&original, &args.content) {
            return Err(problem(
                "write cannot write back redaction placeholders; no files changed",
            ));
        }
        let permissions = fs::metadata(&path)?.permissions();
        Ok(vec![PreparedFile {
            path,
            relative,
            original,
            updated: args.content,
            permissions: Some(permissions),
            existed: true,
        }])
    }

    fn prepare_edits(
        &self,
        edits: Vec<EditOp>,
        fences: &[&WriteFence],
        cancel: &CancellationToken,
    ) -> ToolResult<Vec<PreparedFile>> {
        if edits.is_empty() {
            return Err(problem("edit requires at least one edit"));
        }
        let mut files: Vec<PreparedFile> = Vec::new();
        let mut indices = BTreeMap::new();
        // Phase 1: all counts and paths are checked in memory, sequentially for
        // edits to the same file. No snapshots/temp files/ledger writes here.
        for edit in edits {
            if cancel.is_cancelled() {
                return Err(problem("write cancelled; no files changed"));
            }
            if introduces_placeholder(&edit.old_str, &edit.new_str) {
                return Err(problem(
                    "edit cannot write back redaction placeholders; no files changed",
                ));
            }
            if let Some(expected) = &edit.expected_sha256 {
                validate_sha_prefix(expected)?;
            }
            if edit.old_str.is_empty() {
                return Err(problem("old_str must not be empty"));
            }
            let path = {
                let unrestricted = self.sandbox.is_unrestricted();
                reject_reserved_with_mode(Path::new(&edit.path), unrestricted)?;
                let candidate = self.sandbox.resolve_for_write(&edit.path)?;
                if indices.contains_key(&candidate) {
                    candidate
                } else {
                    self.resolve_path(&edit.path)?
                }
            };
            self.check_write_fence(&path, fences)?;
            let index = match indices.get(&path).copied() {
                Some(index) => index,
                None => {
                    let original = read_text(&path)?;
                    let permissions = fs::metadata(&path)?.permissions();
                    let index = files.len();
                    files.push(PreparedFile {
                        path: path.clone(),
                        relative: self.relative(&path),
                        updated: original.clone(),
                        original,
                        permissions: Some(permissions),
                        existed: true,
                    });
                    indices.insert(path, index);
                    index
                }
            };
            let file = &mut files[index];
            if let Some(expected) = &edit.expected_sha256 {
                check_sha_prefix(&file.relative, &file.original, expected)?;
            }
            let matches = file
                .updated
                .match_indices(&edit.old_str)
                .map(|(offset, _)| offset)
                .collect::<Vec<_>>();
            let expected = edit.expect.unwrap_or(1);
            if matches.len() != expected {
                let lines = matches
                    .iter()
                    .take(20)
                    .map(|&offset| {
                        (file.updated[..offset]
                            .bytes()
                            .filter(|byte| *byte == b'\n')
                            .count()
                            + 1)
                        .to_string()
                    })
                    .collect::<Vec<_>>();
                return Err(problem(format!(
                    "{}: expected {expected} matches, actual {}; lines: [{}]{}; no files changed",
                    file.relative,
                    matches.len(),
                    lines.join(", "),
                    if matches.len() > 20 {
                        " (first 20)"
                    } else {
                        ""
                    }
                )));
            }
            file.updated = file.updated.replace(&edit.old_str, &edit.new_str);
            if file.updated.len() as u64 > MAX_FILE_BYTES {
                return Err(problem(
                    "patched file exceeds 8MiB safety limit; no files changed",
                ));
            }
        }
        Ok(files)
    }

    fn commit_files(
        &self,
        mut files: Vec<PreparedFile>,
        cancel: &CancellationToken,
    ) -> ToolResult<(Option<String>, String)> {
        files.retain(|file| !file.existed || file.original != file.updated);
        if files.is_empty() {
            return Ok((None, String::new()));
        }
        ensure_unchanged(&self.sandbox, &files)?;
        if cancel.is_cancelled() {
            return Err(problem("write cancelled; no files changed"));
        }
        // Acquire the ledger before changing files: a poisoned lock must not
        // become an uncompensated error after the last rename.
        let mut ledger = self.ledger.lock().map_err(poisoned)?;
        let paths = files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>();
        // Phase 2: snapshot first, stage every replacement, then rename.
        let snapshot_id = self.snapshots.create_snapshot(&paths)?;
        let mut staged = Vec::with_capacity(files.len());
        for file in &files {
            if !file.existed {
                let parent = file.path.parent().ok_or_else(|| {
                    problem(format!("missing parent directory for {}", file.relative))
                })?;
                fs::create_dir_all(parent)?;
                if self.sandbox.resolve_for_write(&file.path)? != file.path {
                    return Err(problem(format!(
                        "{} parent changed to unsafe path during staging",
                        file.relative
                    )));
                }
            }
            staged.push(stage_text(
                &file.path,
                &file.updated,
                file.permissions.as_ref(),
            )?);
        }
        ensure_unchanged(&self.sandbox, &files)?;
        if cancel.is_cancelled() {
            return Err(problem(format!(
                "write cancelled; no files changed; snapshot: {snapshot_id}"
            )));
        }
        let records = files
            .iter()
            .map(|file| {
                let (old_text, old_header) = if file.existed {
                    (file.original.as_str(), format!("a/{}", file.relative))
                } else {
                    ("", "/dev/null".to_owned())
                };
                let diff = TextDiff::from_lines(old_text, &file.updated)
                    .unified_diff()
                    .context_radius(3)
                    .header(&old_header, &format!("b/{}", file.relative))
                    .to_string();
                (file.relative.clone(), diff)
            })
            .collect::<Vec<_>>();
        for (index, (file, temporary)) in files.iter().zip(staged).enumerate() {
            let write_result = (|| -> ToolResult<()> {
                if file.existed {
                    if self.sandbox.resolve_existing_in_root(&file.path)? != file.path
                        || fs::read(&file.path)? != file.original.as_bytes()
                    {
                        return Err(problem(format!(
                            "{} changed externally during commit",
                            file.relative
                        )));
                    }
                    temporary.persist(&file.path).map_err(|error| error.error)?;
                } else {
                    if self.sandbox.resolve_for_write(&file.path)? != file.path {
                        return Err(problem(format!(
                            "{} changed externally during commit",
                            file.relative
                        )));
                    }
                    match fs::symlink_metadata(&file.path) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Ok(_) => {
                            return Err(problem(format!(
                                "{} created externally during commit",
                                file.relative
                            )));
                        }
                        Err(error) => return Err(error.into()),
                    }
                    temporary
                        .persist_noclobber(&file.path)
                        .map_err(|error| error.error)?;
                }
                Ok(())
            })();
            if let Err(error) = write_result {
                return Err(compensate(&files[..index], &snapshot_id, error));
            }
        }
        let ledger_result = ledger.record_edits(&records, &snapshot_id);
        if let Err(error) = ledger_result {
            return Err(compensate(&files, &snapshot_id, Box::new(error)));
        }
        Ok((
            Some(snapshot_id),
            records
                .into_iter()
                .map(|(_, diff)| diff)
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }

    fn check_write_fence(&self, path: &Path, fences: &[&WriteFence]) -> ToolResult<()> {
        if fences.iter().all(|fence| fence.is_empty()) {
            return Ok(());
        }
        let relative = path
            .strip_prefix(self.sandbox.root())
            .map_err(|_| problem("write fence requires a workspace-relative target"))?;
        WriteFence::check_layers(&normalize_relative(relative), fences).map_err(|error| {
            problem(format!(
                "{}: {error}; no files changed",
                self.relative(path)
            ))
        })
    }
}

struct PreparedFile {
    path: PathBuf,
    relative: String,
    original: String,
    updated: String,
    permissions: Option<Permissions>,
    existed: bool,
}

fn validate_sha_prefix(expected: &str) -> ToolResult<()> {
    if (8..=64).contains(&expected.len()) && expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(problem(
            "expected_sha256 must be an 8–64 digit hexadecimal prefix",
        ))
    }
}

fn check_sha_prefix(relative: &str, original: &str, expected: &str) -> ToolResult<()> {
    let actual = sha256_hex(original.as_bytes());
    if actual.starts_with(&expected.to_ascii_lowercase()) {
        Ok(())
    } else {
        Err(problem(format!(
            "[CONFLICT] {relative}: file changed since read (expected {expected}, actual {actual}); re-read before writing"
        )))
    }
}

fn ensure_unchanged(sandbox: &SandboxPath, files: &[PreparedFile]) -> ToolResult<()> {
    for file in files {
        if file.existed {
            if sandbox.resolve_existing_in_root(&file.path)? != file.path
                || fs::read(&file.path)? != file.original.as_bytes()
            {
                return Err(problem(format!(
                    "{} changed externally; no files changed",
                    file.relative
                )));
            }
        } else {
            if sandbox.resolve_for_write(&file.path)? != file.path {
                return Err(problem(format!(
                    "{} changed externally; no files changed",
                    file.relative
                )));
            }
            match fs::symlink_metadata(&file.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(problem(format!(
                        "{} created externally; no files changed",
                        file.relative
                    )));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn stage_text(
    path: &Path,
    text: &str,
    permissions: Option<&Permissions>,
) -> io::Result<NamedTempFile> {
    let mut temporary = NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| io::Error::other("missing file parent"))?,
    )?;
    temporary.write_all(text.as_bytes())?;
    if let Some(permissions) = permissions {
        temporary.as_file().set_permissions(permissions.clone())?;
    }
    temporary.as_file().sync_all()?;
    Ok(temporary)
}

fn compensate(files: &[PreparedFile], snapshot_id: &str, cause: ToolError) -> ToolError {
    let mut failures = Vec::new();
    for file in files.iter().rev() {
        let result = if file.existed {
            stage_text(&file.path, &file.original, file.permissions.as_ref()).and_then(|temp| {
                temp.persist(&file.path)
                    .map(|_| ())
                    .map_err(|error| error.error)
            })
        } else {
            match fs::remove_file(&file.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        };
        if let Err(error) = result {
            failures.push(format!("{}: {error}", file.relative));
        }
    }
    if failures.is_empty() {
        problem(format!(
            "commit failed: {cause}; all applied writes restored; snapshot: {snapshot_id}"
        ))
    } else {
        problem(format!(
            "commit failed: {cause}; RECOVERY REQUIRED: {}; snapshot: {snapshot_id}",
            failures.join("; ")
        ))
    }
}

//! Protocol-safe secret redaction shield.
//!
//! Every egress path (tool responses, `state.json`, `tasks.json`, delegate
//! reports) runs raw text through [`Redactor`] *before* line slicing, byte
//! truncation or JSON serialization. Redaction never changes the number of
//! newlines, so line numbers stay meaningful after redaction.
//!
//! This is a best-effort text filter, not a data-loss-prevention boundary: it
//! does not inspect image pixels and cannot recognize an unmarked key body
//! (for example the tail of a PEM file printed without its header).

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use regex::{Captures, Regex};
use serde::Deserialize;

use crate::sandbox::is_sensitive_filename;

/// Every placeholder produced by this module starts with this marker.
pub const PLACEHOLDER_PREFIX: &str = "[REDACTED";
const PRIVATE_KEY_PLACEHOLDER: &str = "[REDACTED:PRIVATE_KEY]";
const VALUE_PLACEHOLDER: &str = "[REDACTED]";
const LITERAL_PLACEHOLDER: &str = "[REDACTED:LITERAL]";

/// Quoted literals shorter than this are never treated as embedded
/// credentials in source code (`token: "abc"` stays readable).
const SOURCE_LITERAL_MIN_LEN: usize = 16;
/// Shorter literals are never erased verbatim, so common words and
/// placeholders cannot trigger the exact-secret rule.
const EXACT_SECRET_MIN_LEN: usize = 16;

/// Which low-false-positive rule set applies to a piece of text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextKind {
    /// Source code and generic text: only high-confidence rules and long
    /// string literals assigned to secret-looking keys are redacted.
    Source,
    /// `.env`, `*.ini`, `*.toml`, `*.yaml`, `*.properties`, `*.conf`: any
    /// value bound to a secret-looking key is redacted.
    Config,
    /// Command output: source rules plus environment-dump style `KEY=value`.
    Output,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionConfig {
    pub enabled: bool,
    pub block_sensitive_files: bool,
    /// Additional case-insensitive regular expressions replaced by
    /// `[REDACTED]`.
    pub extra_patterns: Vec<String>,
    /// Files or directories (absolute, or relative to the workspace root)
    /// exempt from the sensitive-filename block, e.g. test fixtures.
    pub allow_paths: Vec<PathBuf>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_sensitive_files: true,
            extra_patterns: Vec::new(),
            allow_paths: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid redaction.extra_patterns[{index}]: {source}")]
pub struct RedactionError {
    pub index: usize,
    #[source]
    pub source: regex::Error,
}

#[derive(Debug)]
struct Rule {
    regex: Regex,
    replacement: &'static str,
    /// Values of capture group 2 that are structural literals, not secrets.
    keep_values: &'static [&'static str],
}

/// YAML/TOML literals that may legitimately be bound to a secret-looking key.
const NON_SECRET_VALUES: &[&str] = &[
    "null", "Null", "NULL", "None", "nil", "true", "false", "True", "False", "~",
];

struct Rules {
    high: Vec<Rule>,
    /// Config files: any value bound to a secret-looking key.
    kv_config: Vec<Rule>,
    /// Source code: only quoted literals of sufficient length.
    kv_literal: Vec<Rule>,
    /// Command output: `KEY=value` lines at column zero (`env`, `printenv`).
    kv_env: Vec<Rule>,
    /// Config files only: space separated `password hunter2` (`.netrc`).
    kv_config_space: Vec<Rule>,
}

// Secret-looking identifier: `API_KEY`, `clientSecret`, `db-password`,
// `AWS_SECRET_ACCESS_KEY`, `credentials`, ... Type-like names such as
// `password_hash` or `token_url` do not match.
const KEY_NAME: &str = r"(?:[A-Za-z_][A-Za-z0-9_\-]*)?(?:(?:api|access|secret|private|signing|encryption|master|client)[_\-]?key|secret|token|password|passwd|credentials?)";
// A value never starts with structural YAML/TOML syntax (`{`, `[`, `&`, `|`,
// `>`), a variable reference (`$`) or a comment marker.
const VALUE_CHARS: &str = r#"[^\s;{}\[\]&*|>!'"\x60$~]"#;

fn rule(pattern: String, replacement: &'static str) -> Rule {
    Rule {
        regex: Regex::new(&pattern)
            .unwrap_or_else(|error| panic!("static redaction rule: {error}")),
        replacement,
        keep_values: &[],
    }
}

fn key_value_rule(pattern: String, replacement: &'static str) -> Rule {
    Rule {
        keep_values: NON_SECRET_VALUES,
        ..rule(pattern, replacement)
    }
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    // The regex crate has no backreferences, so each quote style is its own rule.
    let literal = |quote: char| {
        let pattern = format!(
            r#"(?i)(\b{KEY_NAME}"?[ \t]*(?::[^=\n"{q}']*=[^=\n"{q}']*|:=|=|:)[ \t]*){q}([^"\n{q}]{{{min},}}){q}"#,
            q = quote,
            min = SOURCE_LITERAL_MIN_LEN
        );
        let replacement: &'static str = if quote == '"' {
            "${1}\"[REDACTED]\""
        } else {
            "${1}'[REDACTED]'"
        };
        key_value_rule(pattern, replacement)
    };
    let unquoted = format!(r#"("[^"\n]+"|'[^'\n]+'|{VALUE_CHARS}+)"#);
    let kv_config = vec![key_value_rule(
        format!(r#"(?i)(\b{KEY_NAME}"?[ \t]*[:=][ \t]*){unquoted}"#),
        "${1}[REDACTED]",
    )];
    let kv_literal = vec![literal('"'), literal('\'')];
    let kv_env = vec![key_value_rule(
        format!(
            r#"(?im)^(?:export[ \t]+)?(\b{KEY_NAME}"?[ \t]*[:=][ \t]*)("[^"\n]+"|'[^'\n]+'|{VALUE_CHARS}{{4,}})"#
        ),
        "${1}[REDACTED]",
    )];
    let kv_config_space = vec![key_value_rule(
        format!(r#"(?i)(\b{KEY_NAME}"?[ \t]+)({VALUE_CHARS}{{3,}})"#),
        "${1}[REDACTED]",
    )];
    Rules {
        high: vec![
            rule(
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b".into(),
                "[REDACTED:AWS_ACCESS_KEY_ID]",
            ),
            rule(
                r"\bgh[pousr]_[A-Za-z0-9]{36,251}\b".into(),
                "[REDACTED:GITHUB_TOKEN]",
            ),
            rule(
                r"\bgithub_pat_[A-Za-z0-9_]{82}".into(),
                "[REDACTED:GITHUB_TOKEN]",
            ),
            rule(
                r"\bsk-(?:ant-[A-Za-z0-9_\-]{0,32})?[A-Za-z0-9_\-]{20,}\b".into(),
                "[REDACTED:API_KEY]",
            ),
            rule(
                r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b".into(),
                "[REDACTED:STRIPE_KEY]",
            ),
            rule(
                r"\bAIza[0-9A-Za-z_\-]{35}\b".into(),
                "[REDACTED:GOOGLE_API_KEY]",
            ),
            rule(
                r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b".into(),
                "[REDACTED:SLACK_TOKEN]",
            ),
            rule(
                r#"(?i)(\bauthorization["']?[ \t]*[:=][ \t]*["']?[ \t]*(?:bearer|basic)[ \t]+)[A-Za-z0-9._~+/=\-]{8,}"#.into(),
                "${1}[REDACTED:AUTH]",
            ),
            rule(
                r#"(?i)\b([a-z][a-z0-9+.\-]+://)[^\s/:@"'{}<>\[\]\\|]+:[^\s/:@"'{}<>\[\]\\|]+@"#.into(),
                "${1}[REDACTED]:[REDACTED]@",
            ),
        ],
        kv_config,
        kv_literal,
        kv_env,
        kv_config_space,
    }
});

static PEM_BEGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("static PEM rule")
});
static PEM_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY-----").expect("static PEM rule"));

/// Redacts secrets from raw text. Cheap to clone; shared across the tools,
/// workspace ledger and task bus of one workspace.
#[derive(Clone)]
pub struct Redactor {
    enabled: bool,
    block_sensitive_files: bool,
    extra: Arc<Vec<Rule>>,
    /// Literal secrets (such as the gateway key) erased wherever they appear.
    exact: Arc<Vec<String>>,
    /// Canonicalized absolute paths exempt from the filename block.
    allow_paths: Arc<Vec<PathBuf>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor")
            .field("enabled", &self.enabled)
            .field("block_sensitive_files", &self.block_sensitive_files)
            .finish_non_exhaustive()
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new(&RedactionConfig::default(), None).expect("default redaction config")
    }
}

impl Redactor {
    /// A redactor that passes every text through unchanged.
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            block_sensitive_files: false,
            extra: Arc::new(Vec::new()),
            exact: Arc::new(Vec::new()),
            allow_paths: Arc::new(Vec::new()),
        }
    }

    /// `base_dir` resolves relative `allow_paths` (the workspace root).
    pub fn new(config: &RedactionConfig, base_dir: Option<&Path>) -> Result<Self, RedactionError> {
        let mut extra = Vec::with_capacity(config.extra_patterns.len());
        for (index, pattern) in config.extra_patterns.iter().enumerate() {
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .map_err(|source| RedactionError { index, source })?;
            extra.push(Rule {
                regex,
                replacement: VALUE_PLACEHOLDER,
                keep_values: &[],
            });
        }
        let allow_paths = config
            .allow_paths
            .iter()
            .map(|path| {
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    base_dir.map_or_else(|| path.to_path_buf(), |base| base.join(path))
                };
                resolve_allow_path(&path)
            })
            .collect();
        Ok(Self {
            enabled: config.enabled,
            block_sensitive_files: config.block_sensitive_files,
            extra: Arc::new(extra),
            exact: Arc::new(Vec::new()),
            allow_paths: Arc::new(allow_paths),
        })
    }

    /// Overrides for CLI flags applied after the allowlist was loaded.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Adds a literal that is erased verbatim from every output. Values
    /// shorter than [`EXACT_SECRET_MIN_LEN`] are ignored so that a short or
    /// empty key file cannot erase common words.
    pub fn with_exact_secret(mut self, secret: &str) -> Self {
        let secret = secret.trim();
        if secret.len() >= EXACT_SECRET_MIN_LEN {
            let mut exact = Vec::clone(&self.exact);
            if !exact.iter().any(|existing| existing == secret) {
                exact.push(secret.to_owned());
            }
            self.exact = Arc::new(exact);
        }
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn blocks_sensitive_files(&self) -> bool {
        self.block_sensitive_files
    }

    /// Whether the text tools must refuse to read `path`.
    pub fn is_sensitive_file(&self, path: &Path) -> bool {
        self.is_sensitive_read(path, path)
    }

    pub(crate) fn is_sensitive_read(&self, requested: &Path, resolved: &Path) -> bool {
        self.block_sensitive_files
            && (is_sensitive_filename(requested) || is_sensitive_filename(resolved))
            && !self.is_allow_listed(resolved)
    }

    fn is_allow_listed(&self, path: &Path) -> bool {
        let candidate = comparable_path(&resolve_allow_path(path));
        self.allow_paths.iter().any(|allowed| {
            let allowed = comparable_path(allowed);
            candidate == allowed || candidate.starts_with(&format!("{allowed}/"))
        })
    }

    pub fn redact(&self, kind: TextKind, text: &str) -> String {
        self.redact_counted(kind, text).0
    }

    pub(crate) fn filter_process(
        &self,
        kind: TextKind,
        result: &mut crate::process::ProcessResult,
    ) -> usize {
        let mut hits = 0;
        for (text, truncated) in [
            (&mut result.stdout, result.stdout_truncated),
            (&mut result.stderr, result.stderr_truncated),
        ] {
            if truncated && self.enabled {
                // A head/tail capture can omit the opening marker of a private key.
                *text = "[output omitted: exceeded redaction capture limit]".to_owned();
            } else {
                let (safe, count) = self.redact_counted(kind, text);
                *text = safe;
                hits += count;
            }
        }
        hits
    }

    /// Returns the redacted text and the number of secrets removed.
    pub fn redact_counted(&self, kind: TextKind, text: &str) -> (String, usize) {
        if text.is_empty() || (!self.enabled && self.exact.is_empty()) {
            return (text.to_owned(), 0);
        }
        let (stage, mut hits) = self.redact_rules(kind, text);
        if !self.enabled {
            return (stage, hits);
        }
        let (text, pem_hits) = redact_pem(&stage);
        hits += pem_hits;
        (text, hits)
    }

    /// Single-line rules only (exact literals, platform tokens, key/value
    /// bindings). Multi-line private keys are handled by the PEM pass.
    fn redact_rules(&self, kind: TextKind, text: &str) -> (String, usize) {
        let mut hits = 0usize;
        let mut stage = Cow::Borrowed(text);
        for secret in self.exact.iter() {
            if stage.contains(secret.as_str()) {
                hits += stage.matches(secret).count();
                stage = Cow::Owned(replace_preserving_lines(
                    &stage,
                    secret,
                    LITERAL_PLACEHOLDER,
                ));
            }
        }
        if !self.enabled {
            return (stage.into_owned(), hits);
        }
        for rule in self.extra.iter().chain(&RULES.high) {
            stage = apply(rule, stage, &mut hits);
        }
        match kind {
            TextKind::Config => {
                for rule in RULES.kv_config.iter().chain(&RULES.kv_config_space) {
                    stage = apply(rule, stage, &mut hits);
                }
            }
            TextKind::Output => {
                for rule in RULES.kv_literal.iter().chain(&RULES.kv_env) {
                    stage = apply(rule, stage, &mut hits);
                }
            }
            TextKind::Source => {
                for rule in &RULES.kv_literal {
                    stage = apply(rule, stage, &mut hits);
                }
            }
        }
        let text = match stage {
            Cow::Borrowed(_) => text.to_owned(),
            Cow::Owned(text) => text,
        };
        (text, hits)
    }

    /// Redacts every string inside a JSON value in place (source rules).
    pub fn redact_value(&self, value: &mut serde_json::Value) -> usize {
        let mut hits = 0usize;
        match value {
            serde_json::Value::String(text) => {
                let (redacted, count) = self.redact_counted(TextKind::Source, text);
                *text = redacted;
                hits += count;
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    hits += self.redact_value(item);
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values_mut() {
                    hits += self.redact_value(item);
                }
            }
            _ => {}
        }
        hits
    }

    /// Redacts each string of a list, returning the total number of secrets.
    pub fn redact_list(&self, kind: TextKind, items: &mut [String]) -> usize {
        items
            .iter_mut()
            .map(|item| {
                let (redacted, count) = self.redact_counted(kind, item);
                *item = redacted;
                count
            })
            .sum()
    }

    /// Redacts a unified diff. Configuration files use the strict rules, every
    /// other file the source rules, following the `--- a/` and `+++ b/` headers.
    pub fn redact_diff(&self, diff: &str) -> (String, usize) {
        if !self.enabled || diff.is_empty() {
            return self.redact_counted(TextKind::Source, diff);
        }
        let mut kind = TextKind::Source;
        let mut stage = String::with_capacity(diff.len() + 64);
        let mut hits = 0usize;
        for line in diff.split_inclusive('\n') {
            let (body, terminator) = match line.strip_suffix('\n') {
                Some(body) => (body, "\n"),
                None => (line, ""),
            };
            for marker in ["+++ b/", "--- a/"] {
                if let Some(path) = body.strip_prefix(marker)
                    && path != "/dev/null"
                {
                    kind = text_kind_for_path(Path::new(path.trim_end_matches('"')));
                }
            }
            let (redacted, count) = self.redact_rules(kind, body);
            hits += count;
            stage.push_str(&redacted);
            stage.push_str(terminator);
        }
        let (text, pem_hits) = redact_pem(&stage);
        (text, hits + pem_hits)
    }
}

/// Rule set for a file being read: configuration files get the strict rules,
/// everything else is treated as source code.
pub fn text_kind_for_path(path: &Path) -> TextKind {
    if is_config_path(path) {
        TextKind::Config
    } else {
        TextKind::Source
    }
}

/// Rule set for the output of `command`: output of `env`-like commands and of
/// anything that names a configuration file is treated as configuration.
pub fn text_kind_for_command(command: &str) -> TextKind {
    let tokens: Vec<&str> = command
        .split_whitespace()
        .map(|token| {
            token
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '$' | '{' | '}' | '(' | ')'))
        })
        .collect();
    let env_dump = tokens.first().is_some_and(|first| {
        let name = first.rsplit(['/', '\\']).next().unwrap_or(first);
        matches!(
            name.to_ascii_lowercase().as_str(),
            "env" | "printenv" | "set" | "export"
        )
    });
    if env_dump {
        return TextKind::Config;
    }
    if tokens.iter().any(|token| is_config_path(Path::new(token))) {
        TextKind::Config
    } else {
        TextKind::Output
    }
}

fn is_config_path(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".env")
        || lower == ".netrc"
        || lower == ".git-credentials"
        || path.extension().is_some_and(|ext| {
            ext.to_str().is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "ini" | "toml" | "yaml" | "yml" | "properties" | "conf" | "cfg" | "env"
                )
            })
        })
}

/// Whether `new_str` would write a redaction placeholder that `old_str` did
/// not already contain. Such an edit is always a model echoing redacted tool
/// output back to disk.
pub fn introduces_placeholder(old_str: &str, new_str: &str) -> bool {
    static MARKERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\[REDACTED(?::[^\]\r\n]+)?\]").expect("static redaction markers")
    });
    let mut existing = std::collections::HashMap::<&str, usize>::new();
    for marker in MARKERS.find_iter(old_str) {
        *existing.entry(marker.as_str()).or_default() += 1;
    }
    for marker in MARKERS.find_iter(new_str) {
        let Some(count) = existing
            .get_mut(marker.as_str())
            .filter(|count| **count > 0)
        else {
            return true;
        };
        *count -= 1;
    }
    false
}

fn apply<'a>(rule: &Rule, text: Cow<'a, str>, hits: &mut usize) -> Cow<'a, str> {
    let mut count = 0usize;
    let output = rule.regex.replace_all(text.as_ref(), |caps: &Captures| {
        if let Some(value) = caps.get(2)
            && rule.keep_values.contains(&value.as_str())
        {
            return caps
                .get(0)
                .map_or_else(String::new, |whole| whole.as_str().to_owned());
        }
        count += 1;
        let mut expanded = String::new();
        caps.expand(rule.replacement, &mut expanded);
        if let Some(whole) = caps.get(0) {
            let original = whole.as_str().bytes().filter(|&b| b == b'\n').count();
            let retained = expanded.bytes().filter(|&b| b == b'\n').count();
            expanded.extend(std::iter::repeat_n('\n', original.saturating_sub(retained)));
        }
        expanded
    });
    *hits += count;
    match output {
        Cow::Borrowed(_) => text,
        Cow::Owned(output) => Cow::Owned(output),
    }
}

fn replace_preserving_lines(text: &str, needle: &str, marker: &str) -> String {
    let extra_lines = needle.bytes().filter(|&b| b == b'\n').count();
    text.replace(needle, &format!("{marker}{}", "\n".repeat(extra_lines)))
}

/// Replaces PEM private key bodies while keeping every newline, so lines
/// inside a key become empty lines instead of shifting later line numbers.
/// A `BEGIN` marker without a closing `END` redacts through the end of text.
fn redact_pem(text: &str) -> (String, usize) {
    if !text.contains("PRIVATE KEY-----") {
        return (text.to_owned(), 0);
    }
    let mut output = String::with_capacity(text.len() + 32);
    let mut hits = 0usize;
    // A retained tail of streamed output may begin inside a key whose BEGIN
    // marker was cut off: base64 body first, END marker later.
    let headless = !PEM_BEGIN.is_match(text)
        && PEM_END.is_match(text)
        && text
            .lines()
            .find(|line| !line.trim().is_empty())
            .is_some_and(looks_like_key_body);
    let mut in_block: PemBlock = if headless { Some(false) } else { None };
    for line in text.split_inclusive('\n') {
        let (body, terminator) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        output.push_str(&redact_pem_line(body, &mut in_block, &mut hits));
        output.push_str(terminator);
    }
    (output, hits)
}

/// Block state: `None` outside a key, `Some(already_counted)` inside one, so
/// each block counts once and a second pass over redacted text reports zero.
type PemBlock = Option<bool>;

fn redact_pem_line(body: &str, in_block: &mut PemBlock, hits: &mut usize) -> String {
    if in_block.is_some() {
        if let Some(end) = PEM_END.find(body) {
            // The key ends on this line: hide what precedes the marker.
            let head = body[..end.start()].trim();
            let already_counted = *in_block == Some(true);
            *in_block = None;
            if head.is_empty() || head == PRIVATE_KEY_PLACEHOLDER {
                body.to_owned()
            } else {
                if !already_counted {
                    *hits += 1;
                }
                format!("{PRIVATE_KEY_PLACEHOLDER}{}", &body[end.start()..])
            }
        } else if body.trim().is_empty() || body.trim() == PRIVATE_KEY_PLACEHOLDER {
            body.to_owned()
        } else {
            let already_counted = *in_block == Some(true);
            *in_block = Some(true);
            if !already_counted {
                *hits += 1;
            }
            PRIVATE_KEY_PLACEHOLDER.to_owned()
        }
    } else if let Some(begin) = PEM_BEGIN.find(body) {
        let (head, rest) = body.split_at(begin.end());
        if let Some(end) = PEM_END.find(rest) {
            // Single-line (often JSON-escaped) key: keep both markers.
            if rest[..end.start()].trim().is_empty() {
                body.to_owned()
            } else {
                *hits += 1;
                format!("{head}{PRIVATE_KEY_PLACEHOLDER}{}", &rest[end.start()..])
            }
        } else if rest
            .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '\\'))
            .is_empty()
        {
            // The body starts on the next line.
            *in_block = Some(false);
            body.to_owned()
        } else if looks_like_key_material(rest) {
            // Truncated single-line key: everything after the marker is
            // secret, but closing JSON/string punctuation stays visible.
            let trimmed = rest.trim_end();
            let secret_end = trimmed
                .trim_end_matches(['"', '\'', '}', ']', ',', ';', ')'])
                .len();
            *hits += 1;
            format!("{head}{PRIVATE_KEY_PLACEHOLDER}{}", &trimmed[secret_end..])
        } else {
            // Prose that merely mentions the marker.
            body.to_owned()
        }
    } else {
        body.to_owned()
    }
}

/// A full base64 line, as printed by the body of a PEM key.
fn looks_like_key_body(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 32
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Unquoted key bodies are base64; JSON escapes and closing punctuation
/// around a single-line key are not part of the secret but may surround it.
fn looks_like_key_material(text: &str) -> bool {
    let mut compact = text.replace("\\n", "").replace("\\r", "");
    compact.retain(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '\\'));
    let compact = compact.trim_end_matches(['}', ']', ',', ';', ')']);
    compact.len() >= SOURCE_LITERAL_MIN_LEN
        && compact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn resolve_allow_path(path: &Path) -> PathBuf {
    // Resolve the nearest existing ancestor so entries for not-yet-created
    // fixture files keep matching after the file appears.
    let mut current = path.to_path_buf();
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(&current) {
            Ok(canonical) => {
                let mut resolved = crate::sandbox::strip_verbatim_prefix(canonical);
                for segment in missing.iter().rev() {
                    resolved.push(segment);
                }
                return resolved;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name().map(|n| n.to_os_string()) else {
                    break;
                };
                missing.push(name);
                match current.parent() {
                    Some(parent) => current = parent.to_path_buf(),
                    None => break,
                }
            }
            Err(_) => break,
        }
    }
    crate::sandbox::strip_verbatim_prefix(path)
}

fn comparable_path(path: &Path) -> String {
    crate::sandbox::strip_verbatim_prefix(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&RedactionConfig::default(), None).unwrap()
    }

    fn redacts(kind: TextKind, text: &str) -> (String, usize) {
        redactor().redact_counted(kind, text)
    }

    #[test]
    fn full_multiline_private_key_is_redacted_with_stable_line_count() {
        let text = "intro\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xmn2KQ\nsecond\n-----END RSA PRIVATE KEY-----\nafter\n";
        let (out, hits) = redacts(TextKind::Source, text);
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "intro\n-----BEGIN RSA PRIVATE KEY-----\n[REDACTED:PRIVATE_KEY]\n[REDACTED:PRIVATE_KEY]\n-----END RSA PRIVATE KEY-----\nafter\n"
        );
        assert_eq!(out.lines().count(), text.lines().count());
        // Idempotent: a second pass changes nothing and reports no new hit.
        assert_eq!(redacts(TextKind::Source, &out), (out.clone(), 0));
    }

    #[test]
    fn unterminated_private_key_redacts_through_end_of_text() {
        let (out, hits) = redacts(
            TextKind::Source,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nK8R9QkqY\n",
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "-----BEGIN PRIVATE KEY-----\n[REDACTED:PRIVATE_KEY]\n[REDACTED:PRIVATE_KEY]\n"
        );
    }

    #[test]
    fn single_line_and_truncated_private_keys_are_redacted() {
        let (out, hits) = redacts(
            TextKind::Source,
            r#"key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----""#,
        );
        assert_eq!(hits, 1);
        assert!(out.contains(
            "-----BEGIN PRIVATE KEY-----[REDACTED:PRIVATE_KEY]-----END PRIVATE KEY-----"
        ));
        assert!(!out.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"));

        let (out, hits) = redacts(
            TextKind::Source,
            r#"{"key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCAqA"}"#,
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            r#"{"key":"-----BEGIN PRIVATE KEY-----[REDACTED:PRIVATE_KEY]"}"#
        );
    }

    #[test]
    fn prose_mentioning_the_marker_is_left_alone() {
        let text = "Paste the key including the `-----BEGIN PRIVATE KEY-----` line.\nnext\n";
        assert_eq!(redacts(TextKind::Source, text), (text.to_owned(), 0));
    }

    #[test]
    fn retained_tail_of_a_key_is_redacted_even_without_the_begin_marker() {
        let body = "K8R9QkqYZAbCdEfGhIjKlMnOpQrStUvWxYz0123456789aBcDeFgHiJkLmNoPqRsTuVw";
        let (out, hits) = redacts(
            TextKind::Output,
            &format!("{body}\n{body}\n-----END PRIVATE KEY-----\n"),
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "[REDACTED:PRIVATE_KEY]\n[REDACTED:PRIVATE_KEY]\n-----END PRIVATE KEY-----\n"
        );
        // Ordinary output that merely mentions the END marker is untouched.
        let text = "ok\nthen the footer says -----END PRIVATE KEY----- done\n";
        assert_eq!(redacts(TextKind::Output, text), (text.to_owned(), 0));
    }

    #[test]
    fn diffs_follow_the_file_kind_of_each_header() {
        let diff = "--- a/src/config.rs\n+++ b/src/config.rs\n+    password: \"hunter2hunter2\",\n--- a/deploy/app.yaml\n+++ b/deploy/app.yaml\n+db_password: hunter2\n";
        let (out, hits) = redactor().redact_diff(diff);
        assert_eq!(hits, 1);
        assert!(out.contains("+db_password: [REDACTED]"), "{out}");
        assert!(out.contains("+    password: \"hunter2hunter2\","), "{out}");
    }

    #[test]
    fn high_confidence_platform_tokens_are_always_redacted() {
        // Construct synthetic tokens at runtime so test fixtures never trigger secret push protection.
        let cases: [(String, &str); 9] = [
            (
                format!("aws {}IOSFODNN7EXAMPLE end", "AKIA"),
                "[REDACTED:AWS_ACCESS_KEY_ID]",
            ),
            (
                format!("token={}16C7e42F292c6912E7710c838347Ae178B4a", "ghp_"),
                "[REDACTED:GITHUB_TOKEN]",
            ),
            (
                format!(
                    "{}11ABCDEFG0abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHijklmnopqrstuvwxyz1234567890",
                    "github_pat_"
                ),
                "[REDACTED:GITHUB_TOKEN]",
            ),
            (
                format!(
                    "OPENAI_API_KEY={}abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                    "sk-proj-"
                ),
                "[REDACTED:API_KEY]",
            ),
            (
                format!(
                    "anthropic {}api03-abcdefghijklmnopqrstuvwxyz_1234567890",
                    "sk-ant-"
                ),
                "[REDACTED:API_KEY]",
            ),
            (
                format!("key: {}SyA-1234567890abcdefghijklmnopqrstu", "AIza"),
                "[REDACTED:GOOGLE_API_KEY]",
            ),
            (
                format!("SLACK={}123456789012-abcdefghijklm", "xoxb-"),
                "[REDACTED:SLACK_TOKEN]",
            ),
            (
                format!("stripe {}_{}_4eC39HqLyjWDarjtT1zdp7dc", "sk", "live"),
                "[REDACTED:STRIPE_KEY]",
            ),
            (
                format!(
                    "Authorization: Bearer {}.{}.{}",
                    "eyJhbGciOiJIUzI1NiJ9",
                    "eyJzdWIiMTIzIn0",
                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
                ),
                "[REDACTED:AUTH]",
            ),
        ];
        for (input, expected) in &cases {
            for kind in [TextKind::Source, TextKind::Config, TextKind::Output] {
                let (out, hits) = redacts(kind, input);
                assert_eq!(hits, 1, "{input:?} ({kind:?})");
                assert!(out.contains(expected), "{input:?} -> {out:?}");
            }
        }
        // The scheme and its separator survive; only the credential is hidden.
        assert_eq!(
            redacts(TextKind::Source, "Authorization: Bearer abc.def.ghi").0,
            "Authorization: Bearer [REDACTED:AUTH]"
        );
        assert!(redacts(TextKind::Source, "Authorization: Bearer $TOKEN").1 == 0);
    }

    #[test]
    fn url_credentials_are_hidden_but_the_host_is_kept() {
        let (out, hits) = redacts(
            TextKind::Source,
            "db: postgres://admin:hunter2@db.internal:5432/app",
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "db: postgres://[REDACTED]:[REDACTED]@db.internal:5432/app"
        );
        // No password, code templates and ssh aliases are not credentials.
        for untouched in [
            "git@github.com:DicSeek/webgemcli.git",
            "format!(\"{}://{}:{}@{}\", scheme, user, pass, host)",
            "https://example.com/path",
        ] {
            assert_eq!(redacts(TextKind::Source, untouched).1, 0, "{untouched}");
        }
    }

    #[test]
    fn config_files_redact_any_bound_value() {
        let cases = [
            "DATABASE_PASSWORD=hunter2\n",
            "password = \"hunter2\"\n",
            "db.password: hunter2 # note\n",
            "  \"token\": \"abc\"\n",
            "export GITHUB_TOKEN=ghp_x\n",
            "client-secret: 's3cr3t'\n",
            "credentials: something\n",
        ];
        for text in cases {
            let (out, hits) = redacts(TextKind::Config, text);
            assert_eq!(hits, 1, "{text:?} -> {out:?}");
            assert!(out.contains("[REDACTED]"), "{text:?} -> {out:?}");
            assert!(!out.contains("hunter2"), "{text:?}");
        }
        assert_eq!(
            redacts(TextKind::Config, "password = \"hunter2\"\n").0,
            "password = [REDACTED]\n"
        );
        // Structural values, references and missing values are not secrets.
        for untouched in [
            "password:\n",
            "PASSWORD=\n",
            "password: ${DB_PASSWORD}\n",
            "token: {{ .Values.token }}\n",
            "secret: &anchor\n",
            "api_key: null\n",
            "password_hash: $argon2id$v=19\n",
            "token_url: https://example.com/token\n",
            "secret_name: db\n",
        ] {
            assert_eq!(redacts(TextKind::Config, untouched).1, 0, "{untouched:?}");
        }
        // `.netrc` style space separated values.
        assert_eq!(
            redacts(
                TextKind::Config,
                "machine example.com login me password hunter2\n"
            )
            .0,
            "machine example.com login me password [REDACTED]\n"
        );
    }

    #[test]
    fn source_only_redacts_long_literals_assigned_to_secret_keys() {
        for text in [
            "const GITHUB_TOKEN = \"abcdefghijklmnopqrstuvwxyz0123456789\";\n",
            "const SECRET: &str = \"abcdefghijklmnopqrstuvwxyz0123456789\";\n",
            "apiKey := \"abcdefghijklmnopqrstuvwxyz0123456789\"\n",
            "export const TOKEN: string = 'abcdefghijklmnopqrstuvwxyz0123456789';\n",
            "    password: \"correct-horse-battery-staple\",\n",
            "db_password = \"abcdefghijklmnop\"\n",
        ] {
            let (out, hits) = redacts(TextKind::Source, text);
            assert_eq!(hits, 1, "{text:?} -> {out:?}");
            assert!(out.contains("[REDACTED]"), "{out:?}");
        }
        assert_eq!(
            redacts(
                TextKind::Source,
                "const TOKEN: &str = \"abcdefghijklmnopqrstuvwxyz0123456789\";\n"
            )
            .0,
            "const TOKEN: &str = \"[REDACTED]\";\n"
        );
    }

    #[test]
    fn ordinary_source_code_is_never_mangled() {
        for untouched in [
            "    password: String,\n",
            "pub password: Option<String>,\n",
            "const TOKEN = lex();\n",
            "let secret = cfg.secret;\n",
            "fn token_url(&self) -> String {\n",
            "password: \"abc\".to_owned(),\n",
            "struct PasswordHash;\n",
            "tokenizer.next();\n",
            "self.password_hash = hash;\n",
            "let api_key = std::env::var(\"API_KEY\");\n",
            "max_token_count: 4096,\n",
        ] {
            assert_eq!(redacts(TextKind::Source, untouched).1, 0, "{untouched:?}");
            assert_eq!(redacts(TextKind::Source, untouched).0, untouched);
        }
    }

    #[test]
    fn command_output_redacts_env_style_lines_only_at_column_zero() {
        let (out, hits) = redacts(
            TextKind::Output,
            "HOME=/home/me\nDB_PASSWORD=hunter2\nPATH=/usr/bin\n",
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "HOME=/home/me\nDB_PASSWORD=[REDACTED]\nPATH=/usr/bin\n"
        );
        // Indented source that happens to be printed keeps its shape.
        assert_eq!(redacts(TextKind::Output, "    password: String,\n").1, 0);
        assert_eq!(
            redacts(TextKind::Output, "  \"password\": \"hunter2\"\n").1,
            0
        );
        assert_eq!(
            redacts(TextKind::Output, "  \"password\": \"abcdefghijklmnop\"\n").0,
            "  \"password\": \"[REDACTED]\"\n"
        );
    }

    #[test]
    fn kind_is_selected_from_file_names_and_commands() {
        assert_eq!(text_kind_for_path(Path::new("/w/.env")), TextKind::Config);
        assert_eq!(
            text_kind_for_path(Path::new("/w/.env.production")),
            TextKind::Config
        );
        assert_eq!(
            text_kind_for_path(Path::new("/w/app/local.YAML")),
            TextKind::Config
        );
        assert_eq!(
            text_kind_for_path(Path::new("/w/Cargo.toml")),
            TextKind::Config
        );
        assert_eq!(
            text_kind_for_path(Path::new("/w/settings.properties")),
            TextKind::Config
        );
        assert_eq!(text_kind_for_path(Path::new("/w/.netrc")), TextKind::Config);
        assert_eq!(
            text_kind_for_path(Path::new("/w/src/main.rs")),
            TextKind::Source
        );
        assert_eq!(
            text_kind_for_path(Path::new("/w/data.json")),
            TextKind::Source
        );

        assert_eq!(text_kind_for_command("printenv"), TextKind::Config);
        assert_eq!(
            text_kind_for_command("/usr/bin/env | sort"),
            TextKind::Config
        );
        assert_eq!(text_kind_for_command("cat .env.local"), TextKind::Config);
        assert_eq!(
            text_kind_for_command("type config\\prod.yaml"),
            TextKind::Config
        );
        assert_eq!(text_kind_for_command("cat src/main.rs"), TextKind::Output);
        assert_eq!(text_kind_for_command("cargo test"), TextKind::Output);
    }

    #[test]
    fn exact_secret_and_extra_patterns_are_erased() {
        let redactor = redactor()
            .with_exact_secret("  k7Xp9QmR2vT4wY6zA1bC3dE5fG7hJ9kL0mN2qRs \n")
            .with_exact_secret("short");
        let (out, hits) = redactor.redact_counted(
            TextKind::Source,
            "url http://127.0.0.1:3006/mcp/k7Xp9QmR2vT4wY6zA1bC3dE5fG7hJ9kL0mN2qRs short\n",
        );
        assert_eq!(hits, 1);
        assert_eq!(
            out,
            "url http://127.0.0.1:3006/mcp/[REDACTED:LITERAL] short\n"
        );

        let config = RedactionConfig {
            extra_patterns: vec![r"(?i)tenant[_-]?id\s*[:=]\s*\w+".into(), r"(".into()],
            ..RedactionConfig::default()
        };
        assert!(Redactor::new(&config, None).is_err());
        let config = RedactionConfig {
            extra_patterns: vec![r"(?i)tenant[_-]?id\s*[:=]\s*[\w\-]+".into()],
            ..RedactionConfig::default()
        };
        let redactor = Redactor::new(&config, None).unwrap();
        assert_eq!(
            redactor.redact(TextKind::Output, "TENANT_ID=contoso-01"),
            "[REDACTED]"
        );
    }

    #[test]
    fn disabled_redactor_and_placeholders_are_inert() {
        let text = format!("aws_key = \"{}IOSFODNN7EXAMPLE\"\n", "AKIA");
        let disabled = Redactor::disabled();
        assert_eq!(
            disabled.redact_counted(TextKind::Config, &text),
            (text.clone(), 0)
        );
        assert!(!disabled.blocks_sensitive_files());
        // Placeholders produced by an earlier pass never match again.
        let out = redacts(TextKind::Config, "password = \"hunter2\"\n").0;
        let again = redacts(TextKind::Config, &out);
        assert_eq!(again.0, out);
        assert_eq!(again.1, 0);
    }

    #[test]
    fn disabled_redaction_preserves_truncated_streams_and_erases_exact_secrets() {
        let secret = "literal-value-in-test-output";
        let stdout = format!("password=sample\n{secret}\n[... 32 bytes omitted ...]\nstdout tail");
        let stderr = format!("stderr head\n[... 64 bytes omitted ...]\n{secret}\nstderr tail");
        let mut result = crate::process::ProcessResult {
            exit_code: Some(0),
            stdout: stdout.clone(),
            stderr: stderr.clone(),
            duration_ms: 0,
            timed_out: false,
            cancelled: false,
            truncated: true,
            stdout_truncated: true,
            stderr_truncated: true,
            stdout_total_bytes: 128,
            stderr_total_bytes: 128,
            stdout_omitted_bytes: 32,
            stderr_omitted_bytes: 64,
        };
        let redactor = redactor().with_enabled(false).with_exact_secret(secret);
        assert_eq!(redactor.filter_process(TextKind::Output, &mut result), 2);
        assert_eq!(result.stdout, stdout.replace(secret, LITERAL_PLACEHOLDER));
        assert_eq!(result.stderr, stderr.replace(secret, LITERAL_PLACEHOLDER));
    }

    #[test]
    fn sensitive_files_are_blocked_unless_allow_listed() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("fixtures")).unwrap();
        let config = RedactionConfig {
            allow_paths: vec![PathBuf::from("fixtures")],
            ..RedactionConfig::default()
        };
        let redactor = Redactor::new(&config, Some(temp.path())).unwrap();
        assert!(redactor.is_sensitive_file(Path::new("/w/.env")));
        assert!(redactor.is_sensitive_file(Path::new("/w/deploy/id_rsa")));
        assert!(redactor.is_sensitive_file(Path::new("/w/cert.pem")));
        assert!(redactor.is_sensitive_file(Path::new("/w/server.key")));
        assert!(redactor.is_sensitive_file(Path::new("/w/.netrc")));
        assert!(!redactor.is_sensitive_file(Path::new("/w/src/main.rs")));
        assert!(!redactor.is_sensitive_file(&temp.path().join("fixtures/.env.test")));
        assert!(!redactor.is_sensitive_file(&temp.path().join("fixtures/new/.env")));
    }

    #[test]
    fn json_values_and_lists_are_redacted_in_place() {
        let mut value = serde_json::json!({
            "summary": format!("used {}IOSFODNN7EXAMPLE", "AKIA"),
            "nested": ["keep", "password = \"abcdefghijklmnop\""],
            "count": 3
        });
        assert_eq!(redactor().redact_value(&mut value), 2);
        assert_eq!(value["summary"], "used [REDACTED:AWS_ACCESS_KEY_ID]");
        assert_eq!(value["nested"][1], "password = \"[REDACTED]\"");

        let mut items = vec![
            "a".to_owned(),
            format!("{}123456789012-abcdefghijklm", "xoxp-"),
        ];
        assert_eq!(redactor().redact_list(TextKind::Output, &mut items), 1);
        assert_eq!(items[1], "[REDACTED:SLACK_TOKEN]");
    }

    #[test]
    fn placeholder_write_back_is_detected() {
        assert!(introduces_placeholder("a = 1", "a = [REDACTED]"));
        assert!(introduces_placeholder("", "key = \"[REDACTED:AUTH]\""));
        assert!(!introduces_placeholder("x = [REDACTED]", "x = [REDACTED]"));
        assert!(!introduces_placeholder("a = 1", "a = 2"));
        assert!(!introduces_placeholder("a [REDACTED] b", "a b"));
    }
}

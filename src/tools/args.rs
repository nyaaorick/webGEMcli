use schemars::JsonSchema;
use serde::Deserialize;

use crate::task_bus::ReportStatus;
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeSearchArgs {
    pub pattern: String,
    pub subpath: Option<String>,
    pub glob: Option<String>,
    pub context: Option<u8>,
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadItem {
    pub path: String,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    /// Up to 8 file fragments read in one call.
    pub items: Vec<ReadItem>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteArgs {
    pub path: String,
    /// Complete new file contents.
    pub content: String,
    /// When overwriting, SHA-256 of the current on-disk bytes as an 8–64 digit hexadecimal prefix.
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditOp {
    pub path: String,
    /// Exact text to replace; must not be empty.
    pub old_str: String,
    pub new_str: String,
    /// Required number of exact matches (default 1).
    pub expect: Option<usize>,
    /// SHA-256 of the original on-disk bytes, as an 8–64 digit hexadecimal prefix.
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditArgs {
    /// Applied atomically: either every edit succeeds or no file changes.
    pub edits: Vec<EditOp>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BashArgs {
    /// Unrestricted `sh -c` code, not confined to the workspace by the OS.
    pub command: String,
    /// Relative working directory, default workspace root.
    pub subpath: Option<String>,
    /// Default 60000; values above 300000 are capped; zero is rejected.
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPendingTaskArgs {
    /// Optional task_id; omit to retrieve the active pending task.
    pub task_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportTaskDoneArgs {
    pub task_id: String,
    /// "completed" | "failed" | "needs_input"
    pub status: ReportStatus,
    /// Concise summary of results (truncated safely at 8 KiB).
    pub summary: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Verification commands/results performed (e.g. cargo check / cargo test).
    pub verification: Option<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub questions: Vec<String>,
    #[serde(default)]
    pub risk_points: Vec<String>,
}

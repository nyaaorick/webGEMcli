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

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BashArgs {
    /// Unrestricted `sh -c` code, not confined to the workspace by the OS. Required when starting a command; omit when polling or cancelling `job_id`.
    #[serde(default)]
    pub command: Option<String>,
    /// Relative working directory when starting a command, default workspace root.
    #[serde(default)]
    pub subpath: Option<String>,
    /// Total runtime limit in ms when starting a command. Foreground default 60000 (max 300000); background default 600000 (max 3600000); zero is rejected.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Start as an async background job and return `job_id` if still running after `wait_ms` (use for multi-minute commands or anything over ~45s).
    #[serde(default)]
    pub background: bool,
    /// Existing background `job_id` to short-poll or stop (do not combine with `command`, `subpath`, or `timeout_ms`).
    #[serde(default)]
    pub job_id: Option<String>,
    /// Short-poll wait in ms before returning a status/output snapshot for a background job (0 for immediate check; default 1000 on start, 15000 on poll; capped at 30000).
    #[serde(default)]
    pub wait_ms: Option<u64>,
    /// When true with `job_id`, terminate the background job's entire process group and return its final output.
    #[serde(default)]
    pub cancel: bool,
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

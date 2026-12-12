use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::clock::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;
use tokio::sync::watch;

use crate::guard::truncate_utf8;
use crate::redact::{Redactor, TextKind};
use crate::runtime_state::ManagedTaskRequest;
use crate::sandbox::{SandboxError, SandboxPath};
use crate::write_fence::WriteFence;

const TASKS_PATH: &str = ".mcp-trash/tasks.json";
const MAX_TASK_HISTORY: usize = 20;
const MAX_RECENT_TOOLS: usize = 16;
const MAX_REPORT_SUMMARY_BYTES: usize = 8 * 1024;
const MAX_PROMPT_BYTES: usize = 64 * 1024;
pub const DEFAULT_ACCEPTANCE_TIMEOUT_SEC: u64 = 180;
pub const MAX_ACCEPTANCE_TIMEOUT_SEC: u64 = 600;
pub const DEFAULT_MAX_ACCEPTANCE_RETRIES: u32 = 3;
pub const MAX_ACCEPTANCE_RETRIES_LIMIT: u32 = 10;
/// Retained progress events per task; older events are evicted first.
pub const MAX_TASK_EVENTS: usize = 256;
/// Tasks whose in-memory event log and steering queue are retained.
const MAX_EVENT_LOGS: usize = 8;
pub const MAX_EVENT_SUMMARY_BYTES: usize = 200;
pub const MAX_STEER_CHARS: usize = 4000;
/// Undelivered steering messages allowed per task at any one time.
pub const MAX_QUEUED_STEERING: usize = 8;
/// Steering messages accepted per task over its lifetime.
pub const MAX_STEERING_PER_TASK: usize = 32;

fn default_acceptance_timeout_sec() -> u64 {
    DEFAULT_ACCEPTANCE_TIMEOUT_SEC
}

fn default_max_acceptance_retries() -> u32 {
    DEFAULT_MAX_ACCEPTANCE_RETRIES
}

#[derive(Debug, Error)]
pub enum TaskBusError {
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("task storage must not be a symbolic link: {0}")]
    UnsafeStorage(PathBuf),
    #[error("an active task is already running: {0}")]
    Conflict(String),
    #[error("task not found: {0}")]
    NotFound(String),
    #[error("invalid task request: {0}")]
    InvalidInput(String),
    #[error("{0}")]
    QueueFull(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    #[default]
    Pending,
    Claimed,
    Running,
    Completed,
    Failed,
    NeedsInput,
    CompletedUnreported,
    NeedsHuman,
    Cancelled,
    TimedOut,
    RateLimited,
}

impl TaskStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Claimed | Self::Running)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Completed,
    Failed,
    NeedsInput,
}

impl From<ReportStatus> for TaskStatus {
    fn from(value: ReportStatus) -> Self {
        match value {
            ReportStatus::Completed => TaskStatus::Completed,
            ReportStatus::Failed => TaskStatus::Failed,
            ReportStatus::NeedsInput => TaskStatus::NeedsInput,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum TaskTemplate {
    Recon,
    Build,
    Test,
    Review,
}

impl TaskTemplate {
    pub fn is_read_only(self) -> bool {
        matches!(self, Self::Recon | Self::Review)
    }

    pub fn instructions(self) -> &'static str {
        match self {
            Self::Recon => {
                "TEMPLATE [recon]: Strictly read-only (do NOT write files or run mutating commands; avoid Allow prompts). Return exact file_path:line_number references, key symbol signatures, call chains, and risk points."
            }
            Self::Build => {
                "TEMPLATE [build]: Read all relevant files first, then batch edits into minimal (1-2) multi-file edit calls. Stay strictly within directory boundaries; do NOT run git commit/push. Ensure acceptance commands pass before submitting and populate risk_points."
            }
            Self::Test => {
                "TEMPLATE [test]: Focus on test coverage, edge cases, and deterministic tests. Batch test file writes; do NOT weaken assertions or alter unrelated production logic."
            }
            Self::Review => {
                "TEMPLATE [review]: Strictly read-only review using git_diff/read/code_search. Categorize findings as BLOCKER / WARNING / NIT and conclude with APPROVE or CHANGES_REQUESTED."
            }
        }
    }
}

pub(crate) fn result_delimiters(nonce: &str) -> (String, String) {
    (
        format!("[[[GL_RESULT_{nonce}]]]"),
        format!("[[[END_GL_RESULT_{nonce}]]]"),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcceptanceCommandResult {
    pub command: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub output_tail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcceptanceAttempt {
    pub attempt: u32,
    pub timestamp: String,
    pub passed: bool,
    pub total_duration_ms: u64,
    pub results: Vec<AcceptanceCommandResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskReport {
    pub status: ReportStatus,
    pub summary: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    pub verification: Option<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub questions: Vec<String>,
    #[serde(default)]
    pub risk_points: Vec<String>,
    #[serde(default)]
    pub acceptance_passed: Option<bool>,
    pub reported_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_summary: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ReportSubmission {
    pub status: ReportStatus,
    pub summary: String,
    pub changed_files: Vec<String>,
    pub verification: Option<String>,
    pub blockers: Vec<String>,
    pub questions: Vec<String>,
    pub risk_points: Vec<String>,
    pub acceptance_passed: Option<bool>,
    pub symbol_summary: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AcceptanceRecordInput {
    pub total_duration_ms: u64,
    pub results: Vec<AcceptanceCommandResult>,
    pub summary: String,
    pub changed_files: Vec<String>,
    pub verification: Option<String>,
    pub blockers: Vec<String>,
    pub questions: Vec<String>,
    pub risk_points: Vec<String>,
    pub symbol_summary: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    pub mode: String,
    pub status: TaskStatus,
    pub prompt: String,
    #[serde(default)]
    pub prompt_redactions: usize,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    #[serde(default)]
    pub acceptance_commands: Vec<String>,
    #[serde(default)]
    pub acceptance_cwd: Option<String>,
    #[serde(default = "default_acceptance_timeout_sec")]
    pub acceptance_timeout_sec: u64,
    #[serde(default = "default_max_acceptance_retries")]
    pub max_acceptance_retries: u32,
    #[serde(default)]
    pub acceptance_attempts: u32,
    #[serde(default)]
    pub acceptance_history: Vec<AcceptanceAttempt>,
    #[serde(default)]
    pub template: Option<TaskTemplate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default)]
    pub context_files: Vec<String>,
    #[serde(default)]
    pub allowed_write_globs: Vec<String>,
    #[serde(default)]
    pub forbidden_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_branch: Option<String>,
    #[serde(default)]
    pub managed: bool,
    pub review_feedback: Option<String>,
    pub base_head: Option<String>,
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub batch_index: Option<usize>,
    pub created_at: String,
    pub claimed_at: Option<String>,
    pub updated_at: String,
    pub completed_at: Option<String>,
    pub report: Option<TaskReport>,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitTaskRequest {
    pub prompt: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    #[serde(default)]
    pub acceptance_commands: Vec<String>,
    #[serde(default)]
    pub acceptance_cwd: Option<String>,
    #[serde(default)]
    pub acceptance_timeout_sec: Option<u64>,
    #[serde(default)]
    pub max_acceptance_retries: Option<u32>,
    #[serde(default)]
    pub template: Option<TaskTemplate>,
    #[serde(default)]
    pub context_files: Vec<String>,
    #[serde(default)]
    pub allowed_write_globs: Vec<String>,
    #[serde(default)]
    pub forbidden_paths: Vec<String>,
    #[serde(default)]
    pub managed: Option<ManagedTaskRequest>,
    #[serde(default)]
    pub lease_owner: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<PathBuf>,
    #[serde(default)]
    pub review_feedback: Option<String>,
    #[serde(default)]
    pub base_head: Option<String>,
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub batch_index: Option<usize>,
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelTaskRequest {
    #[serde(default)]
    pub abort_inflight: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizeTaskRequest {
    pub status: TaskStatus,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub verification: Option<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub questions: Vec<String>,
    #[serde(default)]
    pub risk_points: Vec<String>,
    #[serde(default)]
    pub abort_inflight: bool,
    #[serde(default)]
    pub approval_card: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolTrace {
    pub tool: String,
    pub ok: bool,
    pub duration_ms: u64,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct McpHeartbeat {
    pub in_flight_calls: usize,
    #[serde(default)]
    pub completed_calls: u64,
    #[serde(default)]
    pub acceptance_in_flight: usize,
    #[serde(default)]
    pub acceptance_started_unix: u64,
    pub total_calls_for_task: u64,
    pub last_tool_name: Option<String>,
    pub last_activity_at: Option<String>,
    pub recent_tools: Vec<ToolTrace>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskSnapshot {
    pub task: TaskRecord,
    pub mcp_heartbeat: McpHeartbeat,
    pub seq: u64,
    /// In-memory steering messages for this task (not persisted across restarts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steering: Vec<SteerRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskEventKind {
    ToolStarted,
    ToolFinished,
    Status,
    AcceptanceStarted,
    AcceptanceFinished,
    SteerQueued,
    SteerDelivered,
}

/// How a steering message reached Gemini Web.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteerVia {
    /// Appended as an extra text block to the next MCP tool result.
    ToolResult,
    /// Typed into the Gemini Web chat by the delegate watchdog.
    Chat,
}

impl SteerVia {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolResult => "tool_result",
            Self::Chat => "chat",
        }
    }
}

/// One live-progress event. Summaries are redacted, single-line and bounded;
/// they never carry file contents, command output or gateway credentials.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskEvent {
    pub seq: u64,
    pub at: String,
    /// Milliseconds since the gateway first recorded an event for this task.
    pub elapsed_ms: u64,
    pub kind: TaskEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steer_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<SteerVia>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
}

impl TaskEvent {
    fn new(kind: TaskEventKind, summary: String) -> Self {
        Self {
            seq: 0,
            at: String::new(),
            elapsed_ms: 0,
            kind,
            tool: None,
            call_id: None,
            ok: None,
            duration_ms: None,
            status: None,
            steer_id: None,
            via: None,
            summary,
        }
    }

    fn status(status: TaskStatus, summary: &str) -> Self {
        Self {
            status: Some(status),
            ..Self::new(TaskEventKind::Status, summary.to_owned())
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteerRecord {
    pub id: u64,
    pub text: String,
    pub queued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_via: Option<SteerVia>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<String>,
}

/// One long-poll response from `/local/tasks/{id}/events`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskEventsPage {
    pub task_id: String,
    pub status: TaskStatus,
    pub terminal: bool,
    pub events: Vec<TaskEvent>,
    /// Cursor to pass as `after` on the next poll.
    pub next: u64,
    /// Events newer than `after` were evicted before this poll.
    #[serde(default)]
    pub truncated: bool,
}

/// Associates a tool call with the task that was active when it started.
#[derive(Debug)]
pub struct ToolTicket {
    call_id: u64,
    task_id: Option<String>,
}

impl ToolTicket {
    #[cfg(test)]
    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }
}

struct TaskLog {
    task_id: String,
    started: Instant,
    events: VecDeque<TaskEvent>,
    evicted_through: u64,
    steering: Vec<SteerRecord>,
}

impl TaskLog {
    fn new(task_id: &str) -> Self {
        Self {
            task_id: task_id.to_owned(),
            started: Instant::now(),
            events: VecDeque::new(),
            evicted_through: 0,
            steering: Vec::new(),
        }
    }
}

static MCP_URL_PATTERN: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r#"/mcp/[^\s/?#'"]+"#).expect("valid MCP URL pattern"));

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct TaskStoreData {
    tasks: Vec<TaskRecord>,
}

// Active tasks and managed recovery references are never evicted by history retention.
// Managed records are bounded by the store byte budget until explicitly archived.
fn trim_history(data: &mut TaskStoreData) {
    let mut excess = data
        .tasks
        .iter()
        .filter(|t| !t.managed && t.status.is_terminal())
        .count()
        .saturating_sub(MAX_TASK_HISTORY);
    data.tasks.retain(|t| {
        if !t.managed && t.status.is_terminal() && excess > 0 {
            excess -= 1;
            false
        } else {
            true
        }
    });
}

struct BusState {
    data: TaskStoreData,
    heartbeat: McpHeartbeat,
    seq: u64,
    logs: VecDeque<TaskLog>,
    event_seq: u64,
    next_call_id: u64,
    next_steer_id: u64,
}

impl BusState {
    fn new(data: TaskStoreData, seq: u64) -> Self {
        Self {
            data,
            heartbeat: McpHeartbeat::default(),
            seq,
            logs: VecDeque::new(),
            event_seq: 0,
            next_call_id: 0,
            next_steer_id: 0,
        }
    }

    fn task(&self, task_id: &str) -> Option<&TaskRecord> {
        self.data.tasks.iter().rev().find(|t| t.task_id == task_id)
    }

    fn log(&self, task_id: &str) -> Option<&TaskLog> {
        self.logs.iter().find(|log| log.task_id == task_id)
    }

    fn log_mut(&mut self, task_id: &str) -> &mut TaskLog {
        if let Some(index) = self.logs.iter().position(|log| log.task_id == task_id) {
            return &mut self.logs[index];
        }
        if self.logs.len() >= MAX_EVENT_LOGS {
            // Prefer evicting finished or forgotten tasks over the active one.
            let finished = self.logs.iter().position(|log| {
                self.data
                    .tasks
                    .iter()
                    .rev()
                    .find(|t| t.task_id == log.task_id)
                    .is_none_or(|t| t.status.is_terminal())
            });
            self.logs.remove(finished.unwrap_or(0));
        }
        self.logs.push_back(TaskLog::new(task_id));
        self.logs.back_mut().expect("log was just pushed")
    }

    /// Appends one event. Callers hold the bus mutex, so sequence numbers are
    /// strictly increasing in the order events become visible.
    fn emit(&mut self, task_id: &str, mut event: TaskEvent) -> u64 {
        self.event_seq = self.event_seq.saturating_add(1);
        let seq = self.event_seq;
        let log = self.log_mut(task_id);
        event.seq = seq;
        event.at = now();
        event.elapsed_ms = log.started.elapsed().as_millis() as u64;
        log.events.push_back(event);
        while log.events.len() > MAX_TASK_EVENTS {
            if let Some(evicted) = log.events.pop_front() {
                log.evicted_through = evicted.seq;
            }
        }
        seq
    }
}

pub struct TaskBus {
    sandbox: SandboxPath,
    state: Mutex<BusState>,
    notify_tx: watch::Sender<u64>,
    event_tx: watch::Sender<u64>,
    redactor: RwLock<Arc<Redactor>>,
    global_storage: Option<PathBuf>,
}

impl TaskBus {
    pub fn load(root: impl AsRef<Path>) -> Result<Self, TaskBusError> {
        let sandbox = SandboxPath::new(root)?;
        let path = storage_path(&sandbox)?;
        let mut data = match crate::budgets::read_file(&path, crate::budgets::TASK_STORE_BYTES) {
            Ok(bytes) => serde_json::from_slice::<TaskStoreData>(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => TaskStoreData::default(),
            Err(error) => return Err(error.into()),
        };
        trim_history(&mut data);
        let initial_seq = data.tasks.iter().map(|task| task.seq).max().unwrap_or(0);
        let (notify_tx, _) = watch::channel(initial_seq);
        let (event_tx, _) = watch::channel(0);
        Ok(Self {
            sandbox,
            state: Mutex::new(BusState::new(data, initial_seq)),
            notify_tx,
            event_tx,
            redactor: RwLock::new(Arc::new(Redactor::default())),
            global_storage: None,
        })
    }

    /// Opens the gateway store, using pre-upgrade workspace history on first use.
    pub fn with_global_storage(mut self, path: PathBuf) -> Result<Self, TaskBusError> {
        if let Some(data) = read_store(&path)? {
            let guard = self.state.get_mut().expect("task bus mutex poisoned");
            guard.data = data;
            guard.seq = guard.data.tasks.iter().map(|t| t.seq).max().unwrap_or(0);
            self.notify_tx.send_replace(guard.seq);
        }
        self.global_storage = Some(path);
        Ok(self)
    }

    pub fn with_unrestricted(mut self, enabled: bool) -> Self {
        self.sandbox = self.sandbox.clone().with_unrestricted(enabled);
        self
    }

    pub fn with_redactor(self, redactor: Arc<Redactor>) -> Self {
        self.set_redactor(redactor);
        self
    }

    pub fn set_redactor(&self, redactor: Arc<Redactor>) {
        *self.redactor.write().expect("task redaction lock poisoned") = redactor;
    }

    fn redactor(&self) -> Arc<Redactor> {
        self.redactor
            .read()
            .expect("task redaction lock poisoned")
            .clone()
    }

    pub fn active_write_fence(&self) -> Result<WriteFence, TaskBusError> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        match guard
            .data
            .tasks
            .iter()
            .rev()
            .find(|task| !task.status.is_terminal())
        {
            Some(task) => task_write_fence(&task.allowed_write_globs, &task.forbidden_paths),
            None => Ok(WriteFence::default()),
        }
    }

    pub(crate) fn check_mutation(
        &self,
        isolation_branch: Option<&str>,
    ) -> Result<(), &'static str> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        let active = guard
            .data
            .tasks
            .iter()
            .rev()
            .find(|task| !task.status.is_terminal());
        if let Some(branch) = isolation_branch {
            return match active {
                Some(task)
                    if task.isolation_branch.as_deref() == Some(branch)
                        && !task.template.is_some_and(TaskTemplate::is_read_only) =>
                {
                    Ok(())
                }
                _ => Err("isolated workspace is awaiting review or cleanup"),
            };
        }
        if active.is_some_and(|task| task.template.is_some_and(TaskTemplate::is_read_only)) {
            return Err(
                "read-only delegated tasks cannot mutate the workspace or run mutating commands",
            );
        }
        Ok(())
    }

    fn report_summary(&self, text: &str) -> String {
        let (safe, _) = self.redactor().redact_counted(TextKind::Source, text);
        truncate_utf8(&safe, MAX_REPORT_SUMMARY_BYTES, "\n[summary truncated]")
    }

    fn persist(&self, data: &TaskStoreData) -> Result<(), TaskBusError> {
        let redactor = self.redactor();
        let mut safe = data.clone();
        for task in &mut safe.tasks {
            Self::redact_task(&redactor, task);
        }
        let bytes = crate::budgets::encode_json(&safe, crate::budgets::TASK_STORE_BYTES)?;
        crate::budgets::check_bytes(bytes.len(), crate::budgets::TASK_STORE_BYTES, "task store")?;
        if let Some(path) = &self.global_storage {
            crate::runtime_state::write_atomic(path, &bytes)?;
            Ok(())
        } else {
            persist_store(&self.sandbox, &safe)
        }
    }

    pub fn submit_task(&self, req: SubmitTaskRequest) -> Result<TaskRecord, TaskBusError> {
        self.submit_task_at(req, &self.sandbox, None, None)
    }

    pub fn submit_task_at(
        &self,
        req: SubmitTaskRequest,
        sandbox: &SandboxPath,
        id: Option<String>,
        isolation_branch: Option<String>,
    ) -> Result<TaskRecord, TaskBusError> {
        task_write_fence(&req.allowed_write_globs, &req.forbidden_paths)?;
        if req.template.is_some_and(TaskTemplate::is_read_only)
            && (!req.allowed_write_globs.is_empty() || !req.forbidden_paths.is_empty())
        {
            return Err(TaskBusError::InvalidInput(
                "read-only task templates cannot configure write rules".into(),
            ));
        }
        if req.prompt.trim().is_empty() {
            return Err(TaskBusError::InvalidInput(
                "prompt must not be empty".into(),
            ));
        }
        if req.acceptance_commands.len() > 16 {
            return Err(TaskBusError::InvalidInput(
                "at most 16 acceptance commands are allowed".into(),
            ));
        }
        for cmd in &req.acceptance_commands {
            if cmd.trim().is_empty() || cmd.contains('\0') {
                return Err(TaskBusError::InvalidInput(
                    "acceptance_commands must not be empty or contain NUL".into(),
                ));
            }
        }
        if let Some(ref cwd) = req.acceptance_cwd {
            crate::shell::resolve_cwd_with_sandbox(sandbox, Some(cwd)).map_err(|err| {
                TaskBusError::InvalidInput(format!("invalid acceptance_cwd '{cwd}': {err}"))
            })?;
        }
        let acceptance_timeout_sec = match req.acceptance_timeout_sec {
            Some(0) => {
                return Err(TaskBusError::InvalidInput(
                    "acceptance_timeout_sec must be between 1 and 600".into(),
                ));
            }
            Some(sec) => sec.min(MAX_ACCEPTANCE_TIMEOUT_SEC),
            None => DEFAULT_ACCEPTANCE_TIMEOUT_SEC,
        };
        let max_acceptance_retries = match req.max_acceptance_retries {
            Some(n) if !(1..=MAX_ACCEPTANCE_RETRIES_LIMIT).contains(&n) => {
                return Err(TaskBusError::InvalidInput(format!(
                    "max_acceptance_retries must be between 1 and {MAX_ACCEPTANCE_RETRIES_LIMIT}"
                )));
            }
            Some(n) => n,
            None => DEFAULT_MAX_ACCEPTANCE_RETRIES,
        };
        let mode = match req.mode.as_deref().unwrap_or("new") {
            "new" => "new".to_owned(),
            "continue" => "continue".to_owned(),
            other => {
                return Err(TaskBusError::InvalidInput(format!(
                    "unsupported mode '{other}'; expected 'new' or 'continue'"
                )));
            }
        };

        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let timestamp = now();
        let mut next_seq = guard.seq;
        let mut superseded = None;

        if let Some(active) = next_data
            .tasks
            .iter_mut()
            .rev()
            .find(|task| !task.status.is_terminal())
        {
            if !req.force {
                return Err(TaskBusError::Conflict(active.task_id.clone()));
            }
            superseded = Some(active.task_id.clone());
            next_seq = next_seq.saturating_add(1);
            active.status = TaskStatus::Cancelled;
            active.updated_at = timestamp.clone();
            active.completed_at = Some(timestamp.clone());
            active.seq = next_seq;
        }

        next_seq = next_seq.saturating_add(1);
        let (safe_prompt, prompt_redactions) = self
            .redactor()
            .redact_counted(TextKind::Source, &req.prompt);
        let record = TaskRecord {
            task_id: id.unwrap_or_else(generate_task_id),
            mode,
            status: TaskStatus::Pending,
            prompt: truncate_utf8(&safe_prompt, MAX_PROMPT_BYTES, "\n[prompt truncated]"),
            prompt_redactions,
            constraints: req.constraints,
            acceptance_criteria: req.acceptance_criteria,
            acceptance_commands: req.acceptance_commands,
            acceptance_cwd: req.acceptance_cwd,
            acceptance_timeout_sec,
            max_acceptance_retries,
            acceptance_attempts: 0,
            acceptance_history: Vec::new(),
            template: req.template,
            nonce: req
                .template
                .filter(|t| t.is_read_only())
                .map(|_| generate_nonce()),
            context_files: req.context_files,
            allowed_write_globs: req.allowed_write_globs,
            forbidden_paths: req.forbidden_paths,
            isolation_branch,
            managed: req.managed.is_some(),
            review_feedback: req.review_feedback,
            base_head: req.base_head,
            batch_id: req.batch_id,
            batch_index: req.batch_index,
            created_at: timestamp.clone(),
            claimed_at: None,
            updated_at: timestamp,
            completed_at: None,
            report: None,
            seq: next_seq,
        };
        next_data.tasks.push(record.clone());
        trim_history(&mut next_data);

        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        guard.heartbeat.total_calls_for_task = 0;
        guard.heartbeat.last_tool_name = None;
        guard.heartbeat.last_activity_at = None;
        guard.heartbeat.recent_tools.clear();
        if let Some(previous) = superseded {
            guard.emit(
                &previous,
                TaskEvent::status(TaskStatus::Cancelled, "superseded by a forced task"),
            );
        }
        let event_seq = guard.emit(
            &record.task_id,
            TaskEvent::status(TaskStatus::Pending, "queued"),
        );
        let _ = self.notify_tx.send(next_seq);
        self.event_tx.send_replace(event_seq);
        Ok(record)
    }
    pub fn claim_pending_task(
        &self,
        task_id: Option<&str>,
    ) -> Result<Option<TaskRecord>, TaskBusError> {
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = match task_id {
            Some(id) => next_data
                .tasks
                .iter()
                .rposition(|task| task.task_id == id && !task.status.is_terminal()),
            None => next_data
                .tasks
                .iter()
                .rposition(|task| !task.status.is_terminal()),
        };
        let Some(index) = index else {
            return Ok(None);
        };
        let task = &mut next_data.tasks[index];
        let pending = task.status == TaskStatus::Pending;
        let needs_nonce =
            task.nonce.is_none() && task.template.is_some_and(TaskTemplate::is_read_only);
        let next_seq = guard.seq.saturating_add(1);
        if pending || needs_nonce {
            let timestamp = now();
            if pending {
                task.status = TaskStatus::Claimed;
                task.claimed_at = Some(timestamp.clone());
            }
            if needs_nonce {
                task.nonce = Some(generate_nonce());
            }
            task.updated_at = timestamp;
            task.seq = next_seq;
        }
        let record = task.clone();
        if pending || needs_nonce {
            self.persist(&next_data)?;
            guard.data = next_data;
            guard.seq = next_seq;
            let _ = self.notify_tx.send(next_seq);
            if pending {
                let event_seq = guard.emit(
                    &record.task_id,
                    TaskEvent::status(TaskStatus::Claimed, "via get_pending_task"),
                );
                self.event_tx.send_replace(event_seq);
            }
        }
        Ok(Some(record))
    }

    pub fn report_task_done(
        &self,
        task_id: &str,
        submission: ReportSubmission,
    ) -> Result<TaskRecord, TaskBusError> {
        let ReportSubmission {
            status,
            summary,
            changed_files,
            verification,
            blockers,
            questions,
            risk_points,
            acceptance_passed,
            symbol_summary,
        } = submission;
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = next_data
            .tasks
            .iter()
            .rposition(|task| task.task_id == task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let target_status: TaskStatus = status.into();
        let current = next_data.tasks[index].status;
        if current == target_status {
            return Ok(next_data.tasks[index].clone());
        }
        if current.is_terminal() {
            return Err(TaskBusError::Conflict(format!(
                "task {task_id} is already finalized with status {current:?}"
            )));
        }
        let timestamp = now();
        let next_seq = guard.seq.saturating_add(1);
        let task = &mut next_data.tasks[index];
        task.status = target_status;
        task.updated_at = timestamp.clone();
        task.completed_at = Some(timestamp.clone());
        task.seq = next_seq;
        task.report = Some(TaskReport {
            status,
            summary: self.report_summary(&summary),
            changed_files,
            verification,
            blockers,
            questions,
            risk_points,
            acceptance_passed,
            symbol_summary,
            reported_at: timestamp,
        });
        let record = task.clone();
        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        let _ = self.notify_tx.send(next_seq);
        let event_seq = guard.emit(
            task_id,
            TaskEvent::status(target_status, "via report_task_done"),
        );
        self.event_tx.send_replace(event_seq);
        Ok(record)
    }

    /// Records that the server-side acceptance gate started for `task_id`.
    pub fn acceptance_started(&self, task_id: &str, commands: usize, attempt: u32, max: u32) {
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        if guard.task(task_id).is_none() {
            return;
        }
        let event_seq = guard.emit(
            task_id,
            TaskEvent::new(
                TaskEventKind::AcceptanceStarted,
                format!("running {commands} acceptance command(s) (attempt {attempt}/{max})"),
            ),
        );
        self.event_tx.send_replace(event_seq);
    }

    pub fn record_acceptance_pass_and_complete(
        &self,
        task_id: &str,
        input: AcceptanceRecordInput,
    ) -> Result<TaskRecord, TaskBusError> {
        let AcceptanceRecordInput {
            total_duration_ms,
            results,
            summary,
            changed_files,
            verification,
            blockers,
            questions,
            risk_points,
            symbol_summary,
        } = input;
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = next_data
            .tasks
            .iter()
            .rposition(|task| task.task_id == task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let current = next_data.tasks[index].status;
        if current == TaskStatus::Completed {
            return Ok(next_data.tasks[index].clone());
        }
        if current.is_terminal() {
            return Err(TaskBusError::Conflict(format!(
                "task {task_id} is already finalized with status {current:?}"
            )));
        }
        let timestamp = now();
        let next_seq = guard.seq.saturating_add(1);
        let task = &mut next_data.tasks[index];
        task.acceptance_attempts = task.acceptance_attempts.saturating_add(1);
        task.acceptance_history.push(AcceptanceAttempt {
            attempt: task.acceptance_attempts,
            timestamp: timestamp.clone(),
            passed: true,
            total_duration_ms,
            results,
        });
        task.status = TaskStatus::Completed;
        task.updated_at = timestamp.clone();
        task.completed_at = Some(timestamp.clone());
        task.seq = next_seq;
        task.report = Some(TaskReport {
            status: ReportStatus::Completed,
            summary: self.report_summary(&summary),
            changed_files,
            verification,
            blockers,
            questions,
            risk_points,
            acceptance_passed: Some(true),
            symbol_summary,
            reported_at: timestamp,
        });
        let record = task.clone();
        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        let _ = self.notify_tx.send(next_seq);
        guard.emit(
            task_id,
            TaskEvent {
                ok: Some(true),
                duration_ms: Some(total_duration_ms),
                ..TaskEvent::new(
                    TaskEventKind::AcceptanceFinished,
                    format!(
                        "passed (attempt {}/{})",
                        record.acceptance_attempts, record.max_acceptance_retries
                    ),
                )
            },
        );
        let event_seq = guard.emit(
            task_id,
            TaskEvent::status(TaskStatus::Completed, "acceptance gate passed"),
        );
        self.event_tx.send_replace(event_seq);
        Ok(record)
    }

    pub fn record_acceptance_failure(
        &self,
        task_id: &str,
        input: AcceptanceRecordInput,
    ) -> Result<(TaskRecord, bool, u32), TaskBusError> {
        let AcceptanceRecordInput {
            total_duration_ms,
            results,
            summary,
            changed_files,
            verification,
            mut blockers,
            questions,
            risk_points,
            symbol_summary,
        } = input;
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = next_data
            .tasks
            .iter()
            .rposition(|task| task.task_id == task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let current = next_data.tasks[index].status;
        if current.is_terminal() {
            return Err(TaskBusError::Conflict(format!(
                "task {task_id} is already finalized with status {current:?}"
            )));
        }
        let timestamp = now();
        let next_seq = guard.seq.saturating_add(1);
        let task = &mut next_data.tasks[index];
        task.acceptance_attempts = task.acceptance_attempts.saturating_add(1);
        let attempt_num = task.acceptance_attempts;
        let exhausted = attempt_num >= task.max_acceptance_retries;
        let failed_summary: Vec<String> = results
            .iter()
            .filter(|r| !r.passed)
            .map(|r| {
                if r.timed_out {
                    format!("{} (timed out after {}ms)", r.command, r.duration_ms)
                } else {
                    format!("{} (exit={:?})", r.command, r.exit_code)
                }
            })
            .collect();
        task.acceptance_history.push(AcceptanceAttempt {
            attempt: attempt_num,
            timestamp: timestamp.clone(),
            passed: false,
            total_duration_ms,
            results,
        });
        task.updated_at = timestamp.clone();
        task.seq = next_seq;
        if exhausted {
            task.status = TaskStatus::Failed;
            task.completed_at = Some(timestamp.clone());
            blockers.push(format!(
                "Acceptance gate failed {attempt_num}/{} times: {}",
                task.max_acceptance_retries,
                failed_summary.join("; ")
            ));
            task.report = Some(TaskReport {
                status: ReportStatus::Failed,
                summary: self.report_summary(&summary),
                changed_files,
                verification,
                blockers,
                questions,
                risk_points,
                acceptance_passed: Some(false),
                symbol_summary,
                reported_at: timestamp,
            });
        } else if task.status != TaskStatus::Running {
            task.status = TaskStatus::Running;
        }
        let record = task.clone();
        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        let _ = self.notify_tx.send(next_seq);
        let mut event_seq = guard.emit(
            task_id,
            TaskEvent {
                ok: Some(false),
                duration_ms: Some(total_duration_ms),
                ..TaskEvent::new(
                    TaskEventKind::AcceptanceFinished,
                    format!(
                        "failed (attempt {attempt_num}/{}){}",
                        record.max_acceptance_retries,
                        if exhausted { "; retries exhausted" } else { "" }
                    ),
                )
            },
        );
        if exhausted {
            event_seq = guard.emit(
                task_id,
                TaskEvent::status(TaskStatus::Failed, "acceptance retries exhausted"),
            );
        }
        self.event_tx.send_replace(event_seq);
        Ok((record, exhausted, attempt_num))
    }

    pub fn cancel_task(&self, task_id: &str) -> Result<TaskRecord, TaskBusError> {
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = next_data
            .tasks
            .iter()
            .rposition(|task| task.task_id == task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        if next_data.tasks[index].status.is_terminal() {
            return Ok(next_data.tasks[index].clone());
        }
        let timestamp = now();
        let next_seq = guard.seq.saturating_add(1);
        let task = &mut next_data.tasks[index];
        task.status = TaskStatus::Cancelled;
        task.updated_at = timestamp.clone();
        task.completed_at = Some(timestamp);
        task.seq = next_seq;
        let record = task.clone();
        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        let _ = self.notify_tx.send(next_seq);
        let event_seq = guard.emit(task_id, TaskEvent::status(TaskStatus::Cancelled, ""));
        self.event_tx.send_replace(event_seq);
        Ok(record)
    }

    pub fn finalize_task(
        &self,
        task_id: &str,
        req: FinalizeTaskRequest,
    ) -> Result<TaskRecord, TaskBusError> {
        if !req.status.is_terminal() {
            return Err(TaskBusError::InvalidInput(format!(
                "finalize status must be terminal, got {:?}",
                req.status
            )));
        }
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let mut next_data = guard.data.clone();
        let index = next_data
            .tasks
            .iter()
            .rposition(|task| task.task_id == task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let current = next_data.tasks[index].status;
        // A browser confirmation card can be observed concurrently with an MCP report.
        let approval_override =
            req.approval_card && req.status == TaskStatus::NeedsHuman && current != req.status;
        if current.is_terminal() && !approval_override {
            return Ok(next_data.tasks[index].clone());
        }
        let timestamp = now();
        let next_seq = guard.seq.saturating_add(1);
        let task = &mut next_data.tasks[index];
        task.status = req.status;
        task.updated_at = timestamp.clone();
        task.completed_at = Some(timestamp.clone());
        task.seq = next_seq;
        if req.summary.is_some()
            || !req.changed_files.is_empty()
            || req.verification.is_some()
            || !req.blockers.is_empty()
            || !req.questions.is_empty()
        {
            let report_status = match req.status {
                TaskStatus::Completed | TaskStatus::CompletedUnreported => ReportStatus::Completed,
                TaskStatus::NeedsInput => ReportStatus::NeedsInput,
                _ => ReportStatus::Failed,
            };
            task.report = Some(TaskReport {
                status: report_status,
                summary: self.report_summary(req.summary.as_deref().unwrap_or("")),
                changed_files: req.changed_files,
                verification: req.verification,
                blockers: req.blockers,
                questions: req.questions,
                risk_points: req.risk_points,
                acceptance_passed: None,
                symbol_summary: None,
                reported_at: timestamp,
            });
        }
        let record = task.clone();
        self.persist(&next_data)?;
        guard.data = next_data;
        guard.seq = next_seq;
        let _ = self.notify_tx.send(next_seq);
        let event_seq = guard.emit(
            task_id,
            TaskEvent::status(record.status, "by the delegate watchdog"),
        );
        self.event_tx.send_replace(event_seq);
        Ok(record)
    }

    pub fn get_task(&self, task_id: &str) -> Result<TaskSnapshot, TaskBusError> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        let task = guard
            .data
            .tasks
            .iter()
            .rev()
            .find(|task| task.task_id == task_id)
            .cloned()
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let steering = guard
            .log(task_id)
            .map(|log| log.steering.clone())
            .unwrap_or_default();
        Ok(TaskSnapshot {
            task,
            mcp_heartbeat: guard.heartbeat.clone(),
            seq: guard.seq,
            steering,
        })
    }

    pub fn latest_task(&self) -> Option<TaskSnapshot> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        let task = guard.data.tasks.last().cloned()?;
        let steering = guard
            .log(&task.task_id)
            .map(|log| log.steering.clone())
            .unwrap_or_default();
        Some(TaskSnapshot {
            task,
            mcp_heartbeat: guard.heartbeat.clone(),
            seq: guard.seq,
            steering,
        })
    }

    pub fn public_snapshot(&self, mut snapshot: TaskSnapshot) -> TaskSnapshot {
        Self::redact_task(&self.redactor(), &mut snapshot.task);
        snapshot
    }

    fn redact_task(redactor: &Redactor, task: &mut TaskRecord) {
        task.prompt = redactor.redact(TextKind::Source, &task.prompt);
        redactor.redact_list(TextKind::Source, &mut task.constraints);
        redactor.redact_list(TextKind::Source, &mut task.acceptance_criteria);
        redactor.redact_list(TextKind::Output, &mut task.acceptance_commands);
        redactor.redact_list(TextKind::Source, &mut task.context_files);
        if let Some(feedback) = &mut task.review_feedback {
            *feedback = redactor.redact(TextKind::Source, feedback);
        }
        if let Some(report) = &mut task.report {
            report.summary = redactor.redact(TextKind::Source, &report.summary);
            redactor.redact_list(TextKind::Source, &mut report.changed_files);
            redactor.redact_list(TextKind::Source, &mut report.blockers);
            redactor.redact_list(TextKind::Source, &mut report.questions);
            redactor.redact_list(TextKind::Source, &mut report.risk_points);
            if let Some(value) = &mut report.verification {
                *value = redactor.redact(TextKind::Output, value);
            }
            if let Some(value) = &mut report.symbol_summary {
                *value = redactor.redact(TextKind::Source, value);
            }
        }
        for attempt in &mut task.acceptance_history {
            for result in &mut attempt.results {
                let kind = crate::redact::text_kind_for_command(&result.command);
                result.command = redactor.redact(kind, &result.command);
                result.output_tail = redactor.redact(kind, &result.output_tail);
            }
        }
    }

    pub async fn wait_for_change(
        &self,
        task_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> Result<TaskSnapshot, TaskBusError> {
        let mut rx = self.notify_tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let snapshot = self.get_task(task_id)?;
            if snapshot.task.status.is_terminal() || snapshot.seq > after_seq {
                return Ok(snapshot);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(snapshot);
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) | Err(_) => return self.get_task(task_id),
            }
        }
    }

    /// Records a tool call start against the currently active task, if any.
    /// `summary` is redacted and bounded before it is stored.
    pub fn tool_started(&self, tool_name: &str, summary: &str) -> ToolTicket {
        let summary = self.event_summary(summary);
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let timestamp = now();
        guard.heartbeat.in_flight_calls = guard.heartbeat.in_flight_calls.saturating_add(1);
        if tool_name == "report_task_done" {
            if guard.heartbeat.acceptance_in_flight == 0 {
                guard.heartbeat.acceptance_started_unix = crate::runtime_state::unix_now();
            }
            guard.heartbeat.acceptance_in_flight =
                guard.heartbeat.acceptance_in_flight.saturating_add(1);
        }
        guard.heartbeat.last_tool_name = Some(tool_name.to_owned());
        guard.heartbeat.last_activity_at = Some(timestamp.clone());
        guard.next_call_id = guard.next_call_id.saturating_add(1);
        let call_id = guard.next_call_id;
        let mut should_notify = false;
        let mut task_id = None;
        let mut promoted = false;
        if let Some(index) = guard
            .data
            .tasks
            .iter()
            .rposition(|task| !task.status.is_terminal())
        {
            task_id = Some(guard.data.tasks[index].task_id.clone());
            guard.heartbeat.total_calls_for_task =
                guard.heartbeat.total_calls_for_task.saturating_add(1);
            if guard.data.tasks[index].status == TaskStatus::Claimed
                && tool_name != "get_pending_task"
                && tool_name != "report_task_done"
            {
                let next_seq = guard.seq.saturating_add(1);
                let active = &mut guard.data.tasks[index];
                active.status = TaskStatus::Running;
                active.updated_at = timestamp;
                active.seq = next_seq;
                guard.seq = next_seq;
                // Avoid sync fsync under std::sync::Mutex on Tokio async worker threads.
                should_notify = true;
                promoted = true;
            }
        }
        if let Some(id) = &task_id {
            if promoted {
                guard.emit(id, TaskEvent::status(TaskStatus::Running, "working"));
            }
            let event_seq = guard.emit(
                id,
                TaskEvent {
                    tool: Some(tool_name.to_owned()),
                    call_id: Some(call_id),
                    ..TaskEvent::new(TaskEventKind::ToolStarted, summary)
                },
            );
            self.event_tx.send_replace(event_seq);
        }
        if should_notify {
            let _ = self.notify_tx.send(guard.seq);
        }
        ToolTicket { call_id, task_id }
    }

    /// Records a tool call completion on the task its ticket was issued for,
    /// even when the call itself moved that task to a terminal state.
    pub fn tool_finished(
        &self,
        ticket: &ToolTicket,
        tool_name: &str,
        ok: bool,
        duration_ms: u64,
        summary: &str,
    ) {
        let summary = self.event_summary(summary);
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let timestamp = now();
        guard.heartbeat.in_flight_calls = guard.heartbeat.in_flight_calls.saturating_sub(1);
        guard.heartbeat.completed_calls = guard.heartbeat.completed_calls.saturating_add(1);
        if tool_name == "report_task_done" {
            guard.heartbeat.acceptance_in_flight =
                guard.heartbeat.acceptance_in_flight.saturating_sub(1);
        }
        guard.heartbeat.last_tool_name = Some(tool_name.to_owned());
        guard.heartbeat.last_activity_at = Some(timestamp.clone());
        guard.heartbeat.recent_tools.push(ToolTrace {
            tool: tool_name.to_owned(),
            ok,
            duration_ms,
            timestamp,
        });
        let excess = guard
            .heartbeat
            .recent_tools
            .len()
            .saturating_sub(MAX_RECENT_TOOLS);
        guard.heartbeat.recent_tools.drain(..excess);
        if let Some(id) = &ticket.task_id {
            let event_seq = guard.emit(
                id,
                TaskEvent {
                    tool: Some(tool_name.to_owned()),
                    call_id: Some(ticket.call_id),
                    ok: Some(ok),
                    duration_ms: Some(duration_ms),
                    ..TaskEvent::new(TaskEventKind::ToolFinished, summary)
                },
            );
            self.event_tx.send_replace(event_seq);
        }
    }

    /// One-line, redacted, bounded text for an event. Gateway credentials and
    /// protected control-file names never survive this filter.
    pub fn event_summary(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let line: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let safe = self.redactor().redact(TextKind::Output, line.trim());
        let safe = MCP_URL_PATTERN.replace_all(&safe, "/mcp/[REDACTED]");
        let safe = safe
            .replace("secret.key", "[protected]")
            .replace("current-mcp-url.txt", "[protected]");
        truncate_utf8(&safe, MAX_EVENT_SUMMARY_BYTES, "…")
    }

    /// Resolves the `active` (active, else latest) and `latest` aliases.
    pub fn resolve_task_id(&self, id: &str) -> Option<String> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        let latest = || guard.data.tasks.last().map(|task| task.task_id.clone());
        match id {
            "active" => guard
                .data
                .tasks
                .iter()
                .rev()
                .find(|task| !task.status.is_terminal())
                .map(|task| task.task_id.clone())
                .or_else(latest),
            "latest" => latest(),
            _ => Some(id.to_owned()),
        }
    }

    /// Events for `task_id` newer than the `after` cursor.
    pub fn events_page(&self, task_id: &str, after: u64) -> Result<TaskEventsPage, TaskBusError> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        let task = guard
            .task(task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?;
        let status = task.status;
        let (events, truncated) = match guard.log(task_id) {
            Some(log) => (
                log.events
                    .iter()
                    .filter(|event| event.seq > after)
                    .cloned()
                    .collect::<Vec<_>>(),
                after < log.evicted_through,
            ),
            None => (Vec::new(), false),
        };
        let next = events.last().map_or(after, |event| event.seq);
        Ok(TaskEventsPage {
            task_id: task_id.to_owned(),
            status,
            terminal: status.is_terminal(),
            events,
            next,
            truncated,
        })
    }

    /// Long-polls for events newer than `after`; returns early once the task
    /// is terminal so watchers can stop.
    pub async fn wait_for_events(
        &self,
        task_id: &str,
        after: u64,
        timeout: Duration,
    ) -> Result<TaskEventsPage, TaskBusError> {
        let mut rx = self.event_tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let page = self.events_page(task_id, after)?;
            if !page.events.is_empty() || page.terminal {
                return Ok(page);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(page);
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) | Err(_) => return self.events_page(task_id, after),
            }
        }
    }

    /// Queues a steering message for an active task. Returns the record and
    /// the number of messages now waiting for delivery.
    pub fn queue_steering(
        &self,
        task_id: &str,
        message: &str,
    ) -> Result<(SteerRecord, usize), TaskBusError> {
        let message = message.trim();
        if message.is_empty() {
            return Err(TaskBusError::InvalidInput(
                "steering message must not be empty".into(),
            ));
        }
        if message.contains('\0') {
            return Err(TaskBusError::InvalidInput(
                "steering message must not contain NUL".into(),
            ));
        }
        if message.chars().count() > MAX_STEER_CHARS {
            return Err(TaskBusError::InvalidInput(format!(
                "steering message exceeds {MAX_STEER_CHARS} characters"
            )));
        }
        let text = self.redactor().redact(TextKind::Source, message);
        let summary = self.event_summary(&text);
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        let status = guard
            .task(task_id)
            .ok_or_else(|| TaskBusError::NotFound(task_id.to_owned()))?
            .status;
        if status.is_terminal() {
            return Err(TaskBusError::Conflict(format!(
                "task {task_id} is not active (status {})",
                status_name(status)
            )));
        }
        let log = guard.log_mut(task_id);
        let queued = log
            .steering
            .iter()
            .filter(|record| record.delivered_via.is_none())
            .count();
        if queued >= MAX_QUEUED_STEERING {
            return Err(TaskBusError::QueueFull(format!(
                "task {task_id} already has {MAX_QUEUED_STEERING} undelivered steering messages"
            )));
        }
        if log.steering.len() >= MAX_STEERING_PER_TASK {
            return Err(TaskBusError::QueueFull(format!(
                "task {task_id} reached the limit of {MAX_STEERING_PER_TASK} steering messages"
            )));
        }
        guard.next_steer_id = guard.next_steer_id.saturating_add(1);
        let record = SteerRecord {
            id: guard.next_steer_id,
            text,
            queued_at: now(),
            delivered_via: None,
            delivered_at: None,
        };
        guard.log_mut(task_id).steering.push(record.clone());
        let event_seq = guard.emit(
            task_id,
            TaskEvent {
                steer_id: Some(record.id),
                ..TaskEvent::new(TaskEventKind::SteerQueued, summary)
            },
        );
        self.event_tx.send_replace(event_seq);
        Ok((record, queued + 1))
    }

    /// Atomically claims every undelivered steering message of an active task
    /// for one delivery channel. Each message is claimed at most once.
    pub fn claim_steering(&self, task_id: &str, via: SteerVia) -> Vec<SteerRecord> {
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        if guard
            .task(task_id)
            .is_none_or(|task| task.status.is_terminal())
            || guard.log(task_id).is_none_or(|log| {
                log.steering
                    .iter()
                    .all(|record| record.delivered_via.is_some())
            })
        {
            return Vec::new();
        }
        let timestamp = now();
        let mut claimed = Vec::new();
        for record in &mut guard.log_mut(task_id).steering {
            if record.delivered_via.is_none() {
                record.delivered_via = Some(via);
                record.delivered_at = Some(timestamp.clone());
                claimed.push(record.clone());
            }
        }
        let mut event_seq = 0;
        for record in &claimed {
            // The matching steer_queued event already carries the text.
            event_seq = guard.emit(
                task_id,
                TaskEvent {
                    steer_id: Some(record.id),
                    via: Some(via),
                    ..TaskEvent::new(TaskEventKind::SteerDelivered, String::new())
                },
            );
        }
        self.event_tx.send_replace(event_seq);
        claimed
    }

    /// Claims steering for the task a tool call belongs to (channel A).
    pub fn claim_steering_for_tool(&self, ticket: &ToolTicket) -> Vec<SteerRecord> {
        ticket
            .task_id
            .as_deref()
            .map(|id| self.claim_steering(id, SteerVia::ToolResult))
            .unwrap_or_default()
    }

    /// Returns chat-claimed messages to the queue after a chat delivery that
    /// provably typed nothing. Returns how many messages were re-queued.
    pub fn release_steering(&self, task_id: &str, ids: &[u64]) -> usize {
        let mut guard = self.state.lock().expect("task bus mutex poisoned");
        if guard.log(task_id).is_none() {
            return 0;
        }
        let mut released = Vec::new();
        for record in &mut guard.log_mut(task_id).steering {
            if ids.contains(&record.id) && record.delivered_via == Some(SteerVia::Chat) {
                record.delivered_via = None;
                record.delivered_at = None;
                released.push(record.id);
            }
        }
        let mut event_seq = 0;
        for id in &released {
            event_seq = guard.emit(
                task_id,
                TaskEvent {
                    steer_id: Some(*id),
                    ..TaskEvent::new(
                        TaskEventKind::SteerQueued,
                        "re-queued: chat delivery did not start".into(),
                    )
                },
            );
        }
        if !released.is_empty() {
            self.event_tx.send_replace(event_seq);
        }
        released.len()
    }

    pub fn active_task_id(&self) -> Option<String> {
        let guard = self.state.lock().expect("task bus mutex poisoned");
        guard
            .data
            .tasks
            .iter()
            .rev()
            .find(|task| !task.status.is_terminal())
            .map(|task| task.task_id.clone())
    }

    pub fn in_flight_calls(&self) -> usize {
        self.state
            .lock()
            .expect("task bus mutex poisoned")
            .heartbeat
            .in_flight_calls
    }
}
fn task_write_fence(allowed: &[String], forbidden: &[String]) -> Result<WriteFence, TaskBusError> {
    WriteFence::new(allowed.iter().cloned(), forbidden.iter().cloned())
        .map_err(|error| TaskBusError::InvalidInput(error.to_string()))
}

fn storage_path(sandbox: &SandboxPath) -> Result<PathBuf, TaskBusError> {
    for path in [
        sandbox.root().join(".mcp-trash"),
        sandbox.root().join(TASKS_PATH),
    ] {
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(TaskBusError::UnsafeStorage(path));
        }
    }
    Ok(sandbox.resolve_for_write(TASKS_PATH)?)
}

fn read_store(path: &Path) -> Result<Option<TaskStoreData>, TaskBusError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(Some(serde_json::from_slice(
            &crate::budgets::read_file(path, crate::budgets::TASK_STORE_BYTES)?,
        )?)),
        Ok(_) => Err(TaskBusError::UnsafeStorage(path.to_path_buf())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn persist_store(sandbox: &SandboxPath, data: &TaskStoreData) -> Result<(), TaskBusError> {
    let path = storage_path(sandbox)?;
    let parent = path.parent().expect("tasks path has a parent");
    fs::create_dir_all(parent)?;
    let path = storage_path(sandbox)?;
    let mut temporary = NamedTempFile::new_in(path.parent().expect("tasks parent"))?;
    let bytes = crate::budgets::encode_json(data, crate::budgets::TASK_STORE_BYTES)?;
    crate::budgets::check_bytes(bytes.len(), crate::budgets::TASK_STORE_BYTES, "task store")?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    if storage_path(sandbox)? != path {
        return Err(TaskBusError::UnsafeStorage(path));
    }
    temporary.persist(&path).map_err(|error| error.error)?;
    Ok(())
}

fn generate_task_id() -> String {
    let mut bytes = [0u8; 3];
    rand::fill(&mut bytes);
    format!(
        "task_{}_{:02x}{:02x}{:02x}",
        Utc::now().format("%Y%m%d_%H%M%S"),
        bytes[0],
        bytes[1],
        bytes[2]
    )
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 8];
    rand::fill(&mut bytes);
    format!("{:016x}", u64::from_be_bytes(bytes))
}

fn now() -> String {
    Utc::now().to_rfc3339_millis()
}

pub fn status_name(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "pending",
        TaskStatus::Claimed => "claimed",
        TaskStatus::Running => "running",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::NeedsInput => "needs_input",
        TaskStatus::CompletedUnreported => "completed_unreported",
        TaskStatus::NeedsHuman => "needs_human",
        TaskStatus::Cancelled => "cancelled",
        TaskStatus::TimedOut => "timed_out",
        TaskStatus::RateLimited => "rate_limited",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn sample_req(prompt: &str, force: bool) -> SubmitTaskRequest {
        SubmitTaskRequest {
            prompt: prompt.into(),
            mode: None,
            constraints: vec!["no unwrap".into()],
            acceptance_criteria: vec!["cargo test passes".into()],
            acceptance_commands: vec![],
            acceptance_cwd: None,
            acceptance_timeout_sec: None,
            max_acceptance_retries: None,
            template: None,
            context_files: vec!["src/main.rs".into()],
            allowed_write_globs: vec![],
            forbidden_paths: vec![],
            managed: None,
            lease_owner: None,
            workspace_root: None,
            review_feedback: None,
            base_head: Some("abc1234".into()),
            batch_id: None,
            batch_index: None,
            force,
        }
    }

    #[test]
    fn oversized_persist_keeps_previous_valid_store() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        bus.submit_task(sample_req("first", false)).unwrap();
        let before = fs::read(temp.path().join(TASKS_PATH)).unwrap();
        let mut request = sample_req("second", true);
        request.constraints = vec!["x".repeat(crate::budgets::TASK_STORE_BYTES + 1)];
        assert!(bus.submit_task(request).is_err());
        assert_eq!(fs::read(temp.path().join(TASKS_PATH)).unwrap(), before);
        assert_eq!(
            TaskBus::load(temp.path())
                .unwrap()
                .latest_task()
                .unwrap()
                .task
                .prompt,
            "first"
        );
    }

    #[test]
    fn read_only_result_nonce_is_unique_and_survives_claim_and_reload() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let mut recon = sample_req("Recon", false);
        recon.template = Some(TaskTemplate::Recon);
        let first = bus.submit_task(recon).unwrap();
        let nonce = first.nonce.as_deref().unwrap();
        assert_eq!(nonce.len(), 16);
        assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        let claimed = bus
            .claim_pending_task(Some(&first.task_id))
            .unwrap()
            .unwrap();
        assert_eq!(claimed.nonce, first.nonce);
        let reloaded = TaskBus::load(temp.path()).unwrap();
        let reclaimed = reloaded
            .claim_pending_task(Some(&first.task_id))
            .unwrap()
            .unwrap();
        assert_eq!(reclaimed.nonce, first.nonce);

        let mut review = sample_req("Review", true);
        review.template = Some(TaskTemplate::Review);
        let second = reloaded.submit_task(review).unwrap().nonce.unwrap();
        assert_eq!(second.len(), 16);
        assert_ne!(second, nonce);

        let mut build = sample_req("Build", true);
        build.template = Some(TaskTemplate::Build);
        assert!(reloaded.submit_task(build).unwrap().nonce.is_none());
    }

    #[test]
    fn readonly_templates_block_mutation_until_terminal() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        for template in [TaskTemplate::Recon, TaskTemplate::Review] {
            let mut request = sample_req("Read-only task", false);
            request.template = Some(template);
            let task = bus.submit_task(request).unwrap();
            assert_eq!(
                bus.check_mutation(None),
                Err(
                    "read-only delegated tasks cannot mutate the workspace or run mutating commands"
                )
            );
            bus.claim_pending_task(Some(&task.task_id)).unwrap();
            assert!(bus.check_mutation(None).is_err());
            bus.finalize_task(
                &task.task_id,
                FinalizeTaskRequest {
                    status: TaskStatus::Completed,
                    summary: None,
                    changed_files: vec![],
                    verification: None,
                    blockers: vec![],
                    questions: vec![],
                    risk_points: vec![],
                    abort_inflight: false,
                    approval_card: false,
                },
            )
            .unwrap();
            assert_eq!(bus.check_mutation(None), Ok(()));
        }
        assert_eq!(bus.check_mutation(None), Ok(()));
    }

    #[test]
    fn readonly_templates_reject_write_fence_configuration() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        for template in [TaskTemplate::Recon, TaskTemplate::Review] {
            let mut allowed = sample_req("Read-only task", false);
            allowed.template = Some(template);
            allowed.allowed_write_globs.push("src/**".into());
            assert!(matches!(
                bus.submit_task(allowed),
                Err(TaskBusError::InvalidInput(_))
            ));

            let mut forbidden = sample_req("Read-only task", false);
            forbidden.template = Some(template);
            forbidden.forbidden_paths.push("secrets/**".into());
            assert!(matches!(
                bus.submit_task(forbidden),
                Err(TaskBusError::InvalidInput(_))
            ));
        }
        let mut allowed_acceptance = sample_req("Read-only task", false);
        allowed_acceptance.template = Some(TaskTemplate::Recon);
        allowed_acceptance
            .acceptance_commands
            .push("cargo test".into());
        assert!(bus.submit_task(allowed_acceptance).is_ok());
    }

    #[test]
    fn detected_approval_card_overrides_a_concurrent_completion() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let id = bus.submit_task(sample_req("Build", false)).unwrap().task_id;
        for (request, expected) in [
            (r#"{"status":"completed"}"#, TaskStatus::Completed),
            (r#"{"status":"needs_human"}"#, TaskStatus::Completed),
            (
                r#"{"status":"needs_human","approval_card":true,"summary":"Allow/Deny card"}"#,
                TaskStatus::NeedsHuman,
            ),
            (r#"{"status":"completed"}"#, TaskStatus::NeedsHuman),
        ] {
            let finalized = bus
                .finalize_task(&id, serde_json::from_str(request).unwrap())
                .unwrap();
            assert_eq!(finalized.status, expected);
        }
        assert!(bus.active_task_id().is_none());
    }

    #[tokio::test]
    async fn submit_claim_report_wakes_waiter_immediately() {
        let temp = tempdir().unwrap();
        let bus = Arc::new(TaskBus::load(temp.path()).unwrap());
        let created = bus
            .submit_task(sample_req("Implement feature", false))
            .unwrap();
        assert_eq!(created.status, TaskStatus::Pending);
        assert_eq!(
            bus.active_task_id().as_deref(),
            Some(created.task_id.as_str())
        );

        let claimed = bus
            .claim_pending_task(Some(&created.task_id))
            .unwrap()
            .unwrap();
        assert_eq!(claimed.status, TaskStatus::Claimed);
        assert!(claimed.claimed_at.is_some());

        let waiter_bus = bus.clone();
        let task_id = created.task_id.clone();
        let seq = claimed.seq;
        let waiter = tokio::spawn(async move {
            waiter_bus
                .wait_for_change(&task_id, seq, Duration::from_secs(5))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let started = tokio::time::Instant::now();
        bus.report_task_done(
            &created.task_id,
            ReportSubmission {
                status: ReportStatus::Completed,
                summary: "All done".into(),
                changed_files: vec!["src/lib.rs".into()],
                verification: Some("cargo check ok".into()),
                blockers: vec![],
                questions: vec![],
                risk_points: vec![],
                acceptance_passed: None,
                symbol_summary: None,
            },
        )
        .unwrap();

        let snap = waiter.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(snap.task.status, TaskStatus::Completed);
        assert_eq!(snap.task.report.unwrap().summary, "All done");
    }

    #[test]
    fn conflict_and_force_override_work() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let first = bus.submit_task(sample_req("First", false)).unwrap();
        let err = bus.submit_task(sample_req("Second", false)).unwrap_err();
        assert!(matches!(err, TaskBusError::Conflict(id) if id == first.task_id));

        let second = bus.submit_task(sample_req("Second", true)).unwrap();
        assert_ne!(second.task_id, first.task_id);
        let old = bus.get_task(&first.task_id).unwrap();
        assert_eq!(old.task.status, TaskStatus::Cancelled);
        assert_eq!(
            bus.active_task_id().as_deref(),
            Some(second.task_id.as_str())
        );
    }

    #[test]
    fn corrupt_tasks_json_fails_closed() {
        let temp = tempdir().unwrap();
        fs::create_dir_all(temp.path().join(".mcp-trash")).unwrap();
        fs::write(temp.path().join(TASKS_PATH), "{not-valid-json").unwrap();
        assert!(TaskBus::load(temp.path()).is_err());
        assert_eq!(
            fs::read_to_string(temp.path().join(TASKS_PATH)).unwrap(),
            "{not-valid-json"
        );
    }

    #[test]
    fn heartbeat_tracks_inflight_and_promotes_claimed_to_running() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let task = bus.submit_task(sample_req("Analyze", false)).unwrap();
        bus.claim_pending_task(None).unwrap();
        let ticket = bus.tool_started("code_search", "");
        assert_eq!(bus.in_flight_calls(), 1);
        let snap = bus.get_task(&task.task_id).unwrap();
        assert_eq!(snap.task.status, TaskStatus::Running);
        assert_eq!(snap.mcp_heartbeat.total_calls_for_task, 1);
        bus.tool_finished(&ticket, "code_search", true, 42, "");
        assert_eq!(bus.in_flight_calls(), 0);
        let snap = bus.get_task(&task.task_id).unwrap();
        assert_eq!(snap.mcp_heartbeat.recent_tools.len(), 1);
        assert_eq!(snap.mcp_heartbeat.recent_tools[0].tool, "code_search");
    }

    #[test]
    fn legacy_tasks_json_deserializes_with_serde_defaults() {
        let temp = tempdir().unwrap();
        fs::create_dir_all(temp.path().join(".mcp-trash")).unwrap();
        let legacy = serde_json::json!({
            "tasks": [{
                "task_id": "task_legacy_1",
                "mode": "new",
                "status": "completed",
                "prompt": "Legacy prompt",
                "constraints": [],
                "acceptance_criteria": ["old note"],
                "context_files": [],
                "review_feedback": null,
                "base_head": null,
                "created_at": "2026-01-01T00:00:00Z",
                "claimed_at": null,
                "updated_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T00:01:00Z",
                "report": {
                    "status": "completed",
                    "summary": "Done",
                    "changed_files": [],
                    "verification": null,
                    "blockers": [],
                    "questions": [],
                    "reported_at": "2026-01-01T00:01:00Z"
                },
                "seq": 1
            }]
        });
        fs::write(
            temp.path().join(TASKS_PATH),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let snap = bus.get_task("task_legacy_1").unwrap();
        assert_eq!(
            snap.task.acceptance_timeout_sec,
            DEFAULT_ACCEPTANCE_TIMEOUT_SEC
        );
        assert_eq!(
            snap.task.max_acceptance_retries,
            DEFAULT_MAX_ACCEPTANCE_RETRIES
        );
        assert!(snap.task.acceptance_commands.is_empty());
        assert!(snap.task.template.is_none());
        let rep = snap.task.report.unwrap();
        assert!(rep.risk_points.is_empty());
        assert!(rep.acceptance_passed.is_none());
    }

    #[test]
    fn acceptance_cwd_validation_enforces_sandbox_and_unrestricted_mode() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        let sub = root.join("sub");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let sandbox_bus = TaskBus::load(&root).unwrap();
        let mut bad_rel = sample_req("bad cwd", false);
        bad_rel.acceptance_cwd = Some("../outside".into());
        assert!(matches!(
            sandbox_bus.submit_task(bad_rel),
            Err(TaskBusError::InvalidInput(_))
        ));

        let mut missing = sample_req("missing cwd", false);
        missing.acceptance_cwd = Some("nope".into());
        assert!(matches!(
            sandbox_bus.submit_task(missing),
            Err(TaskBusError::InvalidInput(_))
        ));

        let mut good = sample_req("good cwd", true);
        good.acceptance_cwd = Some("sub".into());
        assert!(sandbox_bus.submit_task(good).is_ok());

        let unrestricted_bus = TaskBus::load(&root).unwrap().with_unrestricted(true);
        let mut abs = sample_req("abs cwd", true);
        abs.acceptance_cwd = Some(outside.display().to_string());
        assert!(unrestricted_bus.submit_task(abs).is_ok());
    }

    fn report(status: ReportStatus) -> ReportSubmission {
        ReportSubmission {
            status,
            summary: "done".into(),
            changed_files: vec![],
            verification: None,
            blockers: vec![],
            questions: vec![],
            risk_points: vec![],
            acceptance_passed: None,
            symbol_summary: None,
        }
    }

    #[test]
    fn events_are_ordered_and_the_cursor_resumes_without_gaps() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let task = bus.submit_task(sample_req("Build", false)).unwrap();
        bus.claim_pending_task(Some(&task.task_id)).unwrap();
        let ticket = bus.tool_started("edit", "src/a.rs");
        assert_eq!(ticket.task_id(), Some(task.task_id.as_str()));
        bus.tool_finished(&ticket, "edit", true, 12, "src/a.rs (+1 \u{2212}0)");
        let report_ticket = bus.tool_started("report_task_done", "completed");
        bus.report_task_done(&task.task_id, report(ReportStatus::Completed))
            .unwrap();
        // The finish lands on the ticket's task although it is now terminal.
        bus.tool_finished(&report_ticket, "report_task_done", true, 3, "reported");

        let page = bus.events_page(&task.task_id, 0).unwrap();
        let kinds: Vec<_> = page
            .events
            .iter()
            .map(|e| (e.kind, e.status, e.tool.clone()))
            .collect();
        use TaskEventKind::*;
        assert_eq!(
            kinds,
            vec![
                (Status, Some(TaskStatus::Pending), None),
                (Status, Some(TaskStatus::Claimed), None),
                (Status, Some(TaskStatus::Running), None),
                (ToolStarted, None, Some("edit".into())),
                (ToolFinished, None, Some("edit".into())),
                (ToolStarted, None, Some("report_task_done".into())),
                (Status, Some(TaskStatus::Completed), None),
                (ToolFinished, None, Some("report_task_done".into())),
            ]
        );
        assert!(page.events.windows(2).all(|w| w[0].seq < w[1].seq));
        assert!(page.terminal && !page.truncated);
        assert_eq!(page.next, page.events.last().unwrap().seq);
        let finished = &page.events[4];
        assert_eq!(finished.call_id, page.events[3].call_id);
        assert_eq!((finished.ok, finished.duration_ms), (Some(true), Some(12)));

        let resume = bus.events_page(&task.task_id, page.events[4].seq).unwrap();
        assert_eq!(resume.events, page.events[5..].to_vec());
        assert!(
            bus.events_page(&task.task_id, page.next)
                .unwrap()
                .events
                .is_empty()
        );
        assert!(matches!(
            bus.events_page("task_missing", 0),
            Err(TaskBusError::NotFound(_))
        ));
        assert_eq!(bus.resolve_task_id("active"), Some(task.task_id.clone()));
        assert_eq!(bus.resolve_task_id("latest"), Some(task.task_id));
    }

    #[test]
    fn event_log_is_bounded_and_reports_evicted_history() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let task = bus.submit_task(sample_req("Many calls", false)).unwrap();
        for index in 0..200 {
            let ticket = bus.tool_started("read", &format!("file{index}.rs"));
            bus.tool_finished(&ticket, "read", true, 1, "");
        }
        let page = bus.events_page(&task.task_id, 0).unwrap();
        assert_eq!(page.events.len(), MAX_TASK_EVENTS);
        assert!(page.truncated);
        let oldest = page.events[0].seq;
        assert!(
            !bus.events_page(&task.task_id, oldest - 1)
                .unwrap()
                .truncated
        );
        assert_eq!(page.events.last().unwrap().summary, "");
        assert_eq!(
            page.events[page.events.len() - 2].summary,
            "file199.rs".to_owned()
        );
        // Logs of other tasks are bounded too; the active task keeps its log.
        for index in 0..(MAX_EVENT_LOGS + 3) {
            bus.submit_task(sample_req(&format!("Task {index}"), true))
                .unwrap();
        }
        let active = bus.active_task_id().unwrap();
        assert!(!bus.events_page(&active, 0).unwrap().events.is_empty());
        assert!(bus.state.lock().unwrap().logs.len() <= MAX_EVENT_LOGS);
    }

    #[test]
    fn event_summaries_hide_gateway_credentials_and_stay_bounded() {
        let temp = tempdir().unwrap();
        let key = "k".repeat(43);
        let bus = TaskBus::load(temp.path())
            .unwrap()
            .with_redactor(Arc::new(Redactor::default().with_exact_secret(&key)));
        let task = bus.submit_task(sample_req("Leak test", false)).unwrap();
        let command = format!(
            "$ curl http://127.0.0.1:3006/mcp/{key}\ncat ../secret.key current-mcp-url.txt {}",
            "x".repeat(400)
        );
        bus.tool_started("bash", &command);
        let page = bus.events_page(&task.task_id, 0).unwrap();
        let summary = &page.events.last().unwrap().summary;
        assert!(!summary.contains(&key), "{summary}");
        assert!(!summary.contains("secret.key") && !summary.contains("current-mcp-url"));
        assert!(!summary.contains('\n'));
        assert!(
            summary.len() <= MAX_EVENT_SUMMARY_BYTES,
            "{}",
            summary.len()
        );
    }

    #[test]
    fn steering_validation_queue_limits_and_release() {
        let temp = tempdir().unwrap();
        let bus = TaskBus::load(temp.path()).unwrap();
        let task = bus.submit_task(sample_req("Steer me", false)).unwrap();
        let id = task.task_id.as_str();
        assert!(matches!(
            bus.queue_steering(id, "  \n "),
            Err(TaskBusError::InvalidInput(_))
        ));
        assert!(matches!(
            bus.queue_steering(id, &"é".repeat(MAX_STEER_CHARS + 1)),
            Err(TaskBusError::InvalidInput(_))
        ));
        assert!(bus.queue_steering(id, &"é".repeat(MAX_STEER_CHARS)).is_ok());
        assert!(matches!(
            bus.queue_steering("task_missing", "hi"),
            Err(TaskBusError::NotFound(_))
        ));
        for index in 1..MAX_QUEUED_STEERING {
            let (_, queued) = bus.queue_steering(id, &format!("hint {index}")).unwrap();
            assert_eq!(queued, index + 1);
        }
        assert!(matches!(
            bus.queue_steering(id, "one too many"),
            Err(TaskBusError::QueueFull(_))
        ));
        let claimed = bus.claim_steering(id, SteerVia::Chat);
        assert_eq!(claimed.len(), MAX_QUEUED_STEERING);
        assert!(bus.claim_steering(id, SteerVia::ToolResult).is_empty());
        // A chat delivery that never typed anything puts messages back.
        assert_eq!(bus.release_steering(id, &[claimed[0].id, claimed[1].id]), 2);
        let snapshot = bus.get_task(id).unwrap();
        assert_eq!(
            snapshot
                .steering
                .iter()
                .filter(|m| m.delivered_via.is_none())
                .count(),
            2
        );
        let again = bus.claim_steering(id, SteerVia::ToolResult);
        assert_eq!(
            again.iter().map(|m| m.id).collect::<Vec<_>>(),
            vec![claimed[0].id, claimed[1].id]
        );
        assert_eq!(bus.release_steering(id, &[claimed[0].id]), 0);
        bus.cancel_task(id).unwrap();
        assert!(matches!(
            bus.queue_steering(id, "too late"),
            Err(TaskBusError::Conflict(_))
        ));
        let kinds: Vec<_> = bus
            .events_page(id, 0)
            .unwrap()
            .events
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert!(kinds.contains(&TaskEventKind::SteerQueued));
        assert!(kinds.contains(&TaskEventKind::SteerDelivered));
    }

    #[test]
    fn concurrent_steering_claims_deliver_each_message_exactly_once() {
        let temp = tempdir().unwrap();
        let bus = Arc::new(TaskBus::load(temp.path()).unwrap());
        let task_id = bus.submit_task(sample_req("Race", false)).unwrap().task_id;
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let claimers: Vec<_> = (0..4)
            .map(|index| {
                let (bus, task_id, done) = (bus.clone(), task_id.clone(), done.clone());
                std::thread::spawn(move || {
                    let via = if index % 2 == 0 {
                        SteerVia::ToolResult
                    } else {
                        SteerVia::Chat
                    };
                    let mut mine = Vec::new();
                    loop {
                        let finished = done.load(std::sync::atomic::Ordering::SeqCst);
                        let claimed = bus.claim_steering(&task_id, via);
                        assert!(claimed.iter().all(|m| m.delivered_via == Some(via)));
                        mine.extend(claimed.into_iter().map(|m| m.id));
                        if finished {
                            break mine;
                        }
                        std::thread::yield_now();
                    }
                })
            })
            .collect();
        let mut accepted = Vec::new();
        while accepted.len() < MAX_STEERING_PER_TASK {
            match bus.queue_steering(&task_id, &format!("message {}", accepted.len())) {
                Ok((record, _)) => accepted.push(record.id),
                Err(TaskBusError::QueueFull(_)) => std::thread::yield_now(),
                Err(error) => panic!("{error}"),
            }
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut delivered: Vec<u64> = claimers
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();
        delivered.sort_unstable();
        accepted.sort_unstable();
        assert_eq!(delivered, accepted, "each message is claimed exactly once");
        let snapshot = bus.get_task(&task_id).unwrap();
        assert!(snapshot.steering.iter().all(|m| m.delivered_via.is_some()));
        let delivered_events = bus
            .events_page(&task_id, 0)
            .unwrap()
            .events
            .iter()
            .filter(|e| e.kind == TaskEventKind::SteerDelivered)
            .count();
        assert!(delivered_events <= MAX_TASK_EVENTS);
    }

    #[tokio::test]
    async fn event_long_poll_wakes_on_the_next_event() {
        let temp = tempdir().unwrap();
        let bus = Arc::new(TaskBus::load(temp.path()).unwrap());
        let task = bus.submit_task(sample_req("Wait", false)).unwrap();
        let after = bus.events_page(&task.task_id, 0).unwrap().next;
        let waiter = {
            let (bus, id) = (bus.clone(), task.task_id.clone());
            tokio::spawn(async move {
                bus.wait_for_events(&id, after, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let started = tokio::time::Instant::now();
        bus.queue_steering(&task.task_id, "focus on tests").unwrap();
        let page = waiter.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].kind, TaskEventKind::SteerQueued);
        assert_eq!(page.events[0].summary, "focus on tests");
    }

    #[test]
    fn result_delimiters_avoid_html_angle_brackets() {
        let (open, close) = result_delimiters("9ca1047b3875d62e");
        assert_eq!(open, "[[[GL_RESULT_9ca1047b3875d62e]]]");
        assert_eq!(close, "[[[END_GL_RESULT_9ca1047b3875d62e]]]");
        assert!(!open.contains('<') && !open.contains('>'));
        assert!(!close.contains('<') && !close.contains('>'));
    }
}

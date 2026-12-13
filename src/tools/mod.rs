use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, model::*, service::RequestContext};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

use crate::exec::AllowlistExecutor;
pub use crate::git_diff::GitDiffArgs;
use crate::guard::{ExecutionGuard, HARD_TIMEOUT_MS};
use crate::redact::Redactor;
use crate::sandbox::{ReadRoot, ReadRootSpec, SandboxPath};
use crate::snapshot::SnapshotManager;
use crate::state::WorkspaceLedger;
use crate::task_bus::{ReportStatus, TaskBus, ToolTicket};
use crate::write_fence::WriteFence;

mod args;
mod exec_delegate;
mod helpers;
mod patch;
pub mod progress;
mod read;
#[cfg(test)]
mod tests;

pub use args::*;
pub(crate) use helpers::{reject_reserved, reject_reserved_with_mode};
pub const TOOL_RESPONSE_BYTES: usize = 96 * 1024;
const MUTATION_WAIT_MS: u64 = 500;
const MUTATION_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const TRUNCATED: &str =
    "\n[output truncated at configured byte limit; narrow the requested range/subpath]";
const EXCLUDED: &[&str] = &[".git", ".mcp-trash", "target", "node_modules"];
type ToolError = Box<dyn std::error::Error + Send + Sync>;
type ToolResult<T> = Result<T, ToolError>;

pub const SERVER_INSTRUCTIONS: &str = "This MCP server provides six tools for a local workspace: read, code_search and git_diff are read-only; write, edit and bash change things. Find code with code_search, then read up to 8 line ranges per call (follow BATCH_READ_TRUNCATION JSON ranges to continue; output defaults to 96 KiB). Change files with edit (exact old_str -> new_str, atomic across files) or write (create or overwrite a whole file); pass the 16-hex sha256 from read as expected_sha256 to reject stale writes. Use git_diff for working-tree, staged or base-ref patches. bash runs `sh -c` as an unrestricted OS shell, not a sandbox and not undoable: avoid secrets in commands (logged locally) and inspect exit_code/timed_out/cancelled and the retained output tail. Prefer commands under 45s; for multi-minute commands (cargo test, builds, recordings), start bash with background=true and short-poll bash with job_id (wait_ms<=30000) until running is false, or cancel=true to stop it. Run mutations one at a time. On workspace busy, wait for the active operation to finish before retrying.";

pub const DELEGATE_INSTRUCTIONS: &str = " For a delegated task, call get_pending_task to read it and follow its completion instructions.";

/// The six core tools followed by the two delegation task bus tools.
pub fn tool_definitions() -> Vec<Tool> {
    fn definition<A: JsonSchema>(
        name: &'static str,
        description: &'static str,
        read_only: bool,
    ) -> Tool {
        let schema = schemars::schema_for!(A).to_value();
        Tool::new(
            name,
            description,
            schema
                .as_object()
                .expect("argument schema is an object")
                .clone(),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(read_only)
                .destructive(!read_only),
        )
    }
    static DEFINITIONS: LazyLock<Vec<Tool>> = LazyLock::new(|| {
        vec![
            definition::<ReadArgs>(
                "read",
                "Read up to 8 file fragments with optional 1-based inclusive start_line/end_line. Each fragment starts with a sha256:<16hex> header for expected_sha256. Default 96 KiB (configurable); truncation keeps complete lines and ends with BATCH_READ_TRUNCATION JSON listing every unread path, last_output_line and remaining_start_line/remaining_end_line for exact continuation.",
                true,
            ),
            definition::<CodeSearchArgs>(
                "code_search",
                "Search workspace text by regex, optional glob/subpath and bounded context; default response cap 96 KiB, configurable via max_response_bytes.",
                true,
            ),
            definition::<GitDiffArgs>(
                "git_diff",
                "Read a unified Git diff filtered by literal workspace-relative paths. staged defaults false; optional base_ref commit, context_lines default 3, max_bytes defaults to configured 96 KiB. Includes truncation file/hunk location and an untracked-file notice; no external diff/textconv.",
                true,
            ),
            definition::<WriteArgs>(
                "write",
                "Create a file or replace a whole text file atomically (parent directories are created). Returns a unified diff. Pass expected_sha256 from read to refuse overwriting a file that changed since it was read.",
                false,
            ),
            definition::<EditArgs>(
                "edit",
                "Replace exact old_str text with new_str in existing files. Each edit must match exactly `expect` times (default 1); all edits across all files apply atomically or not at all. Returns a unified diff. Optional expected_sha256 per edit rejects stale files.",
                false,
            ),
            definition::<BashArgs>(
                "bash",
                "Execute an unrestricted `sh -c` command (NOT an OS sandbox, not undoable), or short-poll/cancel an async background job. Foreground: command required; optional workspace-relative subpath; timeout_ms default 60000, maximum 300000. For multi-minute commands or anything that may exceed ~45 seconds (clients impose ~60s per-call deadlines), pass background=true (timeout_ms default 600000, maximum 3600000; wait_ms default 1000, maximum 30000) to receive job_id, then short-poll with {\"job_id\":\"...\",\"wait_ms\":15000} until running is false, or stop with {\"job_id\":\"...\",\"cancel\":true}. Keep polling until a background job finishes before ending your turn. UTF-8; the entire process group is terminated on timeout/cancel/abort. Returns JSON exit_code/stdout/stderr/duration_ms/timed_out/cancelled (plus job_id/status/running for background jobs). Each stream keeps 8 KiB head + 56 KiB tail and marks omitted bytes; command/result recorded in workspace ledger.",
                false,
            ),
        ]
    });
    let mut tools = DEFINITIONS.clone();
    {
        static DELEGATE_DEFINITIONS: LazyLock<Vec<Tool>> = LazyLock::new(|| {
            let get_schema = schemars::schema_for!(GetPendingTaskArgs).to_value();
            let get_tool = Tool::new(
                "get_pending_task",
                "Read the currently pending delegated task specification, constraints, acceptance criteria and context files. Pure read-only.",
                get_schema.as_object().expect("argument schema is an object").clone(),
            )
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false));

            let report_schema = schemars::schema_for!(ReportTaskDoneArgs).to_value();
            let report_tool = Tool::new(
                "report_task_done",
                "Report completion, failure, or clarifying questions for build, test, or untemplated delegated tasks. Completion waits for configured acceptance commands. Do not submit duplicate reports while checks run.",
                report_schema.as_object().expect("argument schema is an object").clone(),
            )
            .with_annotations(ToolAnnotations::new().read_only(false).destructive(false).idempotent(true));
            vec![get_tool, report_tool]
        });
        tools.extend(DELEGATE_DEFINITIONS.iter().cloned());
    }
    tools
}

/// Every stateless HTTP request shares the same workspace, mutation lock and guard.
#[derive(Clone)]
pub struct McpServer {
    workspace: Arc<std::sync::RwLock<Arc<AgentTools>>>,
    guard: ExecutionGuard,
    next_call: Arc<AtomicU64>,
}

struct HeartbeatGuard {
    bus: Arc<TaskBus>,
    tool_name: String,
    ticket: ToolTicket,
    summary: progress::CallSummary,
    started: std::time::Instant,
    finished: bool,
}

impl HeartbeatGuard {
    fn start(bus: Arc<TaskBus>, request: &CallToolRequestParams) -> Self {
        let summary =
            progress::CallSummary::from_request(&request.name, request.arguments.as_ref());
        let ticket = bus.tool_started(&request.name, summary.start());
        Self {
            bus,
            tool_name: request.name.to_string(),
            ticket,
            summary,
            started: std::time::Instant::now(),
            finished: false,
        }
    }

    /// Records completion and returns steering messages claimed for this
    /// call's task (delivery channel A).
    fn finish(mut self, output: &ToolOutput) -> Vec<crate::task_bus::SteerRecord> {
        self.finished = true;
        let duration_ms = self.started.elapsed().as_millis() as u64;
        let mut summary = self.summary.finish(&output.content, output.is_error);
        if self.tool_name == "bash" {
            summary.push_str(&format!(" ({:.1}s)", duration_ms as f64 / 1000.0));
        }
        self.bus.tool_finished(
            &self.ticket,
            &self.tool_name,
            !output.is_error,
            duration_ms,
            &summary,
        );
        self.bus.claim_steering_for_tool(&self.ticket)
    }
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.bus.tool_finished(
                &self.ticket,
                &self.tool_name,
                false,
                self.started.elapsed().as_millis() as u64,
                "aborted before completion",
            );
        }
    }
}

struct ActiveCall {
    guard: ExecutionGuard,
    id: String,
    cancel: CancellationToken,
}

impl Drop for ActiveCall {
    fn drop(&mut self) {
        // Also runs if rmcp drops the handler future; do not leak registry entries
        // or leave a detached verifier running after its HTTP call has gone away.
        self.cancel.cancel();
        self.guard.remove(&self.id);
    }
}

impl McpServer {
    #[cfg(test)]
    pub fn new(core: AgentTools, guard: ExecutionGuard) -> Self {
        Self::from_shared(Arc::new(std::sync::RwLock::new(Arc::new(core))), guard)
    }

    pub fn from_shared(
        workspace: Arc<std::sync::RwLock<Arc<AgentTools>>>,
        guard: ExecutionGuard,
    ) -> Self {
        Self {
            workspace,
            guard,
            next_call: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn core(&self) -> Arc<AgentTools> {
        self.workspace
            .read()
            .expect("workspace RwLock poisoned")
            .clone()
    }

    pub fn execution_guard(&self) -> ExecutionGuard {
        self.guard.clone()
    }

    pub fn task_bus(&self) -> Option<Arc<TaskBus>> {
        self.core().task_bus()
    }

    pub fn ledger_summary(&self) -> String {
        self.core().ledger_summary()
    }

    async fn guarded_call(
        &self,
        request: CallToolRequestParams,
        client_cancel: CancellationToken,
    ) -> Result<CallToolResponse, McpError> {
        if !tool_definitions()
            .iter()
            .any(|tool| tool.name == request.name)
        {
            return Err(McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                "unknown tool",
                None,
            ));
        }
        let core = self.core();
        let heartbeat = core
            .task_bus()
            .map(|bus| HeartbeatGuard::start(bus, &request));
        // JSON-RPC request IDs can be reused by different stateless clients.
        let id = format!("tool-{}", self.next_call.fetch_add(1, Ordering::Relaxed));
        let cancel = client_cancel.child_token();
        let _active = ActiveCall {
            guard: self.guard.clone(),
            id: id.clone(),
            cancel: cancel.clone(),
        };
        let worker_cancel = cancel.clone();
        let runtime = tokio::runtime::Handle::current();
        let is_shell = request.name == "bash";
        let uses_json = matches!(
            request.name.as_ref(),
            "bash" | "get_pending_task" | "report_task_done"
        );
        let timeout_ms = if is_shell {
            bash_guard_timeout_ms(request.arguments.as_ref())
        } else if request.name == "report_task_done" {
            let parsed = request.arguments.clone().and_then(|a| {
                serde_json::from_value::<ReportTaskDoneArgs>(serde_json::Value::Object(a)).ok()
            });
            if let Some(args) = parsed
                && args.status == ReportStatus::Completed
                && let Some(bus) = core.task_bus()
                && let Ok(snap) = bus.get_task(&args.task_id)
                && !snap.task.acceptance_commands.is_empty()
            {
                acceptance_guard_timeout_ms(
                    snap.task.acceptance_timeout_sec,
                    snap.task.acceptance_commands.len(),
                )
            } else {
                HARD_TIMEOUT_MS
            }
        } else {
            HARD_TIMEOUT_MS
        };
        let call_guard = self.guard.clone();
        let output = self.guard.run_with_limit(id, timeout_ms, async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(ToolOutput::failure("execution was cancelled", uses_json)),
                output = async move {
                    // Filesystem/AST work must not block the timer or /abort on
                    // a Tokio runtime thread. Blocking I/O cancellation remains
                    // cooperative; commit's non-awaiting atomic section finishes
                    // consistently rather than being interrupted mid-rename.
                    tokio::task::spawn_blocking(move || runtime.block_on(async move {
                        if is_shell {
                            // Let the supervised process handle cancellation and
                            // persist its final audit record even if HTTP drops.
                            return dispatch_tool(core, request, worker_cancel, Some(call_guard)).await;
                        }
                        tokio::select! {
                            biased;
                            _ = worker_cancel.cancelled() => Ok(ToolOutput::failure("execution was cancelled", uses_json)),
                            output = dispatch_tool(core, request, worker_cancel.clone(), Some(call_guard)) => output,
                        }
                    })).await.map_err(|_| McpError::internal_error("tool worker failed", None))?
                } => output,
            }
        }).await;
        let mut tool_output = match output {
            Ok(res) => res?,
            Err(error) => ToolOutput::failure(
                &format!(
                    "{error}; inspect the workspace with read or git_diff before retrying a mutation"
                ),
                uses_json,
            ),
        };
        if let Some(hb) = heartbeat {
            let steering = hb.finish(&tool_output);
            if !steering.is_empty() {
                // A separate block: the tool's own text/JSON output stays intact.
                tool_output
                    .content
                    .push(progress::steering_block(&steering));
            }
        }
        let result = if tool_output.is_error {
            CallToolResult::error(tool_output.content)
        } else {
            CallToolResult::success(tool_output.content)
        };
        Ok(result.into())
    }
}

struct ToolOutput {
    content: Vec<ContentBlock>,
    is_error: bool,
}

impl ToolOutput {
    fn failure(message: &str, json: bool) -> Self {
        if json {
            Self::json(serde_json::json!({ "error": message }).to_string())
        } else {
            Self::text(format!("[ERROR] {message}"))
        }
    }

    fn json(text: String) -> Self {
        let mut output = Self::text(text);
        output.is_error |= output
            .content
            .first()
            .and_then(|block| block.as_text())
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text.text).ok())
            .is_some_and(|value| value["error"].is_string());
        output
    }

    fn text(text: String) -> Self {
        let is_error = text.starts_with("[ERROR]");
        Self {
            content: vec![ContentBlock::text(text)],
            is_error,
        }
    }
}

/// Text tool output after redaction and before the response byte budget.
pub(crate) struct ToolText {
    pub text: String,
    /// Secrets the redaction shield removed from the raw output.
    pub redacted: usize,
}

impl From<String> for ToolText {
    fn from(text: String) -> Self {
        Self { text, redacted: 0 }
    }
}

/// The redaction notice is a second content block, never a suffix appended to
/// structured text such as a BATCH_READ_TRUNCATION footer.
fn text_output(output: ToolText) -> ToolOutput {
    let is_error = output.text.starts_with("[ERROR]");
    let mut content = vec![ContentBlock::text(output.text)];
    if output.redacted > 0 {
        content.push(ContentBlock::text(format!(
            "[redacted {} secret(s)]",
            output.redacted
        )));
    }
    ToolOutput { content, is_error }
}

fn bash_guard_timeout_ms(arguments: Option<&JsonObject>) -> u64 {
    // The process deadline starts after acquiring the mutation lock.
    // Background start/poll calls only block for their bounded `wait_ms`,
    // never for the background job's multi-minute total `timeout_ms`.
    let Some(args) = arguments else {
        return crate::shell::DEFAULT_TIMEOUT_MS
            .saturating_add(MUTATION_WAIT_MS)
            .saturating_add(5_000);
    };
    let has_job_id = args.get("job_id").is_some_and(|v| !v.is_null());
    let background = args
        .get("background")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let cancel = args
        .get("cancel")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if has_job_id {
        let wait_ms = if cancel {
            0
        } else {
            args.get("wait_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(crate::shell::DEFAULT_BACKGROUND_POLL_WAIT_MS)
                .min(crate::shell::MAX_BACKGROUND_WAIT_MS)
        };
        wait_ms.saturating_add(5_000)
    } else if background {
        let wait_ms = args
            .get("wait_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(crate::shell::DEFAULT_BACKGROUND_START_WAIT_MS)
            .min(crate::shell::MAX_BACKGROUND_WAIT_MS);
        wait_ms
            .saturating_add(MUTATION_WAIT_MS)
            .saturating_add(5_000)
    } else {
        args.get("timeout_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(crate::shell::DEFAULT_TIMEOUT_MS)
            .min(crate::shell::MAX_TIMEOUT_MS)
            .saturating_add(MUTATION_WAIT_MS)
            .saturating_add(5_000)
    }
}

fn acceptance_command_timeout_ms(seconds: u64) -> u64 {
    seconds
        .max(1)
        .saturating_mul(1000)
        .min(crate::shell::MAX_ACCEPTANCE_TIMEOUT_MS)
}

fn acceptance_guard_timeout_ms(acceptance_timeout_sec: u64, cmd_count: usize) -> u64 {
    acceptance_command_timeout_ms(acceptance_timeout_sec)
        .saturating_mul(cmd_count as u64)
        .saturating_add(30_000)
        .min(3_600_000)
}

fn arguments<A: DeserializeOwned>(arguments: Option<JsonObject>) -> Result<A, McpError> {
    serde_json::from_value(serde_json::Value::Object(arguments.unwrap_or_default()))
        .map_err(|error| McpError::invalid_params(error.to_string(), None))
}

async fn dispatch_tool(
    core: Arc<AgentTools>,
    request: CallToolRequestParams,
    cancel: CancellationToken,
    guard: Option<ExecutionGuard>,
) -> Result<ToolOutput, McpError> {
    let args = request.arguments;
    Ok(match request.name.as_ref() {
        "read" => text_output(core.bounded_text(core.read_inner(arguments(args)?, &cancel))),
        "code_search" => {
            text_output(core.bounded_text(core.code_search_inner(arguments(args)?, &cancel)))
        }
        "git_diff" => text_output(core.git_diff_inner(arguments(args)?, cancel).await),
        "write" => text_output(
            core.bounded_mutation_text(core.write_inner(arguments(args)?, cancel).await),
        ),
        "edit" => {
            text_output(core.bounded_mutation_text(core.edit_inner(arguments(args)?, cancel).await))
        }
        "bash" => ToolOutput::json(
            core.bash_with_guard(arguments(args)?, cancel, guard.as_ref())
                .await,
        ),
        "get_pending_task" => ToolOutput::json(core.get_pending_task(arguments(args)?)),
        "report_task_done" => {
            ToolOutput::json(core.report_task_done(arguments(args)?, cancel).await)
        }
        _ => {
            return Err(McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                "unknown tool",
                None,
            ));
        }
    })
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        let mut instructions = format!("{SERVER_INSTRUCTIONS}{DELEGATE_INSTRUCTIONS}");
        let core = self.core();
        if let Some(branch) = &core.isolation_branch {
            instructions.push_str(&format!(
                " [isolated workspace: {branch}; workspace paths refer to the temporary checkout]"
            ));
        }
        if core.is_unrestricted() {
            instructions.push_str(
                " [unrestricted_fs enabled: absolute and cross-directory paths are allowed; allowlist.toml and secret.key remain protected]",
            );
        }
        if core.redactor().is_enabled() {
            instructions.push_str(
                " [secret redaction enabled: detected secrets are replaced by [REDACTED...] placeholders in tool output; never write those placeholders back with edit or write]",
            );
        }
        let aliases = core.read_root_aliases();
        if !aliases.is_empty() {
            instructions.push_str(&format!(
                " [extra_read_roots (read-only: read, code_search; never writable): {}]",
                aliases.join(", ")
            ));
        }
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
            .with_server_info(Implementation::new("webgemcli", env!("CARGO_PKG_VERSION")))
            .with_instructions(instructions)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Owned(vec![
            ProtocolVersion::V_2025_11_25,
            ProtocolVersion::V_2025_03_26,
        ])
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(tool_definitions()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tool_definitions()
            .into_iter()
            .find(|tool| tool.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        self.guarded_call(request, context.ct).await
    }
}

/// Transport-independent core shared by every MCP call. The mutation lock
/// serializes edit, write, bash and acceptance runs. Each file is replaced
/// atomically. A failed batch compensates all files it already replaced.
/// Pre-write snapshots under `.mcp-trash/` remain available after a crash.
pub struct AgentTools {
    sandbox: SandboxPath,
    snapshots: SnapshotManager,
    executor: AllowlistExecutor,
    response_bytes: usize,
    ledger: Arc<Mutex<WorkspaceLedger>>,
    mutation: Arc<tokio::sync::Mutex<()>>,
    jobs: exec_delegate::BackgroundJobs,
    task_bus: Option<Arc<TaskBus>>,
    redactor: Arc<Redactor>,
    fence: WriteFence,
    isolation_branch: Option<String>,
    cargo_target_dir: Option<PathBuf>,
    retired: std::sync::atomic::AtomicBool,
}

impl AgentTools {
    pub fn new(root: impl AsRef<Path>, allowlist: impl AsRef<Path>) -> ToolResult<Self> {
        Self::new_with_options(root, allowlist, false, Vec::new())
    }

    pub fn new_with_options(
        root: impl AsRef<Path>,
        allowlist: impl AsRef<Path>,
        cli_unrestricted_fs: bool,
        protected_paths: Vec<PathBuf>,
    ) -> ToolResult<Self> {
        Self::new_with_read_options(
            root,
            allowlist,
            cli_unrestricted_fs,
            protected_paths,
            Vec::new(),
            false,
        )
    }

    pub fn new_with_read_options(
        root: impl AsRef<Path>,
        allowlist: impl AsRef<Path>,
        cli_unrestricted_fs: bool,
        protected_paths: Vec<PathBuf>,
        cli_read_roots: Vec<ReadRootSpec>,
        allow_broad_read_root: bool,
    ) -> ToolResult<Self> {
        let root = root.as_ref();
        // Fail closed before the caller can expose any tool endpoint.
        let executor =
            AllowlistExecutor::load_with_unrestricted(root, allowlist, cli_unrestricted_fs)?;
        let unrestricted = cli_unrestricted_fs || executor.allow_unrestricted_fs();
        let mut combined_read_roots = executor.extra_read_roots().to_vec();
        combined_read_roots.extend(cli_read_roots);
        let sandbox = SandboxPath::new(root)?
            .with_unrestricted(unrestricted)
            .with_allow_broad_read_root(allow_broad_read_root)
            .with_protected_paths(protected_paths.clone())
            .with_read_roots(combined_read_roots)?;
        let snapshots = SnapshotManager::with_sandbox(sandbox.clone());
        let ledger = WorkspaceLedger::load(root)?
            .with_unrestricted(unrestricted)
            .with_protected_paths(protected_paths);
        let redactor = Arc::new(Redactor::new(executor.redaction_config(), Some(root))?);
        let fence = executor.write_fence();
        let ledger = ledger.with_redactor(redactor.clone());
        Ok(Self {
            sandbox,
            snapshots,
            response_bytes: executor.max_response_bytes(),
            executor,
            ledger: Arc::new(Mutex::new(ledger)),
            mutation: Arc::new(tokio::sync::Mutex::new(())),
            jobs: exec_delegate::BackgroundJobs::default(),
            task_bus: Some(Arc::new(
                TaskBus::load(root)?
                    .with_unrestricted(unrestricted)
                    .with_redactor(redactor.clone()),
            )),
            redactor,
            fence,
            isolation_branch: None,
            cargo_target_dir: None,
            retired: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn is_unrestricted(&self) -> bool {
        self.sandbox.is_unrestricted()
    }

    pub fn mutation_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.mutation
    }

    pub fn sandbox(&self) -> &SandboxPath {
        &self.sandbox
    }

    pub fn retire(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::Release);
        self.jobs.retire();
    }

    pub fn has_running_background_job(&self) -> bool {
        self.jobs.active_job_id().is_some()
    }

    pub fn cancel_background_jobs(&self) -> usize {
        self.jobs.cancel_active()
    }

    pub async fn cancel_and_wait_background_jobs(&self) {
        self.jobs.cancel_active_and_wait().await;
    }

    pub async fn shutdown_background_jobs(&self) {
        self.jobs.shutdown().await;
    }

    pub fn recovery_status(&self) -> serde_json::Value {
        match self.snapshots.pending_restore_summaries() {
            Ok(records) => serde_json::json!({"pending": records}),
            Err(error) => serde_json::json!({"error": error.to_string()}),
        }
    }

    fn busy_mutation_error(&self) -> ToolError {
        if let Some(job_id) = self.jobs.active_job_id() {
            helpers::problem(format!(
                "workspace busy: background bash job {job_id} is still running. Poll or cancel it with bash(job_id=\"{job_id}\") before starting another mutation."
            ))
        } else {
            helpers::problem(
                "workspace busy: another mutation is active. This operation did not start. Retry after it finishes.",
            )
        }
    }

    /// Allow short overlapping edits to serialize without queuing behind a
    /// long-running command for the entire tool deadline.
    async fn begin_mutation(
        &self,
        cancel: &CancellationToken,
    ) -> ToolResult<tokio::sync::MutexGuard<'_, ()>> {
        let wait = std::time::Duration::from_millis(MUTATION_WAIT_MS);
        let guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(helpers::problem("execution was cancelled before starting")),
            result = tokio::time::timeout(wait, self.mutation.lock()) => result.map_err(|_| {
                self.busy_mutation_error()
            })?,
        };
        self.check_mutation()?;
        Ok(guard)
    }

    async fn begin_mutation_owned(
        &self,
        cancel: &CancellationToken,
    ) -> ToolResult<tokio::sync::OwnedMutexGuard<()>> {
        let wait = std::time::Duration::from_millis(MUTATION_WAIT_MS);
        let guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(helpers::problem("execution was cancelled before starting")),
            result = tokio::time::timeout(wait, self.mutation.clone().lock_owned()) => result.map_err(|_| {
                self.busy_mutation_error()
            })?,
        };
        self.check_mutation()?;
        Ok(guard)
    }

    fn check_mutation(&self) -> ToolResult<()> {
        self.check_mutation_for_restore()?;
        self.snapshots.ensure_no_pending_restore()?;
        Ok(())
    }

    fn check_mutation_for_restore(&self) -> ToolResult<()> {
        if self.retired.load(std::sync::atomic::Ordering::Acquire) {
            return Err(helpers::problem(
                "workspace changed before the tool started",
            ));
        }
        if let Some(bus) = &self.task_bus {
            bus.check_mutation(self.isolation_branch.as_deref())
                .map_err(helpers::problem)?;
        }
        Ok(())
    }

    pub fn with_task_bus(mut self, bus: Arc<TaskBus>) -> Self {
        bus.set_redactor(self.redactor.clone());
        self.task_bus = Some(bus);
        self
    }

    pub fn with_global_task_store(mut self, path: PathBuf) -> ToolResult<Self> {
        if let Some(bus) = self.task_bus.take() {
            let bus = Arc::into_inner(bus)
                .ok_or_else(|| std::io::Error::other("task bus already shared during startup"))?;
            self.task_bus = Some(Arc::new(bus.with_global_storage(path)?));
        }
        Ok(self)
    }

    pub fn with_isolation(mut self, branch: String, cargo_target_dir: Option<PathBuf>) -> Self {
        self.isolation_branch = Some(branch);
        self.executor.set_cargo_target_dir(cargo_target_dir.clone());
        self.cargo_target_dir = cargo_target_dir;
        self
    }

    pub fn read_roots(&self) -> &[ReadRoot] {
        self.sandbox.read_roots()
    }

    pub fn protected_paths(&self) -> &[PathBuf] {
        self.sandbox.protected_paths()
    }

    pub fn read_root_aliases(&self) -> Vec<String> {
        self.sandbox.read_root_aliases()
    }

    /// Applies operator overrides on top of `[redaction]` in allowlist.toml.
    /// `gateway_secret` (the gateway key) is erased verbatim from every
    /// output and local ledger.
    pub fn with_redaction(
        mut self,
        no_redact: bool,
        gateway_secret: Option<&str>,
    ) -> ToolResult<Self> {
        let mut redactor = self.redactor.as_ref().clone();
        if no_redact {
            redactor = redactor.with_enabled(false);
        }
        if let Some(secret) = gateway_secret {
            redactor = redactor.with_exact_secret(secret);
        }
        let redactor = Arc::new(redactor);
        self.ledger
            .lock()
            .map_err(helpers::poisoned)?
            .set_redactor(redactor.clone());
        if let Some(bus) = &self.task_bus {
            bus.set_redactor(redactor.clone());
        }
        self.redactor = redactor;
        self.executor.set_redactor(self.redactor.clone());
        Ok(self)
    }

    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    pub fn redaction_config(&self) -> crate::redact::RedactionConfig {
        let mut config = self.executor.redaction_config().clone();
        config.enabled = self.redactor.is_enabled();
        config
    }

    pub fn task_bus(&self) -> Option<Arc<TaskBus>> {
        self.task_bus.clone()
    }

    pub fn ledger_summary(&self) -> String {
        self.ledger
            .lock()
            .map(|ledger| ledger.render_summary())
            .unwrap_or_else(|_| "[WORKSPACE LEDGER]\n(unavailable)\n".to_owned())
    }

    pub fn root(&self) -> &Path {
        self.sandbox.root()
    }
}

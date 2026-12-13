use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::args::{BashArgs, GetPendingTaskArgs, ReportTaskDoneArgs};
use super::helpers::{poisoned, problem, tail_utf8};
use super::{AgentTools, ToolResult};
use crate::guard::ExecutionGuard;
use crate::process::{CaptureMode, ProcessOutput, ProcessResult};
use crate::redact::{PLACEHOLDER_PREFIX, TextKind, text_kind_for_command};
use crate::state::CommandRecord;
use crate::task_bus::{
    AcceptanceCommandResult, AcceptanceRecordInput, ReportStatus, ReportSubmission, TaskStatus,
    TaskTemplate, result_delimiters,
};

const MAX_RETAINED_JOBS: usize = 16;

pub(super) struct BackgroundJobs {
    shutdown_token: CancellationToken,
    entries: Mutex<VecDeque<Arc<BackgroundJob>>>,
}

impl Default for BackgroundJobs {
    fn default() -> Self {
        Self {
            shutdown_token: CancellationToken::new(),
            entries: Mutex::new(VecDeque::new()),
        }
    }
}

impl Drop for BackgroundJobs {
    fn drop(&mut self) {
        self.shutdown_token.cancel();
    }
}

pub(super) struct BackgroundJob {
    id: String,
    kind: TextKind,
    command_hits: usize,
    output: Arc<ProcessOutput>,
    cancel: CancellationToken,
    state: Mutex<JobState>,
    done: watch::Sender<bool>,
}

enum JobState {
    Running,
    Finished(FinishedJob),
}

struct FinishedJob {
    result: Result<ProcessResult, String>,
    redacted_hits: usize,
    ledger_error: Option<String>,
}

struct GuardCleanup(Option<(ExecutionGuard, String)>);

impl Drop for GuardCleanup {
    fn drop(&mut self) {
        if let Some((guard, id)) = self.0.take() {
            guard.remove(&id);
        }
    }
}

impl BackgroundJobs {
    pub(super) fn active_job_id(&self) -> Option<String> {
        let entries = self.entries.lock().expect("background jobs mutex poisoned");
        entries
            .iter()
            .rev()
            .find(|job| !*job.done.borrow())
            .map(|job| job.id.clone())
    }

    fn get(&self, job_id: &str) -> Option<Arc<BackgroundJob>> {
        let entries = self.entries.lock().expect("background jobs mutex poisoned");
        entries.iter().find(|job| job.id == job_id).cloned()
    }

    fn insert(&self, job: Arc<BackgroundJob>) {
        let mut entries = self.entries.lock().expect("background jobs mutex poisoned");
        while entries.len() >= MAX_RETAINED_JOBS {
            if let Some(pos) = entries.iter().position(|entry| *entry.done.borrow()) {
                entries.remove(pos);
            } else {
                break;
            }
        }
        entries.push_back(job);
    }

    pub(super) fn cancel_active(&self) -> usize {
        let active: Vec<CancellationToken> = self
            .entries
            .lock()
            .expect("background jobs mutex poisoned")
            .iter()
            .filter(|job| !*job.done.borrow())
            .map(|job| job.cancel.clone())
            .collect();
        for token in &active {
            token.cancel();
        }
        active.len()
    }

    pub(super) fn retire(&self) {
        self.shutdown_token.cancel();
        self.cancel_active();
    }

    pub(super) async fn cancel_active_and_wait(&self) {
        self.cancel_active();
        self.wait_for_active().await;
    }

    pub(super) async fn shutdown(&self) {
        self.retire();
        self.wait_for_active().await;
    }

    async fn wait_for_active(&self) {
        let waiters: Vec<watch::Receiver<bool>> = self
            .entries
            .lock()
            .expect("background jobs mutex poisoned")
            .iter()
            .filter(|job| !*job.done.borrow())
            .map(|job| job.done.subscribe())
            .collect();
        let _ = tokio::time::timeout(Duration::from_secs(2), async move {
            for mut rx in waiters {
                let _ = rx.wait_for(|done| *done).await;
            }
        })
        .await;
    }
}

fn generate_job_id() -> String {
    let mut bytes = [0u8; 6];
    rand::fill(&mut bytes);
    let mut out = String::with_capacity(15);
    out.push_str("bg_");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn job_status_label(result: &ProcessResult) -> &'static str {
    if result.cancelled {
        "cancelled"
    } else if result.timed_out {
        "timed_out"
    } else if result.exit_code == Some(0) {
        "completed"
    } else {
        "failed"
    }
}

impl AgentTools {
    pub fn get_pending_task(&self, args: GetPendingTaskArgs) -> String {
        self.json_response(self.get_pending_task_inner(args), Some(self.response_bytes))
    }

    pub(super) fn get_pending_task_inner(&self, args: GetPendingTaskArgs) -> ToolResult<String> {
        let bus = self
            .task_bus
            .as_ref()
            .ok_or_else(|| problem("delegate task bus is not enabled"))?;
        let Some(task) = bus.claim_pending_task(args.task_id.as_deref())? else {
            return Ok(serde_json::json!({
                "has_task": false,
                "message": "No pending delegated task."
            })
            .to_string());
        };
        let read_only = task.template.is_some_and(TaskTemplate::is_read_only);
        let mut template_instructions = task.template.map(|t| t.instructions().to_owned());
        if let (Some(instructions), Some(nonce)) = (&mut template_instructions, &task.nonce) {
            let (open, close) = result_delimiters(nonce);
            instructions.push_str(&format!(
                "\nWrap the structured result in your final assistant message with the exact delimiters below. Put each delimiter on its own line.\n{open}\n{close}"
            ));
        }
        let mut protocol_parts = vec![if read_only {
            "Use only read-only tools and return the result in your final assistant message."
                .to_owned()
        } else {
            "Explore with read-only tools first, batch edits into as few edit calls as practical, verify with bash (use background=true and poll with job_id for commands over ~45s), and call report_task_done when finished.".to_owned()
        }];
        if let Some(instr) = &template_instructions {
            protocol_parts.push(instr.clone());
        }
        let acceptance_gate_notice = if !read_only && !task.acceptance_commands.is_empty() {
            let notice = "ACCEPTANCE GATE: When you call report_task_done(status=\"completed\"), the gateway will automatically execute acceptance_commands on the server. Wait for the result without repeating the checks in bash or submitting another report. Each command has its own acceptance_timeout_sec limit. If checks fail, follow the returned repair instructions.".to_owned();
            protocol_parts.push(notice.clone());
            Some(notice)
        } else {
            None
        };
        let mut payload = serde_json::json!({
            "has_task": true,
            "task_id": task.task_id,
            "mode": task.mode,
            "template": task.template,
            "template_instructions": template_instructions,
            "prompt": task.prompt,
            "constraints": task.constraints,
            "acceptance_criteria": task.acceptance_criteria,
            "acceptance_commands": task.acceptance_commands,
            "acceptance_cwd": task.acceptance_cwd,
            "acceptance_timeout_sec": task.acceptance_timeout_sec,
            "max_acceptance_retries": task.max_acceptance_retries,
            "acceptance_gate_notice": acceptance_gate_notice,
            "context_files": task.context_files,
            "allowed_write_globs": task.allowed_write_globs,
            "forbidden_paths": task.forbidden_paths,
            "isolation_branch": task.isolation_branch,
            "review_feedback": task.review_feedback,
            "base_head": task.base_head,
            "protocol_reminder": protocol_parts.join("\n")
        });
        if let Some(nonce) = task.nonce {
            payload["nonce"] = serde_json::Value::String(nonce);
        }
        let mut count = task.prompt_redactions;
        for field in [
            "prompt",
            "constraints",
            "acceptance_criteria",
            "acceptance_cwd",
            "context_files",
            "review_feedback",
        ] {
            count += self.redactor.redact_value(&mut payload[field]);
        }
        if let Some(commands) = payload["acceptance_commands"].as_array_mut() {
            for command in commands {
                if let Some(raw) = command.as_str() {
                    let (safe, hits) = self
                        .redactor
                        .redact_counted(text_kind_for_command(raw), raw);
                    *command = safe.into();
                    count += hits;
                }
            }
        }
        let mut inline = Vec::new();
        let mut remaining = self.response_bytes.min(8 * 1024) / 2;
        for file in task.context_files.iter().take(8) {
            if remaining == 0 || file.len() > 512 {
                break;
            }
            if let Ok(resolved) = self.resolve_read_path(file)
                && let Ok(text) = super::helpers::read_text(&resolved.path)
            {
                let (safe, hits) = self
                    .redactor
                    .redact_counted(crate::redact::text_kind_for_path(&resolved.path), &text);
                count += hits;
                let safe = crate::guard::truncate_utf8(&safe, remaining, "\n[context truncated]");
                remaining = remaining.saturating_sub(safe.len());
                inline.push(serde_json::json!({
                    "path": self.redactor.redact(TextKind::Source, &resolved.display_path),
                    "text": safe,
                }));
            }
        }
        if !inline.is_empty() {
            payload["context"] = inline.into();
        }
        Ok(json_with_count(payload, count))
    }

    pub async fn report_task_done(
        &self,
        args: ReportTaskDoneArgs,
        cancel: CancellationToken,
    ) -> String {
        self.json_response(
            self.report_task_done_inner(args, cancel).await,
            Some(super::MUTATION_RESPONSE_BYTES),
        )
    }

    pub(super) async fn report_task_done_inner(
        &self,
        args: ReportTaskDoneArgs,
        cancel: CancellationToken,
    ) -> ToolResult<String> {
        let bus = self
            .task_bus
            .as_ref()
            .ok_or_else(|| problem("delegate task bus is not enabled"))?;
        let task = bus.get_task(&args.task_id)?.task;
        let mut redacted = 0;
        let mut sanitized = serde_json::json!({
            "summary": args.summary,
            "changed_files": args.changed_files,
            "verification": args.verification,
            "blockers": args.blockers,
            "questions": args.questions,
            "risk_points": args.risk_points,
        });
        redacted += self.redactor.redact_value(&mut sanitized);
        let args = ReportTaskDoneArgs {
            task_id: args.task_id,
            status: args.status,
            summary: serde_json::from_value(sanitized["summary"].take())?,
            changed_files: serde_json::from_value(sanitized["changed_files"].take())?,
            verification: serde_json::from_value(sanitized["verification"].take())?,
            blockers: serde_json::from_value(sanitized["blockers"].take())?,
            questions: serde_json::from_value(sanitized["questions"].take())?,
            risk_points: serde_json::from_value(sanitized["risk_points"].take())?,
        };
        if task.template.is_some_and(TaskTemplate::is_read_only) {
            return Err(problem(
                "Use the final response format from get_pending_task for this read-only task.",
            ));
        }
        if args.status == ReportStatus::Completed {
            if task.status == TaskStatus::Completed {
                return Ok(serde_json::json!({
                    "recorded": true,
                    "task_id": task.task_id,
                    "status": task.status,
                })
                .to_string());
            }
            if task.status.is_terminal() {
                return Err(problem(format!(
                    "task {} is already finalized with status {:?}",
                    task.task_id, task.status
                )));
            }
            if self.has_running_background_job() {
                return Err(self.busy_mutation_error());
            }
            if !task.acceptance_commands.is_empty() {
                let _operation = self.begin_mutation(&cancel).await?;
                let cwd = if let Some(ref dir) = task.acceptance_cwd {
                    Some(crate::shell::resolve_cwd_with_sandbox(
                        &self.sandbox,
                        Some(dir),
                    )?)
                } else {
                    None
                };
                let timeout_ms = super::acceptance_command_timeout_ms(task.acceptance_timeout_sec);
                bus.acceptance_started(
                    &args.task_id,
                    task.acceptance_commands.len(),
                    task.acceptance_attempts.saturating_add(1),
                    task.max_acceptance_retries,
                );
                let gate_started = std::time::Instant::now();
                let mut results = Vec::with_capacity(task.acceptance_commands.len());
                for cmd in &task.acceptance_commands {
                    if cancel.is_cancelled() {
                        return Err(problem("execution was cancelled"));
                    }
                    let cmd_started = std::time::Instant::now();
                    if cmd.contains(PLACEHOLDER_PREFIX) {
                        return Err(problem(
                            "acceptance command contains a redaction placeholder; submit a new task using environment references",
                        ));
                    }
                    let kind = text_kind_for_command(cmd);
                    let mut res = if let Some(preset_spec) = cmd.strip_prefix("preset:") {
                        let mut parts = preset_spec.split_whitespace();
                        let preset_name = parts.next().unwrap_or("");
                        let preset_args: Vec<String> = parts.map(str::to_owned).collect();
                        if preset_name.is_empty() {
                            AcceptanceCommandResult {
                                command: cmd.clone(),
                                passed: false,
                                exit_code: None,
                                timed_out: false,
                                duration_ms: cmd_started.elapsed().as_millis() as u64,
                                output_tail: "empty preset name".to_owned(),
                            }
                        } else {
                            match self
                                .executor
                                .execute_with_override(
                                    preset_name,
                                    &preset_args,
                                    cwd.as_deref(),
                                    timeout_ms,
                                    cancel.clone(),
                                )
                                .await
                            {
                                Ok(exec_res) => AcceptanceCommandResult {
                                    command: cmd.clone(),
                                    passed: exec_res.passed(),
                                    exit_code: exec_res.exit_code,
                                    timed_out: exec_res.status == crate::exec::ExecStatus::TimedOut,
                                    duration_ms: exec_res.elapsed_ms as u64,
                                    output_tail: {
                                        redacted += exec_res.redacted;
                                        exec_res.output
                                    },
                                },
                                Err(err) => AcceptanceCommandResult {
                                    command: cmd.clone(),
                                    passed: false,
                                    exit_code: None,
                                    timed_out: false,
                                    duration_ms: cmd_started.elapsed().as_millis() as u64,
                                    output_tail: err.to_string(),
                                },
                            }
                        }
                    } else {
                        match crate::shell::execute_configured(
                            &self.sandbox,
                            cmd,
                            task.acceptance_cwd.as_deref(),
                            (Some(timeout_ms), crate::shell::MAX_ACCEPTANCE_TIMEOUT_MS),
                            cancel.clone(),
                            self.cargo_target_dir.as_deref(),
                        )
                        .await
                        {
                            Ok(mut proc_res) => {
                                redacted += self.redactor.filter_process(kind, &mut proc_res);
                                let mut combined = String::new();
                                if !proc_res.stdout.is_empty() {
                                    combined.push_str(&proc_res.stdout);
                                }
                                if !proc_res.stderr.is_empty() {
                                    if !combined.is_empty() && !combined.ends_with('\n') {
                                        combined.push('\n');
                                    }
                                    combined.push_str(&proc_res.stderr);
                                }
                                AcceptanceCommandResult {
                                    command: cmd.clone(),
                                    passed: !proc_res.timed_out
                                        && !proc_res.cancelled
                                        && proc_res.exit_code == Some(0),
                                    exit_code: proc_res.exit_code,
                                    timed_out: proc_res.timed_out,
                                    duration_ms: proc_res.duration_ms,
                                    output_tail: combined,
                                }
                            }
                            Err(err) => AcceptanceCommandResult {
                                command: cmd.clone(),
                                passed: false,
                                exit_code: None,
                                timed_out: false,
                                duration_ms: cmd_started.elapsed().as_millis() as u64,
                                output_tail: err.to_string(),
                            },
                        }
                    };
                    let (command, hits) = self.redactor.redact_counted(kind, &res.command);
                    redacted += hits;
                    res.command = command;
                    let (output, hits) = self.redactor.redact_counted(kind, &res.output_tail);
                    redacted += hits;
                    res.output_tail = tail_utf8(&output, 4096);
                    results.push(res);
                }
                if cancel.is_cancelled() {
                    return Err(problem("execution was cancelled"));
                }
                let total_duration_ms = gate_started.elapsed().as_millis() as u64;
                if results.iter().all(|r| r.passed) {
                    let (symbols, hits) = self
                        .task_symbols(task.base_head.as_deref(), cancel.clone())
                        .await;
                    redacted += hits;
                    let record = bus.record_acceptance_pass_and_complete(
                        &args.task_id,
                        AcceptanceRecordInput {
                            total_duration_ms,
                            results,
                            summary: args.summary,
                            changed_files: args.changed_files,
                            verification: args.verification,
                            blockers: args.blockers,
                            questions: args.questions,
                            risk_points: args.risk_points,
                            symbol_summary: symbols,
                        },
                    )?;
                    return Ok(json_with_count(
                        serde_json::json!({
                            "recorded": true,
                            "task_id": record.task_id,
                            "status": record.status,
                            "acceptance_passed": true,
                            "acceptance_attempts": record.acceptance_attempts,
                            "isolation_branch": record.isolation_branch,
                            "symbol_summary": record.report.as_ref().and_then(|report| report.symbol_summary.as_ref()),
                        }),
                        redacted,
                    ));
                }
                let failure_details = results
                    .iter()
                    .filter(|r| !r.passed)
                    .map(|r| {
                        format!(
                            "- command: {}\n  exit_code: {:?}, timed_out: {}\n  output_tail:\n{}",
                            r.command, r.exit_code, r.timed_out, r.output_tail
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let (record, exhausted, attempt_num) = bus.record_acceptance_failure(
                    &args.task_id,
                    AcceptanceRecordInput {
                        total_duration_ms,
                        results,
                        summary: args.summary,
                        changed_files: args.changed_files,
                        verification: args.verification,
                        blockers: args.blockers,
                        questions: args.questions,
                        risk_points: args.risk_points,
                        symbol_summary: None,
                    },
                )?;
                let error = if exhausted {
                    format!(
                        "ACCEPTANCE GATE EXHAUSTED ({attempt_num}/{}):\n{failure_details}",
                        record.max_acceptance_retries
                    )
                } else {
                    format!(
                        "ACCEPTANCE GATE FAILED (attempt {attempt_num}/{}). Task is NOT completed yet (status remains Running). Please fix the failures below and call report_task_done(status=\"completed\") again:\n{failure_details}",
                        record.max_acceptance_retries
                    )
                };
                return Ok(json_with_count(
                    serde_json::json!({
                        "recorded": false, "task_id": record.task_id, "status": record.status, "error": error
                    }),
                    redacted,
                ));
            }
        }
        let symbols = if args.status == ReportStatus::Completed {
            let (symbols, hits) = self.task_symbols(task.base_head.as_deref(), cancel).await;
            redacted += hits;
            symbols
        } else {
            if !task.status.is_terminal() {
                self.cancel_background_jobs();
            }
            None
        };
        let record = bus.report_task_done(
            &args.task_id,
            ReportSubmission {
                status: args.status,
                summary: args.summary,
                changed_files: args.changed_files,
                verification: args.verification,
                blockers: args.blockers,
                questions: args.questions,
                risk_points: args.risk_points,
                acceptance_passed: None,
                symbol_summary: symbols,
            },
        )?;
        Ok(json_with_count(
            serde_json::json!({
                "recorded": true,
                "task_id": record.task_id,
                "status": record.status,
                "isolation_branch": record.isolation_branch,
                "symbol_summary": record.report.as_ref().and_then(|report| report.symbol_summary.as_ref()),
            }),
            redacted,
        ))
    }

    async fn task_symbols(
        &self,
        base: Option<&str>,
        cancel: CancellationToken,
    ) -> (Option<String>, usize) {
        let text = crate::git_diff::summarize_task(&self.sandbox, base, cancel).await;
        let (safe, redacted) = self.redactor.redact_counted(TextKind::Source, &text);
        let safe = crate::guard::truncate_utf8(&safe, 4096, "\n[symbol summary limited]");
        ((!safe.is_empty()).then_some(safe), redacted)
    }

    pub async fn bash(&self, args: BashArgs, cancel: CancellationToken) -> String {
        self.bash_with_guard(args, cancel, None).await
    }

    pub async fn bash_with_guard(
        &self,
        args: BashArgs,
        cancel: CancellationToken,
        guard: Option<&ExecutionGuard>,
    ) -> String {
        self.json_response(self.bash_inner(args, cancel, guard).await, None)
    }

    pub(super) async fn bash_inner(
        &self,
        args: BashArgs,
        cancel: CancellationToken,
        guard: Option<&ExecutionGuard>,
    ) -> ToolResult<String> {
        if let Some(raw_job_id) = args.job_id.as_deref() {
            if args.command.is_some() {
                return Err(problem("cannot combine command with job_id"));
            }
            if args.subpath.is_some() || args.timeout_ms.is_some() {
                return Err(problem(
                    "subpath and timeout_ms cannot be combined with job_id",
                ));
            }
            let job_id = raw_job_id.trim();
            if job_id.is_empty() {
                return Err(problem("job_id must not be empty"));
            }
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| problem(format!("unknown bash job_id: {job_id}")))?;
            if args.cancel {
                return self.cancel_job(&job, &cancel).await;
            }
            let wait_ms = args
                .wait_ms
                .unwrap_or(crate::shell::DEFAULT_BACKGROUND_POLL_WAIT_MS)
                .min(crate::shell::MAX_BACKGROUND_WAIT_MS);
            return self.poll_job(&job, wait_ms, &cancel, false).await;
        }

        if args.cancel {
            return Err(problem("cancel requires job_id"));
        }
        if !args.background && args.wait_ms.is_some() {
            return Err(problem("wait_ms requires background=true or job_id"));
        }

        let raw_command = args.command.as_deref().unwrap_or("");
        if args.background {
            return self
                .start_background_bash(
                    raw_command,
                    args.subpath.as_deref(),
                    args.timeout_ms,
                    args.wait_ms,
                    cancel,
                    guard,
                )
                .await;
        }

        let _operation = self.begin_mutation(&cancel).await?;
        let mut result = crate::shell::execute_configured(
            &self.sandbox,
            raw_command,
            args.subpath.as_deref(),
            (args.timeout_ms, crate::shell::MAX_TIMEOUT_MS),
            cancel,
            self.cargo_target_dir.as_deref(),
        )
        .await;
        let kind = text_kind_for_command(raw_command);
        let (command, mut hits) = self.redactor.redact_counted(kind, raw_command);
        if let Ok(result) = &mut result {
            hits += self.redactor.filter_process(kind, result);
        }
        let record = CommandRecord {
            command,
            subpath: self
                .redactor
                .redact(TextKind::Source, args.subpath.as_deref().unwrap_or(".")),
            timestamp: String::new(),
            duration_ms: result.as_ref().map_or(0, |r| r.duration_ms),
            exit_code: result.as_ref().ok().and_then(|r| r.exit_code),
            timed_out: result.as_ref().is_ok_and(|r| r.timed_out),
            cancelled: result.as_ref().is_ok_and(|r| r.cancelled),
            error: result
                .as_ref()
                .err()
                .map(|error| self.redactor.redact(kind, &error.to_string())),
        };
        let ledger_error = self
            .ledger
            .lock()
            .map_err(poisoned)?
            .record_command(record)
            .err();
        let mut value = match result {
            Ok(result) => serde_json::to_value(result)?,
            Err(error) => {
                let (error, count) = self.redactor.redact_counted(kind, &error.to_string());
                hits += count;
                serde_json::json!({"error": error})
            }
        };
        if let Some(error) = ledger_error {
            value["ledger_error"] = serde_json::Value::String(error.to_string());
        }
        Ok(json_with_count(value, hits))
    }

    async fn start_background_bash(
        &self,
        raw_command: &str,
        subpath: Option<&str>,
        timeout_ms: Option<u64>,
        wait_ms: Option<u64>,
        call_cancel: CancellationToken,
        guard: Option<&ExecutionGuard>,
    ) -> ToolResult<String> {
        let wait_ms = wait_ms
            .unwrap_or(crate::shell::DEFAULT_BACKGROUND_START_WAIT_MS)
            .min(crate::shell::MAX_BACKGROUND_WAIT_MS);
        let mutation_guard = self.begin_mutation_owned(&call_cancel).await?;
        let kind = text_kind_for_command(raw_command);
        let (redacted_command, command_hits) = self.redactor.redact_counted(kind, raw_command);
        let redacted_subpath = self
            .redactor
            .redact(TextKind::Source, subpath.unwrap_or("."));

        let prepared = crate::shell::prepare(
            &self.sandbox,
            raw_command,
            subpath,
            (
                timeout_ms,
                crate::shell::DEFAULT_BACKGROUND_TIMEOUT_MS,
                crate::shell::MAX_BACKGROUND_TIMEOUT_MS,
            ),
            self.cargo_target_dir.as_deref(),
        )
        .and_then(|(invocation, timeout_ms)| {
            let output = Arc::new(ProcessOutput::new(
                crate::shell::MAX_OUTPUT_BYTES,
                CaptureMode::HeadTail,
            )?);
            let spawned = crate::process::spawn_with_output(invocation, timeout_ms, &output)?;
            Ok((output, spawned))
        });

        let (output, spawned) = match prepared {
            Ok(pair) => pair,
            Err(error) => {
                let mut hits = command_hits;
                let (redacted_error, count) =
                    self.redactor.redact_counted(kind, &error.to_string());
                hits += count;
                let record = CommandRecord {
                    command: redacted_command,
                    subpath: redacted_subpath,
                    timestamp: String::new(),
                    duration_ms: 0,
                    exit_code: None,
                    timed_out: false,
                    cancelled: false,
                    error: Some(redacted_error.clone()),
                };
                let ledger_error = self
                    .ledger
                    .lock()
                    .map_err(poisoned)?
                    .record_command(record)
                    .err();
                drop(mutation_guard);
                let mut value = serde_json::json!({ "error": redacted_error });
                if let Some(err) = ledger_error {
                    value["ledger_error"] = serde_json::Value::String(err.to_string());
                }
                return Ok(json_with_count(value, hits));
            }
        };

        let job_id = generate_job_id();
        let job_cancel = self.jobs.shutdown_token.child_token();
        let guard_id = format!("bash-job-{job_id}");
        let guard_reg = guard.and_then(|g| {
            g.register(guard_id.clone())
                .ok()
                .map(|token| (g.clone(), guard_id, token))
        });
        let (done_tx, _) = watch::channel(false);
        let job = Arc::new(BackgroundJob {
            id: job_id,
            kind,
            command_hits,
            output: output.clone(),
            cancel: job_cancel.clone(),
            state: Mutex::new(JobState::Running),
            done: done_tx,
        });
        self.jobs.insert(job.clone());

        let ledger = self.ledger.clone();
        let redactor = self.redactor.clone();
        let job_for_task = job.clone();
        tokio::spawn(async move {
            let (guard_cleanup, guard_token) = match guard_reg {
                Some((g, id, token)) => (GuardCleanup(Some((g, id))), Some(token)),
                None => (GuardCleanup(None), None),
            };
            let wait_fut = spawned.wait(&output, job_cancel.clone());
            let raw_result = match guard_token {
                Some(gt) => {
                    let forward_cancel = async {
                        gt.cancelled().await;
                        job_cancel.cancel();
                        std::future::pending::<()>().await
                    };
                    tokio::select! {
                        res = wait_fut => res,
                        _ = forward_cancel => unreachable!(),
                    }
                }
                None => wait_fut.await,
            };

            let mut hits = command_hits;
            let final_result = match raw_result {
                Ok(mut proc_res) => {
                    hits += redactor.filter_process(kind, &mut proc_res);
                    Ok(proc_res)
                }
                Err(err) => {
                    let (msg, count) = redactor.redact_counted(kind, &err.to_string());
                    hits += count;
                    Err(msg)
                }
            };
            let record = CommandRecord {
                command: redacted_command,
                subpath: redacted_subpath,
                timestamp: String::new(),
                duration_ms: final_result.as_ref().map_or(0, |r| r.duration_ms),
                exit_code: final_result.as_ref().ok().and_then(|r| r.exit_code),
                timed_out: final_result.as_ref().is_ok_and(|r| r.timed_out),
                cancelled: final_result.as_ref().is_ok_and(|r| r.cancelled),
                error: final_result.as_ref().err().cloned(),
            };
            let ledger_error = match ledger.lock() {
                Ok(mut guard) => guard.record_command(record).err().map(|e| e.to_string()),
                Err(_) => Some("workspace ledger mutex poisoned".to_owned()),
            };
            *job_for_task
                .state
                .lock()
                .expect("background job state mutex poisoned") = JobState::Finished(FinishedJob {
                result: final_result,
                redacted_hits: hits,
                ledger_error,
            });
            drop(guard_cleanup);
            drop(mutation_guard);
            job_for_task.done.send_replace(true);
        });

        self.poll_job(&job, wait_ms, &call_cancel, true).await
    }

    async fn cancel_job(
        &self,
        job: &Arc<BackgroundJob>,
        call_cancel: &CancellationToken,
    ) -> ToolResult<String> {
        let mut done_rx = job.done.subscribe();
        if !*done_rx.borrow() {
            job.cancel.cancel();
            let call_cancelled = tokio::select! {
                biased;
                _ = call_cancel.cancelled() => true,
                _ = done_rx.wait_for(|done| *done) => false,
            };
            if call_cancelled {
                let _ = tokio::time::timeout(
                    Duration::from_millis(750),
                    done_rx.wait_for(|done| *done),
                )
                .await;
            }
        }
        self.render_job(job, false)
    }

    async fn poll_job(
        &self,
        job: &Arc<BackgroundJob>,
        wait_ms: u64,
        call_cancel: &CancellationToken,
        include_command_hits_when_running: bool,
    ) -> ToolResult<String> {
        let mut done_rx = job.done.subscribe();
        if !*done_rx.borrow() && wait_ms > 0 {
            let call_cancelled = tokio::select! {
                biased;
                _ = call_cancel.cancelled() => true,
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => false,
                _ = done_rx.wait_for(|done| *done) => false,
            };
            if call_cancelled {
                if job.cancel.is_cancelled() {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(750),
                        done_rx.wait_for(|done| *done),
                    )
                    .await;
                } else {
                    return Err(problem("execution was cancelled"));
                }
            }
        }
        self.render_job(job, include_command_hits_when_running)
    }

    fn render_job(
        &self,
        job: &BackgroundJob,
        include_command_hits_when_running: bool,
    ) -> ToolResult<String> {
        {
            let state = job
                .state
                .lock()
                .expect("background job state mutex poisoned");
            if let JobState::Finished(finished) = &*state {
                let mut value = match &finished.result {
                    Ok(proc_res) => {
                        let mut v = serde_json::to_value(proc_res)?;
                        v["job_id"] = job.id.clone().into();
                        v["running"] = false.into();
                        v["status"] = job_status_label(proc_res).into();
                        v
                    }
                    Err(error) => serde_json::json!({
                        "job_id": job.id,
                        "running": false,
                        "status": "failed",
                        "error": error,
                    }),
                };
                if let Some(ref ledger_error) = finished.ledger_error {
                    value["ledger_error"] = ledger_error.clone().into();
                }
                return Ok(json_with_count(value, finished.redacted_hits));
            }
        }
        let mut snapshot = job.output.snapshot();
        let mut hits = self.redactor.filter_process(job.kind, &mut snapshot);
        if include_command_hits_when_running {
            hits += job.command_hits;
        }
        let mut value = serde_json::to_value(snapshot)?;
        value["job_id"] = job.id.clone().into();
        value["running"] = true.into();
        value["status"] = "running".into();
        Ok(json_with_count(value, hits))
    }

    fn json_response(&self, result: ToolResult<String>, limit: Option<usize>) -> String {
        let mut value = match result {
            Ok(text) if limit.is_none_or(|limit| text.len() <= limit) => return text,
            Ok(text) => {
                let parsed = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
                let count = parsed["redacted_secrets"].as_u64().unwrap_or(0) as usize;
                let error = parsed["error"].as_str().unwrap_or(
                    "task response exceeds the configured budget; shorten the task or increase max_response_bytes",
                );
                return json_with_count(
                    serde_json::json!({
                        "error": crate::guard::truncate_utf8(error, limit.unwrap_or(1024) / 4, "…")
                    }),
                    count,
                );
            }
            Err(error) => serde_json::json!({"error": error.to_string()}),
        };
        let count = self.redactor.redact_value(&mut value);
        json_with_count(value, count)
    }
}

fn json_with_count(mut value: serde_json::Value, count: usize) -> String {
    if count > 0 {
        value["redacted_secrets"] = count.into();
    }
    value.to_string()
}

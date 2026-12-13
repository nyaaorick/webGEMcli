use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use webgemcli::delegate::{
    DelegateReport, EXIT_COMPLETED, exit_code_for_status, exit_reason_for_status, worktree,
};
use webgemcli::guard::ExecutionGuard;
use webgemcli::redact::TextKind;
use webgemcli::runtime_state::{
    Lease, RuntimeState, WorkerHealth, new_managed_id, process_identity, unix_now,
    worker_may_be_alive,
};
use webgemcli::sandbox::strip_verbatim_prefix;
use webgemcli::task_bus::{
    FinalizeTaskRequest, SubmitTaskRequest, TaskSnapshot, TaskStatus, TaskTemplate,
};

use super::server::{LocalAppState, WorkspaceManager, resolve_git_head, task_bus_status};

type HttpError = (StatusCode, Json<Value>);
type HttpResult<T> = Result<T, HttpError>;

fn error(status: StatusCode, code: &str, message: impl std::fmt::Display) -> HttpError {
    (
        status,
        Json(json!({"error": code, "message": message.to_string()})),
    )
}

fn internal(message: impl std::fmt::Display) -> HttpError {
    error(StatusCode::INTERNAL_SERVER_ERROR, "runtime_error", message)
}

pub(super) fn workspace_conflict(message: impl std::fmt::Display) -> HttpError {
    error(StatusCode::CONFLICT, "workspace_conflict", message)
}

impl WorkspaceManager {
    fn record_recovery_or_log(
        &self,
        runtime: &RuntimeState,
        task_id: Option<&str>,
        status: &str,
        reason: &str,
    ) {
        let current = self.current_tools();
        let reason = current.redactor().redact(TextKind::Source, reason);
        if let Err(error) = runtime.record_recovery(task_id, status, &reason) {
            let error = current
                .redactor()
                .redact(TextKind::Source, &error.to_string());
            eprintln!(
                "managed recovery diagnostic persistence failed for {}: {error}; status={status}; reason={reason}; worktree retained",
                task_id.unwrap_or("unknown task")
            );
        }
    }

    pub(super) fn managed_lease(&self) -> HttpResult<Option<Lease>> {
        self.runtime
            .as_ref()
            .map_or(Ok(None), |runtime| runtime.lease())
            .map_err(internal)
    }

    fn runtime(&self) -> HttpResult<&RuntimeState> {
        self.runtime.as_deref().ok_or_else(|| {
            error(
                StatusCode::FORBIDDEN,
                "delegate_disabled",
                "the gateway runtime state is unavailable",
            )
        })
    }

    pub(super) async fn submit_task(&self, mut req: SubmitTaskRequest) -> HttpResult<Value> {
        let _switch = self.switch_lock.lock().await;
        let current = self.current_tools();
        let bus = current.task_bus().ok_or_else(|| {
            error(
                StatusCode::FORBIDDEN,
                "delegate_disabled",
                "the delegation task bus is unavailable",
            )
        })?;
        if let Some(expected) = &req.workspace_root
            && std::fs::canonicalize(expected).ok().as_deref() != Some(current.root())
        {
            return Err(workspace_conflict(
                "gateway workspace changed during delegate preflight",
            ));
        }
        match self.managed_lease()? {
            Some(lease)
                if req.lease_owner.as_deref() == Some(&lease.task_id)
                    && req.template == Some(TaskTemplate::Review)
                    && req.managed.is_none()
                    && !req.force
                    && bus
                        .get_task(&lease.task_id)
                        .is_ok_and(|snapshot| snapshot.task.status == TaskStatus::Completed) => {}
            Some(lease) => {
                return Err(workspace_conflict(format!(
                    "workspace is leased to task {}",
                    lease.task_id
                )));
            }
            None if req.lease_owner.is_some() => {
                return Err(workspace_conflict("managed task lease is no longer active"));
            }
            None => {}
        }
        let map_bus = |e: webgemcli::task_bus::TaskBusError| {
            // Keep the original task-bus error shape for callers.
            let text = current.redactor().redact(TextKind::Source, &e.to_string());
            (task_bus_status(&e), Json(json!({"error": text})))
        };
        let Some(request) = req.managed.clone() else {
            if current.has_running_background_job() {
                if !req.force {
                    return Err(workspace_conflict("a background bash job is in progress"));
                }
                current.cancel_and_wait_background_jobs().await;
            }
            if req.base_head.is_none() {
                req.base_head = resolve_git_head(current.root());
            }
            let runtime = req
                .lease_owner
                .as_ref()
                .map(|_| self.runtime())
                .transpose()?;
            let record = bus
                .submit_task_at(req, current.sandbox(), None, None)
                .map_err(map_bus)?;
            let mut response = json!({
                "task_id": record.task_id,
                "status": record.status,
                "seq": record.seq,
                "base_head": record.base_head,
            });
            if let Some(runtime) = runtime {
                // The review report must survive removal of the leased worktree.
                let path = runtime
                    .full_report_path(&record.task_id)
                    .map_err(internal)?;
                response["report_path"] = json!(strip_verbatim_prefix(path));
            }
            return Ok(response);
        };

        let runtime = self.runtime()?;
        if req.force && current.has_running_background_job() {
            current.cancel_and_wait_background_jobs().await;
        }
        let _mutation = current
            .mutation_lock()
            .try_lock()
            .map_err(|_| workspace_conflict("a workspace mutation is in progress"))?;
        if bus.in_flight_calls() != 0 || bus.active_task_id().is_some_and(|_| !req.force) {
            return Err(workspace_conflict(
                "a delegated task or tool call is in progress",
            ));
        }
        runtime.ensure_report_capacity().map_err(internal)?;
        let id = new_managed_id();
        let lease = worktree::prepare(current.root(), &id, &request)
            .await
            .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_isolation", e))?;
        runtime.set_lease(&lease).map_err(internal)?;
        let prepared = async {
            worktree::create(&lease, runtime).await.map_err(internal)?;
            self.claim_workspace(&lease.original_root).map_err(internal)?;
            self.claim_workspace(&lease.active_root).map_err(internal)?;
            let tools = match &lease.isolation {
                Some(isolation) => Some(
                    self.build_tools(&lease.active_root).map_err(internal)?
                        .with_isolation(isolation.branch.clone(), isolation.cargo_target_dir.clone()),
                ),
                None => None,
            };
            req.base_head = lease.isolation.as_ref().map(|i| i.base.clone()).or_else(|| resolve_git_head(current.root()));
            let sandbox = tools.as_ref().map_or(current.sandbox(), |tools| tools.sandbox());
            let branch = lease.isolation.as_ref().map(|isolation| isolation.branch.clone());
            let record = bus.submit_task_at(req, sandbox, Some(id.clone()), branch).map_err(map_bus)?;
            if let Some(tools) = tools {
                self.replace_tools(tools);
            }
            Ok(json!({
                "task_id": record.task_id, "status": record.status, "seq": record.seq, "base_head": record.base_head,
                "report_path": strip_verbatim_prefix(runtime.full_report_path(&id).map_err(internal)?),
                "root": strip_verbatim_prefix(&lease.active_root),
                "isolation_branch": record.isolation_branch,
            }))
        }.await;
        if prepared.is_err() {
            // Keep the lease on disk if Git is temporarily unable to remove
            // the checkout. The recovery loop will retry once it expires.
            if worktree::remove(&lease, runtime).await.is_ok() {
                runtime.clear_lease().map_err(internal)?;
                self.workspace_lock
                    .lock()
                    .map_err(internal)?
                    .retain(|root, _| root == current.root());
            } else {
                let mut lease = lease;
                lease.worker_pid = None;
                lease.expires_at = webgemcli::clock::Utc::now();
                runtime.set_lease(&lease).map_err(internal)?;
            }
        }
        prepared
    }

    pub(super) fn task_response(
        &self,
        snapshot: TaskSnapshot,
        ledger_summary: String,
    ) -> HttpResult<Value> {
        let report = if snapshot.task.managed && snapshot.task.status.is_terminal() {
            let saved = self
                .runtime()?
                .completed_report(&snapshot.task.task_id)
                .map_err(internal)?;
            let cleanup_pending = self
                .managed_lease()?
                .is_some_and(|lease| lease.task_id == snapshot.task.task_id);
            saved.filter(|report| {
                !cleanup_pending
                    || report
                        .isolation
                        .as_ref()
                        .is_some_and(|i| i.retained_worktree.is_some())
            })
        } else {
            None
        };
        Ok(json!({
            "task": snapshot.task, "mcp_heartbeat": snapshot.mcp_heartbeat,
            "seq": snapshot.seq, "ledger_summary": ledger_summary, "delegate_report": report,
            "steering": snapshot.steering,
        }))
    }

    pub(super) async fn resume_managed_workspace(&self) -> super::AppResult<()> {
        let Some(runtime) = &self.runtime else {
            return Ok(());
        };
        if let Some(lease) = runtime.lease()? {
            self.claim_workspace(&lease.original_root)?;
            if lease.active_root.is_dir() {
                self.claim_workspace(&lease.active_root)?;
            }
            let (root, isolation) =
                if lease.active_root.is_dir() && !self.recovery_needed(&lease)? {
                    (&lease.active_root, lease.isolation.as_ref())
                } else {
                    (&lease.original_root, None)
                };
            let mut tools = self.build_tools(root)?;
            if let Some(isolation) = isolation {
                tools = tools
                    .with_isolation(isolation.branch.clone(), isolation.cargo_target_dir.clone());
            }
            self.replace_tools(tools);
        }
        Ok(())
    }

    pub(super) fn monitor_managed_tasks(
        self: &Arc<Self>,
        guard: ExecutionGuard,
        shutdown: CancellationToken,
    ) {
        if self.runtime.is_none() {
            return;
        }
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = timer.tick() => {
                        let _switch = manager.switch_lock.lock().await;
                        let Some(runtime) = &manager.runtime else { continue; };
                        match runtime.recovery_diagnostic() {
                            Ok(Some(record)) if record.next_retry_unix > unix_now() => continue,
                            Err(error) => {
                                eprintln!("managed recovery record unreadable; preserved for inspection: {error}");
                                continue;
                            }
                            _ => {}
                        }
                        let lease = match manager.managed_lease() {
                            Ok(Some(lease)) => lease,
                            Ok(None) => continue,
                            Err((_, body)) => {
                                manager.record_recovery_or_log(runtime, None, "blocked", &body.0.to_string());
                                continue;
                            }
                        };
                        match manager.recovery_needed(&lease) {
                            Ok(false) => continue,
                            Err(error) => { manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &error.to_string()); continue; }
                            Ok(true) => {}
                        }
                        guard.cancel_all();
                        let cancellation = runtime.worker_health().and_then(|health| {
                            if let Some(mut health) = health {
                                health.cancellation_unix.get_or_insert(unix_now());
                                runtime.set_worker_health(&health)?;
                            }
                            Ok(())
                        });
                        if let Err(error) = cancellation {
                            manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &format!("cannot persist worker cancellation: {error}"));
                            continue;
                        }
                        let current = manager.current_tools();
                        if let Some(bus) = current.task_bus() {
                            if let Some(active) = bus.active_task_id()
                                && let Err(error) = bus.finalize_task(&active, FinalizeTaskRequest {
                                    status: TaskStatus::TimedOut, summary: Some("managed execution deadline or worker health failed".into()),
                                    changed_files: vec![], verification: None, blockers: vec![], questions: vec![], risk_points: vec![], abort_inflight: true, approval_card: false,
                                }) {
                                manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &format!("cannot persist task cancellation: {error}"));
                                continue;
                            }
                            if bus.in_flight_calls() > 0 {
                                manager.record_recovery_or_log(runtime, Some(&lease.task_id), "cancelling", "waiting for in-flight tools to exit; worktree retained");
                                continue;
                            }
                        }
                        // Never clean a worktree while an identifiable worker may still own it.
                        let identity = runtime.worker_health().ok().flatten().and_then(|h| h.process_identity);
                        if lease.worker_pid.is_some_and(|pid| worker_may_be_alive(pid, identity.as_deref())) {
                            manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", "worker did not exit after cancellation; stop the recorded worker, then recovery will retry; worktree retained");
                            continue;
                        }
                        match tokio::time::timeout(Duration::from_secs(120), manager.recover(&lease)).await {
                            Ok(Ok(())) => {},
                            Ok(Err((_, body))) => { manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &body.0.to_string()); },
                            Err(_) => { manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", "recovery exceeded 120 seconds; preserved for retry"); }
                        }
                    }
                }
            }
        });
    }

    fn recovery_needed(&self, lease: &Lease) -> std::io::Result<bool> {
        if lease.orphaned() {
            return Ok(true);
        }
        let runtime = self.runtime.as_ref().expect("managed runtime");
        let Some(mut health) = runtime
            .worker_health()?
            .filter(|h| h.task_id == lease.task_id)
        else {
            // Legacy workers have a hard deadline, never an indefinite PID-only lease.
            return Ok(lease.expires_at <= webgemcli::clock::Utc::now());
        };
        let now = unix_now();
        if let Some(pid) = lease.worker_pid
            && health.process_identity.is_some()
            && process_identity(pid)
                .is_some_and(|current| health.process_identity.as_deref() != Some(current.as_str()))
        {
            return Ok(true);
        }
        let snapshot = self
            .current_tools()
            .task_bus()
            .and_then(|b| b.get_task(&lease.task_id).ok());
        let accepting = snapshot
            .as_ref()
            .is_some_and(|s| s.mcp_heartbeat.acceptance_in_flight > 0);
        let phase = if accepting { "acceptance" } else { "executing" };
        if health.phase != phase {
            health.phase = phase.into();
            health.phase_started_unix = now;
        }
        if let Some(snapshot) = &snapshot {
            if snapshot.seq != health.progress_seq
                || snapshot.mcp_heartbeat.completed_calls != health.completed_calls
            {
                health.progress_seq = snapshot.seq;
                health.completed_calls = snapshot.mcp_heartbeat.completed_calls;
                health.progress_unix = now;
            }
            if accepting {
                health.phase_started_unix = snapshot.mcp_heartbeat.acceptance_started_unix;
            }
        }
        runtime.set_worker_health(&health)?;
        let stale_heartbeat = now.saturating_sub(health.heartbeat_unix) > 30;
        let stalled = now.saturating_sub(health.progress_unix) > 900;
        let expired = if accepting {
            let allowance = snapshot
                .as_ref()
                .map_or(600, |s| {
                    s.task
                        .acceptance_timeout_sec
                        .saturating_mul(s.task.acceptance_commands.len().clamp(1, 16) as u64)
                })
                .min(3600)
                .saturating_add(30);
            let overdue_seconds = (webgemcli::clock::Utc::now() - lease.expires_at)
                .num_milliseconds()
                .max(0) as u64
                / 1000;
            let started_before_deadline =
                health.phase_started_unix <= now.saturating_sub(overdue_seconds);
            !started_before_deadline || now.saturating_sub(health.phase_started_unix) > allowance
        } else {
            lease.expires_at <= webgemcli::clock::Utc::now() || stalled
        };
        Ok(expired || stale_heartbeat || health.cancellation_unix.is_some())
    }

    async fn recover(&self, lease: &Lease) -> HttpResult<()> {
        let runtime = self.runtime()?;
        let current = self.current_tools();
        let bus = current
            .task_bus()
            .ok_or_else(|| internal("task bus is unavailable"))?;
        if let Some(active) = bus.active_task_id()
            && active != lease.task_id
        {
            bus.cancel_task(&active).map_err(internal)?;
        }
        if let Some(saved) = runtime.completed_report(&lease.task_id).map_err(internal)? {
            if saved
                .isolation
                .as_ref()
                .is_some_and(|i| i.retained_worktree.is_some())
            {
                self.finish(lease, saved).await?;
                return Ok(());
            }
            return self.release(lease, runtime).await;
        }
        if bus.get_task(&lease.task_id).is_err() {
            // The gateway may have stopped after creating the lease but
            // before the task was inserted.
            return self.release(lease, runtime).await;
        }
        let status = TaskStatus::TimedOut;
        self.finish(
            lease,
            DelegateReport {
                task_id: lease.task_id.clone(),
                status,
                exit_code: exit_code_for_status(status),
                exit_reason: exit_reason_for_status(status).into(),
                summary: "The gateway recovered the managed task lease with no active worker."
                    .into(),
                partial_output: true,
                ..Default::default()
            },
        )
        .await?;
        Ok(())
    }

    async fn finish(
        &self,
        lease: &Lease,
        mut report: DelegateReport,
    ) -> HttpResult<DelegateReport> {
        let runtime = self.runtime()?;
        let current = self.current_tools();
        let bus = current
            .task_bus()
            .ok_or_else(|| internal("task bus is unavailable"))?;
        current.cancel_background_jobs();
        let _mutation = current.mutation_lock().lock().await;
        let mut value = serde_json::to_value(&report).map_err(internal)?;
        // Preserve identifiers used by the runtime protocol.
        for field in [
            "summary",
            "changed_files",
            "git_diff_stat",
            "acceptance_summary",
            "blockers",
            "questions",
            "risk_points",
            "review",
            "web_reply_excerpt",
            "action_required",
        ] {
            if let Some(field) = value.get_mut(field) {
                current.redactor().redact_value(field);
            }
        }
        report = serde_json::from_value(value).map_err(internal)?;
        if !report.status.is_terminal() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_status",
                "terminal report required",
            ));
        }
        let snapshot = bus.get_task(&lease.task_id).map_err(internal)?;
        let success =
            report.exit_code == EXIT_COMPLETED && snapshot.task.status == TaskStatus::Completed;
        report.isolation = worktree::collect(lease, runtime, success, current.redactor())
            .await
            .map_err(internal)?;
        if !snapshot.task.status.is_terminal() {
            bus.finalize_task(
                &lease.task_id,
                FinalizeTaskRequest {
                    status: report.status,
                    summary: Some(report.summary.clone()),
                    changed_files: report.changed_files.clone(),
                    verification: None,
                    blockers: report.blockers.clone(),
                    questions: report.questions.clone(),
                    risk_points: report.risk_points.clone(),
                    abort_inflight: false,
                    approval_card: false,
                },
            )
            .map_err(internal)?;
        }
        let full_path = runtime.full_report_path(&lease.task_id).map_err(internal)?;
        webgemcli::delegate::update_managed_full_report(&full_path, &report).map_err(internal)?;
        report.report_path = Some(strip_verbatim_prefix(&full_path).display().to_string());
        runtime.set_completed_report(&report).map_err(internal)?;
        if report
            .isolation
            .as_ref()
            .is_some_and(|i| i.retained_worktree.is_some())
        {
            runtime.record_recovery(Some(&lease.task_id), "blocked", "artifact preservation incomplete; worktree retained; inspect report and retry recovery").map_err(internal)?;
            if self.current_tools().root() != lease.original_root {
                self.replace_tools(self.build_tools(&lease.original_root).map_err(internal)?);
            }
        } else {
            self.release(lease, runtime).await?;
        }
        Ok(report)
    }

    async fn release(&self, lease: &Lease, runtime: &RuntimeState) -> HttpResult<()> {
        if self.current_tools().root() != Path::new(&lease.original_root) {
            let tools = self.build_tools(&lease.original_root).map_err(internal)?;
            self.replace_tools(tools);
        }
        if runtime
            .completed_report(&lease.task_id)
            .map_err(internal)?
            .is_some_and(|report| {
                report
                    .isolation
                    .as_ref()
                    .is_some_and(|i| i.retained_worktree.is_some())
            })
        {
            return Err(workspace_conflict(
                "recovery artifact is incomplete; worktree retained",
            ));
        }
        worktree::remove(lease, runtime).await.map_err(internal)?;
        runtime.clear_lease().map_err(internal)?;
        let original = std::fs::canonicalize(&lease.original_root).map_err(internal)?;
        self.workspace_lock
            .lock()
            .map_err(internal)?
            .retain(|root, _| root == &original);
        Ok(())
    }
}

#[derive(Deserialize)]
struct WorkerRequest {
    pid: u32,
}

#[derive(Deserialize)]
struct CooldownRequest {
    model: String,
    retry_after_sec: u64,
}

pub(super) fn routes() -> Router<LocalAppState> {
    Router::new()
        .route(
            "/local/models/cooldowns",
            get(|State(state): State<LocalAppState>| async move {
                state
                    .manager
                    .runtime()?
                    .cooldowns()
                    .map(Json)
                    .map_err(internal)
            })
            .post(
                |State(state): State<LocalAppState>, Json(req): Json<CooldownRequest>| async move {
                    let model = state
                        .manager
                        .current_tools()
                        .redactor()
                        .redact(TextKind::Source, &req.model);
                    state
                        .manager
                        .runtime()?
                        .record_cooldown(&model, req.retry_after_sec)
                        .map_err(internal)?;
                    Ok::<_, HttpError>(Json(json!({"recorded": true})))
                },
            ),
        )
        .route(
            "/local/tasks/{id}/worker",
            post(
                |State(state): State<LocalAppState>,
                 AxumPath(id): AxumPath<String>,
                 Json(req): Json<WorkerRequest>| async move {
                    let _switch = state.manager.switch_lock.lock().await;
                    let mut lease = state
                        .manager
                        .managed_lease()?
                        .filter(|lease| lease.task_id == id)
                        .ok_or_else(|| workspace_conflict("task lease is no longer active"))?;
                    if req.pid == 0 || lease.worker_pid.is_some_and(|pid| pid != req.pid) {
                        return Err(workspace_conflict("task already has a worker"));
                    }
                    let runtime = state.manager.runtime()?;
                    let now = unix_now();
                    let mut health = runtime
                        .worker_health()
                        .map_err(internal)?
                        .filter(|h| h.task_id == id)
                        .unwrap_or(WorkerHealth {
                            task_id: id.clone(),
                            process_identity: process_identity(req.pid),
                            heartbeat_unix: now,
                            progress_unix: now,
                            phase: "executing".into(),
                            phase_started_unix: now,
                            ..Default::default()
                        });
                    if health.process_identity.is_some()
                        && health.process_identity != process_identity(req.pid)
                    {
                        return Err(workspace_conflict("worker process identity changed"));
                    }
                    health.heartbeat_unix = now;
                    runtime.set_worker_health(&health).map_err(internal)?;
                    lease.worker_pid = Some(req.pid);
                    state
                        .manager
                        .runtime()?
                        .set_lease(&lease)
                        .map_err(internal)?;
                    Ok(Json(json!({"task_id": id, "worker_pid": req.pid})))
                },
            ),
        )
        .route(
            "/local/tasks/{id}/recover",
            post(
                |State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>| async move {
                    let _switch = state.manager.switch_lock.lock().await;
                    let runtime = state.manager.runtime()?;
                    let lease = state
                        .manager
                        .managed_lease()?
                        .filter(|l| l.task_id == id)
                        .ok_or_else(|| workspace_conflict("no retained lease for this task"))?;
                    let identity = runtime
                        .worker_health()
                        .map_err(internal)?
                        .and_then(|h| h.process_identity);
                    if lease
                        .worker_pid
                        .is_some_and(|pid| worker_may_be_alive(pid, identity.as_deref()))
                    {
                        return Err(workspace_conflict(
                            "recorded worker must exit before recovery",
                        ));
                    }
                    if state
                        .manager
                        .current_tools()
                        .task_bus()
                        .is_some_and(|b| b.in_flight_calls() != 0)
                    {
                        return Err(workspace_conflict(
                            "wait for in-flight calls to exit before recovery",
                        ));
                    }
                    if let Some(saved) = runtime.completed_report(&id).map_err(internal)? {
                        state.manager.finish(&lease, saved).await.map(Json)
                    } else {
                        state.manager.recover(&lease).await?;
                        let report = runtime
                            .completed_report(&id)
                            .map_err(internal)?
                            .ok_or_else(|| internal("recovery has no task report"))?;
                        Ok(Json(report))
                    }
                },
            ),
        )
        .route(
            "/local/tasks/{id}/finish",
            post(
                |State(state): State<LocalAppState>,
                 AxumPath(id): AxumPath<String>,
                 Json(report): Json<DelegateReport>| async move {
                    let _switch = state.manager.switch_lock.lock().await;
                    if report.task_id != id {
                        return Err(error(
                            StatusCode::BAD_REQUEST,
                            "invalid_task_id",
                            "report task ID does not match the URL",
                        ));
                    }
                    let runtime = state.manager.runtime()?;
                    if let Some(saved) = runtime.completed_report(&id).map_err(internal)? {
                        if let Some(lease) = state
                            .manager
                            .managed_lease()?
                            .filter(|lease| lease.task_id == id)
                            && !saved
                                .isolation
                                .as_ref()
                                .is_some_and(|i| i.retained_worktree.is_some())
                        {
                            state.manager.release(&lease, runtime).await?;
                        }
                        return Ok(Json(saved));
                    }
                    let lease = state
                        .manager
                        .managed_lease()?
                        .filter(|lease| lease.task_id == id)
                        .ok_or_else(|| workspace_conflict("task lease is no longer active"))?;
                    state.manager.finish(&lease, report).await.map(Json)
                },
            ),
        )
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use webgemcli::clock::{TimeDelta, Utc};
    use webgemcli::tools::AgentTools;
    fn fixture() -> (tempfile::TempDir, WorkspaceManager, Lease) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        std::fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let tools = AgentTools::new_with_options(&root, &allowlist, false, vec![allowlist.clone()])
            .unwrap();
        let runtime = Arc::new(RuntimeState::open(temp.path(), 3011).unwrap());
        let manager = WorkspaceManager {
            workspace_lock: std::sync::Mutex::new(std::collections::HashMap::new()),
            current: Arc::new(std::sync::RwLock::new(Arc::new(tools))),
            switch_lock: tokio::sync::Mutex::new(()),
            allowlist_path: allowlist,
            key_file_path: temp.path().join("key"),
            unrestricted_fs: false,
            protected_paths: vec![],
            cli_read_roots: vec![],
            allow_broad_read_root: false,
            no_redact: false,
            redaction_key: None,
            runtime: Some(runtime),
        };
        let lease = Lease {
            task_id: "t_abc".into(),
            original_root: root.clone(),
            active_root: root,
            worker_pid: Some(std::process::id()),
            expires_at: Utc::now() + TimeDelta::seconds(600),
            isolation: None,
        };
        (temp, manager, lease)
    }

    #[tokio::test]
    async fn workspace_switch_claim_is_transactional_across_instances() {
        use webgemcli::runtime_state::WorkspaceLock;
        let (temp, manager, lease) = fixture();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        manager.claim_workspace(&lease.original_root).unwrap();
        let current = manager.current_tools();

        let competing_owner = WorkspaceLock::acquire(&target).unwrap();
        assert_eq!(
            manager.switch_root(&target).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        assert!(Arc::ptr_eq(&current, &manager.current_tools()));
        drop(competing_owner);

        // Loading the candidate can fail after its lock has been acquired.
        let config = std::fs::read(&manager.allowlist_path).unwrap();
        std::fs::write(&manager.allowlist_path, "invalid = [").unwrap();
        assert_eq!(
            manager.switch_root(&target).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert!(Arc::ptr_eq(&current, &manager.current_tools()));
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        drop(WorkspaceLock::acquire(&target).expect("failed switch leaked target lock"));

        std::fs::write(&manager.allowlist_path, config).unwrap();
        manager.switch_root(&target).await.unwrap();
        assert_eq!(
            manager.current_tools().root(),
            std::fs::canonicalize(&target).unwrap()
        );
        assert!(WorkspaceLock::acquire(&target).is_err());
        drop(WorkspaceLock::acquire(&lease.original_root).expect("old workspace remained locked"));
        drop(manager);
        drop(WorkspaceLock::acquire(&target).expect("shutdown did not release workspace"));
    }

    #[tokio::test]
    async fn restart_reclaims_both_managed_roots_only_after_previous_owner_exits() {
        use webgemcli::runtime_state::WorkspaceLock;
        let (temp, manager, mut lease) = fixture();
        lease.active_root = temp.path().join("active");
        std::fs::create_dir(&lease.active_root).unwrap();
        manager.runtime.as_ref().unwrap().set_lease(&lease).unwrap();
        manager.resume_managed_workspace().await.unwrap();
        assert_eq!(
            manager.current_tools().root(),
            std::fs::canonicalize(&lease.active_root).unwrap()
        );
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        assert!(WorkspaceLock::acquire(&lease.active_root).is_err());

        let (_other_temp, mut restarted, _) = fixture();
        restarted.runtime = Some(Arc::new(RuntimeState::open(temp.path(), 3011).unwrap()));
        assert!(restarted.resume_managed_workspace().await.is_err());
        drop(manager);
        restarted.resume_managed_workspace().await.unwrap();
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        assert!(WorkspaceLock::acquire(&lease.active_root).is_err());
        assert!(restarted.switch_root(&lease.original_root).await.is_err());
        drop(restarted);
        drop(WorkspaceLock::acquire(&lease.original_root).unwrap());
        drop(WorkspaceLock::acquire(&lease.active_root).unwrap());
    }

    #[test]
    fn task_report_waits_for_cleanup_but_exposes_retained_worktree() {
        use webgemcli::runtime_state::IsolationResult;
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let task = bus
            .submit_task(serde_json::from_value(json!({"prompt":"build"})).unwrap())
            .unwrap();
        bus.cancel_task(&task.task_id).unwrap();
        let mut snapshot = bus.get_task(&task.task_id).unwrap();
        snapshot.task.managed = true;
        lease.task_id = task.task_id.clone();
        let runtime = manager.runtime.as_ref().unwrap();
        runtime.set_lease(&lease).unwrap();
        let mut report = DelegateReport {
            task_id: task.task_id,
            status: TaskStatus::Cancelled,
            isolation: Some(IsolationResult {
                artifact_status: Some("verified".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        runtime.set_completed_report(&report).unwrap();
        assert!(
            manager
                .task_response(snapshot.clone(), String::new())
                .unwrap()["delegate_report"]
                .is_null()
        );

        report.isolation.as_mut().unwrap().artifact_status = Some("worktree_retained".into());
        report.isolation.as_mut().unwrap().retained_worktree = Some(lease.active_root.clone());
        runtime.set_completed_report(&report).unwrap();
        let visible = manager
            .task_response(snapshot.clone(), String::new())
            .unwrap();
        assert_eq!(
            visible["delegate_report"]["artifact_status"],
            "worktree_retained"
        );
        assert_eq!(
            visible["delegate_report"]["retained_worktree"],
            json!(lease.active_root)
        );

        report.isolation.as_mut().unwrap().retained_worktree = None;
        runtime.set_completed_report(&report).unwrap();
        runtime.clear_lease().unwrap();
        assert!(
            manager
                .task_response(snapshot.clone(), String::new())
                .unwrap()["delegate_report"]
                .is_object()
        );
        lease.task_id = "t_def".into();
        runtime.set_lease(&lease).unwrap();
        assert!(
            manager.task_response(snapshot, String::new()).unwrap()["delegate_report"].is_object()
        );
    }

    #[test]
    fn acceptance_is_independent_of_other_tools_and_has_own_deadline() {
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let request: SubmitTaskRequest = serde_json::from_value(json!({"prompt":"build", "acceptance_commands":["check"], "acceptance_timeout_sec":600})).unwrap();
        let task = bus.submit_task(request).unwrap();
        lease.task_id = task.task_id.clone();
        bus.claim_pending_task(Some(&task.task_id)).unwrap();
        let report = bus.tool_started("report_task_done", "");
        let read = bus.tool_started("read", "");
        bus.tool_finished(&read, "read", true, 1, "");
        lease.expires_at = Utc::now();
        let now = unix_now();
        manager
            .runtime
            .as_ref()
            .unwrap()
            .set_worker_health(&WorkerHealth {
                task_id: lease.task_id.clone(),
                process_identity: process_identity(std::process::id()),
                heartbeat_unix: now,
                progress_unix: now,
                ..Default::default()
            })
            .unwrap();
        assert!(!manager.recovery_needed(&lease).unwrap());
        bus.tool_finished(&report, "report_task_done", true, 1, "");
        assert!(manager.recovery_needed(&lease).unwrap());
    }
    #[tokio::test]
    async fn monitor_keeps_lease_when_cancellation_record_is_unreadable() {
        let (temp, manager, mut lease) = fixture();
        lease.worker_pid = None;
        lease.expires_at = Utc::now() - TimeDelta::seconds(1);
        let runtime = manager.runtime.as_ref().unwrap().clone();
        runtime.set_lease(&lease).unwrap();
        std::fs::write(
            temp.path().join(".runtime/3011/worker_health.json"),
            "broken health record",
        )
        .unwrap();
        let manager = Arc::new(manager);
        let guard = ExecutionGuard::new();
        let active_call = guard.register("in-flight").unwrap();
        let shutdown = CancellationToken::new();
        manager.monitor_managed_tasks(guard, shutdown.clone());
        let diagnostic = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(record) = runtime.recovery_diagnostic().unwrap() {
                    break record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown.cancel();
        assert_eq!(diagnostic.status, "blocked");
        assert!(
            diagnostic
                .reason
                .contains("cannot persist worker cancellation")
        );
        assert!(active_call.is_cancelled());
        assert!(runtime.lease().unwrap().is_some());
        assert!(lease.active_root.is_dir());
    }
    #[test]
    fn completed_tools_refresh_progress_without_task_sequence_changes() {
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let task = bus
            .submit_task(serde_json::from_value(json!({"prompt":"build"})).unwrap())
            .unwrap();
        lease.task_id = task.task_id.clone();
        let now = unix_now();
        manager
            .runtime
            .as_ref()
            .unwrap()
            .set_worker_health(&WorkerHealth {
                task_id: task.task_id.clone(),
                process_identity: process_identity(std::process::id()),
                heartbeat_unix: now,
                progress_unix: now - 901,
                progress_seq: bus.get_task(&task.task_id).unwrap().seq,
                ..Default::default()
            })
            .unwrap();
        let edit = bus.tool_started("edit", "");
        bus.tool_finished(&edit, "edit", true, 1, "");
        assert!(!manager.recovery_needed(&lease).unwrap());
    }
    #[test]
    fn live_pid_does_not_keep_expired_legacy_lease_forever() {
        let (_temp, manager, mut lease) = fixture();
        lease.expires_at = Utc::now() - TimeDelta::seconds(1);
        assert!(manager.recovery_needed(&lease).unwrap());
    }
    #[test]
    fn stale_heartbeat_pid_reuse_and_restart_are_detected() {
        let (_temp, manager, lease) = fixture();
        let runtime = manager.runtime.as_ref().unwrap();
        let now = unix_now();
        let mut health = WorkerHealth {
            task_id: lease.task_id.clone(),
            process_identity: process_identity(std::process::id()),
            heartbeat_unix: now,
            progress_unix: now,
            phase: "executing".into(),
            ..Default::default()
        };
        runtime.set_worker_health(&health).unwrap();
        assert!(!manager.recovery_needed(&lease).unwrap());
        health.heartbeat_unix = now - 31;
        runtime.set_worker_health(&health).unwrap();
        assert!(manager.recovery_needed(&lease).unwrap());
        health.heartbeat_unix = now;
        health.process_identity = Some("previous-process-start".into());
        runtime.set_worker_health(&health).unwrap();
        assert!(manager.recovery_needed(&lease).unwrap());
        let reopened = RuntimeState::open(_temp.path(), 3011).unwrap();
        assert_eq!(
            reopened.worker_health().unwrap().unwrap().process_identity,
            health.process_identity
        );
    }
}

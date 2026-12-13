use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use webgemcli::exec::AllowlistExecutor;
use webgemcli::runtime_state::RuntimeState;
use webgemcli::sandbox::{ReadRootSpec, strip_verbatim_prefix};
use webgemcli::task_bus::{
    CancelTaskRequest, FinalizeTaskRequest, SubmitTaskRequest, TaskBusError,
};
use webgemcli::tools::{AgentTools, McpServer, tool_definitions};

use super::MAX_MCP_BODY_BYTES;
use super::auth::{McpAuthState, SecretKey, authenticate_mcp, local_only};

#[derive(serde::Deserialize)]
struct WaitQuery {
    timeout_ms: Option<u64>,
    after_seq: Option<u64>,
}

#[derive(serde::Deserialize)]
struct EventsQuery {
    after: Option<u64>,
    timeout_ms: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SteerRequest {
    message: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SteerReleaseRequest {
    #[serde(default)]
    ids: Vec<u64>,
}

type LocalError = (StatusCode, Json<Value>);

fn bus_unavailable() -> LocalError {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "the delegation task bus is unavailable" })),
    )
}

fn bus_error(error: &TaskBusError) -> LocalError {
    (
        task_bus_status(error),
        Json(json!({ "error": error.to_string() })),
    )
}

/// Resolves `active` / `latest` aliases; unknown IDs pass through for a 404.
fn resolve_task(bus: &webgemcli::task_bus::TaskBus, id: &str) -> Result<String, LocalError> {
    bus.resolve_task_id(id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no delegated task exists yet" })),
        )
    })
}

pub(super) fn task_bus_status(error: &TaskBusError) -> StatusCode {
    match error {
        TaskBusError::Conflict(_) => StatusCode::CONFLICT,
        TaskBusError::NotFound(_) => StatusCode::NOT_FOUND,
        TaskBusError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        TaskBusError::QueueFull(_) => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub(super) fn resolve_git_head(root: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(strip_verbatim_prefix(root))
        .args(["rev-parse", "--short", "HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let head = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if head.is_empty() { None } else { Some(head) }
}

#[derive(serde::Deserialize)]
struct SwitchWorkspaceRequest {
    root: String,
}

pub(super) struct WorkspaceManager {
    pub(super) workspace_lock: std::sync::Mutex<
        std::collections::HashMap<PathBuf, webgemcli::runtime_state::WorkspaceLock>,
    >,
    pub(super) current: Arc<std::sync::RwLock<Arc<AgentTools>>>,
    pub(super) switch_lock: tokio::sync::Mutex<()>,
    pub(super) allowlist_path: PathBuf,
    pub(super) key_file_path: PathBuf,
    pub(super) unrestricted_fs: bool,
    pub(super) protected_paths: Vec<PathBuf>,
    pub(super) cli_read_roots: Vec<ReadRootSpec>,
    pub(super) allow_broad_read_root: bool,
    pub(super) no_redact: bool,
    pub(super) runtime: Option<Arc<RuntimeState>>,
    pub(super) redaction_key: Option<String>,
}

impl WorkspaceManager {
    pub(super) fn claim_workspace(&self, root: &Path) -> std::io::Result<()> {
        let root = std::fs::canonicalize(root)?;
        let mut locks = self
            .workspace_lock
            .lock()
            .map_err(|_| std::io::Error::other("workspace lock poisoned"))?;
        if let std::collections::hash_map::Entry::Vacant(entry) = locks.entry(root) {
            let lock = webgemcli::runtime_state::WorkspaceLock::acquire(entry.key())?;
            entry.insert(lock);
        }
        Ok(())
    }

    pub(super) fn current_tools(&self) -> Arc<AgentTools> {
        self.current
            .read()
            .expect("workspace RwLock poisoned")
            .clone()
    }

    pub(super) fn replace_tools(&self, tools: AgentTools) {
        let mut slot = self.current.write().expect("workspace RwLock poisoned");
        slot.retire();
        *slot = Arc::new(tools);
    }

    pub(super) fn build_tools(&self, root: &Path) -> super::AppResult<AgentTools> {
        let tools = AgentTools::new_with_read_options(
            root,
            &self.allowlist_path,
            self.unrestricted_fs,
            self.protected_paths.clone(),
            self.cli_read_roots.clone(),
            self.allow_broad_read_root,
        )?
        .with_redaction(self.no_redact, self.redaction_key.as_deref())?;
        // The gateway-wide task store follows the gateway across workspaces.
        Ok(match self.current_tools().task_bus() {
            Some(bus) if self.runtime.is_some() => tools.with_task_bus(bus),
            _ => tools,
        })
    }

    pub(super) async fn switch_root(
        &self,
        new_root: &Path,
    ) -> Result<Value, (StatusCode, Json<Value>)> {
        let _switch_guard = self.switch_lock.lock().await;
        if let Some(lease) = self.managed_lease()? {
            return Err(super::managed::workspace_conflict(format!(
                "workspace is leased to task {}",
                lease.task_id
            )));
        }
        let current = self.current_tools();
        if let Some(bus) = current.task_bus() {
            if let Some(active_id) = bus.active_task_id() {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "workspace_busy",
                        "message": format!("cannot switch workspace while task {active_id} is active"),
                        "active_task_id": active_id,
                    })),
                ));
            }
            if bus.in_flight_calls() > 0 {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "workspace_busy",
                        "message": "cannot switch workspace while MCP tool calls are in flight",
                        "active_task_id": Value::Null,
                    })),
                ));
            }
        }
        let Ok(_mutation_guard) = current.mutation_lock().try_lock() else {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot switch workspace while a tool operation is running",
                    "active_task_id": current.task_bus().and_then(|b| b.active_task_id()),
                })),
            ));
        };

        if new_root.as_os_str().is_empty() || !new_root.is_dir() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_root",
                    "message": "root must be a non-empty existing directory",
                })),
            ));
        }
        if !self.unrestricted_fs {
            if let Err(error) =
                AllowlistExecutor::ensure_outside_root(new_root, &self.allowlist_path)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "allowlist_inside_root",
                        "message": error.to_string(),
                    })),
                ));
            }
            if self.key_file_path.exists()
                && let Err(error) =
                    AllowlistExecutor::ensure_outside_root(new_root, &self.key_file_path)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "key_file_inside_root",
                        "message": format!("secret.key cannot reside inside --root in sandbox mode: {error}"),
                    })),
                ));
            }
        }

        self.claim_workspace(new_root)
            .map_err(|error| super::managed::workspace_conflict(error.to_string()))?;
        let previous_root = strip_verbatim_prefix(current.root()).display().to_string();
        let next_tools = self.build_tools(new_root).map_err(|error| {
            // A failed switch must not reserve the candidate workspace. Keep
            // the current root protected while releasing the temporary claim.
            self.workspace_lock
                .lock()
                .expect("workspace lock mutex")
                .retain(|root, _| root == current.root());
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "workspace_init_failed", "message": error.to_string() })),
            )
        })?;
        let new_display = strip_verbatim_prefix(next_tools.root())
            .display()
            .to_string();
        self.replace_tools(next_tools);
        self.workspace_lock
            .lock()
            .expect("workspace lock mutex")
            .retain(|root, _| root == self.current_tools().root());
        let fs_mode = if self.unrestricted_fs {
            "unrestricted"
        } else {
            "sandbox"
        };
        Ok(json!({
            "status": "ok",
            "previous_root": previous_root,
            "root": new_display,
            "fs_mode": fs_mode,
            "unrestricted_fs": self.unrestricted_fs,
        }))
    }
}

#[derive(Clone)]
pub(super) struct LocalAppState {
    pub(super) server: McpServer,
    pub(super) manager: Arc<WorkspaceManager>,
}

pub(super) fn app(
    server: McpServer,
    manager: Arc<WorkspaceManager>,
    key: SecretKey,
    port: u16,
    shutdown: CancellationToken,
) -> Router {
    app_with_max_mcp_body(server, manager, key, port, shutdown, MAX_MCP_BODY_BYTES)
}

pub(super) fn app_with_max_mcp_body(
    server: McpServer,
    manager: Arc<WorkspaceManager>,
    key: SecretKey,
    port: u16,
    shutdown: CancellationToken,
    max_body_bytes: usize,
) -> Router {
    let tool_count = tool_definitions().len();
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        // Open the POST stream before the tool finishes. JSON-only responses
        // leave long shell and acceptance runs silent through the tunnel.
        .with_json_response(false)
        .with_sse_keep_alive(Some(Duration::from_secs(10)))
        .with_cancellation_token(shutdown)
        .disable_allowed_hosts()
        .with_allowed_origins([
            "https://gemini.google.com:443".to_owned(),
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
        ])
        .enforce_origin_validation();
    let guard = server.execution_guard();
    let local_state = LocalAppState {
        server: server.clone(),
        manager,
    };
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let mcp = Router::new()
        .route_service("/mcp/{secret_key}", service)
        .route_layer(middleware::from_fn_with_state(
            McpAuthState {
                key: Arc::new(key),
                max_body_bytes,
            },
            authenticate_mcp,
        ));
    let local = Router::new()
        .route(
            "/health",
            get(move |State(state): State<LocalAppState>| async move {
                let tools = state.manager.current_tools();
                let bus = tools.task_bus();
                let root_display = strip_verbatim_prefix(tools.root()).display().to_string();
                let unrestricted_fs = tools.is_unrestricted();
                let fs_mode = if unrestricted_fs {
                    "unrestricted"
                } else {
                    "sandbox"
                };
                Json(json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                    "tools": tool_count,
                    "redaction": tools.redactor().is_enabled(),
                    "snapshot_recovery": tools.recovery_status(),
                    "managed_recovery": state.manager.runtime.as_ref().map(|runtime| match runtime.recovery_diagnostic() {
                        Ok(value) => json!(value), Err(error) => json!({"status": "blocked", "reason": error.to_string()})
                    }),
                    "lease_error": state.manager.managed_lease().err().map(|(_, body)| body.0),
                    "isolation_lease": state.manager.managed_lease().ok().flatten().and_then(|lease| {
                        lease.isolation.map(|isolation| json!({"task_id": lease.task_id, "branch": isolation.branch, "expires_at": lease.expires_at.to_rfc3339()}))
                    }),
                    "extra_read_roots_count": tools.read_roots().len(),
                    "root": root_display,
                    "fs_mode": fs_mode,
                    "unrestricted_fs": unrestricted_fs,
                    "active_task_id": bus.as_ref().and_then(|b| b.active_task_id()),
                    "in_flight_calls": bus.as_ref().map_or(0, |b| b.in_flight_calls()),
                }))
            }),
        )
        .route(
            "/local/workspace",
            get(|State(state): State<LocalAppState>| async move {
                let tools = state.manager.current_tools();
                let root_display = strip_verbatim_prefix(tools.root()).display().to_string();
                let unrestricted_fs = tools.is_unrestricted();
                let fs_mode = if unrestricted_fs {
                    "unrestricted"
                } else {
                    "sandbox"
                };
                let read_roots: Vec<Value> = tools
                    .read_roots()
                    .iter()
                    .map(|rr| {
                        json!({
                            "alias": rr.alias,
                            "root": strip_verbatim_prefix(&rr.root).display().to_string(),
                        })
                    })
                    .collect();
                let protected_paths: Vec<String> = tools
                    .protected_paths()
                    .iter()
                    .map(|p| strip_verbatim_prefix(p).display().to_string())
                    .collect();
                Json(json!({
                    "root": root_display,
                    "fs_mode": fs_mode,
                    "unrestricted_fs": unrestricted_fs,
                    "read_roots": read_roots,
                    "protected_paths": protected_paths,
                    "redaction": tools.redaction_config(),
                    "redaction_key_file": state.manager.redaction_key.as_ref().map(|_| &state.manager.key_file_path),
                }))
            })
            .post(
                |State(state): State<LocalAppState>, Json(req): Json<SwitchWorkspaceRequest>| async move {
                    match state.manager.switch_root(Path::new(&req.root)).await {
                        Ok(payload) => Ok(Json(payload)),
                        Err(err) => Err(err),
                    }
                },
            ),
        )
        .route(
            "/abort",
            post(move || {
                let guard = guard.clone();
                async move { Json(json!({"cancelled": guard.cancel_all()})) }
            }),
        )
        .route(
            "/local/tasks",
            post(|State(state): State<LocalAppState>, Json(req): Json<SubmitTaskRequest>| async move {
                state.manager.submit_task(req).await.map(Json)
            })
            .get(|State(state): State<LocalAppState>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "the delegation task bus is unavailable" }))));
                };
                Ok(Json(json!({
                    "active_task_id": bus.active_task_id(),
                    "in_flight_calls": bus.in_flight_calls(),
                    "latest": bus.latest_task().map(|snapshot| bus.public_snapshot(snapshot)),
                    "ledger_summary": srv.ledger_summary(),
                })))
            }),
        )
        .route(
            "/local/tasks/{id}",
            get(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "the delegation task bus is unavailable" }))));
                };
                match bus.get_task(&id) {
                    Ok(snapshot) => state.manager.task_response(bus.public_snapshot(snapshot), srv.ledger_summary()).map(Json),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/wait",
            get(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Query(query): Query<WaitQuery>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "the delegation task bus is unavailable" }))));
                };
                let timeout_ms = query.timeout_ms.unwrap_or(25_000).min(30_000);
                let after_seq = query.after_seq.unwrap_or(0);
                match bus.wait_for_change(&id, after_seq, Duration::from_millis(timeout_ms)).await {
                    Ok(snapshot) => state.manager.task_response(bus.public_snapshot(snapshot), srv.ledger_summary()).map(Json),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/events",
            get(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Query(query): Query<EventsQuery>| async move {
                let bus = state.server.task_bus().ok_or_else(bus_unavailable)?;
                let id = resolve_task(&bus, &id)?;
                let timeout_ms = query.timeout_ms.unwrap_or(25_000).min(30_000);
                bus.wait_for_events(&id, query.after.unwrap_or(0), Duration::from_millis(timeout_ms))
                    .await
                    .map(Json)
                    .map_err(|error| bus_error(&error))
            }),
        )
        .route(
            "/local/tasks/{id}/steer",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Json(req): Json<SteerRequest>| async move {
                let bus = state.server.task_bus().ok_or_else(bus_unavailable)?;
                let id = resolve_task(&bus, &id)?;
                let (record, queued) = bus.queue_steering(&id, &req.message).map_err(|error| bus_error(&error))?;
                Ok::<_, LocalError>(Json(json!({
                    "task_id": id,
                    "steer_id": record.id,
                    "queued": queued,
                    "queued_at": record.queued_at,
                })))
            }),
        )
        .route(
            "/local/tasks/{id}/steer/claim",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>| async move {
                let bus = state.server.task_bus().ok_or_else(bus_unavailable)?;
                let messages = bus.claim_steering(&id, webgemcli::task_bus::SteerVia::Chat);
                Ok::<_, LocalError>(Json(json!({ "task_id": id, "messages": messages })))
            }),
        )
        .route(
            "/local/tasks/{id}/steer/release",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, body: Option<Json<SteerReleaseRequest>>| async move {
                let bus = state.server.task_bus().ok_or_else(bus_unavailable)?;
                let req = body.map(|Json(v)| v).unwrap_or_default();
                let released = bus.release_steering(&id, &req.ids);
                Ok::<_, LocalError>(Json(json!({ "task_id": id, "released": released })))
            }),
        )
        .route(
            "/local/tasks/{id}/cancel",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, body: Option<Json<CancelTaskRequest>>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "the delegation task bus is unavailable" }))));
                };
                let req = body.map(|Json(v)| v).unwrap_or_default();
                let aborted = if req.abort_inflight { srv.execution_guard().cancel_all() } else { 0 };
                match bus.cancel_task(&id) {
                    Ok(record) => Ok(Json(json!({
                        "task_id": record.task_id,
                        "status": record.status,
                        "aborted_inflight": aborted,
                    }))),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/finalize",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Json(req): Json<FinalizeTaskRequest>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "the delegation task bus is unavailable" }))));
                };
                let aborted = if req.abort_inflight { srv.execution_guard().cancel_all() } else { 0 };
                match bus.finalize_task(&id, req) {
                    Ok(record) => Ok(Json(json!({
                        "task_id": record.task_id,
                        "status": record.status,
                        "aborted_inflight": aborted,
                    }))),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .merge(super::managed::routes())
        .with_state(local_state)
        .route_layer(middleware::from_fn(local_only));
    Router::new()
        .merge(mcp)
        .merge(local)
        .fallback(|| async { StatusCode::NOT_FOUND })
}

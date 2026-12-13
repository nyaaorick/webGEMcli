use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use webgemcli::delegate::{
    BatchCliOptions, DelegateError, DelegateErrorKind, DelegateOptions, DoctorFormat,
    DoctorOptions, OutputFormat, TaskSubmitOptions, emit_error_json, parse_web_model_candidates,
    run_delegate, run_delegate_batch, run_delegate_worker, run_doctor, run_probe_cdp,
    run_task_cancel, run_task_status, run_task_steer, run_task_submit, run_task_watch, run_wait,
    run_workspace_get, run_workspace_set,
};
use webgemcli::guard::ExecutionGuard;
use webgemcli::install_rule::{InstallRuleOptions, run_install_rule};
use webgemcli::tools::{AgentTools, McpServer, tool_definitions};

#[path = "main/auth.rs"]
mod auth;
#[path = "main/cli.rs"]
mod cli;
#[path = "main/managed.rs"]
mod managed;
#[path = "main/server.rs"]
mod server;
#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;

use auth::*;
use cli::*;
use server::*;

type AppResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const KEY_LENGTH: usize = 43;
const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024;

async fn run(cli: Cli) -> AppResult<()> {
    let root = match cli.root {
        Some(path) => {
            if path.as_os_str().is_empty() || !path.is_dir() {
                return Err(
                    io::Error::other("--root must be a non-empty existing directory").into(),
                );
            }
            path
        }
        None if cli.unrestricted_fs => std::env::current_dir()?,
        None => {
            return Err(io::Error::other("--root must be a non-empty existing directory").into());
        }
    };
    if !matches!(cli.host.as_str(), "127.0.0.1" | "localhost") {
        return Err(io::Error::other("--host must be exactly 127.0.0.1 or localhost").into());
    }
    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| io::Error::other("executable has no parent directory"))?
        .to_path_buf();
    let allowlist = std::fs::canonicalize(match cli.allowlist {
        Some(path) => path,
        None => exe_dir.join("allowlist.toml"),
    })?;
    let key_file = std::path::absolute(match cli.key_file {
        Some(path) => path,
        None => exe_dir.join("secret.key"),
    })?;
    let cli_read_roots = cli
        .read_roots
        .iter()
        .map(|raw| parse_read_root_arg(raw))
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let mut protected_paths = vec![allowlist.clone(), key_file.clone()];
    for base in [&allowlist, &key_file] {
        if let Some(parent) = base.parent() {
            protected_paths.push(parent.join("current-mcp-url.txt"));
            protected_paths.push(parent.join(".runtime"));
        }
    }
    // Delegation and unrestricted_fs stay opt-in; the six core tools (including bash) are always on.
    let tools = AgentTools::new_with_read_options(
        &root,
        &allowlist,
        cli.unrestricted_fs,
        protected_paths.clone(),
        cli_read_roots.clone(),
        cli.allow_broad_read_root,
    )?;
    let unrestricted_fs = tools.is_unrestricted();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, cli.port)).await?;
    let address = listener.local_addr()?;
    let key = load_key(&key_file, cli.rotate_key)?;
    let tools = tools.with_redaction(cli.no_redact, Some(key.as_str()))?;
    let runtime = Arc::new(webgemcli::runtime_state::RuntimeState::open(
        allowlist.parent().expect("absolute allowlist path"),
        address.port(),
    )?);
    let tools = tools.with_global_task_store(runtime.tasks_path())?;
    let runtime = Some(runtime);
    let shutdown = CancellationToken::new();
    let guard = ExecutionGuard::new();
    let shared_tools = Arc::new(std::sync::RwLock::new(Arc::new(tools)));
    let workspace_lock = webgemcli::runtime_state::WorkspaceLock::acquire(
        shared_tools.read().expect("tools").root(),
    )?;
    let manager = Arc::new(WorkspaceManager {
        workspace_lock: std::sync::Mutex::new(std::collections::HashMap::from([(
            shared_tools.read().expect("tools").root().to_path_buf(),
            workspace_lock,
        )])),
        current: shared_tools.clone(),
        switch_lock: tokio::sync::Mutex::new(()),
        allowlist_path: allowlist,
        key_file_path: key_file,
        unrestricted_fs,
        protected_paths,
        cli_read_roots,
        allow_broad_read_root: cli.allow_broad_read_root,
        no_redact: cli.no_redact,
        redaction_key: Some(key.as_str().to_owned()),
        runtime,
    });
    let server = McpServer::from_shared(shared_tools, guard.clone());
    manager.resume_managed_workspace().await?;
    manager.monitor_managed_tasks(guard.clone(), shutdown.clone());
    let router = app(
        server,
        manager.clone(),
        key,
        address.port(),
        shutdown.clone(),
    );
    if unrestricted_fs {
        eprintln!(
            "WARNING: webgemcli --unrestricted-fs is ENABLED (absolute/cross-directory filesystem access; allowlist.toml and secret.key remain protected)"
        );
    }
    eprintln!(
        "webgemcli listening on {address}; tools={}; fs_mode={}; stateless Streamable HTTP; private path redacted",
        tool_definitions().len(),
        if unrestricted_fs {
            "unrestricted"
        } else {
            "sandbox"
        },
    );
    let shutdown_manager = manager.clone();
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        guard.cancel_all();
        shutdown_manager.current_tools().retire();
        shutdown.cancel();
    })
    .await?;
    manager.current_tools().shutdown_background_jobs().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(sig) => {
                        sig.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Wait {
            task_id,
            port,
            timeout,
            format,
        }) => {
            let format = match format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            std::process::exit(run_wait(port, &task_id, timeout, format).await);
        }
        Some(Commands::DelegateWorker { task_id }) => {
            std::process::exit(Box::pin(run_delegate_worker(&task_id)).await)
        }
        Some(Commands::Delegate(args)) => {
            let args = *args;
            let format = match args.format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            let prompt = match resolve_prompt(args.task_file, args.prompt) {
                Ok(p) => p,
                Err(error) => {
                    let err = DelegateError::new(DelegateErrorKind::LocalError, error.to_string());
                    eprintln!("webgemcli delegate: {}", err.message);
                    if format == OutputFormat::Json {
                        println!("{}", emit_error_json(&err));
                    }
                    std::process::exit(1);
                }
            };
            let mention = args
                .mention
                .or_else(|| std::env::var("WEBGEMCLI_MENTION").ok());
            let ui_mode = args
                .ui_mode
                .or_else(|| std::env::var("WEBGEMCLI_UI_MODE").ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else if let Ok(env_val) = std::env::var("WEBGEMCLI_WEB_MODEL") {
                parse_web_model_candidates(&[env_val])
            } else {
                Vec::new()
            };
            let review_model_candidates = parse_web_model_candidates(&args.review_models);
            if args.isolate {
                eprintln!(
                    "webgemcli isolate: the checkout uses {}; it excludes uncommitted workspace changes.",
                    args.base_ref.as_deref().unwrap_or("HEAD")
                );
            }
            let managed = (args.isolate || args.detach).then(|| {
                webgemcli::runtime_state::ManagedTaskRequest {
                    isolate: args.isolate,
                    base_ref: args.base_ref,
                    export_patch_only: args.export_patch_only,
                    share_cargo_target: args.share_cargo_target,
                    timeout_sec: args
                        .timeout_sec
                        .saturating_add(if args.cross_review {
                            args.review_timeout_sec
                        } else {
                            0
                        })
                        .saturating_add(60),
                    worker_pid: (!args.detach).then(std::process::id),
                }
            });
            let code = Box::pin(run_delegate(DelegateOptions {
                prompt,
                constraints: args.constraints,
                acceptance_criteria: args.acceptance_criteria,
                acceptance_commands: args.acceptance_commands,
                acceptance_cwd: args.acceptance_cwd,
                acceptance_timeout_sec: args.acceptance_timeout_sec,
                max_acceptance_retries: args.max_acceptance_retries,
                template: args.template,
                context_files: args.context_files,
                attachments: args.attachments,
                attach_any: args.attach_any,
                review_feedback: args.review_feedback,
                port: args.port,
                cdp_port: args.cdp_port,
                mention,
                ui_mode,
                web_model_candidates,
                continue_chat: args.continue_chat,
                force: args.force,
                timeout_sec: args.timeout_sec,
                auto_approve: !args.no_auto_approve,
                nudge_once: !args.no_nudge,
                allow_text_sentinel: args.allow_text_sentinel,
                format,
                selectors_path: args.selectors,
                workspace: args.workspace,
                report_path: args.report_path,
                max_stdout_bytes: args.max_stdout_bytes,
                cross_review: args.cross_review,
                review_model_candidates,
                review_timeout_sec: args.review_timeout_sec,
                fail_on_review_blocker: args.fail_on_review_blocker,
                persist_session: true,
                batch_id: None,
                batch_index: None,
                managed,
                detach: args.detach,
                allowed_write_globs: args.allowed_write_globs,
                forbidden_paths: args.forbidden_paths,
                lease_owner: None,
                progress: args.progress,
                progress_label: None,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::DelegateBatch(args)) => {
            let format = match args.format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            let mention = args
                .mention
                .or_else(|| std::env::var("WEBGEMCLI_MENTION").ok());
            let ui_mode = args
                .ui_mode
                .or_else(|| std::env::var("WEBGEMCLI_UI_MODE").ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else if let Ok(env_val) = std::env::var("WEBGEMCLI_WEB_MODEL") {
                parse_web_model_candidates(&[env_val])
            } else {
                Vec::new()
            };
            let code = Box::pin(run_delegate_batch(BatchCliOptions {
                batch_file: args.batch_file,
                port: args.port,
                cdp_port: args.cdp_port,
                mention,
                ui_mode,
                web_model_candidates,
                stop_on_error: args.stop_on_error,
                auto_approve: !args.no_auto_approve,
                max_stdout_bytes: args.max_stdout_bytes,
                report_path: args.report_path,
                format,
                selectors_path: args.selectors,
                progress: args.progress,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::Workspace { action }) => {
            let code = match action {
                WorkspaceAction::Get { port } => run_workspace_get(port).await,
                WorkspaceAction::Set { path, port } => run_workspace_set(port, &path).await,
            };
            std::process::exit(code);
        }
        Some(Commands::Doctor(args)) => {
            let format = match args.format {
                DoctorCliFormat::Text => DoctorFormat::Text,
                DoctorCliFormat::Json => DoctorFormat::Json,
            };
            let code = Box::pin(run_doctor(DoctorOptions {
                port: args.port,
                cdp_port: args.cdp_port,
                selectors_path: args.selectors,
                format,
                skip_cdp: args.skip_cdp,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::InstallRule(args)) => {
            let code = run_install_rule(InstallRuleOptions {
                agent: args.agent,
                mention: args.mention,
                scope: args.scope,
                project_dir: args.project_dir,
                dispatch_script: args.dispatch_script,
                ui_mode: args.ui_mode,
                web_model: args.web_model,
                output: args.output,
                dry_run: args.dry_run,
                force: args.force,
            });
            std::process::exit(code);
        }
        Some(Commands::Task { action }) => {
            let code = match action {
                TaskAction::ProbeCdp {
                    cdp_port,
                    selectors,
                } => run_probe_cdp(cdp_port, selectors.as_deref()).await,
                TaskAction::Status { port, task_id } => {
                    run_task_status(port, task_id.as_deref()).await
                }
                TaskAction::Watch {
                    task_id,
                    port,
                    format,
                } => run_task_watch(port, task_id.as_deref(), format).await,
                TaskAction::Steer {
                    message,
                    task_id,
                    port,
                } => run_task_steer(port, task_id.as_deref(), &message.join(" ")).await,
                TaskAction::Cancel {
                    port,
                    task_id,
                    abort_inflight,
                } => run_task_cancel(port, &task_id, abort_inflight).await,
                TaskAction::Submit {
                    port,
                    task_file,
                    prompt,
                    constraints,
                    acceptance_commands,
                    acceptance_criteria,
                    acceptance_cwd,
                    acceptance_timeout_sec,
                    max_acceptance_retries,
                    template,
                    context_files,
                    review_feedback,
                    force,
                } => match resolve_prompt(task_file, prompt) {
                    Ok(p) => {
                        run_task_submit(
                            port,
                            TaskSubmitOptions {
                                prompt: p,
                                constraints,
                                acceptance_criteria,
                                acceptance_commands,
                                acceptance_cwd,
                                acceptance_timeout_sec,
                                max_acceptance_retries,
                                template,
                                context_files,
                                review_feedback,
                                force,
                            },
                        )
                        .await
                    }
                    Err(error) => {
                        eprintln!("webgemcli task submit: {error}");
                        1
                    }
                },
            };
            std::process::exit(code);
        }
        None => {
            if let Err(error) = run(cli).await {
                eprintln!("webgemcli: {error}");
                std::process::exit(1);
            }
        }
    }
}

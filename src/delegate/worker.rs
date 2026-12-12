use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::gemini_dom::web_model_matches;
use crate::local_http::{LocalHttpError, get_json, post_json};
use crate::runtime_state::{normalize_model, validate_task_id, write_atomic};
use crate::task_bus::TaskStatus;

use super::report::emit_report;
use super::session::{TaskEnvelope, classify_http_error};
use super::watchdog::{PreparedDelegate, execute_prepared, prepare_delegate};
use super::{
    DelegateError, DelegateErrorKind, DelegateOptions, DelegateReport, EXIT_LOCAL_ERROR,
    EXIT_TIMED_OUT, MAX_COMPACT_REPORT_BYTES, OutputFormat, emit_error_json, exit_code_for_status,
    exit_reason_for_status,
};

const MAX_WORKER_PACKET: usize = 2 * 1024 * 1024;

pub(super) async fn run_managed(
    opts: DelegateOptions,
) -> Result<Option<DelegateReport>, DelegateError> {
    let prepared = Box::pin(prepare_delegate(opts)).await?;
    if !prepared.opts.detach {
        return Box::pin(finish(prepared)).await.map(Some);
    }
    let id = &prepared.submitted.task_id;
    match spawn_worker(&prepared) {
        Ok(pid) => {
            let session_url = prepared.session_url();
            println!(
                "{}",
                json!({"task_id": id, "status": "running", "worker_pid": pid, "session_url": session_url})
            );
            Ok(None)
        }
        Err(error) => {
            let err = DelegateError::new(
                DelegateErrorKind::LocalError,
                format!("cannot start delegate worker: {error}"),
            );
            let _ = Box::pin(finish_remote(prepared.opts.port, &failure_report(id, &err))).await;
            Err(err)
        }
    }
}

fn spawn_worker(prepared: &PreparedDelegate) -> io::Result<u32> {
    let packet = serde_json::to_vec(prepared)?;
    if packet.len() > MAX_WORKER_PACKET {
        return Err(io::Error::other(
            "delegate worker options exceed the local packet limit",
        ));
    }
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["delegate-worker", "--task-id", &prepared.submitted.task_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Only the async-signal-safe setsid call runs before exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
    }
    let mut child = command.spawn()?;
    let write = child
        .stdin
        .take()
        .expect("piped worker stdin")
        .write_all(&packet);
    if let Err(error) = write {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(child.id())
}

pub async fn run_delegate_worker(id: &str) -> i32 {
    if validate_task_id(id).is_err() {
        return EXIT_LOCAL_ERROR;
    }
    let mut bytes = Vec::new();
    let worker_input = io::stdin()
        .lock()
        .take(MAX_WORKER_PACKET as u64 + 1)
        .read_to_end(&mut bytes);
    if worker_input.is_err() || bytes.len() > MAX_WORKER_PACKET {
        return EXIT_LOCAL_ERROR;
    }
    let Ok(prepared) = serde_json::from_slice::<PreparedDelegate>(&bytes) else {
        return EXIT_LOCAL_ERROR;
    };
    if prepared.submitted.task_id != id || prepared.opts.managed.is_none() {
        return EXIT_LOCAL_ERROR;
    }
    let claim = post_json::<Value>(
        prepared.opts.port,
        &format!("/local/tasks/{id}/worker"),
        &json!({"pid": std::process::id()}),
        Duration::from_secs(5),
    )
    .await;
    if claim.is_err() {
        return EXIT_LOCAL_ERROR;
    }
    match Box::pin(finish(prepared)).await {
        Ok(report) => report.exit_code,
        Err(error) => error.kind.exit_code(),
    }
}

async fn finish(prepared: PreparedDelegate) -> Result<DelegateReport, DelegateError> {
    let port = prepared.opts.port;
    let id = prepared.submitted.task_id.clone();
    let override_path = prepared.opts.report_path.clone();
    // The worker identity and heartbeat are independent of MCP tool activity.
    let claim_path = format!("/local/tasks/{id}/worker");
    post_json::<Value>(
        port,
        &claim_path,
        &json!({"pid": std::process::id()}),
        Duration::from_secs(5),
    )
    .await
    .map_err(|e| classify_http_error(&e, "claiming managed worker"))?;
    let mut execution = Box::pin(execute_prepared(prepared));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    let outcome = loop {
        tokio::select! {
            result = &mut execution => break result,
            _ = heartbeat.tick() => {
                if let Err(error) = post_json::<Value>(port, &claim_path, &json!({"pid": std::process::id()}), Duration::from_secs(5)).await {
                    break Err(classify_http_error(&error, "managed worker heartbeat"));
                }
                if let Ok(envelope) = get_json::<TaskEnvelope>(port, &format!("/local/tasks/{id}"), Duration::from_secs(5)).await
                    && matches!(envelope.task.status, TaskStatus::Cancelled | TaskStatus::TimedOut) {
                        break Err(DelegateError::new(DelegateErrorKind::LocalError, "managed worker cancelled by gateway"));
                }
            }
        }
    };
    drop(execution);
    let report = match outcome {
        Ok(report) => report,
        Err(error) => failure_report(&id, &error),
    };
    let mut report = Box::pin(finish_remote(port, &report)).await?;
    if let (Some(target), Some(source)) = (override_path, report.report_path.as_deref()) {
        let copy = || -> io::Result<()> {
            if let Some(parent) = target.parent().filter(|path| !path.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let target = std::path::absolute(target)?;
            write_atomic(
                &target,
                &crate::budgets::read_file(
                    std::path::Path::new(source),
                    crate::budgets::REPORT_BYTES,
                )?,
            )
        };
        if copy().is_err() {
            report.blockers.push(
                "could not copy the report to --report-path; the runtime copy is available".into(),
            );
        }
    }
    Ok(report)
}

fn failure_report(id: &str, error: &DelegateError) -> DelegateReport {
    let status = if error.kind == DelegateErrorKind::RateLimited {
        TaskStatus::RateLimited
    } else {
        TaskStatus::Failed
    };
    DelegateReport {
        task_id: id.to_owned(),
        status,
        exit_code: error.kind.exit_code(),
        exit_reason: error.kind.reason().into(),
        summary: error.message.clone(),
        retry_after_sec: error.retry_after_sec,
        ..Default::default()
    }
}

async fn finish_remote(
    port: u16,
    report: &DelegateReport,
) -> Result<DelegateReport, DelegateError> {
    let path = format!("/local/tasks/{}/finish", report.task_id);
    let payload = serde_json::to_value(report)
        .map_err(|e| DelegateError::new(DelegateErrorKind::LocalError, e.to_string()))?;
    let mut result = post_json(port, &path, &payload, Duration::from_secs(120)).await;
    for delay in [250, 1000] {
        if !result.as_ref().err().is_some_and(|e| {
            matches!(
                e,
                LocalHttpError::Io(_)
                    | LocalHttpError::Timeout(_)
                    | LocalHttpError::HttpStatus {
                        status: 500..=599,
                        ..
                    }
            )
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
        result = post_json(port, &path, &payload, Duration::from_secs(120)).await;
    }
    result.map_err(|e| classify_http_error(&e, "finalizing managed delegate"))
}

pub async fn run_wait(port: u16, id: &str, timeout: u64, format: OutputFormat) -> i32 {
    let result = async {
        validate_task_id(id)
            .map_err(|e| DelegateError::new(DelegateErrorKind::LocalError, e.to_string()))?;
        let deadline = Instant::now() + Duration::from_secs(timeout.clamp(1, 86400));
        let mut seq = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(DelegateReport {
                    task_id: id.into(),
                    status: TaskStatus::TimedOut,
                    exit_code: EXIT_TIMED_OUT,
                    exit_reason: "wait_timeout".into(),
                    summary: "wait timed out; the delegated task may still be running".into(),
                    ..Default::default()
                });
            }
            let interval = remaining.min(Duration::from_secs(25));
            let url = format!(
                "/local/tasks/{id}/wait?after_seq={seq}&timeout_ms={}",
                interval.as_millis() as u64
            );
            let result =
                get_json::<TaskEnvelope>(port, &url, interval + Duration::from_secs(2)).await;
            let env = match result {
                Ok(env) => env,
                Err(LocalHttpError::Timeout(_) | LocalHttpError::Io(_))
                    if remaining > Duration::from_millis(500) =>
                {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    continue;
                }
                Err(err) => return Err(classify_http_error(&err, "waiting for delegated task")),
            };
            seq = env.seq;
            if let Some(report) = env.delegate_report {
                return Ok(report);
            }
            if env.task.status.is_terminal() {
                if env.task.managed {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                }
                let status = env.task.status;
                let mut report = DelegateReport {
                    task_id: id.into(),
                    status,
                    exit_code: exit_code_for_status(status),
                    exit_reason: exit_reason_for_status(status).into(),
                    ..Default::default()
                };
                report.steering = super::report::steering_summary(&env.steering);
                if let Some(summary) = env.task.report {
                    report.summary = summary.summary;
                    report.changed_files = summary.changed_files;
                    report.blockers = summary.blockers;
                    report.acceptance_passed = summary.acceptance_passed;
                    report.acceptance_attempts = env.task.acceptance_attempts;
                }
                return Ok(report);
            }
        }
    }
    .await;
    match result {
        Ok(report) => {
            emit_report(&report, format, MAX_COMPACT_REPORT_BYTES - 1);
            report.exit_code
        }
        Err(error) => {
            if format == OutputFormat::Json {
                println!("{}", emit_error_json(&error));
            } else {
                eprintln!("webgemcli wait: {}", error.message);
            }
            error.kind.exit_code()
        }
    }
}

pub(super) async fn filter_models(
    opts: &mut DelegateOptions,
    enabled: bool,
) -> Result<(), DelegateError> {
    if !enabled {
        return Ok(());
    }
    let cooldowns = get_json::<BTreeMap<String, u64>>(
        opts.port,
        "/local/models/cooldowns",
        Duration::from_secs(4),
    )
    .await
    .map_err(|e| classify_http_error(&e, "reading model cooldowns"))?;
    if let Some(retry) = cooldowns.get("*") {
        return Err(rate_limit_error(*retry));
    }
    if opts.web_model_candidates.is_empty() {
        return Ok(());
    }
    let mut earliest = None::<u64>;
    opts.web_model_candidates.retain(|candidate| {
        if let Some(retry) = model_retry(&cooldowns, candidate) {
            earliest = Some(earliest.map_or(retry, |prior| prior.min(retry)));
            false
        } else {
            true
        }
    });
    if opts.web_model_candidates.is_empty()
        && let Some(retry) = earliest
    {
        return Err(rate_limit_error(retry));
    }
    Ok(())
}

fn model_retry(cooldowns: &BTreeMap<String, u64>, model: &str) -> Option<u64> {
    let normalized = normalize_model(model);
    cooldowns
        .iter()
        .filter(|(label, _)| {
            **label == "*" || **label == normalized || web_model_matches(Some(label), &normalized)
        })
        .map(|(_, seconds)| *seconds)
        .max()
}

pub(super) async fn ensure_observed_model_ready(
    port: u16,
    model: &str,
) -> Result<(), DelegateError> {
    match get_json::<BTreeMap<String, u64>>(port, "/local/models/cooldowns", Duration::from_secs(4))
        .await
    {
        Ok(cooldowns) => {
            model_retry(&cooldowns, model).map_or(Ok(()), |retry| Err(rate_limit_error(retry)))
        }
        Err(LocalHttpError::HttpStatus { status: 404, .. }) => Ok(()),
        Err(error) => Err(classify_http_error(
            &error,
            "reading the selected model's cooldown",
        )),
    }
}

pub(super) fn rate_limit_error(seconds: u64) -> DelegateError {
    let mut error = DelegateError::new(
        DelegateErrorKind::RateLimited,
        format!("Gemini Web model is cooling down; retry after {seconds}s"),
    );
    error.retry_after_sec = Some(seconds);
    error
}

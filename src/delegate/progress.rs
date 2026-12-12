//! Live progress for `webgemcli delegate`, `webgemcli task watch` and
//! `webgemcli task steer`, built on the gateway's loopback event stream.
use std::io::{IsTerminal, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::local_http::{LocalHttpError, get_json, post_json};
use crate::task_bus::{TaskEvent, TaskEventKind, TaskEventsPage, TaskStatus, status_name};

/// Where `webgemcli delegate` reports live progress while it waits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ProgressMode {
    /// One human-readable line per event on stderr.
    #[default]
    Text,
    /// One JSON object per event on stderr.
    Json,
    /// No progress output.
    Off,
}

const LONG_POLL_MS: u64 = 10_000;

fn events_path(task_id: &str, after: u64, timeout_ms: u64) -> String {
    format!("/local/tasks/{task_id}/events?after={after}&timeout_ms={timeout_ms}")
}

async fn fetch_events(
    port: u16,
    task_id: &str,
    after: u64,
    timeout_ms: u64,
) -> Result<TaskEventsPage, LocalHttpError> {
    get_json(
        port,
        &events_path(task_id, after, timeout_ms),
        Duration::from_millis(timeout_ms + 3_000),
    )
    .await
}

fn tool_label(tool: &str) -> &str {
    match tool {
        "get_pending_task" => "task",
        "report_task_done" => "report",
        "code_search" => "search",
        other => other,
    }
}

fn clock(elapsed_ms: u64) -> String {
    let secs = elapsed_ms / 1000;
    if secs >= 3600 {
        format!("{}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
    } else {
        format!("{:02}:{:02}", secs / 60, secs % 60)
    }
}

/// Formats one event as a text line, or `None` for events that stay quiet in
/// text mode (task queued/running, starts of quick read-only tools).
pub fn render_text(event: &TaskEvent, label: Option<&str>) -> Option<String> {
    let (name, body) = match event.kind {
        TaskEventKind::ToolStarted => {
            let tool = event.tool.as_deref().unwrap_or("tool");
            if !matches!(tool, "bash" | "report_task_done") {
                return None;
            }
            (tool_label(tool).to_owned(), format!("{} …", event.summary))
        }
        TaskEventKind::ToolFinished => {
            let tool = event.tool.as_deref().unwrap_or("tool");
            let mut body = event.summary.clone();
            if event.ok == Some(false) && !body.contains("error") {
                body.push_str(" [failed]");
            }
            (tool_label(tool).to_owned(), body)
        }
        TaskEventKind::Status => {
            let status = event.status?;
            if matches!(status, TaskStatus::Pending | TaskStatus::Running) {
                return None;
            }
            let mut body = status_name(status).to_owned();
            if !event.summary.is_empty() {
                body.push_str(&format!(" ({})", event.summary));
            }
            ("status".to_owned(), body)
        }
        TaskEventKind::AcceptanceStarted => ("accept".to_owned(), event.summary.clone()),
        TaskEventKind::AcceptanceFinished => {
            let mut body = event.summary.clone();
            if let Some(ms) = event.duration_ms {
                body.push_str(&format!(" ({:.1}s)", ms as f64 / 1000.0));
            }
            ("accept".to_owned(), body)
        }
        TaskEventKind::SteerQueued => (
            "steer".to_owned(),
            format!("queued #{}: {}", event.steer_id.unwrap_or(0), event.summary),
        ),
        TaskEventKind::SteerDelivered => (
            "steer".to_owned(),
            format!(
                "delivered #{} via {}",
                event.steer_id.unwrap_or(0),
                event.via.map_or("?", |via| via.as_str())
            ),
        ),
    };
    let prefix = label.map(|l| format!("[{l}] ")).unwrap_or_default();
    Some(format!(
        "{prefix}[{}] {name:<9} {body}",
        clock(event.elapsed_ms)
    ))
}

pub fn render_json(event: &TaskEvent, task_id: &str, label: Option<&str>) -> String {
    let mut value = serde_json::to_value(event).unwrap_or_else(|_| json!({}));
    value["task_id"] = json!(task_id);
    if let Some(label) = label {
        value["label"] = json!(label);
    }
    value.to_string()
}

fn print_events(
    mode: ProgressMode,
    page: &TaskEventsPage,
    label: Option<&str>,
    out: &mut dyn Write,
) {
    for event in &page.events {
        let line = match mode {
            ProgressMode::Off => None,
            ProgressMode::Text => render_text(event, label),
            ProgressMode::Json => Some(render_json(event, &page.task_id, label)),
        };
        if let Some(line) = line {
            let _ = writeln!(out, "{line}");
        }
    }
    let _ = out.flush();
}

/// Background stderr progress printer for one delegated task.
pub(super) struct ProgressHandle {
    stop: CancellationToken,
    join: JoinHandle<()>,
}

impl ProgressHandle {
    pub(super) fn spawn(
        mode: ProgressMode,
        label: Option<String>,
        port: u16,
        task_id: String,
    ) -> Option<Self> {
        if mode == ProgressMode::Off {
            return None;
        }
        let stop = CancellationToken::new();
        let token = stop.clone();
        let join = tokio::spawn(async move {
            let mut after = 0u64;
            let mut stderr = std::io::stderr();
            let mut failures = 0u32;
            loop {
                let result = tokio::select! {
                    _ = token.cancelled() => break,
                    result = fetch_events(port, &task_id, after, LONG_POLL_MS) => result,
                };
                match result {
                    Ok(page) => {
                        failures = 0;
                        print_events(mode, &page, label.as_deref(), &mut stderr);
                        after = page.next;
                        if page.terminal {
                            token.cancelled().await;
                            break;
                        }
                    }
                    // An older gateway without the events route: stay quiet.
                    Err(LocalHttpError::HttpStatus { status: 404, .. }) if after == 0 => {
                        failures += 1;
                        if failures > 3 {
                            token.cancelled().await;
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = token.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                }
            }
            // Final drain: events recorded just after the task turned terminal.
            if let Ok(page) = fetch_events(port, &task_id, after, 0).await {
                print_events(mode, &page, label.as_deref(), &mut stderr);
            }
        });
        Some(Self { stop, join })
    }

    pub(super) async fn finish(self) {
        self.stop.cancel();
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_secs(3), &mut join)
            .await
            .is_err()
        {
            join.abort();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum WatchFormat {
    Text,
    Json,
}

fn steer_error_message(err: &LocalHttpError) -> String {
    match err {
        LocalHttpError::HttpStatus { status, body } => {
            let detail = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| body.clone());
            format!("HTTP {status}: {detail}")
        }
        other => other.to_string(),
    }
}

async fn post_steer(port: u16, task_id: &str, message: &str) -> Result<Value, LocalHttpError> {
    post_json::<Value>(
        port,
        &format!("/local/tasks/{task_id}/steer"),
        &json!({ "message": message }),
        Duration::from_secs(5),
    )
    .await
}

/// `webgemcli task steer [--task TASK_ID] MESSAGE...`.
pub async fn run_task_steer(port: u16, task_id: Option<&str>, message: &str) -> i32 {
    match post_steer(port, task_id.unwrap_or("active"), message).await {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(err) => {
            eprintln!("webgemcli task steer: {}", steer_error_message(&err));
            1
        }
    }
}

/// `webgemcli task watch [TASK_ID]`: follows a task until it is terminal.
/// With a TTY on stdin, each entered line is sent as a steering message.
pub async fn run_task_watch(port: u16, task_id: Option<&str>, format: WatchFormat) -> i32 {
    let mode = match format {
        WatchFormat::Text => ProgressMode::Text,
        WatchFormat::Json => ProgressMode::Json,
    };
    let first = match fetch_events(port, task_id.unwrap_or("active"), 0, 0).await {
        Ok(page) => page,
        Err(err) => {
            eprintln!("webgemcli task watch: {}", steer_error_message(&err));
            return 1;
        }
    };
    let id = first.task_id.clone();
    let interactive = std::io::stdin().is_terminal() && !first.terminal;
    if mode == ProgressMode::Text {
        eprintln!(
            "webgemcli task watch: following {id} ({}){}",
            status_name(first.status),
            if interactive {
                "; type a message and press Enter to steer, Ctrl+C to stop watching"
            } else {
                ""
            }
        );
    }
    let mut stdout = std::io::stdout();
    print_events(mode, &first, None, &mut stdout);
    let mut after = first.next;
    let mut status = first.status;
    let mut lines = interactive.then(spawn_stdin_lines);
    let mut failures = 0u32;
    while !status.is_terminal() {
        let poll = fetch_events(port, &id, after, LONG_POLL_MS);
        let result = tokio::select! {
            result = poll => Some(result),
            line = async {
                match lines.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match line {
                    Some(line) => {
                        let line = line.trim().to_owned();
                        if !line.is_empty()
                            && let Err(err) = post_steer(port, &id, &line).await
                        {
                            eprintln!("webgemcli task watch: steer rejected: {}", steer_error_message(&err));
                        }
                    }
                    // stdin closed: keep watching without steering.
                    None => lines = None,
                }
                None
            }
        };
        match result {
            None => {}
            Some(Ok(page)) => {
                failures = 0;
                print_events(mode, &page, None, &mut stdout);
                after = page.next;
                status = page.status;
            }
            Some(Err(err)) => {
                failures += 1;
                if failures >= 5 {
                    eprintln!("webgemcli task watch: {}", steer_error_message(&err));
                    return 1;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    if mode == ProgressMode::Text {
        eprintln!(
            "webgemcli task watch: {id} finished with status {}",
            status_name(status)
        );
    }
    0
}

fn spawn_stdin_lines() -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        loop {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task_bus::SteerVia;

    fn event(kind: TaskEventKind) -> TaskEvent {
        serde_json::from_value(json!({
            "seq": 1, "at": "", "elapsed_ms": 21_500, "kind": kind
        }))
        .unwrap()
    }

    #[test]
    fn text_lines_match_the_documented_layout() {
        let mut finished = event(TaskEventKind::ToolFinished);
        finished.tool = Some("edit".into());
        finished.ok = Some(true);
        finished.summary = "src/main/auth.rs (+14 \u{2212}3)".into();
        assert_eq!(
            render_text(&finished, None).unwrap(),
            "[00:21] edit      src/main/auth.rs (+14 \u{2212}3)"
        );
        assert_eq!(
            render_text(&finished, Some("item_2")).unwrap(),
            "[item_2] [00:21] edit      src/main/auth.rs (+14 \u{2212}3)"
        );
        let mut started = event(TaskEventKind::ToolStarted);
        started.tool = Some("read".into());
        assert!(render_text(&started, None).is_none());
        let mut delivered = event(TaskEventKind::SteerDelivered);
        delivered.steer_id = Some(2);
        delivered.via = Some(SteerVia::Chat);
        assert!(
            render_text(&delivered, None)
                .unwrap()
                .ends_with("steer     delivered #2 via chat")
        );
        let json_line = render_json(&finished, "task_1", Some("item_2"));
        let value: Value = serde_json::from_str(&json_line).unwrap();
        assert_eq!(value["task_id"], "task_1");
        assert_eq!(value["kind"], "tool_finished");
        assert_eq!(value["label"], "item_2");
    }
}

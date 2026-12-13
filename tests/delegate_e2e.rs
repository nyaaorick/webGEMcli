use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioListener;
use tokio_tungstenite::tungstenite::Message;
use webgemcli::delegate::{DelegateReport, SteeringItem, SteeringSummary, serialize_bounded_json};
use webgemcli::local_http::get_json;
use webgemcli::task_bus::{SteerVia, TaskStatus};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn mcp_post(port: u16, key: &str, body: &str) {
    let _ = mcp_post_resp(port, key, body).await;
}

async fn mcp_post_resp(port: u16, key: &str, body: &str) -> String {
    if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
        let req = format!(
            "POST /mcp/{key} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(req.as_bytes()).await;
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink).await;
        return String::from_utf8_lossy(&sink).into_owned();
    }
    String::new()
}

struct GatewayGuard {
    _dir: TempDir,
    child: Child,
    port: u16,
    key: String,
}

impl GatewayGuard {
    async fn spawn() -> Self {
        Self::spawn_with_read_roots(&[]).await
    }

    async fn spawn_with_read_roots(read_roots: &[String]) -> Self {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
        let key_file = dir.path().join("secret.key");
        let worktree_cache = dir.path().join("worktree-cache");
        fs::create_dir(&worktree_cache).unwrap();
        let canonical_root = fs::canonicalize(&root).unwrap().display().to_string();
        let stderr_log = dir.path().join("gateway.stderr");
        // free_port() releases the port before the gateway binds it, so a
        // parallel test can win the race. Retry with a new port in that case.
        let mut attempt = 0;
        let (child, port) = 'spawn: loop {
            attempt += 1;
            let port = free_port();
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_webgemcli"));
            cmd.args([
                "--root",
                root.to_str().unwrap(),
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--allowlist",
                allowlist.to_str().unwrap(),
                "--key-file",
                key_file.to_str().unwrap(),
            ]);
            for rr in read_roots {
                cmd.args(["--read-root", rr]);
            }
            cmd.env("WEBGEMCLI_WORKTREE_CACHE", &worktree_cache);
            let mut child = cmd
                .stdout(Stdio::null())
                .stderr(fs::File::create(&stderr_log).unwrap())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let stderr = fs::read_to_string(&stderr_log).unwrap_or_default();
                    if attempt < 5 && stderr.contains("Address already in use") {
                        continue 'spawn;
                    }
                    panic!("gateway exited early: {status}: {stderr}");
                }
                // Only our own gateway counts, not another test's on a reused port.
                if let Ok(health) = get_json::<Value>(port, "/health", Duration::from_secs(1)).await
                    && health["root"].as_str() == Some(canonical_root.as_str())
                {
                    break 'spawn (child, port);
                }
                assert!(Instant::now() < deadline, "gateway not ready");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let key = fs::read_to_string(&key_file).unwrap().trim().to_owned();
        Self {
            _dir: dir,
            child,
            port,
            key,
        }
    }

    async fn active_task_id(&self) -> Option<String> {
        let health: Value = get_json(self.port, "/health", Duration::from_secs(2))
            .await
            .unwrap();
        health["active_task_id"].as_str().map(str::to_owned)
    }

    fn runtime_dir(&self) -> PathBuf {
        self._dir
            .path()
            .join(".runtime")
            .join(self.port.to_string())
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone)]
enum MockMode {
    NormalMcp,
    NormalTaskHydrogen,
    FallbackModelPro,
    FallbackModelCarbonDisabledNeon,
    FallbackModelAlreadyActiveHydrogen,
    RedirectToSpecificChat,
    SwitchChatToTask,
    CrossReviewApprove,
    CrossReviewBlocker,
    CrossReviewApprovalCard,
    WrongModeChatNeon,
    DoctorLanguage(&'static str),
    LoginRedirect,
    RateLimited,
    ApprovalCard,
    /// An approval card raised during an acceptance call that webGEMcli is expected to click.
    /// `allow_control: false` offers nothing clickable so webGEMcli must fall back to a human.
    AutoApproveCard {
        allow_control: bool,
    },
    TimeoutGenerating,
    LostSendConfirmation,
    FallbackReply(String),
    /// Gemini answers without any tool call; a typed steering follow-up
    /// produces one more reply.
    SteerChat,
    NonceReply {
        case: NonceCase,
        report_path: PathBuf,
    },
}

#[derive(Clone, Copy)]
enum NonceCase {
    Valid,
    ValidAfterRetry,
    InvalidAfterRetry,
    CheckpointBlocked,
}

const APPROVAL_PARTIAL: &str = "Partial reply before confirmation.\nSecond line with details.\n";
const TIMEOUT_PARTIAL: &str = "Partial reply while Stop is visible.\n";
const FIRST_UNWRAPPED_REPLY: &str = "  Found the entry point at src/lib.rs:12.\n";
const SECOND_UNWRAPPED_REPLY: &str = "  Still missing the closing delimiter.\n";
const WRAPPED_RESULT: &str = "Entry point `src/lib.rs:12`\n- Follow the call chain.";

async fn respond_to_task(
    gw_port: u16,
    key: &str,
    task_id: &str,
    mode: MockMode,
    nonce_replies: &Mutex<Option<[String; 2]>>,
) {
    let claim_body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "get_pending_task", "arguments": { "task_id": task_id } }
    })
    .to_string();
    let claim_resp = mcp_post_resp(gw_port, key, &claim_body).await;
    let (_, body) = claim_resp.split_once("\r\n\r\n").unwrap();
    let rpc_text = body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(body);
    let rpc: Value = serde_json::from_str(rpc_text).unwrap();
    let claimed: Value =
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    if let Some(nonce) = claimed["nonce"].as_str() {
        let wrap = |result: &str| {
            format!("[[[GL_RESULT_{nonce}]]]\n{result}\n[[[END_GL_RESULT_{nonce}]]]")
        };
        let replies = match mode {
            MockMode::CrossReviewApprove => [wrap("Looks clean.\nVERDICT: APPROVE"), String::new()],
            MockMode::CrossReviewBlocker => [
                wrap("[BLOCKER] Unhandled edge case in src/lib.rs\nVERDICT: CHANGES_REQUESTED"),
                String::new(),
            ],
            MockMode::CrossReviewApprovalCard => [APPROVAL_PARTIAL.into(), String::new()],
            MockMode::NonceReply { case, .. } => match case {
                NonceCase::Valid => [wrap(WRAPPED_RESULT), String::new()],
                NonceCase::ValidAfterRetry => [FIRST_UNWRAPPED_REPLY.into(), wrap(WRAPPED_RESULT)],
                NonceCase::InvalidAfterRetry => [
                    FIRST_UNWRAPPED_REPLY.into(),
                    format!("[[[GL_RESULT_{nonce}]]]\n{SECOND_UNWRAPPED_REPLY}"),
                ],
                NonceCase::CheckpointBlocked => [FIRST_UNWRAPPED_REPLY.into(), String::new()],
            },
            _ => unreachable!("a read-only test must configure a nonce reply"),
        };
        *nonce_replies.lock().unwrap() = Some(replies);
        return;
    }
    if claimed["isolation_branch"].is_string() && matches!(mode, MockMode::CrossReviewApprove) {
        let patch = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "edit", "arguments": { "edits": [{
                "path": "src/lib.rs", "old_str": "-> u8 { 1 }", "new_str": "-> u8 { 2 }"
            }] } }
        });
        let applied = mcp_post_resp(gw_port, key, &patch.to_string()).await;
        assert!(applied.contains("[SNAPSHOT]"), "{applied}");
    }
    let done_body = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "report_task_done",
            "arguments": {
                "task_id": task_id,
                "status": "completed",
                "summary": "Mock Gemini completed the task.",
                "changed_files": ["src/lib.rs"],
                "verification": "cargo check ok"
            }
        }
    })
    .to_string();
    mcp_post(gw_port, key, &done_body).await;
}

async fn spawn_mock_chrome(
    gw_port: u16,
    gw_key: String,
    mode: MockMode,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let inserted_texts = Arc::new(Mutex::new(Vec::<String>::new()));
    let selected_model = Arc::new(Mutex::new(None::<String>));
    let tab_counter = Arc::new(Mutex::new(0usize));
    let ws_counter = Arc::new(Mutex::new(0usize));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_line = String::from_utf8_lossy(&buf[..n]);
            let tab_num = if req_line.contains("/json/new") {
                let mut guard = tab_counter.lock().unwrap();
                *guard += 1;
                *guard
            } else {
                1
            };
            let tab = json!({
                "id": format!("TAB_{tab_num}"),
                "type": "page",
                "title": "Gemini",
                "url": format!("https://gemini.google.com/app/session{tab_num}"),
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_{tab_num}")
            });
            let body = if req_line.contains("/json/new") {
                tab.to_string()
            } else {
                json!([tab]).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let recorded = inserted_texts.clone();
    let last_task_id = Arc::new(Mutex::new(None::<String>));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            let recorded = recorded.clone();
            let last_task_id = last_task_id.clone();
            let nonce_replies = Arc::new(Mutex::new(None));
            let ws_id = {
                let mut guard = ws_counter.lock().unwrap();
                *guard += 1;
                *guard
            };
            let selected_model = selected_model.clone();
            let gw_key = gw_key.clone();
            let mode = mode.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut prompt_sent = false;
                let mut follow_up_sent = false;
                let mut send_clicked = false;
                let mut post_send_probes = 0;
                let mut approval_detected = false;
                let mut approval_click_armed = false;
                let mut approved = false;
                let mut switched_to_task = false;
                let mut steer_follow_ups = 0usize;
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req["id"].as_u64().unwrap();
                    let method = req["method"].as_str().unwrap_or("");
                    let result = match method {
                        "Input.dispatchKeyEvent" | "Input.dispatchMouseEvent" => {
                            if approval_click_armed && method == "Input.dispatchMouseEvent" {
                                // webGEMcli located "Always allow": this is the approval click.
                                if req["params"]["type"] == "mousePressed" {
                                    recorded.lock().unwrap().push("approve click".into());
                                    approval_detected = false;
                                    approval_click_armed = false;
                                    approved = true;
                                }
                            } else {
                                assert!(
                                    !approval_detected,
                                    "browser input after approval detection"
                                );
                            }
                            if matches!(mode, MockMode::SwitchChatToTask)
                                && method == "Input.dispatchMouseEvent"
                                && req["params"]["type"] == "mousePressed"
                            {
                                switched_to_task = true;
                                recorded.lock().unwrap().push("mode click".into());
                            }
                            json!({})
                        }
                        "Input.insertText" => {
                            assert!(!approval_detected, "prompt inserted under an approval card");
                            let s = req["params"]["text"].as_str().unwrap_or("").to_owned();
                            recorded.lock().unwrap().push(s.clone());
                            if s.starts_with("[webGEMcli steering message") {
                                steer_follow_ups += 1;
                            }
                            if s.starts_with("Please resend the same result") {
                                assert!(!follow_up_sent, "more than one nonce follow-up");
                                if let MockMode::NonceReply { report_path, .. } = &mode {
                                    let checkpoint: Value =
                                        serde_json::from_slice(&fs::read(report_path).unwrap())
                                            .unwrap();
                                    assert_eq!(checkpoint["partial_output"], true);
                                    assert_eq!(
                                        checkpoint["web_reply_excerpt"],
                                        FIRST_UNWRAPPED_REPLY
                                    );
                                }
                                follow_up_sent = true;
                            }
                            if let Some((_, rest)) = s.split_once("task_id=\"")
                                && let Some((tid, _)) = rest.split_once('"')
                            {
                                prompt_sent = true;
                                *last_task_id.lock().unwrap() = Some(tid.to_owned());
                                if matches!(
                                    mode,
                                    MockMode::NormalMcp
                                        | MockMode::NormalTaskHydrogen
                                        | MockMode::FallbackModelPro
                                        | MockMode::FallbackModelCarbonDisabledNeon
                                        | MockMode::FallbackModelAlreadyActiveHydrogen
                                        | MockMode::RedirectToSpecificChat
                                        | MockMode::SwitchChatToTask
                                        | MockMode::CrossReviewApprove
                                        | MockMode::CrossReviewBlocker
                                        | MockMode::CrossReviewApprovalCard
                                        | MockMode::ApprovalCard
                                        | MockMode::AutoApproveCard { .. }
                                        | MockMode::NonceReply { .. }
                                ) {
                                    let tid = tid.to_owned();
                                    let key = gw_key.clone();
                                    let mode = mode.clone();
                                    let nonce_replies = nonce_replies.clone();
                                    tokio::spawn(async move {
                                        respond_to_task(gw_port, &key, &tid, mode, &nonce_replies)
                                            .await;
                                    });
                                }
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = req["params"]["expression"].as_str().unwrap_or("");
                            let approve_script = expr.contains("data-webgemcli-approve");
                            assert!(
                                !approve_script || matches!(mode, MockMode::AutoApproveCard { .. }),
                                "auto-approve script sent with auto-approve disabled"
                            );
                            assert!(
                                !approval_detected || !expr.contains(".click()") || approve_script,
                                "page clicks after approval detection"
                            );
                            if expr.contains("btn.click()") {
                                send_clicked = true;
                                if matches!(mode, MockMode::LostSendConfirmation) {
                                    recorded.lock().unwrap().push("mock send click".into());
                                }
                            }
                            if expr.contains("loginRedirect") && send_clicked {
                                post_send_probes += 1;
                                if matches!(mode, MockMode::LostSendConfirmation)
                                    && post_send_probes == 1
                                {
                                    // Keep the connection usable but drop this observation reply.
                                    continue;
                                }
                                if matches!(
                                    mode,
                                    MockMode::ApprovalCard | MockMode::AutoApproveCard { .. }
                                ) && post_send_probes > 1
                                    && !approval_detected
                                    && !approved
                                {
                                    let health: Value =
                                        get_json(gw_port, "/health", Duration::from_secs(2))
                                            .await
                                            .unwrap();
                                    approval_detected =
                                        health["in_flight_calls"].as_u64().unwrap() > 0;
                                }
                                if matches!(mode, MockMode::CrossReviewApprovalCard)
                                    && ws_id > 1
                                    && post_send_probes > 1
                                {
                                    approval_detected = true;
                                }
                            }
                            let reply =
                                match &mode {
                                    MockMode::ApprovalCard | MockMode::AutoApproveCard { .. }
                                        if approval_detected =>
                                    {
                                        Some(APPROVAL_PARTIAL.to_owned())
                                    }
                                    MockMode::TimeoutGenerating if prompt_sent => {
                                        Some(TIMEOUT_PARTIAL.to_owned())
                                    }
                                    MockMode::FallbackReply(r) if prompt_sent => {
                                        let tid = last_task_id.lock().unwrap();
                                        Some(r.replace(
                                            "{{TASK_ID}}",
                                            tid.as_deref().unwrap_or_default(),
                                        ))
                                    }
                                    MockMode::SteerChat if prompt_sent => Some(
                                        if steer_follow_ups > 0 {
                                            "Applied the steering message."
                                        } else {
                                            "Working on it without tools."
                                        }
                                        .to_owned(),
                                    ),
                                    _ => nonce_replies.lock().unwrap().as_ref().map(|replies| {
                                        replies[usize::from(follow_up_sent)].clone()
                                    }),
                                };
                            let val = if expr.contains("loginRedirect") {
                                let login_redirect = matches!(mode, MockMode::LoginRedirect);
                                let reply_count = reply.as_ref().map_or(0, |_| {
                                    1 + usize::from(follow_up_sent) + steer_follow_ups
                                });
                                let reply_text = reply.as_deref().unwrap_or_default();
                                let (ui_mode, web_model) = match &mode {
                                    MockMode::SwitchChatToTask => (
                                        json!(if switched_to_task { "task" } else { "chat" }),
                                        json!("Hydrogen"),
                                    ),
                                    MockMode::NormalTaskHydrogen => {
                                        (json!("task"), json!("Hydrogen"))
                                    }
                                    MockMode::FallbackModelPro => {
                                        let cur = selected_model
                                            .lock()
                                            .unwrap()
                                            .clone()
                                            .unwrap_or_else(|| "Neon".into());
                                        (json!("task"), json!(cur))
                                    }
                                    MockMode::FallbackModelCarbonDisabledNeon
                                    | MockMode::FallbackModelAlreadyActiveHydrogen => {
                                        let cur = selected_model
                                            .lock()
                                            .unwrap()
                                            .clone()
                                            .unwrap_or_else(|| "Hydrogen".into());
                                        (json!("task"), json!(cur))
                                    }
                                    MockMode::WrongModeChatNeon => (json!("chat"), json!("Neon")),
                                    MockMode::RateLimited => (json!("task"), json!("Pro")),
                                    _ => (Value::Null, Value::Null),
                                };
                                let page_url = if login_redirect {
                                    "https://accounts.google.com/ServiceLogin"
                                } else if matches!(mode, MockMode::RedirectToSpecificChat) {
                                    if prompt_sent {
                                        "https://gemini.google.com/app/9f3eb000901ad530"
                                    } else {
                                        "https://gemini.google.com/app"
                                    }
                                } else if matches!(
                                    mode,
                                    MockMode::CrossReviewApprove
                                        | MockMode::CrossReviewBlocker
                                        | MockMode::CrossReviewApprovalCard
                                ) {
                                    if ws_id > 1 {
                                        "https://gemini.google.com/app/review_session_999"
                                    } else {
                                        "https://gemini.google.com/app/primary_session_111"
                                    }
                                } else {
                                    "https://gemini.google.com/app/session123"
                                };
                                let mut probe = json!({
                                    "url": page_url,
                                    "ready_state": "complete",
                                    "logged_in": !login_redirect,
                                    "login_redirect": login_redirect,
                                    "captcha_or_rate_limit": false,
                                    "input_ready": !login_redirect,
                                    "send_enabled": true,
                                    "generating": prompt_sent && matches!(mode, MockMode::TimeoutGenerating),
                                    "approval_card_visible": approval_detected,
                                    "reply_count": reply_count,
                                    "last_reply_len": reply_text.trim().len(),
                                    "last_reply_preview": reply_text.trim(),
                                    "ui_mode": ui_mode,
                                    "web_model": web_model
                                });
                                if let MockMode::DoctorLanguage(lang) = &mode {
                                    assert!(expr.contains("document.documentElement.lang"));
                                    probe["page_lang"] = json!(lang);
                                }
                                if matches!(mode, MockMode::RateLimited) {
                                    probe["rate_limited"] = json!(true);
                                    probe["retry_after_sec"] = json!(120);
                                }
                                if expr.contains("last_reply: lastText") {
                                    probe["last_reply"] = json!(reply_text);
                                }
                                probe
                            } else if expr.contains("const out = [];")
                                && expr.contains("seen.add(label)")
                            {
                                match &mode {
                                    MockMode::FallbackModelPro => json!(["Neon", "Pro", "Flash"]),
                                    MockMode::FallbackModelCarbonDisabledNeon => json!([
                                        {"label": "Code & complex work 4 Carbon", "disabled": true},
                                        {"label": "Neon", "disabled": false},
                                        {"label": "Hydrogen", "disabled": false}
                                    ]),
                                    MockMode::FallbackModelAlreadyActiveHydrogen => json!([
                                        {"label": "Code & complex work 4 Carbon", "disabled": false},
                                        {"label": "Hydrogen", "disabled": false}
                                    ]),
                                    MockMode::WrongModeChatNeon => json!(["Neon", "Flash"]),
                                    _ => json!(["Hydrogen", "Pro"]),
                                }
                            } else if expr.contains("const needles =") {
                                if matches!(mode, MockMode::FallbackModelPro)
                                    && expr.contains("\"pro\"")
                                {
                                    *selected_model.lock().unwrap() = Some("Pro".into());
                                    json!({"x": 10.0, "y": 10.0, "w": 20.0, "h": 20.0})
                                } else if matches!(mode, MockMode::FallbackModelCarbonDisabledNeon)
                                    && expr.contains("\"neon\"")
                                {
                                    *selected_model.lock().unwrap() = Some("Neon".into());
                                    json!({"x": 10.0, "y": 20.0, "w": 20.0, "h": 20.0})
                                } else if matches!(
                                    mode,
                                    MockMode::FallbackModelAlreadyActiveHydrogen
                                ) && (expr.contains("\"carbon\"")
                                    || expr.contains("\"hydrogen\""))
                                {
                                    // Carbon is visible/enabled (upsell) but clicking it does not switch away from Hydrogen.
                                    json!({"x": 10.0, "y": 10.0, "w": 20.0, "h": 20.0})
                                } else {
                                    Value::Null
                                }
                            } else if expr.contains("findModeControls")
                                && matches!(mode, MockMode::SwitchChatToTask)
                            {
                                json!({"x": 12.0, "y": 18.0, "w": 24.0, "h": 18.0})
                            } else if expr.contains("approvalConsumed") {
                                json!(!approval_detected)
                            } else if approve_script {
                                let allow_control = matches!(
                                    mode,
                                    MockMode::AutoApproveCard {
                                        allow_control: true
                                    }
                                );
                                if approval_detected && allow_control {
                                    assert!(
                                        expr.contains("if (false) el.click()"),
                                        "a trusted mouse click must precede the DOM-click fallback"
                                    );
                                    approval_click_armed = true;
                                    json!({"x": 40.0, "y": 50.0, "w": 80.0, "h": 30.0, "always": true})
                                } else {
                                    Value::Null
                                }
                            } else if expr.contains("assistant_message")
                                || expr.contains("model-response")
                            {
                                json!(reply.unwrap_or_default())
                            } else if matches!(mode, MockMode::LostSendConfirmation)
                                && expr.contains(".trim().length === 0")
                            {
                                json!(false)
                            } else {
                                json!(true)
                            };
                            json!({ "result": { "value": val } })
                        }
                        _ => json!({}),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    let _ = ws.send(Message::Text(resp.into())).await;
                }
            });
        }
    });

    (http_port, inserted_texts)
}
async fn run_cli(args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_webgemcli"))
            .args(&args)
            .env("WEBGEMCLI_NO_NOTIFY", "1")
            .env_remove("WEBGEMCLI_MENTION")
            .env_remove("WEBGEMCLI_UI_MODE")
            .env_remove("WEBGEMCLI_WEB_MODEL")
            .env_remove("WEBGEMCLI_READY_TIMEOUT_SEC")
            .env_remove("WEBGEMCLI_NUDGE_TIMEOUT_SEC")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn git_in(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn isolated_repo(gateway: &GatewayGuard) -> PathBuf {
    let root = gateway._dir.path().join("root");
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn base() -> u8 { 1 }\n").unwrap();
    git_in(&root, &["init"]);
    git_in(&root, &["add", "."]);
    git_in(&root, &["commit", "-m", "test fixture"]);
    fs::write(root.join("src/lib.rs"), "pub fn base() -> u8 { 99 }\n").unwrap();
    fs::write(root.join("untracked.txt"), "local changes\n").unwrap();
    root
}

fn cli_json(output: &std::process::Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn model_cooldown_survives_workspace_switch_and_preserves_candidate_fallback() {
    let gateway = GatewayGuard::spawn().await;
    let port = gateway.port.to_string();
    let (blocked_chrome, _) =
        spawn_mock_chrome(gateway.port, gateway.key.clone(), MockMode::RateLimited).await;
    let delegate = |chrome: u16, models: &str| {
        [
            "delegate",
            "--port",
            &port,
            "--cdp-port",
            &chrome.to_string(),
            "--prompt",
            "Model quota fixture",
            "--web-model",
            models,
        ]
        .map(str::to_owned)
        .into()
    };
    let rate = cli_json(&run_cli(delegate(blocked_chrome, "Pro")).await, 15);
    assert_eq!(rate["retry_after_sec"], 120);
    assert_eq!(rate["status"], "rate_limited");
    let other = gateway._dir.path().join("second");
    fs::create_dir(&other).unwrap();
    webgemcli::local_http::post_json::<Value>(
        gateway.port,
        "/local/workspace",
        &json!({"root": other}),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    let rejected = cli_json(&run_cli(delegate(free_port(), "Pro")).await, 15);
    assert_eq!(rejected["reason"], "rate_limited");
    assert!(rejected["retry_after_sec"].as_u64().unwrap() > 0);
    let (available_chrome, _) = spawn_mock_chrome(
        gateway.port,
        gateway.key.clone(),
        MockMode::NormalTaskHydrogen,
    )
    .await;
    let fallback = cli_json(
        &run_cli(delegate(available_chrome, "Pro,Hydrogen")).await,
        0,
    );
    assert_eq!(fallback["web_model"], "Hydrogen");
}

#[tokio::test]
async fn managed_detach_wait_commits_after_review_and_keeps_original_status() {
    let gateway = GatewayGuard::spawn().await;
    let root = isolated_repo(&gateway);
    let before = git_in(&root, &["status", "--porcelain=v1", "-z"]);
    let head = git_in(&root, &["rev-parse", "HEAD"]);
    let (chrome, _) = spawn_mock_chrome(
        gateway.port,
        gateway.key.clone(),
        MockMode::CrossReviewApprove,
    )
    .await;
    let port = gateway.port.to_string();
    let dispatch = run_cli(
        [
            "delegate",
            "--port",
            &port,
            "--cdp-port",
            &chrome.to_string(),
            "--prompt",
            "Edit the isolated fixture",
            "--isolate",
            "--detach",
            "--cross-review",
            "--allow-write",
            "src/**",
        ]
        .map(str::to_owned)
        .into(),
    )
    .await;
    let started = cli_json(&dispatch, 0);
    let id = started["task_id"].as_str().unwrap();
    assert!(started["worker_pid"].as_u64().unwrap() > 0);
    assert!(
        !String::from_utf8_lossy(&dispatch.stderr).contains("status    "),
        "a detached dispatch prints no progress"
    );
    let wait = run_cli(
        ["wait", id, "--port", &port, "--timeout", "40"]
            .map(str::to_owned)
            .into(),
    )
    .await;
    assert!(wait.stdout.len() <= 3072);
    let report = cli_json(&wait, 0);
    let commit = report["commit_sha"].as_str().unwrap();
    assert_eq!(report["isolation_branch"], format!("webgemcli/{id}"));
    assert_eq!(report["review"]["verdict"], "APPROVE");
    assert_eq!(
        git_in(&root, &["show", &format!("{commit}:src/lib.rs")]),
        b"pub fn base() -> u8 { 2 }\n"
    );
    assert_eq!(git_in(&root, &["rev-parse", "HEAD"]), head);
    assert_eq!(git_in(&root, &["status", "--porcelain=v1", "-z"]), before);
    assert!(!String::from_utf8_lossy(&git_in(&root, &["worktree", "list"])).contains(id));
    let task = get_json::<Value>(
        gateway.port,
        &format!("/local/tasks/{id}"),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(task["delegate_report"]["commit_sha"], commit);
    assert_eq!(read_full_report(&report)["commit_sha"], commit);
}

#[tokio::test]
async fn isolated_cross_review_report_survives_worktree_cleanup() {
    let gateway = GatewayGuard::spawn().await;
    let root = isolated_repo(&gateway);
    let (chrome, _) = spawn_mock_chrome(
        gateway.port,
        gateway.key.clone(),
        MockMode::CrossReviewApprove,
    )
    .await;
    let port = gateway.port.to_string();
    let started = cli_json(
        &run_cli(
            [
                "delegate",
                "--port",
                &port,
                "--cdp-port",
                &chrome.to_string(),
                "--prompt",
                "Edit the isolated fixture and review the change",
                "--isolate",
                "--detach",
                "--cross-review",
                "--allow-write",
                "src/**",
            ]
            .map(str::to_owned)
            .into(),
        )
        .await,
        0,
    );
    let id = started["task_id"].as_str().unwrap();
    let report = cli_json(
        &run_cli(
            ["wait", id, "--port", &port, "--timeout", "40"]
                .map(str::to_owned)
                .into(),
        )
        .await,
        0,
    );
    assert!(!String::from_utf8_lossy(&git_in(&root, &["worktree", "list"])).contains(id));
    assert!(!gateway.runtime_dir().join("isolation_lease.json").exists());

    let review = &report["review"];
    assert_eq!(review["verdict"], "APPROVE");
    let review_id = review["review_task_id"].as_str().unwrap();
    let path = review["review_report_path"].as_str().unwrap();
    let reports_dir = fs::canonicalize(gateway.runtime_dir().join("reports")).unwrap();
    assert_eq!(
        fs::canonicalize(path).unwrap_or_else(|error| panic!("review report {path}: {error}")),
        reports_dir.join(format!("{review_id}.json"))
    );
    let full_review: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(full_review["task_id"], review_id);
    assert_eq!(full_review["status"], "completed");
    assert_eq!(full_review["summary"], "Looks clean.\nVERDICT: APPROVE");
    assert_eq!(
        read_full_report(&report)["review"]["review_report_path"],
        path
    );
}

async fn wait_for_lease_release(lease_path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while lease_path.exists() {
        assert!(
            Instant::now() < deadline,
            "gateway did not release the lease"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn expired_dead_worker_is_recovered_without_wait_side_effects() {
    let gateway = GatewayGuard::spawn().await;
    let root = isolated_repo(&gateway);
    let before = git_in(&root, &["status", "--porcelain=v1", "-z"]);
    let (chrome, _) = spawn_mock_chrome(
        gateway.port,
        gateway.key.clone(),
        MockMode::TimeoutGenerating,
    )
    .await;
    let port = gateway.port.to_string();
    let started = cli_json(
        &run_cli(
            [
                "delegate",
                "--port",
                &port,
                "--cdp-port",
                &chrome.to_string(),
                "--prompt",
                "Wait for the orphan test",
                "--isolate",
                "--detach",
            ]
            .map(str::to_owned)
            .into(),
        )
        .await,
        0,
    );
    let id = started["task_id"].as_str().unwrap();
    let pid = started["worker_pid"].as_u64().unwrap() as u32;
    let lease_path = gateway.runtime_dir().join("isolation_lease.json");
    let preserved = cli_json(
        &run_cli(
            ["wait", id, "--port", &port, "--timeout", "1"]
                .map(str::to_owned)
                .into(),
        )
        .await,
        5,
    );
    assert_eq!(preserved["exit_reason"], "wait_timeout");
    let lease: webgemcli::runtime_state::Lease =
        serde_json::from_slice(&fs::read(&lease_path).unwrap()).unwrap();
    assert_eq!(lease.worker_pid, Some(pid));
    let isolation = lease.isolation.as_ref().unwrap();
    assert!(isolation.worktree_path.is_dir());
    fs::write(
        isolation.worktree_path.join("src/lib.rs"),
        "pub fn base() -> u8 { 7 }\n",
    )
    .unwrap();
    let blocked = webgemcli::local_http::post_json::<Value>(
        gateway.port,
        "/local/workspace",
        &json!({"root": root}),
        Duration::from_secs(3),
    )
    .await
    .unwrap_err();
    assert!(blocked.to_string().contains("workspace_conflict"));
    unsafe {
        assert_eq!(libc::kill(pid as i32, libc::SIGKILL), 0);
    }
    wait_for_lease_release(&lease_path).await;
    assert!(lease.expires_at > webgemcli::clock::Utc::now());
    let recovered = cli_json(
        &run_cli(
            ["wait", id, "--port", &port, "--timeout", "1"]
                .map(str::to_owned)
                .into(),
        )
        .await,
        5,
    );
    assert_eq!(recovered["status"], "timed_out");
    let patch = fs::read_to_string(recovered["patch_path"].as_str().unwrap()).unwrap();
    assert!(patch.contains("+pub fn base() -> u8 { 7 }"), "{patch}");
    assert!(!isolation.worktree_path.exists());
    assert_eq!(git_in(&root, &["status", "--porcelain=v1", "-z"]), before);
}

#[tokio::test]
async fn expired_managed_lease_without_worker_is_recovered() {
    let gateway = GatewayGuard::spawn().await;
    let started = webgemcli::local_http::post_json::<Value>(
        gateway.port,
        "/local/tasks",
        &json!({"prompt": "Leave the managed task unclaimed", "managed": {}}),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let id = started["task_id"].as_str().unwrap();
    let lease_path = gateway.runtime_dir().join("isolation_lease.json");
    let mut lease: webgemcli::runtime_state::Lease =
        serde_json::from_slice(&fs::read(&lease_path).unwrap()).unwrap();
    assert!(lease.worker_pid.is_none());
    assert!(!lease.orphaned());
    lease.expires_at = webgemcli::clock::Utc::now() - webgemcli::clock::TimeDelta::seconds(1);
    webgemcli::runtime_state::write_json(&lease_path, &lease).unwrap();

    wait_for_lease_release(&lease_path).await;
    let task = get_json::<Value>(
        gateway.port,
        &format!("/local/tasks/{id}"),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(task["task"]["status"], "timed_out");
    assert_eq!(task["delegate_report"]["status"], "timed_out");
}

fn read_full_report(report: &Value) -> Value {
    let path = report["report_path"].as_str().expect("full report path");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn assert_recovered_report(report: &Value, requested: &std::path::Path, contents: &str) -> Value {
    let full = read_full_report(report);
    let path = std::path::Path::new(report["report_path"].as_str().unwrap());
    assert_ne!(path, requested);
    assert_eq!(full["report_path"], report["report_path"]);
    assert_eq!(full["partial_output"], true);
    assert_eq!(full["web_reply_excerpt"], contents);
    assert_eq!(full["blockers"], report["blockers"]);
    let blocker = report["blockers"][0].as_str().unwrap();
    assert!(blocker.contains("Could not save report"), "{blocker}");
    assert!(blocker.contains(requested.to_str().unwrap()), "{blocker}");
    full
}

#[tokio::test]
async fn delegate_preflight_failures_return_exit_code_one() {
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "test".into(),
        "--port".into(),
        free_port().to_string(),
        "--cdp-port".into(),
        free_port().to_string(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot reach gateway"));
    let err_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["exit_code"], 10);
    assert_eq!(err_json["reason"], "gateway_unreachable");

    let gw_ok = GatewayGuard::spawn().await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "test".into(),
        "--port".into(),
        gw_ok.port.to_string(),
        "--cdp-port".into(),
        free_port().to_string(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(12));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Chrome CDP"));
    let err_json2: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json2["ok"], false);
    assert_eq!(err_json2["exit_code"], 12);
    assert_eq!(err_json2["reason"], "cdp_unavailable");
}

#[tokio::test]
async fn delegate_new_chat_continue_markdown_and_selectors_work() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, inserted) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;

    let sel_file = gw._dir.path().join("selectors.toml");
    fs::write(
        &sel_file,
        "input = ['div.ql-editor[contenteditable=\"true\"]']\n",
    )
    .unwrap();

    // 1. --new-chat with --mention, --constraint, --acceptance, --context-file, --selectors
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Implement X".into(),
        "--constraint".into(),
        "pure rust".into(),
        "--acceptance-note".into(),
        "tests pass".into(),
        "--context-file".into(),
        "src/lib.rs".into(),
        "--selectors".into(),
        sel_file.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--new-chat".into(),
        "--timeout-sec".into(),
        "15".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert!(
        out.stdout.len() <= 3072,
        "compact stdout exceeded 3072 bytes: {}",
        out.stdout.len()
    );
    let report_path = report["report_path"]
        .as_str()
        .expect("delegate must write report_path");
    assert!(report.get("ledger_summary").is_none());
    assert!(report.get("verification").is_none());
    let full_report: Value =
        serde_json::from_slice(&fs::read(report_path).expect("report_path file must exist"))
            .expect("full report must be valid JSON");
    assert_eq!(full_report["task_id"], report["task_id"]);
    assert!(full_report.get("ledger_summary").is_some());
    assert!(full_report.get("acceptance_history").is_some());
    assert!(gw.active_task_id().await.is_none());
    assert!(inserted.lock().unwrap().iter().any(|s| s == "@"));

    // 2. --continue with --format markdown skips @ mention
    inserted.lock().unwrap().clear();
    let out2 = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Follow up review".into(),
        "--review-feedback".into(),
        "Tighten error handling".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--continue".into(),
        "--timeout-sec".into(),
        "15".into(),
        "--format".into(),
        "markdown".into(),
    ])
    .await;
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(String::from_utf8_lossy(&out2.stdout).contains("## webGEMcli Delegate Report"));
    assert!(!inserted.lock().unwrap().iter().any(|s| s == "@"));
}

#[tokio::test]
async fn login_approval_and_timeout_exit_cleanly_without_leaking_active_task() {
    // 1. Login redirect -> exit 4, no ghost task
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::LoginRedirect).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Check".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(4));
    assert!(
        gw.active_task_id().await.is_none(),
        "login redirect must finalize task"
    );

    let blocked_parent = gw._dir.path().join("blocked-report-parent");
    fs::write(&blocked_parent, "not a directory").unwrap();
    let report_path = blocked_parent.join("report.json");

    // 2. An approval card during an MCP acceptance call exits with needs_human at once.
    let (cdp_port2, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::ApprovalCard).await;
    let long_acceptance = "sleep 15";
    let out2 = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Needs approval".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port2.to_string(),
        "--acceptance".into(),
        long_acceptance.into(),
        "--no-auto-approve".into(),
        "--report-path".into(),
        report_path.display().to_string(),
        "--format".into(),
        "json".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        out2.status.code(),
        Some(4),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let stderr = String::from_utf8_lossy(&out2.stderr);
    let notice = "\x07[webGEMcli] Action required: Gemini Web is showing an Allow/Deny approval card. Switch to the debug Chrome window to approve or deny.";
    assert_eq!(stderr.lines().filter(|line| *line == notice).count(), 1);
    let report: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(report["exit_code"], 4);
    assert_eq!(report["status"], "needs_human");
    assert_recovered_report(&report, &report_path, APPROVAL_PARTIAL);
    let task_id = report["task_id"].as_str().unwrap();
    let snapshot: Value = get_json(
        gw.port,
        &format!("/local/tasks/{task_id}"),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(snapshot["task"]["status"], "needs_human");
    assert!(
        snapshot["mcp_heartbeat"]["in_flight_calls"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        gw.active_task_id().await.is_none(),
        "approval card must finalize task"
    );

    // 3. Timeout (--timeout-sec 5) -> exit 5, no ghost task
    let (cdp_port3, _) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::TimeoutGenerating).await;
    let out3 = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Slow task".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port3.to_string(),
        "--report-path".into(),
        report_path.display().to_string(),
        "--timeout-sec".into(),
        "5".into(),
    ])
    .await;
    assert_eq!(out3.status.code(), Some(5));
    let report: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_recovered_report(&report, &report_path, TIMEOUT_PARTIAL);
    assert!(
        gw.active_task_id().await.is_none(),
        "timeout must finalize task"
    );
}

#[tokio::test]
async fn approval_card_is_auto_approved_by_default_and_falls_back_without_a_control() {
    let gw = GatewayGuard::spawn().await;
    let acceptance = "sleep 5";
    let delegate_args = |cdp_port: u16| -> Vec<String> {
        vec![
            "delegate".into(),
            "--prompt".into(),
            "Edit with approval".into(),
            "--port".into(),
            gw.port.to_string(),
            "--cdp-port".into(),
            cdp_port.to_string(),
            "--acceptance".into(),
            acceptance.into(),
            "--format".into(),
            "json".into(),
            "--timeout-sec".into(),
            "30".into(),
        ]
    };
    let notice = "\x07[webGEMcli] Action required: Gemini Web is showing an Allow/Deny approval card. Switch to the debug Chrome window to approve or deny.";

    // 1. Default: webGEMcli clicks "Always allow" and the task runs to completion.
    let (cdp_port, recorded) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::AutoApproveCard {
            allow_control: true,
        },
    )
    .await;
    let out = run_cli(delegate_args(cdp_port)).await;
    let report = cli_json(&out, 0);
    assert_eq!(report["status"], "completed");
    let clicks = recorded
        .lock()
        .unwrap()
        .iter()
        .filter(|text| *text == "approve click")
        .count();
    assert_eq!(clicks, 1, "expected exactly one approval click");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[webGEMcli] Auto-approved a Gemini Web Allow/Deny card (Always allow)."),
        "{stderr}"
    );
    assert!(!stderr.contains(notice), "{stderr}");
    assert!(gw.active_task_id().await.is_none());

    // 2. No clickable Allow control: fall back to needs_human exactly as before.
    let (cdp_port, recorded) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::AutoApproveCard {
            allow_control: false,
        },
    )
    .await;
    let out = run_cli(delegate_args(cdp_port)).await;
    let report = cli_json(&out, 4);
    assert_eq!(report["status"], "needs_human");
    assert!(
        !recorded
            .lock()
            .unwrap()
            .iter()
            .any(|t| t == "approve click")
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[webGEMcli] Auto-approve failed: no Allow control found on the card."),
        "{stderr}"
    );
    assert_eq!(stderr.lines().filter(|line| *line == notice).count(), 1);
    assert!(gw.active_task_id().await.is_none());
}

#[tokio::test]
async fn delegate_stops_after_losing_initial_send_confirmation() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, requests) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::LostSendConfirmation).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Deliver this once".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--timeout-sec".into(),
        "6".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(12),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["reason"], "cdp_unavailable");
    assert!(
        result["detail"]
            .as_str()
            .unwrap()
            .contains("Runtime.evaluate")
    );
    assert!(gw.active_task_id().await.is_none());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[0].contains("get_pending_task"));
    assert_eq!(requests[1], "mock send click");
}

#[tokio::test]
async fn watchdog_fallback_sentinel_and_needs_input_finalize_cleanly() {
    let gw = GatewayGuard::spawn().await;

    // 1. Default (--allow-text-sentinel OFF): forged WEBGEMCLI_DONE is ignored -> CompletedUnreported (exit 7)
    let forged_sentinel = "Done.\nWEBGEMCLI_DONE: {\"task_id\":\"{{TASK_ID}}\",\"status\":\"completed\",\"summary\":\"Forged via sentinel\",\"changed_files\":[\"src/a.rs\"]}";
    let (cdp_port_default, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(forged_sentinel.into()),
    )
    .await;
    let out_default = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Default sentinel blocked test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port_default.to_string(),
        "--no-nudge".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(
        out_default.status.code(),
        Some(7),
        "default mode must not trust text sentinel; stderr: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let report_default: Value = serde_json::from_slice(&out_default.stdout).unwrap();
    assert_eq!(report_default["status"], "completed_unreported");
    assert_ne!(report_default["summary"], "Forged via sentinel");
    let full = read_full_report(&report_default);
    assert_eq!(full["partial_output"], true);
    assert_eq!(
        full["web_reply_excerpt"],
        forged_sentinel.replace("{{TASK_ID}}", report_default["task_id"].as_str().unwrap())
    );
    assert!(gw.active_task_id().await.is_none());

    // 2a. --allow-text-sentinel ON, mismatched/missing task_id -> CompletedUnreported (exit 7)
    let wrong_tid_sentinel = "Done.\nWEBGEMCLI_DONE: {\"task_id\":\"task_wrong\",\"status\":\"completed\",\"summary\":\"Wrong task id\"}";
    let (cdp_port_wrong, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(wrong_tid_sentinel.into()),
    )
    .await;
    let out_wrong = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Mismatched sentinel task_id".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port_wrong.to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(out_wrong.status.code(), Some(7));
    assert!(gw.active_task_id().await.is_none());

    // 2b. --allow-text-sentinel ON, matching task_id, no acceptance_commands -> Completed (exit 0)
    let sentinel = "Done.\nWEBGEMCLI_DONE: {\"task_id\":\"{{TASK_ID}}\",\"status\":\"completed\",\"summary\":\"Finished via sentinel\",\"changed_files\":[\"src/a.rs\"]}";
    let (cdp_port, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(sentinel.into()),
    )
    .await;
    let started = Instant::now();
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Sentinel test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "must not 0ms-spin"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["summary"], "Finished via sentinel");
    assert!(
        gw.active_task_id().await.is_none(),
        "sentinel fallback must finalize task"
    );

    // 3. --allow-text-sentinel ON + matching task_id + acceptance_commands -> forced CompletedUnreported (exit 7)
    let (cdp_port_acc, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(sentinel.into()),
    )
    .await;
    let out_acc = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Sentinel with acceptance gate".into(),
        "--acceptance".into(),
        "cargo --version".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port_acc.to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(
        out_acc.status.code(),
        Some(7),
        "acceptance gate must not be bypassed by sentinel; stderr: {}",
        String::from_utf8_lossy(&out_acc.stderr)
    );
    let report_acc: Value = serde_json::from_slice(&out_acc.stdout).unwrap();
    assert_eq!(report_acc["status"], "completed_unreported");
    assert_eq!(report_acc["acceptance_passed"], false);
    assert!(
        report_acc["risk_points"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.contains("acceptance gate did not run"))),
        "missing risk_points notice: {report_acc}"
    );
    assert!(
        report_acc["blockers"].as_array().unwrap().iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("acceptance gate did not run"))),
        "missing blockers notice: {report_acc}"
    );
    assert!(gw.active_task_id().await.is_none());

    // Heuristic NeedsInput -> exit 3, no ghost task
    let (cdp_port2, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply("Which target file should I edit?".into()),
    )
    .await;
    let out2 = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Ambiguous task".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port2.to_string(),
        "--no-nudge".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(
        out2.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        gw.active_task_id().await.is_none(),
        "needs_input fallback must finalize task"
    );
}

async fn verify_nonce_case(template: &str, case: NonceCase) {
    let gw = GatewayGuard::spawn().await;
    let report_path = gw._dir.path().join("custom/nonce-report.json");
    let checkpoint_blocked = matches!(case, NonceCase::CheckpointBlocked);
    if checkpoint_blocked {
        fs::write(report_path.parent().unwrap(), "not a directory").unwrap();
    }
    let (cdp_port, inserted) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::NonceReply {
            case,
            report_path: report_path.clone(),
        },
    )
    .await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Find the project's entry point".into(),
        "--template".into(),
        template.into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--report-path".into(),
        report_path.display().to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "25".into(),
    ])
    .await;
    let invalid = checkpoint_blocked || matches!(case, NonceCase::InvalidAfterRetry);
    assert_eq!(
        out.status.code(),
        Some(if invalid { 7 } else { 0 }),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let full = if checkpoint_blocked {
        assert_recovered_report(&report, &report_path, FIRST_UNWRAPPED_REPLY)
    } else {
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap()
    };
    let task_id = report["task_id"].as_str().unwrap();
    let snapshot: Value = get_json(
        gw.port,
        &format!("/local/tasks/{task_id}"),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let nonce = snapshot["task"]["nonce"].as_str().unwrap();
    assert_eq!(snapshot["mcp_heartbeat"]["total_calls_for_task"], 1);
    assert_eq!(
        snapshot["mcp_heartbeat"]["last_tool_name"],
        "get_pending_task"
    );
    assert!(gw.active_task_id().await.is_none());
    if checkpoint_blocked {
        assert_eq!(snapshot["task"]["status"], "completed_unreported");
        assert_eq!(snapshot["task"]["report"]["blockers"], full["blockers"]);
    } else if invalid {
        assert_eq!(snapshot["task"]["status"], "completed_unreported");
        assert_eq!(full["partial_output"], true);
        assert_eq!(
            full["web_reply_excerpt"],
            format!("[[[GL_RESULT_{nonce}]]]\n{SECOND_UNWRAPPED_REPLY}")
        );
        assert!(
            full["risk_points"][0]
                .as_str()
                .unwrap()
                .contains("after one follow-up")
        );
        assert_eq!(
            snapshot["task"]["report"]["risk_points"],
            full["risk_points"]
        );
    } else {
        assert_eq!(snapshot["task"]["status"], "completed");
        assert_eq!(snapshot["task"]["report"]["summary"], WRAPPED_RESULT);
        assert_eq!(full["summary"], WRAPPED_RESULT);
        assert!(full.get("partial_output").is_none());
    }

    let prompts = inserted.lock().unwrap();
    assert!(!prompts[0].contains("report_task_done"), "{prompts:?}");
    assert!(!prompts[0].contains("WEBGEMCLI_DONE"), "{prompts:?}");
    if checkpoint_blocked || matches!(case, NonceCase::Valid) {
        assert_eq!(prompts.len(), 1, "{prompts:?}");
    } else {
        assert_eq!(prompts.len(), 2, "{prompts:?}");
        assert_eq!(
            prompts[1],
            format!(
                "Please resend the same result wrapped with [[[GL_RESULT_{nonce}]]] and [[[END_GL_RESULT_{nonce}]]]."
            )
        );
    }
}

#[tokio::test]
async fn recon_completes_from_the_nonce_delimited_response() {
    verify_nonce_case("recon", NonceCase::Valid).await;
}

#[tokio::test]
async fn review_recovers_a_nonce_delimited_response_after_one_follow_up() {
    verify_nonce_case("review", NonceCase::ValidAfterRetry).await;
}

#[tokio::test]
async fn recon_saves_partial_output_when_the_nonce_reply_still_lacks_closure() {
    verify_nonce_case("recon", NonceCase::InvalidAfterRetry).await;
}

#[tokio::test]
async fn recon_preserves_raw_reply_without_follow_up_when_checkpoint_is_blocked() {
    verify_nonce_case("recon", NonceCase::CheckpointBlocked).await;
}

#[tokio::test]
async fn recon_sentinel_fallback_honors_flag_and_task_id() {
    let gw = GatewayGuard::spawn().await;
    let matching_reply = "Findings summary.\nWEBGEMCLI_DONE: {\"task_id\":\"{{TASK_ID}}\",\"status\":\"completed\",\"summary\":\"Recon sentinel summary\"}\n<<>>\nComplete";

    // 1. With --allow-text-sentinel and matching task_id -> exit 0, preserves summary/status.
    let (cdp_ok, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(matching_reply.into()),
    )
    .await;
    let ok_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Recon sentinel test".into(),
        "--template".into(),
        "recon".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_ok.to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_rep: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_rep["status"], "completed");
    assert_eq!(ok_rep["summary"], "Recon sentinel summary");
    assert!(gw.active_task_id().await.is_none());

    // 2. Without --allow-text-sentinel -> fail closed, exit 7.
    let (cdp_disabled, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(matching_reply.into()),
    )
    .await;
    let disabled_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Recon sentinel disabled".into(),
        "--template".into(),
        "recon".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_disabled.to_string(),
        "--no-nudge".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(disabled_out.status.code(), Some(7));
    assert!(gw.active_task_id().await.is_none());

    // 3. With --allow-text-sentinel but wrong task_id -> fail closed, exit 7.
    let wrong_reply = "Findings summary.\nWEBGEMCLI_DONE: {\"task_id\":\"t_wrong_id\",\"status\":\"completed\",\"summary\":\"Wrong\"}\n<<>>\nComplete";
    let (cdp_wrong, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackReply(wrong_reply.into()),
    )
    .await;
    let wrong_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Recon sentinel wrong id".into(),
        "--template".into(),
        "recon".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_wrong.to_string(),
        "--no-nudge".into(),
        "--allow-text-sentinel".into(),
        "--timeout-sec".into(),
        "20".into(),
    ])
    .await;
    assert_eq!(wrong_out.status.code(), Some(7));
    assert!(gw.active_task_id().await.is_none());
}

#[tokio::test]
async fn cross_review_approval_exits_four_and_links_to_the_review_partial_report() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, _) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::CrossReviewApprovalCard).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Update the implementation".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--cross-review".into(),
        "--no-auto-approve".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["exit_reason"], "needs_human");
    assert_eq!(report["review"]["status"], "needs_human");
    let primary = read_full_report(&report);
    assert_eq!(primary["status"], "completed");
    assert_eq!(primary["exit_code"], 4);
    let path = report["review"]["review_report_path"].as_str().unwrap();
    let review: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(review["status"], "needs_human");
    assert_eq!(review["partial_output"], true);
    assert_eq!(review["web_reply_excerpt"], APPROVAL_PARTIAL);
    assert!(gw.active_task_id().await.is_none());
}

#[tokio::test]
async fn task_subcommands_and_bounded_json_work() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;

    let probe = run_cli(vec![
        "task".into(),
        "probe-cdp".into(),
        "--cdp-port".into(),
        cdp_port.to_string(),
    ])
    .await;
    assert_eq!(probe.status.code(), Some(0));
    let probe_json: Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(probe_json["gemini_tab_found"], true);

    let sub = run_cli(vec![
        "task".into(),
        "submit".into(),
        "--port".into(),
        gw.port.to_string(),
        "--prompt".into(),
        "CLI submit".into(),
    ])
    .await;
    assert_eq!(sub.status.code(), Some(0));
    let tid = serde_json::from_slice::<Value>(&sub.stdout).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let st = run_cli(vec![
        "task".into(),
        "status".into(),
        "--port".into(),
        gw.port.to_string(),
        tid.clone(),
    ])
    .await;
    assert_eq!(st.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&st.stdout).unwrap()["task"]["status"],
        "pending"
    );

    let cancel = run_cli(vec![
        "task".into(),
        "cancel".into(),
        "--port".into(),
        gw.port.to_string(),
        tid,
    ])
    .await;
    assert_eq!(cancel.status.code(), Some(0));
    assert!(gw.active_task_id().await.is_none());

    // Oversized report must still serialize to valid JSON <= 3072 bytes
    let huge = DelegateReport {
        task_id: "task_big".into(),
        status: TaskStatus::Completed,
        exit_code: 0,
        exit_reason: "completed".into(),
        duration_ms: 100,
        mcp_tool_calls: 5,
        chat_url: Some("https://gemini.google.com/app/1".into()),
        ui_mode: Some("task".into()),
        web_model: Some("Hydrogen".into()),
        requested_models: vec!["Hydrogen".into(), "Pro".into()],
        report_path: Some("D:/ws/.mcp-trash/reports/task_big.json".into()),
        acceptance_passed: Some(true),
        acceptance_attempts: 1,
        acceptance_summary: vec!["cargo test => PASS (exit=0, 120ms)".into()],
        summary: "S".repeat(20_000),
        changed_files: vec!["a.rs".into()],
        git_diff_stat: "D".repeat(20_000),
        risk_points: vec!["R".repeat(500)],
        questions: vec![],
        blockers: vec![],
        partial_output: false,
        web_reply_excerpt: Some("W".repeat(20_000)),
        action_required: None,
        review: None,
        isolation: None,
        retry_after_sec: None,
        steering: Some(SteeringSummary {
            count: 8,
            delivered: 3,
            messages: (0..4)
                .map(|_| SteeringItem {
                    text: "M".repeat(120),
                    via: Some(SteerVia::Chat),
                })
                .collect(),
        }),
    };
    let encoded = serialize_bounded_json(&huge, 3072);
    assert!(encoded.len() <= 3072, "len={}", encoded.len());
    let parsed: Value =
        serde_json::from_str(&encoded).expect("bounded JSON must remain valid JSON");
    assert_eq!(parsed["task_id"], "task_big");
    assert_eq!(parsed["exit_code"], 0);
    assert_eq!(parsed["acceptance_passed"], true);
    assert_eq!(
        parsed["report_path"],
        "D:/ws/.mcp-trash/reports/task_big.json"
    );
    assert_eq!(parsed["steering"]["count"], 8, "{parsed}");
    assert_eq!(parsed["steering"]["delivered"], 3, "{parsed}");
}

#[tokio::test]
async fn delegate_enforces_task_mode_and_hydrogen_model_fail_closed() {
    let gw = GatewayGuard::spawn().await;

    // 1. Wrong mode/model that refuses to switch MUST fail closed without sending any prompt.
    let (bad_cdp, bad_inserted) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::WrongModeChatNeon).await;
    let rejected = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "must not send to neon".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        bad_cdp.to_string(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Hydrogen".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(rejected.status.code(), Some(13));
    let rej_json: Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rej_json["ok"], false);
    assert_eq!(rej_json["exit_code"], 13);
    assert_eq!(rej_json["reason"], "gate_mismatch");
    assert!(
        bad_inserted.lock().unwrap().is_empty(),
        "must never insert prompt text when UI mode/model gate fails"
    );
    assert!(
        gw.active_task_id().await.is_none(),
        "rejected task must be cleanly cancelled on the task bus"
    );

    // 2. Matching Task + Hydrogen passes gate and records both in report.
    let (good_cdp, _good_inserted) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalTaskHydrogen).await;
    let ok = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "run on task + hydrogen".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        good_cdp.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Hydrogen".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let report: Value = serde_json::from_slice(&ok.stdout).expect("valid json report");
    assert_eq!(report["ui_mode"], "task");
    assert_eq!(report["web_model"], "Hydrogen");

    // 3. A fresh Chat page must switch and verify Task before inserting any prompt.
    let (switch_cdp, switched_input) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::SwitchChatToTask).await;
    let switched = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "switch before sending".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        switch_cdp.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Hydrogen".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        switched.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&switched.stderr)
    );
    let sent: Value = serde_json::from_slice(&switched.stdout).expect("valid switched report");
    assert_eq!(sent["ui_mode"], "task");
    let actions = switched_input.lock().unwrap();
    let click = actions
        .iter()
        .position(|action| action == "mode click")
        .unwrap();
    let prompt = actions
        .iter()
        .position(|action| action.contains("task_id=\""))
        .unwrap();
    assert!(
        click < prompt,
        "mode switch must precede prompt insertion: {actions:?}"
    );
}

#[tokio::test]
async fn cli_version_and_watchdog_session_url_update_work() {
    for flag in ["--version", "-V"] {
        let out = run_cli(vec![flag.into()]).await;
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("webgemcli {}", env!("CARGO_PKG_VERSION"))),
            "unexpected {flag} output: {stdout}"
        );
    }

    let gw = GatewayGuard::spawn().await;
    let (cdp_port, _) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::RedirectToSpecificChat).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "verify session url writeback".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--new-chat".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("valid json report");
    assert_eq!(
        report["chat_url"],
        "https://gemini.google.com/app/9f3eb000901ad530"
    );
    let saved: Value = serde_json::from_slice(
        &fs::read(gw._dir.path().join("root/.mcp-trash/delegate-session.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        saved["chat_url"],
        "https://gemini.google.com/app/9f3eb000901ad530"
    );
}

#[tokio::test]
async fn delegate_with_workspace_flag_auto_switches_gateway_before_submit() {
    let gw = GatewayGuard::spawn().await;
    let target_ws = gw._dir.path().join("other_project");
    fs::create_dir_all(&target_ws).unwrap();

    let (cdp_port, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Run in switched workspace".into(),
        "--workspace".into(),
        target_ws.display().to_string(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--new-chat".into(),
        "--timeout-sec".into(),
        "15".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let health: Value = get_json(gw.port, "/health", Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        health["root"].as_str().unwrap().ends_with("other_project"),
        "{health}"
    );
    assert!(target_ws.join(".mcp-trash/delegate-session.json").is_file());
}

#[tokio::test]
async fn delegate_writes_full_report_to_custom_report_path() {
    let gw = GatewayGuard::spawn().await;
    let custom_report = gw._dir.path().join("custom/report.json");
    let (cdp_port, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;
    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Custom report path test".into(),
        "--report-path".into(),
        custom_report.display().to_string(),
        "--max-stdout-bytes".into(),
        "2048".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "webgemcli".into(),
        "--new-chat".into(),
        "--timeout-sec".into(),
        "15".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.len() <= 2048, "len={}", out.stdout.len());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(custom_report.is_file(), "custom report_path must exist");
    let full: Value = serde_json::from_slice(&fs::read(&custom_report).unwrap()).unwrap();
    assert_eq!(full["task_id"], report["task_id"]);
    assert_eq!(full["verification"], "cargo check ok");
}

#[tokio::test]
async fn candidate_model_fallback_cross_review_and_batch_queue_work() {
    let gw = GatewayGuard::spawn().await;

    // 1. Candidate model fallback: Hydrogen missing, Pro available -> falls back to Pro, exit 0.
    let (fb_cdp, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::FallbackModelPro).await;
    let fb_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "fallback model test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        fb_cdp.to_string(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Hydrogen,Pro".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        fb_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fb_out.stderr)
    );
    let fb_rep: Value = serde_json::from_slice(&fb_out.stdout).unwrap();
    assert_eq!(fb_rep["web_model"], "Pro");
    assert_eq!(fb_rep["requested_models"], json!(["Hydrogen", "Pro"]));

    // 1b. Disabled Carbon skipped -> falls back cleanly to Neon, exit 0.
    let (fb_carbon_cdp, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackModelCarbonDisabledNeon,
    )
    .await;
    let fb_carbon_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "fallback disabled carbon test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        fb_carbon_cdp.to_string(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Carbon,Neon,Hydrogen".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        fb_carbon_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fb_carbon_out.stderr)
    );
    let fb_carbon_rep: Value = serde_json::from_slice(&fb_carbon_out.stdout).unwrap();
    assert_eq!(fb_carbon_rep["web_model"], "Neon");

    // 1c. Unswitchable Carbon + unavailable Neon -> falls back to already-active Hydrogen, exit 0.
    let (fb_active_cdp, _) = spawn_mock_chrome(
        gw.port,
        gw.key.clone(),
        MockMode::FallbackModelAlreadyActiveHydrogen,
    )
    .await;
    let fb_active_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "fallback already active hydrogen test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        fb_active_cdp.to_string(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Carbon,Neon,Hydrogen".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        fb_active_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fb_active_out.stderr)
    );
    let fb_active_rep: Value = serde_json::from_slice(&fb_active_out.stdout).unwrap();
    assert_eq!(fb_active_rep["web_model"], "Hydrogen");

    // 2. Cross-review APPROVE: exit 0, primary session URL NOT overwritten by review session.
    let (rev_ok_cdp, _) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::CrossReviewApprove).await;
    let rev_ok_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "cross review approve test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        rev_ok_cdp.to_string(),
        "--cross-review".into(),
        "--fail-on-review-blocker".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(
        rev_ok_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&rev_ok_out.stderr)
    );
    assert!(rev_ok_out.stdout.len() <= 3072);
    let rev_ok_rep: Value = serde_json::from_slice(&rev_ok_out.stdout).unwrap();
    assert_eq!(rev_ok_rep["review"]["verdict"], "APPROVE");
    let rev_stderr = String::from_utf8_lossy(&rev_ok_out.stderr);
    assert!(
        rev_stderr
            .lines()
            .any(|line| line.starts_with("[review] [")),
        "{rev_stderr}"
    );
    let saved_sess: Value = serde_json::from_slice(
        &fs::read(gw._dir.path().join("root/.mcp-trash/delegate-session.json")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        saved_sess["chat_url"],
        "https://gemini.google.com/app/review_session_999"
    );

    // 3. Cross-review BLOCKER + --fail-on-review-blocker -> exit 14.
    let (rev_blk_cdp, _) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::CrossReviewBlocker).await;
    let rev_blk_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "cross review blocker test".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        rev_blk_cdp.to_string(),
        "--cross-review".into(),
        "--fail-on-review-blocker".into(),
        "--timeout-sec".into(),
        "15".into(),
    ])
    .await;
    assert_eq!(rev_blk_out.status.code(), Some(14));
    assert!(rev_blk_out.stdout.len() <= 3072);
    let rev_blk_rep: Value = serde_json::from_slice(&rev_blk_out.stdout).unwrap();
    assert_eq!(rev_blk_rep["exit_code"], 14);
    assert_eq!(rev_blk_rep["exit_reason"], "review_rejected");
    assert_eq!(rev_blk_rep["review"]["verdict"], "CHANGES_REQUESTED");
    assert_eq!(rev_blk_rep["review"]["blocker_count"], 1);

    // 4. Batch queue: invalid manifest -> exit 1.
    let bad_manifest = gw._dir.path().join("bad_batch.json");
    fs::write(&bad_manifest, r#"{"tasks":[]}"#).unwrap();
    let bad_batch_out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        bad_manifest.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        rev_ok_cdp.to_string(),
    ])
    .await;
    assert_eq!(bad_batch_out.status.code(), Some(1));

    // 5. Batch queue: 2 tasks sequential success -> exit 0, report persisted, <= 3072B.
    let ok_manifest = gw._dir.path().join("ok_batch.json");
    fs::write(
        &ok_manifest,
        json!({
            "batch_id": "batch_e2e_ok",
            "tasks": [
                { "id": "step1", "prompt": "First batch task", "timeout_sec": 15 },
                { "id": "step2", "prompt": "Second batch task", "timeout_sec": 15 }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let (batch_cdp, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;
    let ok_batch_out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        ok_manifest.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        batch_cdp.to_string(),
    ])
    .await;
    assert_eq!(
        ok_batch_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok_batch_out.stderr)
    );
    assert!(ok_batch_out.stdout.len() <= 3072);
    let batch_rep: Value = serde_json::from_slice(&ok_batch_out.stdout).unwrap();
    assert_eq!(batch_rep["batch_id"], "batch_e2e_ok");
    let batch_stderr = String::from_utf8_lossy(&ok_batch_out.stderr);
    for item in ["step1", "step2"] {
        assert!(
            batch_stderr
                .lines()
                .any(|line| line.starts_with(&format!("[{item}] ["))
                    && line.contains("status    completed")),
            "{batch_stderr}"
        );
    }
    assert_eq!(batch_rep["succeeded"], 2);
    assert_eq!(batch_rep["failed"], 0);
    assert_eq!(batch_rep["skipped"], 0);
    let batch_report_path = batch_rep["report_path"].as_str().unwrap();
    assert!(fs::metadata(batch_report_path).is_ok());

    // 6. Batch queue: blocking NeedsHuman(4) aborts remaining items as skipped.
    let (human_cdp, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::LoginRedirect).await;
    let abort_manifest = gw._dir.path().join("abort_batch.json");
    fs::write(
        &abort_manifest,
        json!({
            "stop_on_error": false,
            "tasks": [
                { "id": "hit_login", "prompt": "Needs login", "timeout_sec": 15 },
                { "id": "should_skip", "prompt": "Never runs", "timeout_sec": 15 }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let abort_out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        abort_manifest.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        human_cdp.to_string(),
    ])
    .await;
    assert_eq!(abort_out.status.code(), Some(4));
    let abort_rep: Value = serde_json::from_slice(&abort_out.stdout).unwrap();
    assert_eq!(abort_rep["status"], "aborted");
    assert_eq!(abort_rep["skipped"], 1);
    assert_eq!(abort_rep["items"][1]["status"], "skipped");
}

#[tokio::test]
async fn doctor_subcommand_reports_all_states_and_formats() {
    let gw_ok = GatewayGuard::spawn().await;
    let (cdp_ok, _) =
        spawn_mock_chrome(gw_ok.port, gw_ok.key.clone(), MockMode::NormalTaskHydrogen).await;

    // 1. All green -> exit 0, JSON ok: true, ui_mode & web_model observed.
    let ok_out = run_cli(vec![
        "doctor".into(),
        "--port".into(),
        gw_ok.port.to_string(),
        "--cdp-port".into(),
        cdp_ok.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["ok"], true);
    let input_check = ok_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "gemini_input")
        .unwrap();
    assert_eq!(input_check["status"], "pass");
    assert!(
        input_check["detail"]
            .as_str()
            .unwrap()
            .contains("ui_mode=task")
    );
    assert!(
        input_check["detail"]
            .as_str()
            .unwrap()
            .contains("web_model=Hydrogen")
    );

    // 3. Unreachable CDP -> fail + Chrome 136 --user-data-dir hint, exit 1.
    let dead_cdp_port = free_port();
    let dead_cdp_out = run_cli(vec![
        "doctor".into(),
        "--port".into(),
        gw_ok.port.to_string(),
        "--cdp-port".into(),
        dead_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(dead_cdp_out.status.code(), Some(1));
    let dead_cdp_json: Value = serde_json::from_slice(&dead_cdp_out.stdout).unwrap();
    let cdp_check = dead_cdp_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "cdp_connection")
        .unwrap();
    assert_eq!(cdp_check["status"], "fail");
    assert!(
        cdp_check["hint"]
            .as_str()
            .unwrap()
            .contains("--user-data-dir")
    );

    // 4. --skip-cdp -> CDP checks skipped, exit 0.
    let skip_out = run_cli(vec![
        "doctor".into(),
        "--port".into(),
        gw_ok.port.to_string(),
        "--skip-cdp".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(skip_out.status.code(), Some(0));
    let skip_json: Value = serde_json::from_slice(&skip_out.stdout).unwrap();
    assert_eq!(skip_json["ok"], true);
    let skip_checks = skip_json["checks"].as_array().unwrap();
    let gateway = skip_checks.iter().find(|c| c["name"] == "gateway").unwrap();
    assert_eq!(gateway["status"], "pass");
    let tunnel = skip_checks.iter().find(|c| c["name"] == "tunnel").unwrap();
    match tunnel["status"].as_str() {
        Some("pass") => {
            assert!(skip_json["tunnel"]["metrics_port"].is_u64());
            assert_eq!(skip_json["tunnel"]["ready_status"], 200);
            assert!(skip_json["tunnel"]["ready_connections"].as_u64().unwrap() > 0);
        }
        Some("warn") => {
            if skip_json.get("tunnel").is_some() {
                assert!(tunnel["detail"].as_str().unwrap().contains("/ready"));
            }
            assert!(
                tunnel["hint"]
                    .as_str()
                    .unwrap()
                    .contains("public HTTPS tunnel")
            );
        }
        status => panic!("unexpected tunnel status: {status:?}"),
    }
    for name in [
        "cdp_connection",
        "gemini_tab",
        "gemini_language",
        "gemini_login",
        "gemini_input",
    ] {
        let check = skip_checks.iter().find(|c| c["name"] == name).unwrap();
        assert_eq!(check["status"], "skip", "{name}");
    }

    // 5. Text format output includes [PASS], [FAIL], and Hint:.
    let text_out = run_cli(vec![
        "doctor".into(),
        "--port".into(),
        gw_ok.port.to_string(),
        "--cdp-port".into(),
        dead_cdp_port.to_string(),
        "--format".into(),
        "text".into(),
    ])
    .await;
    assert_eq!(text_out.status.code(), Some(1));
    let text_str = String::from_utf8_lossy(&text_out.stdout);
    assert!(text_str.contains("[PASS] gateway:"));
    assert!(text_str.contains("[FAIL] cdp_connection:"));
    assert!(text_str.contains("Hint:"));
}

#[tokio::test]
async fn doctor_reports_gemini_language_without_failing_on_non_english_ui() {
    let gw = GatewayGuard::spawn().await;
    for (lang, expected) in [("en-US", "pass"), ("zh-CN", "warn")] {
        let (cdp_port, _) =
            spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::DoctorLanguage(lang)).await;
        let args = vec![
            "doctor".into(),
            "--port".into(),
            gw.port.to_string(),
            "--cdp-port".into(),
            cdp_port.to_string(),
        ];
        let mut json_args = args.clone();
        json_args.extend(["--format".into(), "json".into()]);
        let output = run_cli(json_args).await;
        assert_eq!(output.status.code(), Some(0));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["cdp"]["probe"]["page_lang"], lang);
        let language = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "gemini_language")
            .unwrap();
        assert_eq!(language["status"], expected);
        assert!(language["detail"].as_str().unwrap().contains(lang));
        if expected == "warn" {
            assert!(
                language["hint"]
                    .as_str()
                    .unwrap()
                    .contains("</> Developer Mode")
            );
            let output = run_cli(args).await;
            assert_eq!(output.status.code(), Some(0));
            let text = String::from_utf8(output.stdout).unwrap();
            let warnings = text
                .lines()
                .filter(|line| line.starts_with("[WARN] "))
                .count();
            assert!(warnings >= 1);
            assert!(text.contains("[WARN] gemini_language:"));
            assert!(text.contains("Summary: all required checks passed"));
            assert!(text.contains(&format!("warnings={warnings}).")));
        }
    }
}

#[tokio::test]
async fn install_rule_dry_run_and_output_install_the_same_rule() {
    let dir = TempDir::new().unwrap();
    let output_dir = dir.path().join("editor rules");
    let target = output_dir.join("delegation.mdc");
    let (script_name, mention_flag) = ("dispatch-delegate.sh", "--mention");
    let script = dir.path().join(script_name);
    fs::write(&script, "").unwrap();
    let args = vec![
        "install-rule".into(),
        "--agent".into(),
        "cursor".into(),
        "--mention".into(),
        "@MY".into(),
        "--dispatch-script".into(),
        script.display().to_string(),
        "--output".into(),
        target.display().to_string(),
    ];
    let mut dry_args = args.clone();
    dry_args.push("--dry-run".into());
    let dry_run = run_cli(dry_args).await;
    assert_eq!(dry_run.status.code(), Some(0));
    assert!(!output_dir.exists());
    let dry_text = String::from_utf8(dry_run.stdout).unwrap();
    let target_line = format!("Target: {}\n\n", target.display());
    let rendered = dry_text.strip_prefix(&target_line).unwrap();
    assert!(rendered.starts_with("---\ndescription:"));
    assert!(rendered.contains("alwaysApply: true"));
    assert!(rendered.contains(script.to_str().unwrap()));
    assert!(rendered.contains(&format!("{mention_flag} 'MY'")));

    let install = run_cli(args).await;
    assert_eq!(install.status.code(), Some(0));
    assert_eq!(fs::read_to_string(target).unwrap(), rendered);
}

#[tokio::test]
async fn new_chat_reuses_idle_fresh_app_tab_and_accepts_interactive_ready_state() {
    let gw = GatewayGuard::spawn().await;
    let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let new_tab_calls = Arc::new(Mutex::new(0usize));
    let activate_calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let interactive_probes_before_send = Arc::new(Mutex::new(0usize));

    let new_tab_calls_http = new_tab_calls.clone();
    let activate_calls_http = activate_calls.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let req_line = req.lines().next().unwrap_or("");
            if req_line.contains("/json/activate/") {
                activate_calls_http
                    .lock()
                    .unwrap()
                    .push(req_line.to_owned());
                let body = "Target activated";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                continue;
            }
            if req_line.contains("/json/new") {
                *new_tab_calls_http.lock().unwrap() += 1;
            }
            let existing_chat = json!({
                "id": "TAB_OLD_CHAT",
                "type": "page",
                "title": "Gemini",
                "url": "https://gemini.google.com/app/already_used_chat",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_OLD_CHAT")
            });
            let idle_fresh = json!({
                "id": "TAB_FRESH_IDLE",
                "type": "page",
                "title": "Google Gemini",
                "url": "https://gemini.google.com/app",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_FRESH_IDLE")
            });
            let body = if req_line.contains("/json/new") {
                idle_fresh.to_string()
            } else {
                json!([existing_chat, idle_fresh]).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let gw_port = gw.port;
    let gw_key = gw.key.clone();
    let interactive_probes_srv = interactive_probes_before_send.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            let gw_key = gw_key.clone();
            let interactive_probes_conn = interactive_probes_srv.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut sent = false;
                let mut inserted = false;
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req["id"].as_u64().unwrap();
                    let method = req["method"].as_str().unwrap_or("");
                    let result = match method {
                        "Input.insertText" => {
                            inserted = true;
                            let s = req["params"]["text"].as_str().unwrap_or("");
                            if let Some((_, rest)) = s.split_once("task_id=\"")
                                && let Some((tid, _)) = rest.split_once('"')
                            {
                                let tid = tid.to_owned();
                                let key = gw_key.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(80)).await;
                                    let nonce_replies = Mutex::new(None);
                                    respond_to_task(
                                        gw_port,
                                        &key,
                                        &tid,
                                        MockMode::NormalTaskHydrogen,
                                        &nonce_replies,
                                    )
                                    .await;
                                });
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = req["params"]["expression"].as_str().unwrap_or("");
                            let val = if expr.contains("login_redirect") {
                                if !inserted {
                                    *interactive_probes_conn.lock().unwrap() += 1;
                                }
                                json!({
                                    "url": "https://gemini.google.com/app",
                                    "page_lang": "en",
                                    "ready_state": "interactive",
                                    "logged_in": true,
                                    "login_redirect": false,
                                    "captcha_or_rate_limit": false,
                                    "input_ready": true,
                                    "send_enabled": true,
                                    "generating": false,
                                    "approval_card_visible": false,
                                    "reply_count": if sent { 1 } else { 0 },
                                    "last_reply_len": 0,
                                    "last_reply_fingerprint": 0,
                                    "last_reply_preview": "",
                                    "ui_mode": "task",
                                    "web_model": "Hydrogen"
                                })
                            } else if expr.contains("send_button") {
                                sent = true;
                                json!(true)
                            } else if expr.contains("mention_item") {
                                json!(false)
                            } else {
                                json!(true)
                            };
                            json!({ "result": { "value": val } })
                        }
                        _ => json!({}),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    let _ = ws.send(Message::Text(resp.into())).await;
                }
            });
        }
    });

    let task_dir = tempdir().unwrap();
    let task_file = task_dir.path().join("task.md");
    fs::write(&task_file, "Verify interactive landing page reuse").unwrap();
    let out = run_cli(vec![
        "delegate".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        http_port.to_string(),
        "--task-file".into(),
        task_file.to_str().unwrap().to_owned(),
        "--mention".into(),
        "MY".into(),
        "--ui-mode".into(),
        "task".into(),
        "--web-model".into(),
        "Hydrogen".into(),
        "--new-chat".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        *new_tab_calls.lock().unwrap(),
        0,
        "should reuse idle fresh /app tab without calling /json/new"
    );
    assert!(
        activate_calls
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("/json/activate/TAB_FRESH_IDLE")),
        "should activate reused tab"
    );
    // 1 probe from select_or_open_tab + at least 2 interactive probes in prepare_and_send.
    assert!(
        *interactive_probes_before_send.lock().unwrap() >= 3,
        "expected >= 2 interactive probes before sending even when gates are mounted"
    );
}

#[tokio::test]
async fn new_tab_ready_timeout_closes_leaked_tab_with_diagnostics() {
    let gw = GatewayGuard::spawn().await;
    let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let closed_tabs = Arc::new(Mutex::new(Vec::<String>::new()));

    let closed_tabs_http = closed_tabs.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let req_line = req.lines().next().unwrap_or("");
            if req_line.contains("/json/close/") {
                closed_tabs_http.lock().unwrap().push(req_line.to_owned());
                let body = "Target is closing";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                continue;
            }
            if req_line.contains("/json/activate/") {
                let body = "Target activated";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                continue;
            }
            let body = if req_line.contains("/json/new") {
                json!({
                    "id": "TAB_NEW_LEAK",
                    "type": "page",
                    "title": "Google Gemini",
                    "url": "https://gemini.google.com/app",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_NEW_LEAK")
                })
                .to_string()
            } else {
                // Only an already-used specific chat exists -> forces opening a new tab.
                json!([{
                    "id": "TAB_SPECIFIC",
                    "type": "page",
                    "title": "Gemini",
                    "url": "https://gemini.google.com/app/specific123",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_SPECIFIC")
                }])
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req["id"].as_u64().unwrap();
                    let method = req["method"].as_str().unwrap_or("");
                    let result = if method == "Runtime.evaluate" {
                        json!({
                            "result": {
                                "value": {
                                    "url": "https://gemini.google.com/app",
                                    "page_lang": "en",
                                    "ready_state": "interactive",
                                    "logged_in": true,
                                    "login_redirect": false,
                                    "captcha_or_rate_limit": false,
                                    "input_ready": false,
                                    "send_enabled": false,
                                    "generating": false,
                                    "approval_card_visible": false,
                                    "reply_count": 0,
                                    "last_reply_len": 0,
                                    "last_reply_fingerprint": 0,
                                    "last_reply_preview": "",
                                    "ui_mode": null,
                                    "web_model": null
                                }
                            }
                        })
                    } else {
                        json!({})
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    let _ = ws.send(Message::Text(resp.into())).await;
                }
            });
        }
    });

    let task_dir = tempdir().unwrap();
    let task_file = task_dir.path().join("timeout-task.md");
    fs::write(&task_file, "Timeout test").unwrap();
    let task_file_str = task_file.to_str().unwrap().to_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_webgemcli"))
            .args([
                "delegate",
                "--port",
                &gw.port.to_string(),
                "--cdp-port",
                &http_port.to_string(),
                "--task-file",
                &task_file_str,
                "--new-chat",
                "--format",
                "json",
            ])
            .env("WEBGEMCLI_NO_NOTIFY", "1")
            .env("WEBGEMCLI_READY_TIMEOUT_SEC", "1")
            .env_remove("WEBGEMCLI_MENTION")
            .env_remove("WEBGEMCLI_UI_MODE")
            .env_remove("WEBGEMCLI_WEB_MODEL")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(12));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("within 1s"), "{combined}");
    assert!(
        combined.contains("ready_state=\"interactive\""),
        "{combined}"
    );
    assert!(combined.contains("input_ready=false"), "{combined}");
    assert!(
        closed_tabs
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("/json/close/TAB_NEW_LEAK")),
        "newly opened tab must be closed on startup timeout: {:?}",
        *closed_tabs.lock().unwrap()
    );
}

#[tokio::test]
async fn delegate_attach_validates_policy_uploads_before_send_and_fails_closed_on_preview_timeout()
{
    let shots_dir = tempdir().unwrap();
    let shot_file = shots_dir.path().join("pic.png");
    fs::write(&shot_file, "png-bytes").unwrap();
    let rr_arg = format!("shots={}", shots_dir.path().display());

    let gw = GatewayGuard::spawn_with_read_roots(&[rr_arg]).await;
    let ws_root = gw._dir.path().join("root");
    let root_file = ws_root.join("notes.txt");
    fs::write(&root_file, "hello").unwrap();
    let outside_dir = tempdir().unwrap();
    let outside_file = outside_dir.path().join("outside.txt");
    fs::write(&outside_file, "secret").unwrap();

    // 1. Outside file fails fast with exit code 1 before touching CDP or submitting a task.
    let out_reject = run_cli(vec![
        "delegate".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        free_port().to_string(),
        "--prompt".into(),
        "Inspect attached file".into(),
        "--attach".into(),
        outside_file.to_str().unwrap().to_owned(),
    ])
    .await;
    assert_eq!(out_reject.status.code(), Some(1));
    assert!(gw.active_task_id().await.is_none());

    // Helper mock Chrome that records event ordering and optionally stalls preview readiness.
    async fn spawn_attach_e2e_chrome(
        gw_port: u16,
        gw_key: String,
        stall_preview: bool,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        let events = Arc::new(Mutex::new(Vec::<String>::new()));

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = http_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n]);
                let tab = json!({
                    "id": "TAB_ATTACH",
                    "type": "page",
                    "title": "Gemini",
                    "url": "https://gemini.google.com/app",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_ATTACH")
                });
                let body = if req_line.contains("/json/new") {
                    tab.to_string()
                } else {
                    json!([tab]).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let events_ws = events.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = ws_listener.accept().await else {
                    break;
                };
                let events_ws = events_ws.clone();
                let gw_key = gw_key.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let mut files_count = 0usize;
                    let mut send_clicked = false;
                    while let Some(Ok(msg)) = ws.next().await {
                        let Message::Text(text) = msg else { continue };
                        let req: Value = serde_json::from_str(&text).unwrap();
                        let id = req["id"].as_u64().unwrap();
                        let method = req["method"].as_str().unwrap_or("");
                        let result = match method {
                            "DOM.getDocument" => json!({ "root": { "nodeId": 1 } }),
                            "DOM.querySelector" => json!({ "nodeId": 88 }),
                            "DOM.setFileInputFiles" => {
                                files_count = req["params"]["files"].as_array().map_or(0, Vec::len);
                                events_ws
                                    .lock()
                                    .unwrap()
                                    .push(format!("setFileInputFiles:{files_count}"));
                                json!({})
                            }
                            "Input.insertText" => {
                                let s = req["params"]["text"].as_str().unwrap_or("").to_owned();
                                events_ws.lock().unwrap().push(format!("insertText:{s}"));
                                if let Some((_, rest)) = s.split_once("task_id=\"")
                                    && let Some((tid, _)) = rest.split_once('"')
                                {
                                    let tid = tid.to_owned();
                                    let key = gw_key.clone();
                                    let dummy = Mutex::new(None);
                                    tokio::spawn(async move {
                                        respond_to_task(
                                            gw_port,
                                            &key,
                                            &tid,
                                            MockMode::NormalMcp,
                                            &dummy,
                                        )
                                        .await;
                                    });
                                }
                                json!({})
                            }
                            "Runtime.evaluate" => {
                                let expr = req["params"]["expression"].as_str().unwrap_or("");
                                if expr.contains("btn.click()") {
                                    send_clicked = true;
                                }
                                let val = if expr.contains("loginRedirect") {
                                    json!({
                                        "url": "https://gemini.google.com/app",
                                        "ready_state": "complete",
                                        "logged_in": true,
                                        "login_redirect": false,
                                        "captcha_or_rate_limit": false,
                                        "input_ready": true,
                                        "send_enabled": true,
                                        "generating": false,
                                        "approval_card_visible": false,
                                        "reply_count": usize::from(send_clicked),
                                        "last_reply_len": 0,
                                        "last_reply_fingerprint": 0,
                                        "last_reply_preview": "",
                                        "ui_mode": null,
                                        "web_model": null
                                    })
                                } else if expr.contains("previewSelectors") {
                                    if files_count == 0 || stall_preview {
                                        json!({ "preview_count": 0, "loading": false, "images_ready": true, "upload_error": "" })
                                    } else {
                                        json!({ "preview_count": files_count, "loading": false, "images_ready": true, "upload_error": "" })
                                    }
                                } else if expr.contains("r.width > 10 && r.height > 10") {
                                    Value::Null
                                } else {
                                    json!(true)
                                };
                                json!({ "result": { "value": val } })
                            }
                            _ => json!({}),
                        };
                        let resp = json!({ "id": id, "result": result }).to_string();
                        let _ = ws.send(Message::Text(resp.into())).await;
                    }
                });
            }
        });
        (http_port, events)
    }

    // 2. Valid attachments (workspace file + @shots/pic.png) succeed and attach BEFORE insertText.
    let (cdp_port_ok, events_ok) = spawn_attach_e2e_chrome(gw.port, gw.key.clone(), false).await;
    let out_ok = run_cli(vec![
        "delegate".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port_ok.to_string(),
        "--prompt".into(),
        "Analyze attached files".into(),
        "--attach".into(),
        "notes.txt".into(),
        "--attach".into(),
        "@shots/pic.png".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    {
        let evs = events_ok.lock().unwrap();
        let attach_pos = evs
            .iter()
            .position(|e| e == "setFileInputFiles:2")
            .expect("expected setFileInputFiles:2");
        let insert_pos = evs
            .iter()
            .position(|e| e.starts_with("insertText:"))
            .expect("expected insertText");
        assert!(attach_pos < insert_pos, "events={evs:?}");
        assert!(
            evs[insert_pos].contains("2 file(s) are attached directly"),
            "{}",
            evs[insert_pos]
        );
    }

    // 3. Stalled preview readiness fails with exit code 12, cancels task, and sends zero prompts.
    let (cdp_port_fail, events_fail) = spawn_attach_e2e_chrome(gw.port, gw.key.clone(), true).await;
    let out_fail = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_webgemcli"))
            .args([
                "delegate",
                "--port",
                &gw.port.to_string(),
                "--cdp-port",
                &cdp_port_fail.to_string(),
                "--prompt",
                "Should not be sent",
                "--attach",
                "notes.txt",
                "--format",
                "json",
            ])
            .env("WEBGEMCLI_NO_NOTIFY", "1")
            .env("WEBGEMCLI_ATTACH_TIMEOUT_SEC", "1")
            .env_remove("WEBGEMCLI_MENTION")
            .env_remove("WEBGEMCLI_UI_MODE")
            .env_remove("WEBGEMCLI_WEB_MODEL")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out_fail.status.code(), Some(12));
    assert!(gw.active_task_id().await.is_none());
    let evs_fail = events_fail.lock().unwrap();
    assert!(
        !evs_fail.iter().any(|e| e.starts_with("insertText:")),
        "must never send prompt when attachment preview fails: {evs_fail:?}"
    );
}

fn delegate_args(gw: &GatewayGuard, cdp_port: u16, extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "delegate",
        "--prompt",
        "Implement the feature",
        "--port",
        &gw.port.to_string(),
        "--cdp-port",
        &cdp_port.to_string(),
        "--timeout-sec",
        "20",
        "--format",
        "json",
    ]
    .map(str::to_owned)
    .into();
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    args
}

#[tokio::test]
async fn delegate_progress_modes_keep_the_stdout_json_contract() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, _) = spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::NormalMcp).await;

    // Default: human-readable progress on stderr, a single JSON report on stdout.
    let text = run_cli(delegate_args(&gw, cdp_port, &[])).await;
    let report = cli_json(&text, 0);
    assert_eq!(report["status"], "completed");
    assert!(text.stdout.len() <= 3072);
    let stderr = String::from_utf8_lossy(&text.stderr);
    for expected in [
        "status    claimed (via get_pending_task)",
        "status    completed (via report_task_done)",
        "report    reported completed -> completed",
    ] {
        assert!(
            stderr
                .lines()
                .any(|line| line.starts_with('[') && line.contains(expected)),
            "missing {expected:?} in {stderr}"
        );
    }
    assert!(!stderr.contains(&gw.key));

    // JSON: one event object per stderr line, all for the reported task.
    let json_run = run_cli(delegate_args(&gw, cdp_port, &["--progress", "json"])).await;
    let report = cli_json(&json_run, 0);
    let task_id = report["task_id"].as_str().unwrap();
    let events: Vec<Value> = String::from_utf8_lossy(&json_run.stderr)
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().all(|e| e["task_id"] == task_id), "{events:?}");
    assert!(
        events
            .windows(2)
            .all(|w| w[0]["seq"].as_u64() < w[1]["seq"].as_u64())
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "status" && e["status"] == "completed"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "tool_finished" && e["tool"] == "get_pending_task")
    );

    // Off: no progress at all; exit code and stdout contract unchanged.
    let off = run_cli(delegate_args(&gw, cdp_port, &["--progress", "off"])).await;
    let report = cli_json(&off, 0);
    assert_eq!(report["status"], "completed");
    let stderr = String::from_utf8_lossy(&off.stderr);
    assert!(
        !stderr.contains("status    ") && !stderr.contains("\"kind\""),
        "{stderr}"
    );
    assert!(report.get("steering").is_none(), "{report}");
}

#[tokio::test]
async fn steering_falls_back_to_chat_when_gemini_stops_without_tool_calls() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, recorded) =
        spawn_mock_chrome(gw.port, gw.key.clone(), MockMode::SteerChat).await;
    let delegate = tokio::spawn(run_cli(delegate_args(&gw, cdp_port, &["--no-nudge"])));
    let deadline = Instant::now() + Duration::from_secs(10);
    let task_id = loop {
        if let Some(id) = gw.active_task_id().await {
            break id;
        }
        assert!(Instant::now() < deadline, "task was never submitted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let steer = run_cli(
        [
            "task",
            "steer",
            "--port",
            &gw.port.to_string(),
            "Rename the helper to parse_config.",
        ]
        .map(str::to_owned)
        .into(),
    )
    .await;
    let queued = cli_json(&steer, 0);
    assert_eq!(queued["task_id"], task_id.as_str());

    let out = delegate.await.unwrap();
    // Gemini never called report_task_done: the outcome is unchanged (exit 7).
    let report = cli_json(&out, 7);
    assert!(out.stdout.len() <= 3072);
    assert_eq!(report["steering"]["count"], 1, "{report}");
    assert_eq!(report["steering"]["delivered"], 1);
    assert_eq!(report["steering"]["messages"][0]["via"], "chat");
    assert_eq!(
        report["steering"]["messages"][0]["text"],
        "Rename the helper to parse_config."
    );
    let typed: Vec<String> = recorded
        .lock()
        .unwrap()
        .iter()
        .filter(|t| t.starts_with("[webGEMcli steering message"))
        .cloned()
        .collect();
    assert_eq!(typed.len(), 1, "typed exactly once: {typed:?}");
    assert!(typed[0].contains("Rename the helper to parse_config."));
    assert!(typed[0].contains("call report_task_done"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("steer     queued #"), "{stderr}");
    assert!(stderr.contains("via chat"), "{stderr}");
    let full = read_full_report(&report);
    assert_eq!(full["steering"][0]["delivered_via"], "chat");
    assert!(gw.active_task_id().await.is_none());
}

#[tokio::test]
async fn task_watch_follows_a_task_and_task_steer_targets_the_active_one() {
    let gw = GatewayGuard::spawn().await;
    let port = gw.port.to_string();
    let submitted = run_cli(
        ["task", "submit", "--port", &port, "--prompt", "Watch me"]
            .map(str::to_owned)
            .into(),
    )
    .await;
    let task_id = cli_json(&submitted, 0)["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let watch = tokio::spawn(run_cli(
        ["task", "watch", "--port", &port, "--format", "json"]
            .map(str::to_owned)
            .into(),
    ));
    let steer = run_cli(
        ["task", "steer", "--port", &port, "Prefer small diffs."]
            .map(str::to_owned)
            .into(),
    )
    .await;
    assert_eq!(cli_json(&steer, 0)["task_id"], task_id.as_str());

    let claim = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "get_pending_task", "arguments": { "task_id": task_id } }
    });
    let claimed = mcp_post_resp(gw.port, &gw.key, &claim.to_string()).await;
    assert!(claimed.contains("[webGEMcli steering message"), "{claimed}");
    assert!(claimed.contains("Prefer small diffs."));
    let done = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "report_task_done", "arguments": {
            "task_id": task_id, "status": "completed", "summary": "ok"
        } }
    });
    mcp_post(gw.port, &gw.key, &done.to_string()).await;

    let watched = tokio::time::timeout(Duration::from_secs(20), watch)
        .await
        .expect("task watch exits once the task is terminal")
        .unwrap();
    assert_eq!(
        watched.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&watched.stderr)
    );
    let events: Vec<Value> = String::from_utf8_lossy(&watched.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().all(|e| e["task_id"] == task_id.as_str()));
    for (kind, field, value) in [
        ("steer_queued", "kind", "steer_queued"),
        ("steer_delivered", "via", "tool_result"),
        ("status", "status", "completed"),
    ] {
        assert!(
            events
                .iter()
                .any(|e| e["kind"] == kind && e[field] == value),
            "missing {kind}: {events:?}"
        );
    }

    // A finished task is printed in full and rejects further steering.
    let replay = run_cli(
        ["task", "watch", &task_id, "--port", &port]
            .map(str::to_owned)
            .into(),
    )
    .await;
    assert_eq!(replay.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&replay.stdout).contains("status    completed"));
    let late = run_cli(
        [
            "task", "steer", "--task", &task_id, "too", "late", "--port", &port,
        ]
        .map(str::to_owned)
        .into(),
    )
    .await;
    assert_eq!(late.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&late.stderr).contains("HTTP 409"));
    let missing = run_cli(
        ["task", "watch", "task_missing", "--port", &port]
            .map(str::to_owned)
            .into(),
    )
    .await;
    assert_eq!(missing.status.code(), Some(1));
}

async fn spawn_nudge_edge_case_chrome(
    gw_port: u16,
    gw_key: String,
    claim_on_turn1: bool,
    turn1_reply: String,
    fail_turn2_without_reply: bool,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_line = String::from_utf8_lossy(&buf[..n]);
            let tab = json!({
                "id": "TAB_NUDGE",
                "type": "page",
                "title": "Gemini",
                "url": "https://gemini.google.com/app/nudge_session",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/TAB_NUDGE")
            });
            let body = if req_line.contains("/json/new") {
                tab.to_string()
            } else {
                json!([tab]).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let recorded_ws = recorded.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            let recorded_conn = recorded_ws.clone();
            let gw_key = gw_key.clone();
            let turn1_reply = turn1_reply.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut turn = 0usize;
                let mut current_task_id = String::new();
                let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let req: Value = serde_json::from_str(&text).unwrap();
                    let id = req["id"].as_u64().unwrap();
                    let method = req["method"].as_str().unwrap_or("");
                    let result = match method {
                        "Input.insertText" => {
                            let s = req["params"]["text"].as_str().unwrap_or("").to_owned();
                            if s != "@" && s != " " && s != "MyApp" {
                                recorded_conn.lock().unwrap().push(s.clone());
                                turn += 1;
                                if let Some((_, rest)) = s.split_once("task_id=\"")
                                    && let Some((tid, _)) = rest.split_once('"')
                                {
                                    current_task_id = tid.to_owned();
                                }
                                let tid = current_task_id.clone();
                                let key = gw_key.clone();
                                let replies_clone = replies.clone();
                                if turn == 1 {
                                    let rendered = turn1_reply.replace("{{TASK_ID}}", &tid);
                                    replies_clone.lock().unwrap().push(rendered);
                                    if claim_on_turn1 {
                                        tokio::spawn(async move {
                                            let claim = json!({
                                                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                "params": { "name": "get_pending_task", "arguments": { "task_id": tid } }
                                            });
                                            mcp_post(gw_port, &key, &claim.to_string()).await;
                                        });
                                    }
                                } else if turn == 2 {
                                    if !fail_turn2_without_reply {
                                        replies_clone
                                            .lock()
                                            .unwrap()
                                            .push("Claimed task and finished edits.".into());
                                        tokio::spawn(async move {
                                            let claim = json!({
                                                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                "params": { "name": "get_pending_task", "arguments": { "task_id": tid } }
                                            });
                                            mcp_post(gw_port, &key, &claim.to_string()).await;
                                        });
                                    }
                                } else if turn == 3 {
                                    replies_clone
                                        .lock()
                                        .unwrap()
                                        .push("Reported completion.".into());
                                    tokio::spawn(async move {
                                        let done = json!({
                                            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                            "params": {
                                                "name": "report_task_done",
                                                "arguments": {
                                                    "task_id": tid,
                                                    "status": "completed",
                                                    "summary": "Completed on Turn 3 after claim retry and completion nudge"
                                                }
                                            }
                                        });
                                        mcp_post(gw_port, &key, &done.to_string()).await;
                                    });
                                }
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = req["params"]["expression"].as_str().unwrap_or("");
                            let val = if expr.contains("loginRedirect") {
                                let guard = replies.lock().unwrap();
                                let count = guard.len();
                                let last = guard.last().cloned().unwrap_or_default();
                                let mut probe = json!({
                                    "url": "https://gemini.google.com/app/nudge_session",
                                    "ready_state": "complete",
                                    "logged_in": true,
                                    "login_redirect": false,
                                    "captcha_or_rate_limit": false,
                                    "input_ready": true,
                                    "send_enabled": true,
                                    "generating": false,
                                    "approval_card_visible": false,
                                    "reply_count": count,
                                    "last_reply_len": last.trim().len(),
                                    "last_reply_preview": last.trim(),
                                    "ui_mode": null,
                                    "web_model": null
                                });
                                if expr.contains("last_reply: lastText") {
                                    probe["last_reply"] = json!(last);
                                }
                                probe
                            } else {
                                json!(true)
                            };
                            json!({ "result": { "value": val } })
                        }
                        _ => json!({}),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    let _ = ws.send(Message::Text(resp.into())).await;
                }
            });
        }
    });

    (http_port, recorded)
}

#[tokio::test]
async fn write_task_nudge_advances_baseline_and_never_reads_stale_turn1_reply_on_failed_turn2() {
    let gw = GatewayGuard::spawn().await;

    // Subcase A: Turn #1 leaves a matching WEBGEMCLI_DONE sentinel (with --allow-text-sentinel)
    // after claiming the task, then Turn #2 fails without producing any reply. Advancing
    // baseline_replies must prevent the failed post-nudge fallback from reading Turn #1's
    // stale sentinel or leaking Turn #1's text into web_reply_excerpt.
    let stale_sentinel = "Stale turn 1.\nWEBGEMCLI_DONE: {\"task_id\":\"{{TASK_ID}}\",\"status\":\"completed\",\"summary\":\"Stale Turn 1 sentinel\"}";
    let (cdp_sentinel, prompts_a) =
        spawn_nudge_edge_case_chrome(gw.port, gw.key.clone(), true, stale_sentinel.into(), true)
            .await;
    let gw_port = gw.port.to_string();
    let cdp_a = cdp_sentinel.to_string();
    let out_a = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_webgemcli"))
            .args([
                "delegate",
                "--prompt",
                "Verify stale Turn 1 sentinel is not read after failed nudge",
                "--port",
                &gw_port,
                "--cdp-port",
                &cdp_a,
                "--allow-text-sentinel",
                "--timeout-sec",
                "45",
                "--format",
                "json",
            ])
            .env("WEBGEMCLI_NO_NOTIFY", "1")
            .env("WEBGEMCLI_NUDGE_TIMEOUT_SEC", "2")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let report_a = cli_json(&out_a, 7);
    assert_eq!(report_a["status"], "completed_unreported", "{report_a}");
    assert_ne!(report_a["summary"], "Stale Turn 1 sentinel");
    assert!(report_a.get("web_reply_excerpt").is_none(), "{report_a}");
    let full_a = read_full_report(&report_a);
    assert!(full_a["web_reply_excerpt"].is_null(), "{full_a}");
    {
        let sent = prompts_a.lock().unwrap();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(
            sent[1].starts_with("Please call report_task_done"),
            "{sent:?}"
        );
    }
    assert!(gw.active_task_id().await.is_none());

    // Subcase B: Turn #1 ends with '?' after claiming the task, then Turn #2 fails without
    // producing a new reply. Must NOT misclassify as NeedsInput (exit 3) from Turn #1's '?'.
    let (cdp_question, prompts_b) = spawn_nudge_edge_case_chrome(
        gw.port,
        gw.key.clone(),
        true,
        "Stale Turn 1 question?".into(),
        true,
    )
    .await;
    let gw_port = gw.port.to_string();
    let cdp_b = cdp_question.to_string();
    let out_b = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_webgemcli"))
            .args([
                "delegate",
                "--prompt",
                "Verify stale Turn 1 question is not read after failed nudge",
                "--port",
                &gw_port,
                "--cdp-port",
                &cdp_b,
                "--timeout-sec",
                "45",
                "--format",
                "json",
            ])
            .env("WEBGEMCLI_NO_NOTIFY", "1")
            .env("WEBGEMCLI_NUDGE_TIMEOUT_SEC", "2")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let report_b = cli_json(&out_b, 7);
    assert_eq!(report_b["status"], "completed_unreported", "{report_b}");
    let full_b = read_full_report(&report_b);
    assert!(full_b["web_reply_excerpt"].is_null(), "{full_b}");
    assert_eq!(prompts_b.lock().unwrap().len(), 2);
    assert!(gw.active_task_id().await.is_none());
}

#[tokio::test]
async fn zero_tool_call_turn1_retry_calls_get_pending_task_without_consuming_completion_nudge() {
    let gw = GatewayGuard::spawn().await;
    let (cdp_port, prompts) = spawn_nudge_edge_case_chrome(
        gw.port,
        gw.key.clone(),
        false,
        "I do not have access to those tools right now.".into(),
        false,
    )
    .await;

    let out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "Recover from Turn 1 tools-not-available and still nudge report_task_done".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp_port.to_string(),
        "--mention".into(),
        "MyApp".into(),
        "--new-chat".into(),
        "--timeout-sec".into(),
        "60".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;

    let report = cli_json(&out, 0);
    assert_eq!(report["status"], "completed", "{report}");
    assert_eq!(
        report["summary"],
        "Completed on Turn 3 after claim retry and completion nudge"
    );
    let task_id = report["task_id"].as_str().unwrap();
    let sent = prompts.lock().unwrap().clone();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert!(sent[0].contains("get_pending_task"), "{sent:?}");
    // Turn #1 retry asks for get_pending_task (naming MyApp), NOT report_task_done now.
    assert!(sent[1].contains("MyApp"), "{sent:?}");
    assert!(sent[1].contains("get_pending_task"), "{sent:?}");
    assert!(sent[1].contains(task_id), "{sent:?}");
    assert!(
        !sent[1].starts_with("Please call report_task_done"),
        "{sent:?}"
    );
    // Turn #2 completion nudge was NOT consumed by the Turn #1 claim retry.
    assert_eq!(
        sent[2],
        format!("Please call report_task_done for task_id=\"{task_id}\" now.")
    );
    assert!(gw.active_task_id().await.is_none());
}

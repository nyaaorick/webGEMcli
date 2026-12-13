use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use webgemcli::task_bus::TaskBus;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct TestServer {
    _dir: TempDir,
    child: Child,
    port: u16,
    key: String,
}

impl TestServer {
    fn spawn() -> Self {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
        let key_file = dir.path().join("secret.key");
        let canonical_root = fs::canonicalize(&root).unwrap().display().to_string();
        let stderr_log = dir.path().join("gateway.stderr");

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
                    panic!("webgemcli exited early with {status}: {stderr}");
                }
                if let Ok((200, body)) = http_request(port, "GET", "/health", &[], None)
                    && let Ok(health) = serde_json::from_str::<Value>(&body)
                    && health["root"].as_str() == Some(canonical_root.as_str())
                {
                    break 'spawn (child, port);
                }
                assert!(Instant::now() < deadline, "server did not become healthy");
                std::thread::sleep(Duration::from_millis(50));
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

    fn rpc(&self, method: &str, params: Option<Value>) -> Value {
        let mut payload = json!({ "jsonrpc": "2.0", "id": 1, "method": method });
        if let Some(params) = params {
            payload["params"] = params;
        }
        let body = serde_json::to_string(&payload).unwrap();
        let (status, resp) = http_request(
            self.port,
            "POST",
            &format!("/mcp/{}", self.key),
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
                ("MCP-Protocol-Version", "2025-11-25"),
            ],
            Some(&body),
        )
        .unwrap();
        assert_eq!(status, 200, "{resp}");
        let reply = resp
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap_or(&resp);
        serde_json::from_str(reply).unwrap()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(body) = body {
        req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(rest)
    } else {
        rest.to_owned()
    };
    Ok((status, body))
}

fn decode_chunked(mut input: &str) -> String {
    let mut out = String::new();
    while let Some((size_hex, rest)) = input.split_once("\r\n") {
        let size = usize::from_str_radix(size_hex.trim(), 16).unwrap_or(0);
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        input = rest[size..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}
#[test]
fn gateway_always_exposes_all_eight_tools() {
    let default = TestServer::spawn();
    let (_, health_body) = http_request(default.port, "GET", "/health", &[], None).unwrap();
    let health: Value = serde_json::from_str(&health_body).unwrap();
    assert_eq!(health["tools"], 8);
    let pending = default.rpc(
        "tools/call",
        Some(json!({"name": "get_pending_task", "arguments": {}})),
    );
    assert!(pending["error"].is_null(), "{pending}");
    assert!(
        pending["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"has_task\":false")
    );

    let tools = default.rpc("tools/list", None)["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 8);
    let get_tool = tools
        .iter()
        .find(|t| t["name"] == "get_pending_task")
        .unwrap();
    assert_eq!(get_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(get_tool["annotations"]["destructiveHint"], false);
    let report_tool = tools
        .iter()
        .find(|t| t["name"] == "report_task_done")
        .unwrap();
    assert_eq!(report_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(report_tool["annotations"]["destructiveHint"], false);
    assert_eq!(report_tool["annotations"]["idempotentHint"], true);
}

#[test]
fn local_tasks_are_protected_by_local_only_and_support_full_lifecycle() {
    let srv = TestServer::spawn();
    for (k, v) in [
        ("X-Forwarded-For", "1.2.3.4"),
        ("CF-Connecting-IP", "1.2.3.4"),
        ("Origin", "https://evil.example"),
        ("Host", "tunnel.example"),
    ] {
        let (status, _) = http_request(
            srv.port,
            "POST",
            "/local/tasks",
            &[("Content-Type", "application/json"), (k, v)],
            Some(r#"{"prompt":"hi"}"#),
        )
        .unwrap();
        assert_eq!(status, 403, "header {k} must be rejected");
    }

    let (status, body) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Build v0.3","constraints":["pure rust"]}"#),
    )
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let task_id = serde_json::from_str::<Value>(&body).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (conflict_status, _) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Second task"}"#),
    )
    .unwrap();
    assert_eq!(conflict_status, 409);

    let claimed = srv.rpc(
        "tools/call",
        Some(json!({"name": "get_pending_task", "arguments": {"task_id": task_id}})),
    );
    let claimed_json: Value =
        serde_json::from_str(claimed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(claimed_json["has_task"], true);
    assert_eq!(claimed_json["task_id"], task_id);

    let (_, snap_body) = http_request(
        srv.port,
        "GET",
        &format!("/local/tasks/{task_id}"),
        &[],
        None,
    )
    .unwrap();
    let snap: Value = serde_json::from_str(&snap_body).unwrap();
    assert_eq!(snap["task"]["status"], "claimed");
    let seq = snap["seq"].as_u64().unwrap();

    let port = srv.port;
    let wait_id = task_id.clone();
    let waiter = std::thread::spawn(move || {
        http_request(
            port,
            "GET",
            &format!("/local/tasks/{wait_id}/wait?timeout_ms=5000&after_seq={seq}"),
            &[],
            None,
        )
        .unwrap()
    });
    std::thread::sleep(Duration::from_millis(60));
    let started = Instant::now();
    let reported = srv.rpc("tools/call", Some(json!({
        "name": "report_task_done",
        "arguments": { "task_id": task_id, "status": "completed", "summary": "Implemented successfully", "changed_files": ["src/task_bus.rs"] }
    })));
    assert!(reported.get("error").is_none(), "{reported}");
    let (wait_status, wait_body) = waiter.join().unwrap();
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(wait_status, 200);
    let waited: Value = serde_json::from_str(&wait_body).unwrap();
    assert_eq!(waited["task"]["status"], "completed");
    assert_eq!(
        waited["task"]["report"]["summary"],
        "Implemented successfully"
    );

    let (s1, _) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Task A"}"#),
    )
    .unwrap();
    assert_eq!(s1, 200);
    let (s2, b2) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Task B","force":true}"#),
    )
    .unwrap();
    assert_eq!(s2, 200, "{b2}");
    let task_b = serde_json::from_str::<Value>(&b2).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (sc, _) = http_request(
        srv.port,
        "POST",
        &format!("/local/tasks/{task_b}/cancel"),
        &[("Content-Type", "application/json")],
        Some(r#"{"abort_inflight":true}"#),
    )
    .unwrap();
    assert_eq!(sc, 200);
}

#[test]
fn corrupt_tasks_file_fails_closed() {
    let dir = tempdir().unwrap();
    let trash = Path::new(dir.path()).join(".mcp-trash");
    fs::create_dir_all(&trash).unwrap();
    fs::write(trash.join("tasks.json"), "not-json").unwrap();
    assert!(TaskBus::load(dir.path()).is_err());
}

#[test]
fn local_task_finalize_prevents_overwrite() {
    let srv = TestServer::spawn();
    let (s1, b1) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Will cancel"}"#),
    )
    .unwrap();
    assert_eq!(s1, 200);
    let tid = serde_json::from_str::<Value>(&b1).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (sc, _) = http_request(
        srv.port,
        "POST",
        &format!("/local/tasks/{tid}/cancel"),
        &[("Content-Type", "application/json")],
        Some(r#"{"abort_inflight":false}"#),
    )
    .unwrap();
    assert_eq!(sc, 200);

    // Late report_task_done must NOT overwrite Cancelled task.
    let late = srv.rpc(
        "tools/call",
        Some(json!({
            "name": "report_task_done",
            "arguments": {"task_id": tid, "status": "completed", "summary": "too late"}
        })),
    );
    assert_eq!(late["result"]["isError"], true, "{late}");
    let (_, snap_body) =
        http_request(srv.port, "GET", &format!("/local/tasks/{tid}"), &[], None).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&snap_body).unwrap()["task"]["status"],
        "cancelled"
    );

    // Finalize endpoint transitions to needs_human and clears active_task_id.
    let (s2, b2) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"Needs human"}"#),
    )
    .unwrap();
    assert_eq!(s2, 200);
    let tid2 = serde_json::from_str::<Value>(&b2).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (sf, _) = http_request(
        srv.port,
        "POST",
        &format!("/local/tasks/{tid2}/finalize"),
        &[("Content-Type", "application/json")],
        Some(r#"{"status":"needs_human","summary":"login expired"}"#),
    )
    .unwrap();
    assert_eq!(sf, 200);
    let (_, h_body) = http_request(srv.port, "GET", "/health", &[], None).unwrap();
    assert!(serde_json::from_str::<Value>(&h_body).unwrap()["active_task_id"].is_null());
}

#[test]
fn local_workspace_hot_switch_and_guards() {
    let srv = TestServer::spawn();
    let (status, get_body) = http_request(srv.port, "GET", "/local/workspace", &[], None).unwrap();
    assert_eq!(status, 200);
    let ws: Value = serde_json::from_str(&get_body).unwrap();
    assert_eq!(ws["fs_mode"], "sandbox");
    assert_eq!(ws["unrestricted_fs"], false);

    // Forwarding header rejected with 403
    let (s_fwd, _) = http_request(
        srv.port,
        "POST",
        "/local/workspace",
        &[
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", "1.2.3.4"),
        ],
        Some("{}"),
    )
    .unwrap();
    assert_eq!(s_fwd, 403);

    // Safe mode rejects switching into directory containing allowlist.toml
    let allowlist_dir = srv._dir.path();
    let payload_bad =
        serde_json::json!({ "root": allowlist_dir.display().to_string() }).to_string();
    let (s_bad, bad_body) = http_request(
        srv.port,
        "POST",
        "/local/workspace",
        &[("Content-Type", "application/json")],
        Some(&payload_bad),
    )
    .unwrap();
    assert_eq!(s_bad, 400, "{bad_body}");

    // Switch to a clean new workspace directory
    let next_root = srv._dir.path().join("root2");
    fs::create_dir_all(&next_root).unwrap();
    fs::write(next_root.join("hello.txt"), "from-root2").unwrap();
    let payload_ok = serde_json::json!({ "root": next_root.display().to_string() }).to_string();
    let (s_ok, ok_body) = http_request(
        srv.port,
        "POST",
        "/local/workspace",
        &[("Content-Type", "application/json")],
        Some(&payload_ok),
    )
    .unwrap();
    assert_eq!(s_ok, 200, "{ok_body}");
    let switched: Value = serde_json::from_str(&ok_body).unwrap();
    assert_eq!(switched["status"], "ok");

    let (_, h_body) = http_request(srv.port, "GET", "/health", &[], None).unwrap();
    let health: Value = serde_json::from_str(&h_body).unwrap();
    assert!(
        health["root"].as_str().unwrap().ends_with("root2"),
        "{health}"
    );
    assert_eq!(health["fs_mode"], "sandbox");

    // Busy guard: active task blocks hot-switching with 409 Conflict
    let (s_sub, _) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(r#"{"prompt":"busy task"}"#),
    )
    .unwrap();
    assert_eq!(s_sub, 200);
    let (s_busy, busy_body) = http_request(
        srv.port,
        "POST",
        "/local/workspace",
        &[("Content-Type", "application/json")],
        Some(&payload_ok),
    )
    .unwrap();
    assert_eq!(s_busy, 409, "{busy_body}");
}

#[test]
fn templates_inject_standardized_instructions_into_get_pending_task() {
    let srv = TestServer::spawn();
    for (tpl, expected_snippet) in [
        ("recon", "TEMPLATE [recon]"),
        ("build", "TEMPLATE [build]"),
        ("test", "TEMPLATE [test]"),
        ("review", "TEMPLATE [review]"),
    ] {
        let (st, body) = http_request(
            srv.port,
            "POST",
            "/local/tasks",
            &[("Content-Type", "application/json")],
            Some(
                &json!({
                    "prompt": format!("Run {tpl}"),
                    "template": tpl,
                    "acceptance_commands": ["preset:git_readonly"],
                    "force": true
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let tid = serde_json::from_str::<Value>(&body).unwrap()["task_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let claimed = srv.rpc(
            "tools/call",
            Some(json!({"name": "get_pending_task", "arguments": {"task_id": tid}})),
        );
        let payload: Value =
            serde_json::from_str(claimed["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["template"], tpl);
        assert!(
            payload["template_instructions"]
                .as_str()
                .unwrap()
                .contains(expected_snippet),
            "{payload}"
        );
        let reminder = payload["protocol_reminder"].as_str().unwrap();
        assert!(reminder.contains(expected_snippet), "{payload}");
        if matches!(tpl, "recon" | "review") {
            let nonce = payload["nonce"].as_str().unwrap();
            assert_eq!(nonce.len(), 16);
            for delimiter in [
                format!("[[[GL_RESULT_{nonce}]]]"),
                format!("[[[END_GL_RESULT_{nonce}]]]"),
            ] {
                assert!(reminder.contains(&delimiter), "{payload}");
                assert!(
                    payload["template_instructions"]
                        .as_str()
                        .unwrap()
                        .contains(&delimiter)
                );
            }
            assert!(
                !payload.to_string().contains("report_task_done"),
                "{payload}"
            );
            assert!(payload["acceptance_gate_notice"].is_null(), "{payload}");
            let unsolicited = srv.rpc(
                "tools/call",
                Some(json!({
                    "name": "report_task_done",
                    "arguments": {"task_id": tid, "status": "completed", "summary": "attempt"}
                })),
            );
            assert!(
                unsolicited["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("Use the final response format")
            );
        } else {
            assert!(payload.get("nonce").is_none(), "{payload}");
            assert!(reminder.contains("report_task_done"), "{payload}");
            assert!(
                payload["acceptance_gate_notice"]
                    .as_str()
                    .unwrap()
                    .contains("acceptance_commands"),
                "{payload}"
            );
        }
    }
}

#[test]
fn acceptance_gate_rejects_bad_cwd_and_skips_for_failed_or_needs_input() {
    let srv = TestServer::spawn();
    let (bad_st, _) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(
            &json!({
                "prompt": "bad cwd",
                "acceptance_cwd": "../escape"
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(bad_st, 400);

    for terminal in ["failed", "needs_input"] {
        let (st, body) = http_request(
            srv.port,
            "POST",
            "/local/tasks",
            &[("Content-Type", "application/json")],
            Some(
                &json!({
                    "prompt": format!("skip for {terminal}"),
                    "acceptance_commands": ["preset:nonexistent_preset"],
                    "force": true
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let tid = serde_json::from_str::<Value>(&body).unwrap()["task_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let rep = srv.rpc(
            "tools/call",
            Some(json!({
                "name": "report_task_done",
                "arguments": {
                    "task_id": tid,
                    "status": terminal,
                    "summary": "Skipped gate"
                }
            })),
        );
        assert_ne!(rep["result"]["isError"], true, "{rep}");
        let (_, snap_body) =
            http_request(srv.port, "GET", &format!("/local/tasks/{tid}"), &[], None).unwrap();
        let snap: Value = serde_json::from_str(&snap_body).unwrap();
        assert_eq!(snap["task"]["status"], terminal);
        assert_eq!(snap["task"]["acceptance_attempts"], 0);
    }
}

#[test]
fn acceptance_gate_handles_retry_pass_exhaustion_and_preset_commands() {
    let srv = TestServer::spawn();
    let root = srv._dir.path().join("root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let git_ok = Command::new("git")
        .arg("init")
        .current_dir(&root)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(git_ok, "git init failed in test tempdir");

    // 1. Fail once -> remains Running -> fix -> pass on 2nd attempt
    let fail_then_pass_cmd = "test -f ok.txt";
    let (st, body) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(
            &json!({
                "prompt": "Retry then pass",
                "acceptance_commands": ["preset:git_readonly", fail_then_pass_cmd],
                "acceptance_cwd": "sub",
                "max_acceptance_retries": 3
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(st, 200, "{body}");
    let tid = serde_json::from_str::<Value>(&body).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = srv.rpc(
        "tools/call",
        Some(json!({"name": "get_pending_task", "arguments": {"task_id": tid}})),
    );

    let first_try = srv.rpc(
        "tools/call",
        Some(json!({
            "name": "report_task_done",
            "arguments": {
                "task_id": tid,
                "status": "completed",
                "summary": "First attempt"
            }
        })),
    );
    assert_eq!(first_try["result"]["isError"], true, "{first_try}");
    let err_text = first_try["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        err_text.contains("ACCEPTANCE GATE FAILED (attempt 1/3)"),
        "{err_text}"
    );
    let (_, snap_body) =
        http_request(srv.port, "GET", &format!("/local/tasks/{tid}"), &[], None).unwrap();
    let snap: Value = serde_json::from_str(&snap_body).unwrap();
    assert_eq!(snap["task"]["status"], "running");
    assert_eq!(snap["task"]["acceptance_attempts"], 1);

    fs::write(sub.join("ok.txt"), "fixed").unwrap();
    let second_try = srv.rpc(
        "tools/call",
        Some(json!({
            "name": "report_task_done",
            "arguments": {
                "task_id": tid,
                "status": "completed",
                "summary": "Fixed and passing",
                "risk_points": ["none"]
            }
        })),
    );
    assert_ne!(second_try["result"]["isError"], true, "{second_try}");
    let (_, snap_body2) =
        http_request(srv.port, "GET", &format!("/local/tasks/{tid}"), &[], None).unwrap();
    let snap2: Value = serde_json::from_str(&snap_body2).unwrap();
    assert_eq!(snap2["task"]["status"], "completed");
    assert_eq!(snap2["task"]["acceptance_attempts"], 2);
    assert_eq!(snap2["task"]["report"]["acceptance_passed"], true);
    assert_eq!(snap2["task"]["report"]["risk_points"][0], "none");

    // 2. Exhaust max_acceptance_retries = 2 -> transitions to Failed
    let always_fail_cmd = "echo boom; exit 2";
    let (st2, body2) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(
            &json!({
                "prompt": "Exhaust retries",
                "acceptance_commands": [always_fail_cmd],
                "max_acceptance_retries": 2
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(st2, 200, "{body2}");
    let tid2 = serde_json::from_str::<Value>(&body2).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r1 = srv.rpc(
        "tools/call",
        Some(json!({
            "name": "report_task_done",
            "arguments": {"task_id": tid2, "status": "completed", "summary": "try 1"}
        })),
    );
    assert_eq!(r1["result"]["isError"], true);
    let r2 = srv.rpc(
        "tools/call",
        Some(json!({
            "name": "report_task_done",
            "arguments": {"task_id": tid2, "status": "completed", "summary": "try 2"}
        })),
    );
    assert_eq!(r2["result"]["isError"], true);
    assert!(
        r2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ACCEPTANCE GATE EXHAUSTED (2/2)"),
        "{r2}"
    );
    let (_, snap_ex) =
        http_request(srv.port, "GET", &format!("/local/tasks/{tid2}"), &[], None).unwrap();
    let snap_ex: Value = serde_json::from_str(&snap_ex).unwrap();
    assert_eq!(snap_ex["task"]["status"], "failed");
    assert_eq!(snap_ex["task"]["report"]["acceptance_passed"], false);
}

fn submit(srv: &TestServer, prompt: &str) -> String {
    let (status, body) = http_request(
        srv.port,
        "POST",
        "/local/tasks",
        &[("Content-Type", "application/json")],
        Some(&json!({ "prompt": prompt, "force": true }).to_string()),
    )
    .unwrap();
    assert_eq!(status, 200, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn get_value(srv: &TestServer, path: &str) -> (u16, Value) {
    let (status, body) = http_request(srv.port, "GET", path, &[], None).unwrap();
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn steer(srv: &TestServer, task: &str, body: &str) -> (u16, Value) {
    let (status, body) = http_request(
        srv.port,
        "POST",
        &format!("/local/tasks/{task}/steer"),
        &[("Content-Type", "application/json")],
        Some(body),
    )
    .unwrap();
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn call_tool(srv: &TestServer, name: &str, arguments: Value) -> Value {
    srv.rpc(
        "tools/call",
        Some(json!({ "name": name, "arguments": arguments })),
    )["result"]
        .clone()
}

#[test]
fn task_events_stream_tool_progress_behind_the_loopback_guard() {
    let srv = TestServer::spawn();
    fs::write(srv._dir.path().join("root/hello.txt"), "hello body\n").unwrap();
    let (status, _) = get_value(&srv, "/local/tasks/active/events?timeout_ms=0");
    assert_eq!(status, 404, "no task exists yet");
    let task_id = submit(&srv, "Watch me");

    for (k, v) in [
        ("X-Forwarded-For", "1.2.3.4"),
        ("Origin", "https://evil.example"),
    ] {
        let (status, _) = http_request(
            srv.port,
            "GET",
            &format!("/local/tasks/{task_id}/events?timeout_ms=0"),
            &[(k, v)],
            None,
        )
        .unwrap();
        assert_eq!(status, 403, "header {k} must be rejected");
    }

    let (status, page) = get_value(&srv, "/local/tasks/active/events?after=0&timeout_ms=0");
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["task_id"], task_id.as_str());
    assert_eq!(page["status"], "pending");
    assert_eq!(page["events"][0]["kind"], "status");
    assert_eq!(page["events"][0]["status"], "pending");
    let cursor = page["next"].as_u64().unwrap();

    // A long poll wakes as soon as Gemini makes a tool call.
    let port = srv.port;
    let path = format!("/local/tasks/{task_id}/events?after={cursor}&timeout_ms=5000");
    let waiter = std::thread::spawn(move || http_request(port, "GET", &path, &[], None).unwrap());
    std::thread::sleep(Duration::from_millis(80));
    let started = Instant::now();
    call_tool(&srv, "get_pending_task", json!({ "task_id": task_id }));
    let (status, body) = waiter.join().unwrap();
    assert_eq!(status, 200);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        !serde_json::from_str::<Value>(&body).unwrap()["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    call_tool(
        &srv,
        "read",
        json!({ "items": [{ "path": "hello.txt", "start_line": 1, "end_line": 1 }] }),
    );
    call_tool(
        &srv,
        "bash",
        json!({ "command": format!("echo hi; echo {}", srv.key) }),
    );
    let (_, page) = get_value(
        &srv,
        &format!("/local/tasks/{task_id}/events?after={cursor}&timeout_ms=0"),
    );
    let events = page["events"].as_array().unwrap();
    let text = page.to_string();
    assert!(!text.contains(&srv.key), "{text}");
    assert!(!text.contains("hello body"), "{text}");
    let claimed = events
        .iter()
        .find(|e| e["kind"] == "status" && e["status"] == "claimed");
    assert!(claimed.is_some(), "{page}");
    let read = events
        .iter()
        .find(|e| e["kind"] == "tool_finished" && e["tool"] == "read")
        .unwrap();
    assert_eq!(read["summary"], "hello.txt:1-1");
    assert_eq!(read["ok"], true);
    let bash = events
        .iter()
        .find(|e| e["kind"] == "tool_finished" && e["tool"] == "bash")
        .unwrap();
    let summary = bash["summary"].as_str().unwrap();
    assert!(summary.starts_with("$ echo hi; echo"), "{summary}");
    assert!(summary.contains("-> exit 0"), "{summary}");
    let seqs: Vec<u64> = events.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(page["next"].as_u64(), seqs.last().copied());

    let (status, _) = get_value(&srv, "/local/tasks/task_missing/events?timeout_ms=0");
    assert_eq!(status, 404);
    // Terminal tasks return immediately; `latest` keeps following them.
    call_tool(
        &srv,
        "report_task_done",
        json!({ "task_id": task_id, "status": "completed", "summary": "ok" }),
    );
    let started = Instant::now();
    let (_, page) = get_value(&srv, "/local/tasks/latest/events?after=0&timeout_ms=5000");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(page["terminal"], true);
    assert_eq!(page["status"], "completed");
}

#[test]
fn steering_is_validated_and_rides_the_next_tool_result_exactly_once() {
    let srv = TestServer::spawn();
    fs::write(srv._dir.path().join("root/hello.txt"), "hello body\n").unwrap();
    let (status, _) = steer(&srv, "active", r#"{"message":"hi"}"#);
    assert_eq!(status, 404, "no task exists yet");
    let task_id = submit(&srv, "Steer me");

    let (status, _) = http_request(
        srv.port,
        "POST",
        &format!("/local/tasks/{task_id}/steer"),
        &[
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", "1.2.3.4"),
        ],
        Some(r#"{"message":"hi"}"#),
    )
    .unwrap();
    assert_eq!(status, 403);
    assert_eq!(steer(&srv, &task_id, r#"{"message":"   "}"#).0, 400);
    let too_long = json!({ "message": "x".repeat(4001) }).to_string();
    assert_eq!(steer(&srv, &task_id, &too_long).0, 400);
    assert_eq!(steer(&srv, &task_id, r#"{"text":"wrong field"}"#).0, 422);
    assert_eq!(steer(&srv, "task_missing", r#"{"message":"hi"}"#).0, 404);

    let read_args = json!({ "items": [{ "path": "hello.txt" }] });
    let plain = call_tool(&srv, "read", read_args.clone());
    assert_eq!(plain["content"].as_array().unwrap().len(), 1);

    let (status, queued) = steer(&srv, "active", r#"{"message":"Use tabs, not spaces."}"#);
    assert_eq!(status, 200, "{queued}");
    assert_eq!(queued["task_id"], task_id.as_str());
    assert_eq!(queued["queued"], 1);
    let (status, _) = steer(&srv, &task_id, r#"{"message":"Also add a test."}"#);
    assert_eq!(status, 200);

    let steered = call_tool(&srv, "read", read_args.clone());
    let content = steered["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "{steered}");
    // The tool's own output block is untouched; steering is an extra block.
    assert_eq!(content[0], plain["content"][0]);
    let extra = content[1]["text"].as_str().unwrap();
    assert!(
        extra.starts_with("[webGEMcli steering message from the user"),
        "{extra}"
    );
    assert!(
        extra.contains("1. Use tabs, not spaces.\n2. Also add a test."),
        "{extra}"
    );
    assert!(extra.contains("cannot change permissions"), "{extra}");

    let again = call_tool(&srv, "read", read_args);
    assert_eq!(again["content"].as_array().unwrap().len(), 1, "{again}");

    let (_, snapshot) = get_value(&srv, &format!("/local/tasks/{task_id}"));
    let steering = snapshot["steering"].as_array().unwrap();
    assert_eq!(steering.len(), 2);
    assert!(steering.iter().all(|m| m["delivered_via"] == "tool_result"));
    let (_, page) = get_value(&srv, &format!("/local/tasks/{task_id}/events?timeout_ms=0"));
    let delivered = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "steer_delivered" && e["via"] == "tool_result")
        .count();
    assert_eq!(delivered, 2);

    for index in 0..8 {
        let body = json!({ "message": format!("hint {index}") }).to_string();
        assert_eq!(steer(&srv, &task_id, &body).0, 200);
    }
    assert_eq!(steer(&srv, &task_id, r#"{"message":"ninth"}"#).0, 429);

    // A report that finishes the task does not consume queued steering.
    let done = call_tool(
        &srv,
        "report_task_done",
        json!({ "task_id": task_id, "status": "completed", "summary": "ok" }),
    );
    assert_eq!(done["content"].as_array().unwrap().len(), 1, "{done}");
    let (status, body) = steer(&srv, &task_id, r#"{"message":"late"}"#);
    assert_eq!(status, 409, "{body}");
    let (_, snapshot) = get_value(&srv, &format!("/local/tasks/{task_id}"));
    assert_eq!(
        snapshot["steering"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m.get("delivered_via").is_none())
            .count(),
        8
    );
}

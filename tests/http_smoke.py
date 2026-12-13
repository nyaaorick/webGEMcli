"""HTTP/MCP regression smoke.

--isolated starts disposable safe/full-mode services and a temporary Rust workspace,
checks cleanup, and never contacts Gemini. Existing-service mode requires --port,
--key-file and --root; dual-mode checks still launch disposable services.
--allowlist supports testing a distribution archive without a source checkout.
"""
import argparse
import datetime
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _repo_allowlist(exe):
    current = Path(exe).resolve().parent
    for _ in range(6):
        candidate = current / "allowlist.toml"
        if (current / "Cargo.toml").is_file() and candidate.is_file():
            return candidate
        current = current.parent
    raise RuntimeError("repository allowlist.toml not found")


ALL_TOOLS = ["read", "code_search", "git_diff", "write", "edit", "bash", "get_pending_task", "report_task_done"]


def _spawn_server(exe, root, allowlist, port, key_path):
    arguments = [
        str(exe), "--root", str(root), "--host", "127.0.0.1", "--port", str(port),
        "--key-file", str(key_path), "--allowlist", str(allowlist),
    ]
    process = subprocess.Popen(
        arguments, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"spawned server exited early rc={process.returncode}")
            try:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                try:
                    connection.request("GET", "/health")
                    response = connection.getresponse()
                    body = response.read()
                    if response.status == 200:
                        return process, json.loads(body)
                finally:
                    connection.close()
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("spawned server did not become healthy")
    except BaseException:
        _stop_server(process)
        raise


def _rpc_result(content, content_type):
    if content_type.startswith("application/json"):
        return json.loads(content)
    assert content_type.startswith("text/event-stream"), content_type
    # Ignore comment keepalives, empty priming events and notifications.
    for event in content.replace(b"\r\n", b"\n").split(b"\n\n"):
        data = b"\n".join(line[5:].lstrip() for line in event.splitlines() if line.startswith(b"data:"))
        if data:
            message = json.loads(data)
            if message.get("id") == 1 and ("result" in message or "error" in message):
                return message
    raise AssertionError("SSE stream ended without a JSON-RPC reply")


def _rpc_port(port, key, method, params=None, *, expect_keepalive=False):
    payload = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        payload["params"] = params
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if method != "initialize":
        headers["MCP-Protocol-Version"] = "2025-11-25"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=13 if expect_keepalive else 25)
    try:
        connection.request("POST", "/mcp/" + key, body=json.dumps(payload).encode(), headers=headers)
        response = connection.getresponse()
        assert response.status == 200, response.status
        content_type = response.getheader("Content-Type", "")
        if expect_keepalive:
            assert content_type.startswith("text/event-stream"), content_type
            # A silent command outlasts the socket timeout. Read a real SSE
            # comment before the final response, while the command is running.
            assert response.readline().startswith(b":"), "missing SSE keepalive"
        return _rpc_result(response.read(), content_type)
    finally:
        connection.close()


def _verify_tool_modes(exe, log, allowlist):
    with tempfile.TemporaryDirectory(prefix="webgemcli-dualmode-") as directory:
        _verify_modes(exe, log, allowlist, Path(directory))
    assert not Path(directory).exists(), "dual-mode temporary directory leaked"
    log("dual-mode services stopped and temporary directory removed")

def _verify_modes(exe, log, allowlist, base):

    default_root = base / "default"
    default_root.mkdir()
    default_port = _free_port()
    default_key = base / "default.key"
    process, health = _spawn_server(exe, default_root, allowlist, default_port, default_key)
    try:
        key = default_key.read_text(encoding="ascii").strip()
        assert health["tools"] == 8, health
        assert "shell_exec" not in health, health
        reply = _rpc_port(default_port, key, "tools/list")
        names = [tool["name"] for tool in reply["result"]["tools"]]
        assert names == ALL_TOOLS, names
        command = "sleep 15 && printf 'ok\\n'"
        reply = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {"command": command, "timeout_ms": 25000}},
            expect_keepalive=True,
        )
        assert "error" not in reply, reply
        assert not reply["result"].get("isError", False), reply
        result = json.loads(reply["result"]["content"][0]["text"])
        assert result["exit_code"] == 0 and result["stdout"].strip() == "ok", result
        assert not result["timed_out"] and not result["cancelled"], result

        # Background bash job: start -> conflict check -> short-poll completion -> cancel -> /abort
        bg_start = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {
                "command": "printf 'phase1\\n'; sleep 1.2; printf 'phase2\\n'",
                "background": True,
                "wait_ms": 100,
            }},
        )
        assert not bg_start["result"].get("isError", False), bg_start
        bg_info = json.loads(bg_start["result"]["content"][0]["text"])
        assert bg_info["running"] is True and bg_info["status"] == "running", bg_info
        job_id = bg_info["job_id"]
        assert job_id.startswith("bg_"), job_id

        # Concurrent workspace mutation fails fast with workspace busy while background job runs
        busy_reply = _rpc_port(
            default_port, key, "tools/call",
            {"name": "write", "arguments": {"path": "busy.txt", "content": "blocked"}},
        )
        assert busy_reply["result"].get("isError") is True, busy_reply
        assert "workspace busy" in busy_reply["result"]["content"][0]["text"], busy_reply

        # Short-poll until completion with bounded wait_ms
        bg_done = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {"job_id": job_id, "wait_ms": 5000}},
        )
        assert not bg_done["result"].get("isError", False), bg_done
        done_info = json.loads(bg_done["result"]["content"][0]["text"])
        assert done_info["running"] is False and done_info["status"] == "completed", done_info
        assert done_info["exit_code"] == 0 and "phase2" in done_info["stdout"], done_info

        # Background cancel=true terminates process group cleanly
        bg_cancel_start = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {
                "command": "sleep 30",
                "background": True,
                "wait_ms": 50,
            }},
        )
        cancel_job_id = json.loads(bg_cancel_start["result"]["content"][0]["text"])["job_id"]
        bg_cancelled = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {"job_id": cancel_job_id, "cancel": True}},
        )
        cancelled_info = json.loads(bg_cancelled["result"]["content"][0]["text"])
        assert cancelled_info["running"] is False and cancelled_info["cancelled"] is True, cancelled_info

        # POST /abort also terminates a running background bash job
        bg_abort_start = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {
                "command": "sleep 30",
                "background": True,
                "wait_ms": 50,
            }},
        )
        abort_job_id = json.loads(bg_abort_start["result"]["content"][0]["text"])["job_id"]
        abort_conn = http.client.HTTPConnection("127.0.0.1", default_port, timeout=5)
        try:
            abort_conn.request("POST", "/abort")
            abort_resp = abort_conn.getresponse()
            abort_body = json.loads(abort_resp.read())
            assert abort_resp.status == 200 and abort_body["cancelled"] >= 1, abort_body
        finally:
            abort_conn.close()
        aborted_poll = _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {"job_id": abort_job_id, "wait_ms": 2000}},
        )
        aborted_info = json.loads(aborted_poll["result"]["content"][0]["text"])
        assert aborted_info["running"] is False and aborted_info["cancelled"] is True, aborted_info

        reply = _rpc_port(
            default_port, key, "tools/call",
            {"name": "shell_exec", "arguments": {"command": "echo should-not-run"}},
        )
        assert "error" in reply, reply

        # Server shutdown (SIGTERM) terminates an active background bash job's descendant process group
        shutdown_pid_file = default_root / "shutdown.pid"
        _rpc_port(
            default_port, key, "tools/call",
            {"name": "bash", "arguments": {
                "command": "sleep 30 & echo $! > shutdown.pid; wait",
                "background": True,
                "wait_ms": 50,
            }},
        )
        pid_deadline = time.monotonic() + 3
        while not shutdown_pid_file.is_file() or not shutdown_pid_file.read_text(encoding="ascii").strip():
            assert time.monotonic() < pid_deadline, "shutdown.pid was not created"
            time.sleep(0.02)
        descendant_pid = int(shutdown_pid_file.read_text(encoding="ascii").strip())
        process.terminate()
        process.wait(timeout=5)
        exited = False
        kill_deadline = time.monotonic() + 3
        while time.monotonic() < kill_deadline:
            try:
                os.kill(descendant_pid, 0)
            except ProcessLookupError:
                exited = True
                break
            time.sleep(0.02)
        assert exited, f"descendant pid {descendant_pid} survived server SIGTERM shutdown"

        log(
            "default spawn: tools=8; received SSE keepalive, foreground/background bash "
            "(poll, busy-fence, cancel, /abort, SIGTERM shutdown) verified; "
            f"removed shell_exec rejected code={reply['error'].get('code')}"
        )
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3006)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--allowlist", type=Path)
    parser.add_argument("--isolated", action="store_true")
    args = parser.parse_args()
    args.exe = args.exe.resolve()
    args.allowlist = (args.allowlist or _repo_allowlist(args.exe)).resolve()
    with contextlib.ExitStack() as stack:
        if args.isolated:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="webgemcli-smoke-"))
            args.root = Path(directory) / "workspace"
            (args.root / "src").mkdir(parents=True)
            (args.root / "Cargo.toml").write_text('[package]\nname = "smoke"\nversion = "0.0.0"\nedition = "2024"\n', encoding="utf-8")
            (args.root / "src" / "lib.rs").write_text('pub fn smoke() -> bool { true }\n', encoding="utf-8")
            args.key_file = Path(directory) / "secret.key"
            args.port = _free_port()
            process, _ = _spawn_server(args.exe, args.root, args.allowlist, args.port, args.key_file)
            stack.callback(_stop_server, process)
        elif args.key_file is None or args.root is None:
            parser.error("existing-service mode requires --key-file and --root")
        result = _run(args)
    if args.isolated:
        assert not Path(directory).exists(), "smoke temporary directory leaked"
        print("isolated service stopped and temporary directory removed", flush=True)
    return result


def _stop_server(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=10)


def _run(args):
    key = args.key_file.read_text(encoding="ascii").rstrip("\r\n")
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", key), "invalid key format"
    endpoint = "/mcp/" + key
    lines = []

    def log(message):
        message = str(message).replace(key, "<redacted>")
        lines.append(message)
        print(message, flush=True)

    def request(method, path, payload=None, headers=None, expected=200):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        outgoing = {"Accept": "application/json, text/event-stream"}
        if payload is not None:
            outgoing["Content-Type"] = "application/json"
        outgoing.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", args.port, timeout=25)
        try:
            connection.request(method, path, body=body, headers=outgoing)
            response = connection.getresponse()
            content = response.read()
            received_headers = dict((k.lower(), v) for k, v in response.getheaders())
            assert response.status == expected, f"{method} {path}: expected {expected}, got {response.status}: {content[:200]!r}"
            return content, received_headers
        finally:
            connection.close()

    def rpc(method, params=None, version="2025-11-25", extra_headers=None):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            payload["params"] = params
        headers = {} if method == "initialize" else {"MCP-Protocol-Version": version}
        headers.update(extra_headers or {})
        content, received = request("POST", endpoint, payload, headers)
        assert "mcp-session-id" not in received, "expected stateless HTTP"
        result = _rpc_result(content, received.get("content-type", ""))
        assert "error" not in result, result
        assert result.get("id") == 1, result
        return result["result"]

    try:
        log("B-3 release-binary smoke at " + datetime.datetime.now(datetime.timezone.utc).isoformat())
        log("Private URL and key: REDACTED; all requests go directly to 127.0.0.1")
        body, _ = request("GET", "/health")
        health = json.loads(body)
        assert health["tools"] == 8, health
        log("GET /health -> 200 " + body.decode())
        for header in ["X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"]:
            for method, path in [("GET", "/health"), ("POST", "/abort")]:
                request(method, path, headers={header: "1.2.3.4"}, expected=403)
                log(f"{method} {path} with {header} -> 403")
        request("GET", "/health", headers={"X-Forwarded-For": ""}, expected=403)
        log("GET /health with empty X-Forwarded-For -> 403")
        request("GET", "/health", headers={"Host": "tunnel.example"}, expected=403)
        log("GET /health with public Host -> 403")
        for method in ["GET", "POST", "DELETE"]:
            body, headers = request(method, "/mcp/wrong-key", expected=404)
            assert not body and "server" not in headers and "x-powered-by" not in headers
            log(f"{method} /mcp/wrong-key -> 404 (empty body; no server identity)")
        for path in ["/", "/mcp", "/.env", "/mcp/extra/path"]:
            body, headers = request("GET", path, expected=404)
            assert not body and "server" not in headers and "x-powered-by" not in headers
            log(f"GET {path} -> 404 (empty body; no server identity)")
        for version in ["2025-11-25", "2025-03-26"]:
            result = rpc("initialize", {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {"name": "local-b3-smoke", "version": "1.0"},
            }, version)
            assert result["protocolVersion"] == version, result
            instructions = result.get("instructions", "")
            assert instructions.startswith("This MCP server provides six tools")
            assert "bash runs `sh -c` as an unrestricted OS shell" in instructions
            log(f"initialize requested={version} -> 200 negotiated={result['protocolVersion']}; instructions present ({len(instructions)} chars)")
        log("initialize.instructions = " + instructions)
        request("POST", endpoint, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"MCP-Protocol-Version": "2025-11-25"}, expected=202)
        log("notifications/initialized -> 202")
        tools = rpc("tools/list")["tools"]
        names = ALL_TOOLS
        assert [tool["name"] for tool in tools] == names, tools
        log("tools/list -> 200; exactly 8 tools; no session required")
        for index, tool in enumerate(tools):
            annotations = tool["annotations"]
            assert annotations["readOnlyHint"] is (index < 3 or tool["name"] == "get_pending_task"), tool
            assert annotations["destructiveHint"] is (3 <= index < 6), tool
            assert tool["inputSchema"]["type"] == "object", tool
            log(f"  {tool['name']}: readOnlyHint={annotations['readOnlyHint']}, destructiveHint={annotations['destructiveHint']}")
        old_tools = rpc("tools/list", version="2025-03-26")["tools"]
        assert [t["name"] for t in old_tools] == names
        log("tools/list MCP-Protocol-Version=2025-03-26 -> 200; 8 tools")
        for name, arguments in [
            ("read", {"items": [{"path": "src/lib.rs"}]}),
            ("code_search", {"pattern": "fn smoke", "subpath": "src"}),
        ]:
            result = rpc("tools/call", {"name": name, "arguments": arguments})
            assert not result.get("isError"), result
            text = "\n".join(item.get("text", "") for item in result["content"])
            assert text and not text.startswith("[ERROR]"), text
            if name == "read":
                assert "sha256:" in text and "pub fn smoke" in text, text
            else:
                assert re.search(r"lib\.rs:\d+", text), "search must report actual Rust source lines"
            log(f"tools/call {name} -> 200 isError={result.get('isError')}; {len(text.encode('utf-8'))} UTF-8 bytes; actual workspace output validated")
        nested = "1"
        for _ in range(400):
            text = ("[" * 120 + nested + "]" * 120).replace("\\", "\\u005c").replace('"', "\\u0022")
            nested = '{"$serde_json::private::RawValue":"' + text + '"}'
        connection = http.client.HTTPConnection("127.0.0.1", args.port, timeout=25)
        try:
            connection.request("POST", endpoint, body=nested.encode(), headers={
                "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            })
            response = connection.getresponse()
            response.read()
            assert response.status in (200, 400, 422), response.status
        finally:
            connection.close()
        request("GET", "/health")
        log("RUSTSEC-2026-0650 payload handled by MCP; process remains healthy")
        # Exercise tunnel-style headers only against our loopback server.
        forwarded = rpc("tools/list", extra_headers={"Host": "tunnel.example", "X-Forwarded-For": "1.2.3.4"})
        assert len(forwarded["tools"]) == 8
        log("Authenticated MCP with public Host + forwarding header -> 200 (local simulation, not an actual tunnel)")
        request("POST", endpoint, {}, {"Origin": "https://untrusted.example"}, expected=403)
        log("Authenticated MCP with untrusted Origin -> 403")
        for method in ["GET", "DELETE"]:
            request(method, endpoint, expected=405)
            log(f"{method} /mcp/<redacted> -> 405 (stateless mode)")
        request("POST", endpoint, {}, {"MCP-Protocol-Version": "2099-01-01"}, expected=400)
        log("Unsupported MCP-Protocol-Version -> 400")
        body, _ = request("POST", "/abort")
        assert json.loads(body)["cancelled"] == 0
        log("POST /abort (direct local; no active tools) -> 200 " + body.decode())
        for label, flags in [
            ("empty root", ["--root", ""]),
            ("missing directory", ["--root", str(args.exe.parent / "b3-nonexistent-root")]),
            ("root is a file", ["--root", str(args.exe)]),
            ("non-loopback host", ["--root", str(args.root), "--host", "0.0.0.0"]),
            ("IPv6 host outside CLI allowlist", ["--root", str(args.root), "--host", "::1"]),
        ]:
            process = subprocess.run([str(args.exe), *flags], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
            assert process.returncode == 1, (label, process.returncode, process.stderr)
            log(f"CLI rejects {label} -> exit(1)")
        help_result = subprocess.run([str(args.exe), "--help"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        assert help_result.returncode == 0
        for flag in ["--root", "--host", "--port", "--allowlist", "--key-file", "--rotate-key"]:
            assert flag in help_result.stdout
        log("CLI --help -> 0; all 6 flags present")
        _verify_tool_modes(args.exe, log, args.allowlist)
        log("PASS: executable + workspace HTTP/MCP checks and isolated tool-mode checks; no Gemini/browser/cloud connection claimed")
        return 0
    except Exception as error:
        log("FAIL: " + type(error).__name__ + ": " + str(error))
        return 1
    finally:
        args.log.parent.mkdir(parents=True, exist_ok=True)
        args.log.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())

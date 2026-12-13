# webGEMcli

[![CI](https://github.com/nyaaorick/webGEMcli/actions/workflows/ci.yml/badge.svg)](https://github.com/nyaaorick/webGEMcli/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/nyaaorick/webGEMcli?sort=semver)](https://github.com/nyaaorick/webGEMcli/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

> Inspired by [gemlatch](https://github.com/DicSeek/gemlatch).

A single-binary bridge that lets terminal coding agents (Claude Code, Cursor, Antigravity) hand repo work to Gemini Web. The host agent runs `webgemcli delegate`, waits without spending tokens, and gets back a compact JSON report.

<p align="center"><img src="assets/demo.gif" alt="Replay of a real webgemcli delegation run" width="820"></p>
<p align="center"><sub>Recorded from <a href="assets/demo.html">assets/demo.html</a>, a replay of a real run: verbatim output, compressed time.</sub></p>

## How it works

```mermaid
flowchart TD
    AG["Host agent (Claude Code / Cursor / Antigravity)"] -->|"webgemcli delegate"| CDP["Chrome CDP on 127.0.0.1:9222"]
    CDP -->|"types the task, enforces --ui-mode / --web-model"| WEB["Gemini Web (Developer Mode app)"]
    WEB -->|"Streamable HTTP POST /mcp/KEY"| TUN["Cloudflare Tunnel (cloudflared)"]
    TUN -->|"127.0.0.1:3006"| GW["webgemcli gateway"]
    GW -->|"report_task_done → ≤3 KiB JSON + exit code"| AG
```

1. `webgemcli` runs an MCP gateway on `127.0.0.1:3006`. Gemini Web reaches it through a Cloudflare Tunnel (Gemini does not accept `localhost`).
2. `webgemcli delegate` types the task into a signed-in Gemini Web tab over Chrome's loopback debugging port (CDP) and blocks until Gemini calls `report_task_done`.
3. Gemini works on the repo with eight tools: `read`, `code_search`, `git_diff` (read-only), `write`, `edit` (atomic, write-fenced), `bash` (an unrestricted `sh -c`, **not** a sandbox), plus `get_pending_task` / `report_task_done`.
4. Allow/Deny cards are clicked with **Always allow** by default (`--no-auto-approve` to opt out). Server-side acceptance commands, cross-review, worktree isolation and batch queues are built in.
5. While it waits, `delegate` prints each tool call to stderr. `webgemcli task watch` follows the task from another terminal; type a line and press Enter (or run `webgemcli task steer "..."`) to steer Gemini without cancelling the task.

## Requirements

- macOS (primary) or Linux.
- A personal Google account set to **English (United States)** at [myaccount.google.com/language](https://myaccount.google.com/language), with Gemini Apps Activity on and [Developer Mode](https://gemini.google.com/devmode) available (US region and age 18+ may affect access; see [Custom Connected Apps](https://support.google.com/gemini/answer/17209137)).
- [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (`brew install cloudflared`).
- Chrome (or Chromium, Edge, Brave) started with `--remote-debugging-port=9222` and its own `--user-data-dir`. Since Chrome 136 the default profile ignores the debugging port.
- Rust 1.96+ only when building from source.

## Install

Download a [release](https://github.com/nyaaorick/webGEMcli/releases/latest) and check it against `SHA256SUMS.txt`:

| Platform | Archive |
|---|---|
| macOS (Apple Silicon) | `webgemcli-<version>-macos-aarch64.tar.gz` |
| Linux (x86_64, static) | `webgemcli-<version>-linux-x86_64.tar.gz` |

Or build from source:

```bash
git clone https://github.com/nyaaorick/webGEMcli.git && cd webGEMcli
cargo build --release --locked   # -> target/release/webgemcli
```

On macOS, clear Gatekeeper's quarantine flag on a downloaded binary with `xattr -d com.apple.quarantine ./webgemcli`.

## Quick start

```bash
# 1. Gateway (keep --allowlist outside --root; startup fails closed otherwise)
./webgemcli --root /path/to/project --allowlist ./allowlist.toml --key-file ./secret.key

# 2. Tunnel (Quick Tunnel: prints https://<name>.trycloudflare.com)
cloudflared tunnel --protocol http2 --url http://127.0.0.1:3006 --no-autoupdate

# 3. Debug Chrome; sign in to Gemini once in this profile
open -na "Google Chrome" --args --remote-debugging-port=9222 --user-data-dir="$HOME/.webgemcli-chrome-profile"
# Linux: google-chrome --remote-debugging-port=9222 --user-data-dir="$HOME/.webgemcli-chrome-profile"
```

`secret.key` is created on first run with mode `0600`. Your MCP URL is `https://<tunnel-host>/mcp/<43-char key>`; **treat the full URL as a password**.

Connect it in Gemini Web:

1. Open the sidebar, then **Preferences → `</>` Developer Mode** (it only appears with an English UI).
2. Create a custom MCP app with the full URL and **Streamable HTTP**.
3. Check that **8** tools appear. After upgrading, save the app again so Gemini drops its cached tool list.
4. Use the app name as `--mention`: `delegate` activates the app with `@<AppName>` in each new chat; `--continue` reuses the current chat.

Install the host-agent rule and check everything:

```bash
./webgemcli install-rule --agent claude --mention <AppName>   # or cursor / antigravity
./webgemcli doctor                                            # gateway, tunnel, CDP, Gemini login
./webgemcli delegate --prompt "Summarize src/main.rs" --template recon --mention <AppName>
```

`install-rule` writes to `~/.claude/CLAUDE.md` (an idempotent marked block; `--scope project` writes `./CLAUDE.md`), `~/.gemini/config/rules/webgemcli-delegation.md` for Antigravity, or `.cursor/rules/webgemcli-delegation.mdc` for Cursor. It fills in the absolute path of `examples/dispatch-delegate.sh`, the single-turn wrapper the rule tells the host agent to call. Options: `--scope global|project`, `--ui-mode`, `--web-model`, `--output`, `--dry-run`, `--force`.

### Stable URL and background services

Use `--protocol http2` to avoid QUIC stalls on networks with unreliable UDP. A Quick Tunnel hostname changes on every restart (update the app URL in Gemini each time), rapid restarts can hit `HTTP 429`, and it refuses to start while `~/.cloudflared/config.yml` exists. For a stable URL use a [named tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/get-started/) pointing at `http://127.0.0.1:3006`.

On macOS both processes can run as launchd agents (`~/Library/LaunchAgents/*.plist` with `RunAtLoad` and `KeepAlive`): one runs `webgemcli --root ... --allowlist ... --key-file ... --port 3006`, the other `cloudflared tunnel --protocol http2 --no-autoupdate --metrics 127.0.0.1:20241 --url http://127.0.0.1:3006`. `doctor` finds cloudflared through its metrics server (`127.0.0.1:20241`–`20245`) using `GET /quicktunnel`. It also checks `GET /ready` and only reports PASS for HTTP 200 with a positive `readyConnections` count. A 503 with zero connections means the connector has no active edge connection, even if it still reports a hostname.

## Delegating

```bash
webgemcli delegate --task-file task.md --mention webgemcli --template build \
  --acceptance "preset:cargo_check" --acceptance "cargo test --locked" \
  --cross-review --fail-on-review-blocker --web-model "Pro,Thinking"
webgemcli delegate --task-file rework.md --continue           # rework in the same chat
webgemcli delegate-batch --batch-file batch.json --stop-on-error
webgemcli delegate --isolate --detach --task-file task.md --allow-write "src/**" --forbid-write "Cargo.toml"
webgemcli wait <task_id> --timeout 600

webgemcli task watch                                 # follow the active task; type + Enter to steer
webgemcli task steer "add the tests first"           # or steer without watching
webgemcli task status | cancel <task_id> --abort-inflight | probe-cdp
webgemcli workspace get | set /path/to/other/project
```

- **Templates** (`--template recon|build|test|review`) inject standard instructions into `get_pending_task`. `recon` and `review` are read-only. A good funnel is a `recon` pass (no Allow cards) followed by one `build` pass that batches its edits.
- **Acceptance gate**: `--acceptance <cmd|preset:name>` runs on the gateway when Gemini calls `report_task_done`; failures are sent back for repair up to `--max-acceptance-retries` (default 3). Also `--acceptance-note`, `--acceptance-cwd`, `--acceptance-timeout-sec` (default 180, max 600). At most 16 commands per task.
- **Gates**: `--ui-mode task|chat` and `--web-model "A,B"` (candidates in priority order; also `WEBGEMCLI_UI_MODE` / `WEBGEMCLI_WEB_MODEL`) fail closed with exit `13` before anything is sent. Rate-limited models are skipped until their cooldown ends.
- **Reports**: stdout carries a compact report capped by `--max-stdout-bytes` (default 3072); the full report is saved to `.mcp-trash/reports/<task_id>.json` (or `--report-path`). `--format markdown` is also available.
- **Cross-review** (`--cross-review`, `--review-model`, `--review-timeout-sec`) opens a second read-only chat to review the diff; `--fail-on-review-blocker` turns `BLOCKER` / `CHANGES_REQUESTED` into exit `14`.
- **Batch manifests** are JSON: `{"stop_on_error": true, "defaults": {...}, "tasks": [{"id": "...", "prompt": "...", "template": "build", "acceptance": ["..."], "attach": ["..."]}]}`. Defaults accept `workspace`, `ui_mode`, `web_model`, `mention`, `timeout_sec`, `auto_approve`, the acceptance and review options, and `attach_any`.
- **Attachments**: `--attach <file>` uploads images, PDFs or documents through Gemini's own file picker (MCP image results are stripped by Gemini). Files must be regular files of at most 20 MiB inside the workspace or a `--read-root`; key and `.env*` files need `--attach-any`, and gateway control files are always refused.
- **Isolation**: `--isolate` works in a clean worktree from `HEAD` (or `--base-ref`) outside the repository, so uncommitted local changes are not included. Delivery is one squash commit kept at `refs/webgemcli/deliveries/<task_id>`, with a `merge_command` in the report; `--export-patch-only` delivers a binary-safe patch (`git apply --binary <delivery_patch_path>`). `--share-cargo-target` reuses the original Cargo target directory. If delivery or verification fails, the worktree is kept and `artifact_status` is `worktree_retained`. Recovery patches under `.runtime/<port>/reports/recovery/` are private (`0700`/`0600`) and may contain secrets.
- **Live progress**: `--progress text|json|off` (default `text`) writes events to stderr; stdout keeps only the final report. `task watch` replays and follows events. A steering message is delivered exactly once, appended to Gemini's next tool result or, if Gemini has stopped, typed into the chat. Steering grants no extra permissions.
- **Workspace switching**: `--workspace <dir>`, `webgemcli workspace set` or the dispatch script's `--auto-switch-workspace` atomically switch the gateway root when no task or write is active (`409` otherwise).

### Exit codes

| Code | Status | Meaning |
|---|---|---|
| `0` | `completed` | Done; verify `changed_files` and acceptance results |
| `1` | `local_error` | Bad arguments or local preflight failure |
| `2` | `failed` | Gemini reported failure, or acceptance retries ran out |
| `3` | `needs_input` | Gemini asked a question (`questions`, `web_reply_excerpt`) |
| `4` | `needs_human` | Sign-in, CAPTCHA, or an Allow/Deny card that was not auto-approved |
| `5` | `timed_out` | `--timeout-sec` exceeded |
| `6` | `cancelled` | Cancelled by `task cancel` or Ctrl+C |
| `7` | `completed_unreported` | Gemini stopped without `report_task_done` |
| `10` | `gateway_unreachable` | Gateway not running |
| `11` | `workspace_conflict` | Another task is active (`--force`), or the target is outside the gateway root |
| `12` | `cdp_unavailable` | Chrome CDP unreachable or the page is not ready |
| `13` | `gate_mismatch` | `--ui-mode` / `--web-model` not satisfied |
| `14` | `review_rejected` | Cross-review blocked the change |
| `15` | `rate_limited` | Model limit hit; wait `retry_after_sec` |

### Allow/Deny cards

Gemini asks before running tools that are not marked read-only (`write`, `edit`, `bash`, `report_task_done`). During a delegated task webGEMcli clicks **Always allow** (falling back to **Allow once**, then **Allow**), confirms the click took effect, and logs `[webGEMcli] Auto-approved ...`. Gemini then stops asking for that tool, including in your own chats. Cards that were already on the page before the task are left alone. With `--no-auto-approve`, when no button can be clicked, or after three approvals that do not clear the card, webGEMcli rings the bell, shows a desktop notification (`WEBGEMCLI_NO_NOTIFY=1` silences it) and exits `4`. Because `bash` bypasses write fences, use `--no-auto-approve` or `--isolate` if you do not want unattended commands. `--unrestricted-fs` does not change how cards appear.

## Tools

The stateless Streamable HTTP endpoint uses SSE for POST replies and sends a keepalive comment every 10 seconds while idle. Clients should accept both `application/json` and `text/event-stream`, ignore SSE comments and wait for the matching JSON-RPC response. Keepalives cannot extend a client's fixed per-call deadline (~60 s in Gemini Web): run short shell commands directly, start multi-minute commands (`cargo test`, builds, recordings) in `bash` with `background: true` and short-poll `job_id` (`wait_ms` ≤ 30 s) until `running` is `false`, or let `report_task_done` run the configured acceptance checks once.

`bash` (including an active background job), acceptance checks, `write` and `edit` run one at a time. If the workspace stays busy for 500 ms, the waiting operation returns a busy error without starting. Retry after the active operation finishes (or poll/cancel the active background `job_id`). Read-only tools including `git_diff` remain available and may see changes in progress.

| Tool | Hint | Behavior |
|---|---|---|
| `read` | read-only | Up to 8 ranges per call with `L<n>:` line numbers and a `sha256:<16hex>` header; redacts before slicing; truncates at whole lines with JSON resume ranges (96 KiB default cap). Refuses `.env*` and key files. |
| `code_search` | read-only | `grep-searcher` + `ignore`; regex, `glob`, `subpath`, `context` (default 2), `max_hits` (default 60); skips binaries and `target/`. |
| `git_diff` | read-only | `paths`, `staged`, `base_ref`, `context_lines`, `max_bytes`; no external diff or textconv; reports truncation and untracked files; adds a Rust `[SYMBOL SUMMARY]` (`+ - ~ !`). |
| `write` | destructive | Creates or replaces a whole file atomically; optional `expected_sha256`. |
| `edit` | destructive | Exact `old_str` → `new_str` replacements that must match `expect` times (default 1); all edits in all files apply together or not at all; optional per-edit `expected_sha256`. |
| `bash` | destructive | `sh -c` with `subpath`; foreground 60 s default / 300 s max timeout, or async `background: true` (600 s default / 3600 s max) returning `job_id` for bounded short-polls (`job_id`, `wait_ms` ≤ 30 s) and `cancel: true`; process-group kill on timeout/cancel/`/abort`/shutdown/workspace retirement; 8 KiB head + 56 KiB tail per stream. **Not a sandbox, not undoable, not fenced.** The last 10 commands are logged in `.mcp-trash/state.json`; keep secrets out of commands. |
| `get_pending_task` | read-only | Returns the pending delegated task. |
| `report_task_done` | idempotent | Submits summary, changed files, verification and blockers; wakes `delegate`. |

`write` and `edit` share one commit path: preflight in memory, copy the old files to `.mcp-trash/<snapshot_id>/` as a crash backup (the last 20 are kept), stage temp files, rename atomically, and restore already-replaced files if a later step fails. There is no rollback tool; undo with Git or use `--isolate`.

## Configuration

`allowlist.toml` is read from `--allowlist` (or next to the binary) and must live outside `--root`. Unknown keys are rejected.

```toml
max_response_bytes = 98304    # read/code_search/git_diff response cap
allow_unrestricted_fs = false # or --unrestricted-fs
# extra_read_roots = ["/data/shots"]  # or a [extra_read_roots] table of alias = "DIR"
allowed_write_globs = []      # fences edit/write, not bash
forbidden_paths = []

[redaction]
enabled = true
block_sensitive_files = true
# extra_patterns = []
# allow_paths = []

[presets.cargo_check]
read_only = true
program = "cargo"
fixed_args = ["check", "--message-format=short"]
allow_extra_args = false
```

- **Presets** back `--acceptance preset:<name>`. The shipped file has `cargo_check`, `cargo_test` (extra args must match `^[a-zA-Z0-9_:\-]+$`) and `git_readonly` (`status`/`diff`/`log`/`branch`). `examples/` has Python, Node, Go and opt-in writable (`cargo_any`, `git_any`) variants. Shells, interpreters and shell metacharacters are rejected in presets. `read_only = true` is an operator assertion, not an OS sandbox (`cargo check` runs `build.rs`).
- **Write fences**: the global fence and the task's `--allow-write` / `--forbid-write` must both allow a path; forbidden wins; `*` stays within one path component and `**` matches descendants.
- **Redaction** masks known credential patterns and the gateway key in tool output and local logs. JSON tools report `redacted_secrets`. `--no-redact` turns off pattern matching for one run (the key is still filtered). Snapshots keep original bytes and attachments are not redacted.
- **Extra read roots**: `--read-root DIR` or `--read-root alias=DIR` (repeatable) adds read-only directories for `read`, `code_search` and `--attach`, shown as `@alias/path`. `/`, `$HOME` and control paths are refused unless `--allow-broad-read-root`.
- **Unrestricted mode**: `--unrestricted-fs` allows absolute and `..` paths and makes `--root` default to the working directory. `allowlist.toml`, `secret.key`, `.git` and `.mcp-trash` stay blocked.
- **Selectors**: if Gemini's DOM changes, pass `--selectors selectors.toml` to `delegate`, `doctor` or `task probe-cdp` to override any of `input`, `send_button`, `stop_button`, `assistant_message`, `mention_option`, `approval_button`, `mode_button`, `model_picker`, `model_option`, `upload_button`, `upload_menu_item`, `file_input`, `attachment_preview` (each a list of CSS selectors). `task probe-cdp` shows what the current page matches.
- **Environment**: `WEBGEMCLI_MENTION`, `WEBGEMCLI_UI_MODE`, `WEBGEMCLI_WEB_MODEL`, `WEBGEMCLI_ATTACH_TIMEOUT_SEC` (default 30), `WEBGEMCLI_READY_TIMEOUT_SEC` (default 60), `WEBGEMCLI_NO_NOTIFY`, `WEBGEMCLI_WORKTREE_CACHE`.

## Security model

- **Official MCP path**: every tool call goes through Streamable HTTP MCP with honest `readOnlyHint` / `destructiveHint` annotations. CDP is used only on loopback to type prompts and watch the page. webGEMcli never reads cookies, tokens or passwords, never uses private Gemini APIs, and leaves sign-in and CAPTCHA to you. Use it with your own personal account and within Google's terms.
- **Gateway**: binds `127.0.0.1` only; the key is a 256-bit URL-safe value compared in constant time; unknown routes and keys return `404`; `/mcp` bodies are capped at 16 MiB.
- **Local control plane**: `/health`, `/abort` and `/local/*` require a loopback peer and local `Host`, and reject any forwarding header (`CF-Connecting-IP`, `X-Forwarded-*`, `Forwarded`, `Via`, `Origin`, ...) with `403`, so they are unreachable through the tunnel.
- **Sandbox**: paths are canonicalized against `--root`; parent traversal and symlink escapes are rejected; `.git/`, `.mcp-trash/`, `target/` and `node_modules/` are excluded. Only point `--root` at repositories you trust.
- **Completion**: only `report_task_done` receipts count as completion. A `WEBGEMCLI_DONE:` text line is honored only with `--allow-text-sentinel`, a matching `task_id` and no acceptance commands.
- **One task at a time**: overlapping submissions get `409`. A kernel lock on the workspace (and on the isolated root during a managed task) makes a second gateway on the same root fail.

## Recovery and limits

- `/health` reports `snapshot_recovery`, `managed_recovery` and `lease_error`; `doctor` fails while any of them holds an unfinished or unreadable record.
- Managed (`--isolate` / `--detach`) workers heartbeat every 5 s; a 30 s gap, the deadline, or 900 s without progress cancels them. `POST /local/tasks/{id}/recover` retries a retained task once its worker has exited. Corrupt recovery metadata is kept for inspection, never overwritten.
- A `restore.json` with a pending status left in `.mcp-trash/<snapshot_id>/` by an older release blocks `write`, `edit` and `bash`. Restore what you need from `.mcp-trash/<snapshot_id>/content/`, then delete that `restore.json`.
- Budgets: 16 MiB HTTP body, task store and full report; CDP 16 MiB inbound and 2 MiB outbound messages with 32 pending requests; 64 MiB per snapshot file and 4096 files per snapshot; 8 MiB private recovery patch (larger exports keep the worktree); new managed tasks are refused at 4096 report entries or 1 GiB. Oversized writes leave the previous record intact.

## Troubleshooting

- Run `webgemcli doctor` first; every failed check prints a hint. `--skip-cdp` checks only the gateway and tunnel.
- No Developer Mode entry: switch the Google Account language to English (United States) and reload Gemini.
- `cdp_connection` fails: start Chrome with both `--remote-debugging-port=9222` and a dedicated `--user-data-dir`.
- Tool count is not 8 after an upgrade: save the app again in Developer Mode.
- Add `.mcp-trash/` to the target repository's `.gitignore`.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tests/http_smoke.py --isolated --exe target/debug/webgemcli --allowlist allowlist.toml --log smoke.log
```

Process-tree tests compile `tests/support/process_fixture.rs` with `rustc` at runtime, so `rustc` must be on `PATH`. `scripts/dependency_policy.py` rejects vulnerable, unmaintained and yanked dependencies (exceptions go in `.github/dependency-exceptions.json` with an owner, reason and expiry). Releases are built from `v<version>` tags matching `Cargo.toml`; each archive is smoke-tested after extraction before it is published.

## License

GNU GPLv3 (`GPL-3.0-only`). See [LICENSE](LICENSE).

webGEMcli is inspired by and derived from [gemlatch](https://github.com/DicSeek/gemlatch) by DicSeek and contributors (GPL-3.0-only). See [NOTICE](NOTICE) for attribution and the MIT notice kept for gemlatch's earlier contributions.

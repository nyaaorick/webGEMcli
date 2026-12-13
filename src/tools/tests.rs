#[cfg(test)]
mod mcp_tests {
    use crate::guard::ExecutionGuard;
    use crate::task_bus::{SubmitTaskRequest, TaskBus, TaskTemplate};
    use crate::tools::{
        AgentTools, CodeSearchArgs, McpServer, acceptance_guard_timeout_ms, tool_definitions,
    };

    /// A mutating call that waits on the workspace mutation lock.
    fn write_request(path: &str) -> CallToolRequestParams {
        CallToolRequestParams::new("write").with_arguments(
            serde_json::from_value(serde_json::json!({"path": path, "content": "queued"})).unwrap(),
        )
    }
    use rmcp::ServerHandler;
    use rmcp::model::*;
    use std::fs;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tempfile::{TempDir, tempdir};
    use tokio_util::sync::CancellationToken;

    fn server() -> (TempDir, McpServer) {
        let directory = tempdir().unwrap();
        // The allowlist must live outside --root; the sandbox root is a subdirectory.
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new(&root, allowlist).unwrap();
        (directory, McpServer::new(core, ExecutionGuard::new()))
    }

    #[tokio::test]
    async fn non_isolated_readonly_task_blocks_mutation_tools_but_keeps_reads_available() {
        use crate::task_bus::{FinalizeTaskRequest, TaskStatus};
        use crate::tools::{BashArgs, EditArgs, EditOp, WriteArgs};

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("note.txt"), "Inspect this read-only content").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let cancel = CancellationToken::new();

        for (template, label) in [
            (TaskTemplate::Recon, "recon"),
            (TaskTemplate::Review, "review"),
        ] {
            let mut request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
                "prompt": "Inspect only",
                "template": label
            }))
            .unwrap();
            request.template = Some(template);
            let task = bus.submit_task(request).unwrap();

            assert!(core.check_mutation().is_err());

            let edit_err = core
                .edit(
                    EditArgs {
                        edits: vec![EditOp {
                            path: "note.txt".into(),
                            old_str: "Inspect".into(),
                            new_str: "Mutated".into(),
                            expect: None,
                            expected_sha256: None,
                        }],
                    },
                    cancel.clone(),
                )
                .await;
            assert!(edit_err.starts_with("[ERROR]"), "{edit_err}");
            assert_eq!(
                fs::read_to_string(root.join("note.txt")).unwrap(),
                "Inspect this read-only content"
            );

            let write_err = core
                .write(
                    WriteArgs {
                        path: "new.txt".into(),
                        content: "created".into(),
                        expected_sha256: None,
                    },
                    cancel.clone(),
                )
                .await;
            assert!(write_err.starts_with("[ERROR]"), "{write_err}");
            assert!(!root.join("new.txt").exists());

            let shell_err = core
                .bash(
                    BashArgs {
                        command: Some("echo should_not_run > ran.txt".into()),
                        ..Default::default()
                    },
                    cancel.clone(),
                )
                .await;
            let shell_json: serde_json::Value = serde_json::from_str(&shell_err).unwrap();
            assert!(shell_json["error"].as_str().is_some(), "{shell_err}");
            assert!(!root.join("ran.txt").exists());

            assert!(
                core.code_search(CodeSearchArgs {
                    pattern: "Inspect".into(),
                    subpath: None,
                    glob: None,
                    context: Some(0),
                    max_hits: Some(1),
                })
                .contains("Inspect")
            );

            bus.finalize_task(
                &task.task_id,
                FinalizeTaskRequest {
                    status: TaskStatus::Completed,
                    summary: None,
                    changed_files: vec![],
                    verification: None,
                    blockers: vec![],
                    questions: vec![],
                    risk_points: vec![],
                    abort_inflight: false,
                    approval_card: false,
                },
            )
            .unwrap();
        }

        let after_done = core
            .edit(
                EditArgs {
                    edits: vec![EditOp {
                        path: "note.txt".into(),
                        old_str: "Inspect".into(),
                        new_str: "Updated".into(),
                        expect: None,
                        expected_sha256: None,
                    }],
                },
                cancel,
            )
            .await;
        assert!(after_done.starts_with("[SNAPSHOT]"), "{after_done}");
    }

    #[test]
    fn exposes_eight_tools_with_read_only_core_tools_first() {
        let (_directory, server) = server();
        let info = server.get_info();
        assert_eq!(info.protocol_version, ProtocolVersion::V_2025_11_25);
        let instructions = info.instructions.as_deref().unwrap();
        assert!(instructions.contains("bash runs `sh -c` as an unrestricted OS shell"));
        assert_eq!(server.supported_protocol_versions().len(), 2);
        let defs = tool_definitions();
        assert_eq!(
            defs.iter().map(|t| t.name.as_ref()).collect::<Vec<_>>(),
            [
                "read",
                "code_search",
                "git_diff",
                "write",
                "edit",
                "bash",
                "get_pending_task",
                "report_task_done"
            ]
        );
        assert!(server.get_tool("bash").is_some());
        assert!(instructions.contains("get_pending_task"));
        for (index, tool) in defs.iter().take(6).enumerate() {
            let wire = serde_json::to_value(tool).unwrap();
            assert_eq!(wire["annotations"]["readOnlyHint"], index < 3);
            assert_eq!(wire["annotations"]["destructiveHint"], index >= 3);
            assert_eq!(wire["inputSchema"]["type"], "object");
            assert_eq!(wire["inputSchema"]["additionalProperties"], false);
        }
    }

    #[tokio::test]
    async fn removed_tools_are_rejected_without_executing() {
        let (_directory, server) = server();
        for name in [
            "workspace_snapshot",
            "code_outline",
            "batch_read",
            "safe_patch",
            "scoped_exec",
            "shell_exec",
            "rollback_last",
            "read_image",
        ] {
            assert!(server.get_tool(name).is_none(), "{name}");
            let error = server
                .guarded_call(CallToolRequestParams::new(name), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::METHOD_NOT_FOUND, "{name}");
        }
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn abort_cancels_guarded_calls_and_cleans_registry() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(write_request("queued.txt"), CancellationToken::new())
                .await
        });
        while server.guard.cancel_all() == 0 {
            tokio::task::yield_now().await;
        }
        let output =
            serde_json::to_value(ServerResult::from(call.await.unwrap().unwrap())).unwrap();
        assert_eq!(output["isError"], true);
        assert!(
            output["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("cancelled")
        );
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[tokio::test]
    async fn dropped_handler_does_not_leak_guard_registration() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(write_request("queued.txt"), CancellationToken::new())
                .await
        });
        while server.next_call.load(Ordering::Relaxed) == 1 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[tokio::test]
    async fn contended_mutations_fail_fast_without_starting_or_consuming_acceptance_attempts() {
        let (_directory, server) = server();
        let core = server.core();
        let bus = core.task_bus().unwrap();
        let task = bus
            .submit_task(
                serde_json::from_value(serde_json::json!({
                    "prompt": "Run checks",
                    "acceptance_commands": ["echo ran > acceptance.txt"]
                }))
                .unwrap(),
            )
            .unwrap();
        bus.claim_pending_task(Some(&task.task_id)).unwrap();
        let _lock = core.mutation.lock().await;
        let request = |name, args: serde_json::Value| {
            CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone())
        };
        let calls = [
            write_request("queued.txt"),
            request("edit", serde_json::json!({"edits": []})),
            request(
                "bash",
                serde_json::json!({"command": "echo ran > shell.txt"}),
            ),
            request(
                "report_task_done",
                serde_json::json!({
                    "task_id": task.task_id, "status": "completed", "summary": "done"
                }),
            ),
        ];
        let results = tokio::time::timeout(
            Duration::from_secs(3),
            futures_util::future::join_all(
                calls
                    .into_iter()
                    .map(|call| server.guarded_call(call, CancellationToken::new())),
            ),
        )
        .await
        .expect("mutations should return busy well before the execution deadline");
        for result in results {
            let wire = serde_json::to_value(ServerResult::from(result.unwrap())).unwrap();
            assert_eq!(wire["isError"], true, "{wire}");
            assert!(
                wire["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("workspace busy"),
                "{wire}"
            );
        }
        assert_eq!(
            bus.get_task(&task.task_id)
                .unwrap()
                .task
                .acceptance_attempts,
            0
        );
        for path in ["queued.txt", "shell.txt", "acceptance.txt"] {
            assert!(!core.root().join(path).exists());
        }
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn git_diff_reads_changes_while_mutation_lock_is_held() {
        let (_directory, server) = server();
        let core = server.core();
        let file = core.root().join("note.txt");
        fs::write(&file, "before\n").unwrap();
        for args in [&["init", "-q"], &["add", "note.txt"]] {
            assert!(
                crate::git_diff::git(core.root())
                    .args(args)
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
        }
        let _lock = core.mutation.lock().await;
        fs::write(file, "after\n").unwrap();
        let output = tokio::time::timeout(
            Duration::from_secs(3),
            core.git_diff(Default::default(), CancellationToken::new()),
        )
        .await
        .expect("git_diff should not queue behind a mutation");
        assert!(output.contains("-before\n+after"), "{output}");
    }

    #[test]
    fn search_matches_only_redacted_lines_and_protects_context() {
        let (_directory, server) = server();
        let core = server.core();
        fs::write(
            core.root().join("key.txt"),
            concat!(
                "-----BEGIN PRIVATE KEY-----\n",
                "hidden-first-line\n",
                "hidden-last-line\n",
                "-----END PRIVATE KEY-----\n",
                "visible\n",
            ),
        )
        .unwrap();
        let search = |pattern: &str| {
            core.code_search_inner(
                CodeSearchArgs {
                    pattern: pattern.into(),
                    subpath: None,
                    glob: None,
                    context: Some(2),
                    max_hits: None,
                },
                &CancellationToken::new(),
            )
            .unwrap()
        };
        for pattern in ["absent", "hidden-last-line"] {
            let output = search(pattern);
            assert_eq!(output.text, "(no matches)\n");
            assert_eq!(output.redacted, 0);
        }
        let output = search("^visible$");
        assert!(
            output.text.contains("key.txt:5: visible"),
            "{}",
            output.text
        );
        assert!(
            output.text.contains("key.txt:3: [REDACTED:PRIVATE_KEY]"),
            "{}",
            output.text
        );
        assert!(!output.text.contains("hidden-"));
        assert!(output.redacted > 0);
    }

    #[test]
    fn acceptance_guard_timeout_scales_across_multiple_commands_up_to_one_hour() {
        assert_eq!(acceptance_guard_timeout_ms(180, 1), 210_000);
        assert_eq!(acceptance_guard_timeout_ms(300, 3), 930_000);
        assert_eq!(acceptance_guard_timeout_ms(600, 10), 3_600_000);
    }

    #[test]
    fn code_search_unrestricted_applies_relative_glob_outside_sandbox_root() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let external = directory.path().join("external");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external.join("nested")).unwrap();
        fs::write(
            external.join("nested/hit.rs"),
            "const TARGET_TOKEN: i32 = 42;\n",
        )
        .unwrap();
        fs::write(
            external.join("nested/skip.txt"),
            "const TARGET_TOKEN: i32 = 99;\n",
        )
        .unwrap();

        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new_with_options(&root, allowlist, true, Vec::new()).unwrap();

        let output = core.code_search(CodeSearchArgs {
            pattern: "TARGET_TOKEN".into(),
            subpath: Some(external.to_string_lossy().into_owned()),
            glob: Some("*.rs".into()),
            context: Some(0),
            max_hits: Some(10),
        });
        assert!(output.contains("hit.rs"), "expected hit.rs in: {output}");
        assert!(
            !output.contains("skip.txt"),
            "unexpected skip.txt in: {output}"
        );
    }

    #[tokio::test]
    async fn extra_read_roots_are_readable_but_never_writable() {
        use crate::sandbox::ReadRootSpec;
        use crate::tools::{ReadArgs, ReadItem, WriteArgs};

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let shots = directory.path().join("shots");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&shots).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        fs::write(shots.join("notes.txt"), "external reference\n").unwrap();
        fs::write(shots.join(".env"), "TOKEN=1\n").unwrap();
        let core = AgentTools::new_with_read_options(
            &root,
            &allowlist,
            false,
            vec![allowlist.clone()],
            vec![ReadRootSpec {
                alias: Some("shots".into()),
                path: shots.clone(),
            }],
            false,
        )
        .unwrap();
        let raw = shots.to_string_lossy().to_string();

        let read = core.read(ReadArgs {
            items: vec![ReadItem {
                path: "@shots/notes.txt".into(),
                start_line: None,
                end_line: None,
            }],
        });
        assert!(read.contains("external reference"), "{read}");
        assert!(read.contains("@shots/notes.txt"), "{read}");
        assert!(!read.contains(&raw), "read leaked raw host path: {read}");
        let sensitive = core.read(ReadArgs {
            items: vec![ReadItem {
                path: "@shots/.env".into(),
                start_line: None,
                end_line: None,
            }],
        });
        assert!(sensitive.starts_with("[ERROR]"), "{sensitive}");

        let cancel = CancellationToken::new();
        let written = core
            .write(
                WriteArgs {
                    path: "@shots/new.txt".into(),
                    content: "bad".into(),
                    expected_sha256: None,
                },
                cancel,
            )
            .await;
        assert!(written.starts_with("[ERROR]"), "{written}");
        assert!(!shots.join("new.txt").exists());
        assert!(
            crate::shell::resolve_cwd_with_sandbox(
                &crate::sandbox::SandboxPath::new(&root)
                    .unwrap()
                    .with_read_roots(vec![ReadRootSpec {
                        alias: Some("shots".into()),
                        path: shots.clone(),
                    }])
                    .unwrap(),
                Some("@shots"),
            )
            .is_err()
        );

        let mcp = McpServer::new(core, ExecutionGuard::new());
        let info = mcp.get_info();
        let instr = info.instructions.as_deref().unwrap();
        assert!(instr.contains("@shots"), "{instr}");
        assert!(
            !instr.contains(&raw),
            "SERVER_INSTRUCTIONS leaked raw host path: {instr}"
        );
    }

    async fn wait_for_pid_file(path: &std::path::Path) -> u32 {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(text) = tokio::fs::read_to_string(path).await
                    && let Ok(pid) = text.trim().parse::<u32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("child pid file was not written in time")
    }

    async fn assert_pid_exited(pid: u32) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(stat) = tokio::fs::read_to_string(format!("/proc/{pid}/stat")).await
                    && stat
                        .rsplit_once(')')
                        .is_some_and(|(_, rest)| rest.starts_with(" Z"))
                {
                    break;
                }
                if unsafe { libc::kill(pid as i32, 0) } == -1 {
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::ESRCH)
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("descendant process survived termination");
    }

    #[tokio::test]
    async fn background_bash_polls_redacts_bounds_output_records_ledger_and_fences_mutations() {
        use crate::state::WorkspaceLedger;
        use crate::tools::BashArgs;

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("readme.txt"), "readable while bg job runs\n").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let gateway_key = "k".repeat(43);
        let secret_tok = format!("ghp_{}", "s".repeat(36));
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_redaction(false, Some(&gateway_key))
            .unwrap();
        let server = McpServer::new(core, ExecutionGuard::new());
        let bus = server.task_bus().unwrap();
        let task = bus
            .submit_task(
                serde_json::from_value(serde_json::json!({
                    "prompt": "Run background build"
                }))
                .unwrap(),
            )
            .unwrap();
        bus.claim_pending_task(Some(&task.task_id)).unwrap();

        let call_bash = |args: serde_json::Value| {
            let srv = server.clone();
            async move {
                let req = CallToolRequestParams::new("bash")
                    .with_arguments(args.as_object().unwrap().clone());
                let res = srv
                    .guarded_call(req, CancellationToken::new())
                    .await
                    .unwrap();
                let wire = serde_json::to_value(ServerResult::from(res)).unwrap();
                let text = wire["content"][0]["text"].as_str().unwrap().to_owned();
                let body: serde_json::Value = serde_json::from_str(&text).unwrap();
                (wire["isError"].as_bool().unwrap_or(false), body, text)
            }
        };

        // Invalid argument combinations are rejected cleanly without starting jobs.
        for bad in [
            serde_json::json!({"cancel": true}),
            serde_json::json!({"command": "echo hi", "wait_ms": 100}),
            serde_json::json!({"command": "echo hi", "job_id": "bg_123"}),
            serde_json::json!({"job_id": "bg_123", "timeout_ms": 1000}),
            serde_json::json!({"job_id": "bg_missing"}),
        ] {
            let (is_err, body, _) = call_bash(bad.clone()).await;
            assert!(is_err && body["error"].is_string(), "{bad} -> {body}");
        }

        // Start a background job with secrets within the 64 KiB redaction budget, sleeping ~650ms.
        let cmd = format!(
            "printf 'HEAD %s %s\\n' '{gateway_key}' '{secret_tok}'; printf 'READY\\n' > ready.flag; sleep 0.7; printf 'TAIL_DONE %s\\n' '{secret_tok}'"
        );
        let (is_err, started, raw_started) = call_bash(serde_json::json!({
            "command": cmd,
            "background": true,
            "wait_ms": 50
        }))
        .await;
        assert!(!is_err, "{started}");
        assert_eq!(started["running"], true, "{started}");
        assert_eq!(started["status"], "running", "{started}");
        let job_id = started["job_id"].as_str().unwrap().to_owned();
        assert!(job_id.starts_with("bg_"), "{job_id}");
        assert!(!raw_started.contains(&gateway_key));
        assert!(!raw_started.contains(&secret_tok));

        // Wait until ready.flag exists so early output is buffered while job still sleeps.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !root.join("ready.flag").exists() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        // Snapshot poll with wait_ms=0 shows running redacted output.
        let (is_err, mid, raw_mid) = call_bash(serde_json::json!({
            "job_id": job_id,
            "wait_ms": 0
        }))
        .await;
        assert!(!is_err, "{mid}");
        assert_eq!(mid["running"], true, "{mid}");
        assert!(
            mid["stdout"].as_str().unwrap().contains("HEAD [REDACTED:"),
            "{mid}"
        );
        assert!(!raw_mid.contains(&gateway_key));
        assert!(!raw_mid.contains(&secret_tok));

        // Competing mutations and task completion fail fast with workspace busy naming job_id.
        let write_busy = server
            .guarded_call(write_request("blocked.txt"), CancellationToken::new())
            .await
            .unwrap();
        let write_wire = serde_json::to_value(ServerResult::from(write_busy)).unwrap();
        assert_eq!(write_wire["isError"], true);
        let busy_msg = write_wire["content"][0]["text"].as_str().unwrap();
        assert!(
            busy_msg.contains("workspace busy") && busy_msg.contains(&job_id),
            "{busy_msg}"
        );

        let report_busy = server
            .guarded_call(
                CallToolRequestParams::new("report_task_done").with_arguments(
                    serde_json::json!({
                        "task_id": task.task_id,
                        "status": "completed",
                        "summary": "premature"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let report_wire = serde_json::to_value(ServerResult::from(report_busy)).unwrap();
        assert_eq!(report_wire["isError"], true, "{report_wire}");
        assert!(
            report_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(&job_id),
            "{report_wire}"
        );

        // Read-only tools stay responsive while the background job holds the mutation lock.
        let read_out = server.core().code_search(CodeSearchArgs {
            pattern: "readable".into(),
            subpath: None,
            glob: None,
            context: Some(0),
            max_hits: Some(1),
        });
        assert!(
            read_out.contains("readable while bg job runs"),
            "{read_out}"
        );

        // Bounded poll wakes immediately when the job finishes.
        let (is_err, done, raw_done) = call_bash(serde_json::json!({
            "job_id": job_id,
            "wait_ms": 5000
        }))
        .await;
        assert!(!is_err, "{done}");
        assert_eq!(done["running"], false, "{done}");
        assert_eq!(done["status"], "completed", "{done}");
        assert_eq!(done["exit_code"], 0, "{done}");
        assert!(
            done["stdout"].as_str().unwrap().contains("TAIL_DONE"),
            "{done}"
        );
        assert!(!raw_done.contains(&gateway_key));
        assert!(!raw_done.contains(&secret_tok));
        assert!(done["redacted_secrets"].as_u64().unwrap() > 0, "{done}");

        // Idempotent re-poll of completed job_id.
        let (is_err, repoll, _) = call_bash(serde_json::json!({
            "job_id": job_id,
            "wait_ms": 0
        }))
        .await;
        assert!(!is_err && repoll["status"] == "completed");

        // Oversized (>64 KiB) background output enforces redaction capture limit when redaction is on,
        // and retains 8 KiB head + 56 KiB tail while still stripping gateway_key when --no-redact is set.
        let (_, oversized_redacted, _) = call_bash(serde_json::json!({
            "command": "head -c 90000 /dev/zero | tr '\\0' 'x'",
            "background": true,
            "wait_ms": 5000
        }))
        .await;
        assert_eq!(
            oversized_redacted["truncated"], true,
            "{oversized_redacted}"
        );
        assert_eq!(
            oversized_redacted["stdout"],
            "[output omitted: exceeded redaction capture limit]"
        );

        let unredacted_core = AgentTools::new(&root, directory.path().join("allowlist.toml"))
            .unwrap()
            .with_redaction(true, Some(&gateway_key))
            .unwrap();
        let oversized_tail = unredacted_core
            .bash(
                BashArgs {
                    command: Some(format!(
                        "printf 'HEAD %s\\n' '{gateway_key}'; head -c 90000 /dev/zero | tr '\\0' 'y'; printf '\\nTAIL_MARKER\\n'"
                    )),
                    background: true,
                    wait_ms: Some(5000),
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        let oversized_json: serde_json::Value = serde_json::from_str(&oversized_tail).unwrap();
        assert_eq!(oversized_json["truncated"], true, "{oversized_tail}");
        assert!(oversized_json["stdout_omitted_bytes"].as_u64().unwrap() > 0);
        assert!(
            oversized_json["stdout"]
                .as_str()
                .unwrap()
                .contains("bytes omitted")
        );
        assert!(
            oversized_json["stdout"]
                .as_str()
                .unwrap()
                .contains("TAIL_MARKER")
        );
        assert!(!oversized_tail.contains(&gateway_key));

        // Ledger persisted with secrets stripped, and mutation lock is immediately free.
        let raw_ledger = fs::read_to_string(root.join(".mcp-trash/state.json")).unwrap();
        assert!(!raw_ledger.contains(&gateway_key));
        assert!(!raw_ledger.contains(&secret_tok));
        let ledger = WorkspaceLedger::load(&root).unwrap();
        let last_cmd = ledger.data().recent_commands.last().unwrap();
        assert_eq!(last_cmd.exit_code, Some(0));
        assert!(!last_cmd.cancelled && !last_cmd.timed_out);

        let fast = server
            .core()
            .bash(
                BashArgs {
                    command: Some("printf 'instant\\n'".into()),
                    background: true,
                    wait_ms: Some(2000),
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        let fast_json: serde_json::Value = serde_json::from_str(&fast).unwrap();
        assert_eq!(fast_json["running"], false, "{fast}");
        assert_eq!(fast_json["status"], "completed", "{fast}");
        assert_eq!(fast_json["stdout"], "instant\n");
    }

    #[tokio::test]
    async fn background_bash_kills_descendant_process_group_on_cancel_timeout_abort_and_retire() {
        use crate::state::WorkspaceLedger;

        let (_directory, server) = server();
        let root = server.core().root().to_path_buf();

        let call_bash = |args: serde_json::Value| {
            let srv = server.clone();
            async move {
                let req = CallToolRequestParams::new("bash")
                    .with_arguments(args.as_object().unwrap().clone());
                let res = srv
                    .guarded_call(req, CancellationToken::new())
                    .await
                    .unwrap();
                let wire = serde_json::to_value(ServerResult::from(res)).unwrap();
                serde_json::from_str::<serde_json::Value>(
                    wire["content"][0]["text"].as_str().unwrap(),
                )
                .unwrap()
            }
        };

        // 1. Explicit cancel=true kills descendant process group and records cancelled=true.
        let pid1_path = root.join("child1.pid");
        let started1 = call_bash(serde_json::json!({
            "command": "sleep 30 & echo $! > child1.pid; wait",
            "background": true,
            "wait_ms": 50
        }))
        .await;
        let job1 = started1["job_id"].as_str().unwrap().to_owned();
        let pid1 = wait_for_pid_file(&pid1_path).await;
        let cancelled1 = call_bash(serde_json::json!({
            "job_id": job1,
            "cancel": true
        }))
        .await;
        assert_eq!(cancelled1["running"], false, "{cancelled1}");
        assert_eq!(cancelled1["status"], "cancelled", "{cancelled1}");
        assert_eq!(cancelled1["cancelled"], true, "{cancelled1}");
        assert_pid_exited(pid1).await;
        assert!(
            WorkspaceLedger::load(&root)
                .unwrap()
                .data()
                .recent_commands
                .last()
                .unwrap()
                .cancelled
        );

        // 2. Background job timeout_ms kills descendant process group and records timed_out=true.
        let pid2_path = root.join("child2.pid");
        let started2 = call_bash(serde_json::json!({
            "command": "sleep 30 & echo $! > child2.pid; wait",
            "background": true,
            "timeout_ms": 350,
            "wait_ms": 20
        }))
        .await;
        let job2 = started2["job_id"].as_str().unwrap().to_owned();
        let pid2 = wait_for_pid_file(&pid2_path).await;
        let timed_out2 = call_bash(serde_json::json!({
            "job_id": job2,
            "wait_ms": 3000
        }))
        .await;
        assert_eq!(timed_out2["running"], false, "{timed_out2}");
        assert_eq!(timed_out2["status"], "timed_out", "{timed_out2}");
        assert_eq!(timed_out2["timed_out"], true, "{timed_out2}");
        assert_pid_exited(pid2).await;
        assert!(
            WorkspaceLedger::load(&root)
                .unwrap()
                .data()
                .recent_commands
                .last()
                .unwrap()
                .timed_out
        );

        // 3. ExecutionGuard::cancel_all() (/abort) kills active background job even between polls.
        let pid3_path = root.join("child3.pid");
        let started3 = call_bash(serde_json::json!({
            "command": "sleep 30 & echo $! > child3.pid; wait",
            "background": true,
            "wait_ms": 20
        }))
        .await;
        let job3 = started3["job_id"].as_str().unwrap().to_owned();
        let pid3 = wait_for_pid_file(&pid3_path).await;
        assert_eq!(server.guard.cancel_all(), 1);
        assert_pid_exited(pid3).await;
        let aborted3 = call_bash(serde_json::json!({
            "job_id": job3,
            "wait_ms": 2000
        }))
        .await;
        assert_eq!(aborted3["running"], false, "{aborted3}");
        assert_eq!(aborted3["cancelled"], true, "{aborted3}");

        // 4. Workspace retirement kills any active background process group immediately.
        let pid4_path = root.join("child4.pid");
        let started4 = call_bash(serde_json::json!({
            "command": "sleep 30 & echo $! > child4.pid; wait",
            "background": true,
            "wait_ms": 20
        }))
        .await;
        assert_eq!(started4["running"], true, "{started4}");
        let pid4 = wait_for_pid_file(&pid4_path).await;
        server.core().retire();
        assert_pid_exited(pid4).await;
        server.core().shutdown_background_jobs().await;
    }
}

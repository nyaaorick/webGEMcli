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
                        command: "echo should_not_run > ran.txt".into(),
                        subpath: None,
                        timeout_ms: None,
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
}

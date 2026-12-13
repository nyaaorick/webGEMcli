use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;
use webgemcli::state::WorkspaceLedger;
use webgemcli::tools::*;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    config: PathBuf,
}
impl Workspace {
    fn new(config: Option<&str>) -> (Self, AgentTools) {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let path = temp.path().join("allowlist.toml");
        fs::write(&path, config.unwrap_or(include_str!("../allowlist.toml"))).unwrap();
        let tools = AgentTools::new(&root, &path).unwrap();
        (
            Self {
                _temp: temp,
                root,
                config: path,
            },
            tools,
        )
    }
    fn git(&self, args: &[&str]) -> String {
        git(&self.root, args)
    }
}
fn git(root: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}
fn item(path: &str, start: Option<usize>) -> ReadItem {
    ReadItem {
        path: path.into(),
        start_line: start,
        end_line: None,
    }
}
fn continuation(text: &str) -> serde_json::Value {
    serde_json::from_str(
        text.split_once("\n[BATCH_READ_TRUNCATION]\n")
            .expect("structured footer")
            .1,
    )
    .unwrap()
}

#[tokio::test]
async fn external_reads_redact_before_slicing_and_edit_checks_original_hash() {
    let config = include_str!("../allowlist.toml").replace(
        "allowed_write_globs = []",
        "allowed_write_globs = [\"src/**\"]",
    );
    let (workspace, _) = Workspace::new(Some(&config));
    let root = &workspace.root;
    let external = workspace._temp.path().join("dist").join("external");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join(".envrc"), "export TOKEN=short-secret\n").unwrap();
    let pem = concat!(
        "start\n-----BEGIN PRIVATE KEY-----\n",
        "private-key-fixture-line-that-should-never-leave-the-file"
    );
    fs::write(external.join("memory.txt"), pem).unwrap();
    let tools = AgentTools::new_with_read_options(
        root,
        &workspace.config,
        false,
        vec![],
        vec![webgemcli::sandbox::ReadRootSpec {
            alias: Some("fixtures".into()),
            path: external,
        }],
        false,
    )
    .unwrap();
    let output = tools.read(ReadArgs {
        items: vec![item("@fixtures/memory.txt", Some(3))],
    });
    assert!(output.contains("[Lines 3-3 / 3, sha256:"), "{output}");
    assert!(output.contains("L3: [REDACTED:PRIVATE_KEY]\n"), "{output}");
    assert!(!output.contains("private-key-fixture"));
    assert!(
        tools
            .read(ReadArgs {
                items: vec![item("@fixtures/.envrc", None)]
            })
            .contains("sensitive file")
    );
    let searched = tools.code_search(CodeSearchArgs {
        pattern: "start".into(),
        subpath: Some("@fixtures".into()),
        glob: None,
        context: Some(3),
        max_hits: None,
    });
    assert!(searched.contains("@fixtures/memory.txt:1: start"));
    assert!(!searched.contains("private-key-fixture"));

    fs::create_dir_all(root.join("src")).unwrap();
    let path = root.join("src/main.rs");
    fs::write(&path, b"first\r\nsecond\r\n").unwrap();
    let output = tools.read(ReadArgs {
        items: vec![item("src/main.rs", None)],
    });
    let sha = output.split_once("sha256:").unwrap().1[..16].to_owned();
    let edit = |path: &str, old: &str, new: &str| EditOp {
        path: path.into(),
        old_str: old.into(),
        new_str: new.into(),
        expect: None,
        expected_sha256: Some(sha.clone()),
    };
    let edits = || {
        vec![
            edit("src/main.rs", "first", "one"),
            edit("src/main.rs", "second", "two"),
        ]
    };
    let patch = |edits| EditArgs { edits };
    let conflict = tools
        .edit(
            patch(vec![edit("src/main.rs", "first", "[REDACTED:AUTH]")]),
            CancellationToken::new(),
        )
        .await;
    assert!(conflict.contains("redaction placeholders"));
    assert!(!root.join(".mcp-trash").is_dir());

    let bus = tools.task_bus().unwrap();
    let task = bus
        .submit_task(
            serde_json::from_value(serde_json::json!({
                "prompt": "Scoped patch", "allowed_write_globs": ["src/other/**"]
            }))
            .unwrap(),
        )
        .unwrap();
    let fenced = tools.edit(patch(edits()), CancellationToken::new()).await;
    assert!(
        fenced.contains("outside the allowed write scope"),
        "{fenced}"
    );
    bus.cancel_task(&task.task_id).unwrap();
    let result = tools.edit(patch(edits()), CancellationToken::new()).await;
    assert!(result.contains("[SNAPSHOT]"), "{result}");
    assert_eq!(fs::read(&path).unwrap(), b"one\r\ntwo\r\n");
    let stale = tools
        .edit(
            patch(vec![edit("src/main.rs", "one", "changed")]),
            CancellationToken::new(),
        )
        .await;
    assert!(stale.contains("[CONFLICT]"), "{stale}");
    assert_eq!(fs::read(&path).unwrap(), b"one\r\ntwo\r\n");
}

#[tokio::test]
async fn redaction_keeps_tool_json_and_gateway_key_out_of_audit_and_tasks() {
    let (workspace, tools) = Workspace::new(None);
    let fixture = "z".repeat(43);
    let tools = tools.with_redaction(false, Some(&fixture)).unwrap();
    let mock_token = format!("ghp_{}", "z".repeat(36));
    let cmd = format!("printf '%s\\n' '{fixture} {mock_token}'");
    let output = tools
        .bash(
            BashArgs {
                command: Some(cmd),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert!(
        parsed["stdout"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:LITERAL]")
    );
    assert_eq!(parsed["redacted_secrets"], 4);
    assert!(!output.contains(&fixture));
    assert!(!output.contains(&mock_token));
    let task = tools
        .task_bus()
        .unwrap()
        .submit_task(
            serde_json::from_value(serde_json::json!({
                "prompt": format!("Inspect \"{fixture}\"\n{mock_token}"),
            }))
            .unwrap(),
        )
        .unwrap();
    let pending = tools.get_pending_task(GetPendingTaskArgs {
        task_id: Some(task.task_id),
    });
    let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
    assert_eq!(parsed["has_task"], true);
    assert!(parsed["redacted_secrets"].as_u64().unwrap() >= 2);
    for file in ["state.json", "tasks.json"] {
        let stored = fs::read_to_string(workspace.root.join(".mcp-trash").join(file)).unwrap();
        assert!(!stored.contains(&fixture) && !stored.contains(&mock_token));
    }
}

#[tokio::test]
async fn git_symbols_compare_rust_bodies_and_signatures_and_skip_typescript() {
    let (workspace, tools) = Workspace::new(None);
    git(&workspace.root, &["init"]);
    let original = "pub fn api(v: u8) -> u8 {\n    v\n}\nfn body() -> u8 { 1 }\n";
    fs::write(workspace.root.join("lib.rs"), original).unwrap();
    fs::write(
        workspace.root.join("view.ts"),
        "export class View {\n  load(v: number): number {\n    return v;\n  }\n}\n",
    )
    .unwrap();
    workspace.git(&["add", "."]);
    workspace.git(&[
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "fixture",
    ]);
    fs::write(
        workspace.root.join("lib.rs"),
        original.replace("u8", "u16").replace("{ 1 }", "{ 2 }"),
    )
    .unwrap();
    fs::write(
        workspace.root.join("view.ts"),
        "export class View {\n  load(v: number): number {\n    return v + 1;\n  }\n}\n",
    )
    .unwrap();
    let output = tools
        .git_diff(GitDiffArgs::default(), CancellationToken::new())
        .await;
    for text in ["[SYMBOL SUMMARY]", "lib.rs ! api:", "lib.rs ~ body:"] {
        assert!(output.contains(text), "{text}: {output}");
    }
    assert!(!output.contains("view.ts ~"), "{output}");
}

#[test]
fn default_96kib_read_limit_has_precise_all_file_continuations() {
    let (workspace, tools) = Workspace::new(None);
    let line = format!("中文{}", "x".repeat(120));
    fs::write(
        workspace.root.join("large.txt"),
        format!("{line}\n").repeat(1800),
    )
    .unwrap();
    fs::write(workspace.root.join("next.txt"), "one\ntwo\n").unwrap();
    let output = tools.read(ReadArgs {
        items: vec![item("large.txt", None), item("next.txt", None)],
    });
    assert_eq!(TOOL_RESPONSE_BYTES, 96 * 1024);
    assert!(output.len() > 90 * 1024 && output.len() <= 96 * 1024);
    let metadata = continuation(&output);
    let last = metadata["resume"][0]["last_output_line"].as_u64().unwrap();
    assert!(output.contains(&format!("L{last}: {line}\n")));
    assert!(!output.contains(&format!("L{}:", last + 1)));
    assert_eq!(metadata["resume"][0]["remaining_start_line"], last + 1);
    assert_eq!(metadata["resume"][0]["remaining_end_line"], 1800);
    assert_eq!(metadata["resume"][1]["path"], "next.txt");
    assert!(metadata["resume"][1]["last_output_line"].is_null());
    assert_eq!(metadata["resume"][1]["remaining_end_line"], 2);
    let resumed = tools.read(ReadArgs {
        items: vec![item("large.txt", Some(last as usize + 1))],
    });
    assert!(resumed.contains(&format!("L{}: {line}\n", last + 1)));
}

#[test]
fn configured_limits_apply_to_read_and_search_in_both_directions() {
    for budget in [4096, 128 * 1024] {
        let config = format!(
            "max_response_bytes={budget}\n[presets.check]\nprogram='cargo'\nfixed_args=['--version']\n"
        );
        let (workspace, tools) = Workspace::new(Some(&config));
        let text = format!("match {}\n", "中".repeat(60)).repeat(1800);
        fs::write(workspace.root.join("many.txt"), text).unwrap();
        let output = tools.read(ReadArgs {
            items: vec![item("many.txt", None)],
        });
        assert!(output.len() <= budget && output.len() > budget * 9 / 10);
        assert_eq!(continuation(&output)["max_bytes"], budget);
        let search = tools.code_search(CodeSearchArgs {
            pattern: "match".into(),
            subpath: Some("many.txt".into()),
            glob: None,
            context: Some(0),
            max_hits: Some(1800),
        });
        assert!(search.len() <= budget);
        if budget > 96 * 1024 {
            assert!(search.len() > 96 * 1024);
        }
        assert!(workspace.config.exists());
    }
    let (workspace, tools) = Workspace::new(Some(
        "[presets.check]\nprogram='cargo'\nfixed_args=['--version']\n",
    ));
    fs::write(workspace.root.join("many.txt"), "line\n".repeat(25_000)).unwrap();
    let output = tools.read(ReadArgs {
        items: vec![item("many.txt", None)],
    });
    assert_eq!(continuation(&output)["max_bytes"], 96 * 1024);
}

#[tokio::test]
async fn git_diff_single_file_staged_base_deleted_paths_and_truncation() {
    let (workspace, tools) = Workspace::new(None);
    workspace.git(&["init", "-q"]);
    fs::create_dir(workspace.root.join("src")).unwrap();
    for path in ["src/中文 name.txt", "other.txt", "removed.txt"] {
        fs::write(workspace.root.join(path), "old\n").unwrap();
    }
    workspace.git(&["add", "."]);
    workspace.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "fixture",
    ]);
    fs::write(workspace.root.join("src/中文 name.txt"), "new\n").unwrap();
    fs::write(workspace.root.join("other.txt"), "other change\n").unwrap();
    fs::remove_file(workspace.root.join("removed.txt")).unwrap();
    let args = || GitDiffArgs {
        paths: Some(vec!["src/中文 name.txt".into()]),
        ..Default::default()
    };
    let output = tools.git_diff(args(), CancellationToken::new()).await;
    assert!(output.contains("-old\n+new"), "{output}");
    assert!(!output.contains("other change"), "{output}");
    assert!(output.contains("[UNTRACKED]"));
    workspace.git(&["add", "src/中文 name.txt"]);
    let output = tools
        .git_diff(
            GitDiffArgs {
                staged: Some(true),
                base_ref: Some("HEAD".into()),
                context_lines: Some(0),
                ..args()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(output.contains("+new"), "{output}");
    let output = tools
        .git_diff(
            GitDiffArgs {
                paths: Some(vec!["removed.txt".into()]),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(output.contains("deleted file mode"), "{output}");
    fs::write(
        workspace.root.join("other.txt"),
        "new long line\n".repeat(20_000),
    )
    .unwrap();
    let output = tools
        .git_diff(
            GitDiffArgs {
                paths: Some(vec!["other.txt".into()]),
                max_bytes: Some(4096),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(output.len() <= 4096);
    let meta: serde_json::Value =
        serde_json::from_str(output.split_once("\n[GIT_DIFF_TRUNCATION]\n").unwrap().1).unwrap();
    assert_eq!(meta["path"], "other.txt");
    assert!(meta["remaining_diff_bytes"].as_u64().unwrap() > 0);
    assert!(meta["last_hunk"].as_str().unwrap().starts_with("@@ "));
    for path in [
        "../outside",
        ".git/config",
        ".mcp-trash/state.json",
        ":(glob)**",
        "target/test",
    ] {
        let output = tools
            .git_diff(
                GitDiffArgs {
                    paths: Some(vec![path.into()]),
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        assert!(output.starts_with("[ERROR]"), "{path}: {output}");
    }
    let output = tools
        .git_diff(
            GitDiffArgs {
                base_ref: Some("--output=bad".into()),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(output.starts_with("[ERROR]"));
}

#[tokio::test]
async fn git_diff_cannot_escape_a_workspace_nested_in_a_repository() {
    let (workspace, _tools) = Workspace::new(None);
    workspace.git(&["init", "-q"]);
    fs::create_dir(workspace.root.join("nested")).unwrap();
    fs::write(workspace.root.join("nested/inside.txt"), "old\n").unwrap();
    fs::write(workspace.root.join("outside.txt"), "old\n").unwrap();
    workspace.git(&["add", "."]);
    fs::write(workspace.root.join("nested/inside.txt"), "INSIDE\n").unwrap();
    fs::write(workspace.root.join("outside.txt"), "OUTSIDE_SECRET\n").unwrap();
    let tools = AgentTools::new(workspace.root.join("nested"), &workspace.config).unwrap();
    let output = tools
        .git_diff(GitDiffArgs::default(), CancellationToken::new())
        .await;
    assert!(output.contains("+INSIDE"), "{output}");
    assert!(!output.contains("OUTSIDE_SECRET"), "{output}");
}

#[tokio::test]
async fn bash_returns_json_and_persists_audit_on_success_failure_timeout() {
    let (workspace, tools) = Workspace::new(None);
    fs::create_dir(workspace.root.join("中文目录")).unwrap();
    for (command, timeout, expected, timed_out) in [
        (
            "printf '中文正常\\n'; printf '中文错误\\n' >&2; exit 7",
            10_000,
            Some(7),
            false,
        ),
        ("echo 中文正常", 10_000, Some(0), false),
        ("sleep 60", 1000, None, true),
    ] {
        let output = tools
            .bash(
                BashArgs {
                    command: Some(command.into()),
                    subpath: Some("中文目录".into()),
                    timeout_ms: Some(timeout),
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        let json: serde_json::Value =
            serde_json::from_str(&output).unwrap_or_else(|_| panic!("{output}"));
        assert_eq!(json["timed_out"], timed_out, "{output}");
        if let Some(code) = expected {
            assert_eq!(json["exit_code"], code, "{output}");
        }
        if !timed_out {
            assert!(
                json["stdout"].as_str().unwrap().contains("中文正常"),
                "{output}"
            );
        }
        let ledger = WorkspaceLedger::load(&workspace.root).unwrap();
        let audit = ledger.data().recent_commands.last().unwrap();
        assert_eq!(audit.command, command);
        assert_eq!(audit.timed_out, timed_out);
        assert_eq!(audit.subpath, "中文目录");
        assert!(audit.duration_ms > 0);
    }
}

#[test]
fn ledger_accepts_and_persists_a_shell_audit_record() {
    use webgemcli::state::CommandRecord;
    let (workspace, _) = Workspace::new(None);
    let mut ledger = WorkspaceLedger::load(&workspace.root).unwrap();
    ledger
        .record_command(CommandRecord {
            command: "test".into(),
            subpath: ".".into(),
            timestamp: String::new(),
            duration_ms: 42,
            exit_code: Some(0),
            timed_out: false,
            cancelled: false,
            error: None,
        })
        .unwrap();
    assert_eq!(
        WorkspaceLedger::load(&workspace.root)
            .unwrap()
            .data()
            .recent_commands[0]
            .duration_ms,
        42
    );
}

#[tokio::test]
async fn unrestricted_fs_allows_cross_dir_tools_and_protects_control_files() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    let external = temp.path().join("external");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&external).unwrap();

    let allowlist = temp.path().join("allowlist.toml");
    let secret = temp.path().join("secret.key");
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
    fs::write(&secret, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n").unwrap();

    let ext_file = external.join("lib.rs");
    fs::write(&ext_file, "pub fn ext_hello() -> i32 {\n    1\n}\n").unwrap();
    let ext_allowlist = external.join("allowlist.toml");
    fs::write(&ext_allowlist, "not-protected-copy").unwrap();

    let tools = AgentTools::new_with_options(
        &root,
        &allowlist,
        true,
        vec![allowlist.clone(), secret.clone()],
    )
    .unwrap();

    let ext_str = ext_file.display().to_string();
    let read_out = tools.read(ReadArgs {
        items: vec![ReadItem {
            path: ext_str.clone(),
            start_line: Some(1),
            end_line: Some(3),
        }],
    });
    assert!(read_out.contains("ext_hello"), "{read_out}");

    let search_out = tools.code_search(CodeSearchArgs {
        pattern: "ext_hello".into(),
        subpath: Some(external.display().to_string()),
        glob: None,
        context: Some(0),
        max_hits: Some(10),
    });
    assert!(search_out.contains("ext_hello"), "{search_out}");

    // Protected control files are rejected via both absolute and .. paths.
    let err_secret = tools.read(ReadArgs {
        items: vec![ReadItem {
            path: "../secret.key".into(),
            start_line: None,
            end_line: None,
        }],
    });
    assert!(err_secret.contains("[ERROR]"), "{err_secret}");

    let err_patch = tools
        .edit(
            EditArgs {
                edits: vec![EditOp {
                    path: allowlist.display().to_string(),
                    old_str: "max_response_bytes = 98304".into(),
                    new_str: "max_response_bytes = 1".into(),
                    expect: Some(1),
                    expected_sha256: None,
                }],
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err_patch.contains("[ERROR]"), "{err_patch}");
    let err_write = tools
        .write(
            WriteArgs {
                path: secret.display().to_string(),
                content: "overwritten".into(),
                expected_sha256: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(err_write.contains("[ERROR]"), "{err_write}");
    assert!(fs::read_to_string(&secret).unwrap().starts_with("AAAA"));

    // Cross-directory edit works in unrestricted mode; sandbox mode refuses the same path.
    let external_edit = || EditArgs {
        edits: vec![EditOp {
            path: ext_str.clone(),
            old_str: "    1".into(),
            new_str: "    42".into(),
            expect: Some(1),
            expected_sha256: None,
        }],
    };
    let safe_tools = AgentTools::new(&root, &allowlist).unwrap();
    let denied = safe_tools
        .edit(external_edit(), CancellationToken::new())
        .await;
    assert!(denied.contains("[ERROR]"), "{denied}");
    assert!(fs::read_to_string(&ext_file).unwrap().contains("    1"));
    let patched = tools.edit(external_edit(), CancellationToken::new()).await;
    assert!(patched.contains("[SNAPSHOT]"), "{patched}");
    assert!(fs::read_to_string(&ext_file).unwrap().contains("42"));
    fs::write(&ext_file, "pub fn ext_hello() -> i32 {\n    1\n}\n").unwrap();

    // git_diff with subpath in external git repo works in unrestricted mode.
    git(&external, &["init"]);
    git(&external, &["config", "user.email", "test@example.com"]);
    git(&external, &["config", "user.name", "Test"]);
    git(&external, &["add", "lib.rs"]);
    git(&external, &["commit", "-m", "init"]);
    fs::write(&ext_file, "pub fn ext_hello() -> i32 {\n    99\n}\n").unwrap();
    let diff = tools
        .git_diff(
            GitDiffArgs {
                subpath: Some(external.display().to_string()),
                paths: None,
                staged: None,
                base_ref: None,
                context_lines: None,
                max_bytes: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(diff.contains("+    99"), "{diff}");
}

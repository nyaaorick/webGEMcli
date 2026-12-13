use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;
use webgemcli::exec::{AllowlistExecutor, ExecStatus};
use webgemcli::state::WorkspaceLedger;
use webgemcli::tools::*;

/// TempDir whose `path()` is the sandboxed workspace root, so existing tests keep
/// writing fixtures "inside the workspace" while the allowlist sits outside it.
struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        Self { _temp: temp, root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.root
    }
}

fn workspace() -> (Workspace, AgentTools) {
    let temp = Workspace::new();
    let allowlist = temp._temp.path().join("allowlist.toml");
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
    let tools = AgentTools::new(temp.path(), allowlist).unwrap();
    (temp, tools)
}

fn allowlist_path(temp: &Workspace) -> PathBuf {
    temp._temp.path().join("allowlist.toml")
}

#[tokio::test]
async fn manifest_has_eight_tools_and_bash_runs_by_default() {
    let (temp, tools) = workspace();
    assert_eq!(
        tool_definitions()
            .iter()
            .map(|tool| tool.name.as_ref())
            .collect::<Vec<_>>(),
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
    let output = tools
        .bash(
            BashArgs {
                command: Some("echo bash-ran > ran.txt".into()),
                timeout_ms: Some(30_000),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let result: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(result["exit_code"], 0, "{output}");
    assert!(
        fs::read_to_string(temp.path().join("ran.txt"))
            .unwrap()
            .contains("bash-ran")
    );
}

fn patch(path: &str, old_str: &str, new_str: &str) -> EditOp {
    EditOp {
        path: path.into(),
        old_str: old_str.into(),
        new_str: new_str.into(),
        expect: None,
        expected_sha256: None,
    }
}

fn crate_fixture(temp: &Workspace, source: &[u8]) {
    static NEXT_PACKAGE: AtomicUsize = AtomicUsize::new(0);
    let package_name = format!("demo_{}", NEXT_PACKAGE.fetch_add(1, Ordering::Relaxed));
    fs::create_dir_all(temp.path().join("src")).unwrap();
    fs::write(
        temp.path().join("Cargo.toml"),
        format!("[package]\nname='{package_name}'\nversion='0.0.0'\nedition='2024'\n[workspace]\n"),
    )
    .unwrap();
    fs::write(temp.path().join("src/lib.rs"), source).unwrap();
}

fn search_args(pattern: &str) -> CodeSearchArgs {
    CodeSearchArgs {
        pattern: pattern.into(),
        subpath: None,
        glob: None,
        context: None,
        max_hits: None,
    }
}

#[test]
fn search_handles_chinese_english_context_glob_binary_and_gitignore() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("资料.rs"),
        "before\n你好 hello\nafter\nlast\n",
    )
    .unwrap();
    fs::write(temp.path().join("notes.txt"), "hello notes\n").unwrap();
    fs::write(temp.path().join("binary.bin"), b"hello\0\xFF").unwrap();
    fs::write(temp.path().join(".gitignore"), "ignored.rs\n").unwrap();
    fs::write(temp.path().join("ignored.rs"), "hello ignored\n").unwrap();
    fs::create_dir(temp.path().join("target")).unwrap();
    fs::write(temp.path().join("target/build.rs"), "hello build\n").unwrap();
    let result = tools.code_search(search_args("你好|hello"));
    for expected in [
        "资料.rs:1: before",
        "资料.rs:2: 你好 hello",
        "资料.rs:3: after",
        "资料.rs:4: last",
        "notes.txt:1: hello notes",
    ] {
        assert!(result.contains(expected), "{result}");
    }
    for absent in ["binary.bin:", "ignored.rs:", "target/build.rs:"] {
        assert!(!result.contains(absent), "{result}");
    }
    let result = tools.code_search(CodeSearchArgs {
        glob: Some("*.rs".into()),
        ..search_args("hello")
    });
    assert!(result.contains("资料.rs:2:"), "{result}");
    assert!(!result.contains("notes.txt:"));
    assert!(!result.contains("ignored.rs:"));
    assert!(tools.code_search(search_args("[")).starts_with("[ERROR]"));
}

#[test]
fn search_limits_hits_and_truncates_each_line_to_200_unicode_characters() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("many.txt"),
        format!(
            "hello{}\nafter one\nafter two\nhello again\n",
            "中".repeat(300)
        ),
    )
    .unwrap();
    let result = tools.code_search(CodeSearchArgs {
        max_hits: Some(1),
        ..search_args("hello")
    });
    assert!(result.contains("many.txt:1: hello"), "{result}");
    assert!(result.contains("many.txt:2: after one"), "{result}");
    assert!(result.contains("many.txt:3: after two"), "{result}");
    assert!(!result.contains("many.txt:4:"), "{result}");
    assert!(result.contains("limited"));
    let first = result
        .lines()
        .find(|line| line.starts_with("many.txt:1:"))
        .unwrap();
    assert_eq!(first.split_once(":1: ").unwrap().1.chars().count(), 200);
}

#[test]
fn read_slices_one_based_lines_and_caps_multibyte_output_at_96kib() {
    let (temp, tools) = workspace();
    fs::write(
        temp.path().join("资料.txt"),
        "第一行\r\nsecond\r\nthird\r\nfourth\r\n",
    )
    .unwrap();
    let result = tools.read(ReadArgs {
        items: vec![ReadItem {
            path: "资料.txt".into(),
            start_line: Some(2),
            end_line: Some(3),
        }],
    });
    assert!(result.starts_with("=== 资料.txt [Lines 2-3 / 4, sha256:"));
    assert!(result.ends_with("] ===\nL2: second\nL3: third\n"));
    fs::write(temp.path().join("large.txt"), "中文".repeat(20_000)).unwrap();
    let result = tools.read(ReadArgs {
        items: vec![ReadItem {
            path: "large.txt".into(),
            start_line: None,
            end_line: None,
        }],
    });
    assert!(result.len() <= TOOL_RESPONSE_BYTES);
    assert!(result.is_char_boundary(result.len()));
    assert!(result.contains("BATCH_READ_TRUNCATION"));
    assert!(result.contains("\"remaining_start_line\":1"));
    let too_many = (0..9)
        .map(|_| ReadItem {
            path: "资料.txt".into(),
            start_line: None,
            end_line: None,
        })
        .collect();
    assert!(
        tools
            .read(ReadArgs { items: too_many })
            .contains("at most 8")
    );
    assert!(
        tools
            .read(ReadArgs {
                items: vec![ReadItem {
                    path: "资料.txt".into(),
                    start_line: Some(0),
                    end_line: None
                }]
            })
            .contains("1-based")
    );
}

#[tokio::test]
async fn patch_preflight_refuses_duplicate_matches_and_invalid_paths_without_any_disk_write() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "unique\n").unwrap();
    fs::write(temp.path().join("b.rs"), "same\nother\nsame\n").unwrap();
    let result = tools
        .edit(
            EditArgs {
                edits: vec![
                    patch("a.rs", "unique", "changed"),
                    patch("b.rs", "same", "changed"),
                ],
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        result.contains("expected 1 matches, actual 2; lines: [1, 3]"),
        "{result}"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "unique\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.rs")).unwrap(),
        "same\nother\nsame\n"
    );
    assert!(!temp.path().join(".mcp-trash").exists());
    for bad_path in ["../outside.rs", ".mcp-trash/state.json", ".git/config"] {
        let result = tools
            .edit(
                EditArgs {
                    edits: vec![
                        patch("a.rs", "unique", "changed"),
                        patch(bad_path, "x", "y"),
                    ],
                },
                CancellationToken::new(),
            )
            .await;
        assert!(result.starts_with("[ERROR]"), "{result}");
        assert_eq!(
            fs::read_to_string(temp.path().join("a.rs")).unwrap(),
            "unique\n"
        );
        assert!(!temp.path().join(".mcp-trash").exists());
    }
}

#[tokio::test]
async fn edit_persists_diff_ledger_and_a_snapshot_backup_of_the_original_bytes() {
    let (temp, tools) = workspace();
    let original = b"pub fn answer() -> u8 { 1 }\r\n";
    crate_fixture(&temp, original);
    let result = tools
        .edit(
            EditArgs {
                edits: vec![patch("src/lib.rs", "{ 1 }", "{ 2 }")],
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert!(result.contains("--- a/src/lib.rs"), "{result}");
    assert!(result.contains("+++ b/src/lib.rs"), "{result}");
    assert_eq!(
        fs::read(temp.path().join("src/lib.rs")).unwrap(),
        b"pub fn answer() -> u8 { 2 }\r\n"
    );
    let ledger = WorkspaceLedger::load(temp.path()).unwrap();
    assert_eq!(ledger.data().recent_edits.len(), 1);
    assert!(
        ledger.data().recent_edits[0]
            .diff
            .contains("+pub fn answer()")
    );
    let id = ledger.data().recent_edits[0].snapshot_id.clone();
    assert!(result.starts_with(&format!("[SNAPSHOT] {id}")), "{result}");
    assert_eq!(
        fs::read(
            temp.path()
                .join(format!(".mcp-trash/{id}/content/src/lib.rs"))
        )
        .unwrap(),
        original
    );
}

#[tokio::test]
async fn cancelled_edit_and_write_change_nothing() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("file.rs"), "old\n").unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let result = tools
        .edit(
            EditArgs {
                edits: vec![patch("file.rs", "old", "new")],
            },
            cancel.clone(),
        )
        .await;
    assert!(result.contains("cancelled"), "{result}");
    let result = tools
        .write(
            WriteArgs {
                path: "created.rs".into(),
                content: "new\n".into(),
                expected_sha256: None,
            },
            cancel,
        )
        .await;
    assert!(result.contains("cancelled"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("file.rs")).unwrap(),
        "old\n"
    );
    assert!(!temp.path().join("created.rs").exists());
    assert!(!temp.path().join(".mcp-trash").exists());
}

#[tokio::test]
async fn failed_ledger_commit_compensates_every_written_file() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "a-old\n").unwrap();
    fs::write(temp.path().join("b.rs"), "b-old\n").unwrap();
    // Deliberately make atomic state-file persist fail AFTER both file renames.
    fs::create_dir_all(temp.path().join(".mcp-trash/state.json")).unwrap();
    let result = tools
        .edit(
            EditArgs {
                edits: vec![patch("a.rs", "old", "new"), patch("b.rs", "old", "new")],
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("all applied writes restored"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "a-old\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.rs")).unwrap(),
        "b-old\n"
    );
    assert!(temp.path().join(".mcp-trash/state.json").is_dir());
}

#[tokio::test]
async fn same_file_edits_are_sequential_and_apply_across_files() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.txt"), "same same\r\n").unwrap();
    fs::write(temp.path().join("b.txt"), "原始\n").unwrap();
    let result = tools
        .edit(
            EditArgs {
                edits: vec![
                    EditOp {
                        expect: Some(2),
                        ..patch("a.txt", "same", "next")
                    },
                    patch("a.txt", "next next", "final"),
                    patch("b.txt", "原始", "修改"),
                ],
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("a.txt")).unwrap(),
        "final\r\n"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("b.txt")).unwrap(),
        "修改\n"
    );
}

#[tokio::test]
async fn concurrent_patches_are_serialized_and_only_one_can_match_the_original() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "old\n").unwrap();
    let first = tools.edit(
        EditArgs {
            edits: vec![patch("a.rs", "old", "first")],
        },
        CancellationToken::new(),
    );
    let second = tools.edit(
        EditArgs {
            edits: vec![patch("a.rs", "old", "second")],
        },
        CancellationToken::new(),
    );
    let (first, second) = tokio::join!(first, second);
    assert_eq!(
        [&first, &second]
            .into_iter()
            .filter(|text| text.starts_with("[SNAPSHOT]"))
            .count(),
        1,
        "{first}\n{second}"
    );
    assert_eq!(
        WorkspaceLedger::load(temp.path())
            .unwrap()
            .data()
            .recent_edits
            .len(),
        1
    );
}

#[test]
fn binary_startup_fails_closed_for_missing_malformed_or_in_root_allowlist() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let binary = env!("CARGO_BIN_EXE_webgemcli");
    let run = |allowlist: &Path| {
        Command::new(binary)
            .arg("--root")
            .arg(&root)
            .arg("--allowlist")
            .arg(allowlist)
            .output()
            .unwrap()
    };

    // No allowlist anywhere near the executable: fail closed.
    let missing = run(&temp.path().join("missing.toml"));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("os error 2"));

    // A malformed allowlist outside the root is a real parse error, not a missing file.
    let malformed_path = temp.path().join("malformed.toml");
    fs::write(&malformed_path, "bad = [").unwrap();
    let malformed = run(&malformed_path);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("invalid allowlist"));

    // A valid allowlist inside --root is rejected so the model cannot edit it.
    let inside_path = root.join("allowlist.toml");
    fs::write(&inside_path, include_str!("../allowlist.toml")).unwrap();
    let inside = run(&inside_path);
    assert!(!inside.status.success());
    assert!(String::from_utf8_lossy(&inside.stderr).contains("inside --root"));
    assert!(!root.join(".mcp-trash").exists());
}

struct NativeFixture {
    _build: TempDir,
    program: PathBuf,
}

impl NativeFixture {
    fn compile() -> Self {
        let build = tempdir().unwrap();
        let program = build.path().join("process-fixture");
        let result = Command::new("rustc")
            .arg("--edition=2024")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/support/process_fixture.rs"))
            .arg("-o")
            .arg(&program)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Self {
            _build: build,
            program,
        }
    }

    fn executor(&self, temp: &Workspace, mode: &str) -> AllowlistExecutor {
        let source = format!(
            "[presets.native]\nprogram={}\nfixed_args=['{}']\n",
            serde_json::to_string(&self.program.to_string_lossy()).unwrap(),
            mode
        );
        let path = temp._temp.path().join("allowlist.toml");
        fs::write(&path, source).unwrap();
        AllowlistExecutor::load(temp.path(), path).unwrap()
    }
}

#[tokio::test]
async fn executor_merges_real_stdout_stderr_bounds_live_output_and_preserves_exit_code() {
    let fixture = NativeFixture::compile();
    let temp = Workspace::new();
    let executor = fixture.executor(&temp, "output");
    let result = executor
        .execute_with_override("native", &[], None, 18_000, CancellationToken::new())
        .await
        .unwrap();
    assert!(result.passed());
    assert!(result.output.contains("stdout-marker"));
    assert!(result.output.contains("stderr-marker"));
    let executor = fixture.executor(&temp, "flood");
    let result = executor
        .execute_with_override("native", &[], None, 18_000, CancellationToken::new())
        .await
        .unwrap();
    assert!(result.passed());
    assert!(result.output.starts_with("HEAD-MARKER"));
    assert!(result.output.contains("output truncated"));
    assert!(result.output.ends_with("TAIL-MARKER\n"));
    assert!(result.output.len() < 17000);
    let executor = fixture.executor(&temp, "fail");
    let result = executor
        .execute_with_override("native", &[], None, 18_000, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.status, ExecStatus::Fail);
    assert_eq!(result.exit_code, Some(7));
}

#[tokio::test]
async fn executor_timeout_cancellation_and_future_drop_kill_real_children() {
    let fixture = NativeFixture::compile();
    let timeout_dir = Workspace::new();
    let executor = fixture.executor(&timeout_dir, "slow");
    let started = Instant::now();
    let result = executor
        .execute_with_override("native", &[], None, 100, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.status, ExecStatus::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    let cancel_dir = Workspace::new();
    let executor = fixture.executor(&cancel_dir, "slow");
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move {
        executor
            .execute_with_override("native", &[], None, 18_000, token)
            .await
    });
    wait_started(&cancel_dir).await;
    cancel.cancel();
    assert_eq!(task.await.unwrap().unwrap().status, ExecStatus::Cancelled);
    let drop_dir = Workspace::new();
    let executor = Arc::new(fixture.executor(&drop_dir, "slow"));
    let task = tokio::spawn(async move {
        executor
            .execute_with_override("native", &[], None, 18_000, CancellationToken::new())
            .await
    });
    wait_started(&drop_dir).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(1400)).await;
    for temp in [&timeout_dir, &cancel_dir, &drop_dir] {
        assert!(
            !temp.path().join("survived").exists(),
            "child survived in {}",
            temp.path().display()
        );
    }
}

async fn wait_started(temp: &Workspace) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !temp.path().join("started").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("native child did not start");
}

#[tokio::test]
async fn write_creates_nested_and_empty_files_and_overwrites_with_sha_guard() {
    let (temp, tools) = workspace();
    let write = |path: &str, content: &str, expected: Option<&str>| WriteArgs {
        path: path.into(),
        content: content.into(),
        expected_sha256: expected.map(str::to_owned),
    };

    let result = tools
        .write(
            write(
                "src/nested/extra.rs",
                "pub fn bonus() -> u8 {\n    2\n}\n",
                None,
            ),
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert!(result.contains("--- /dev/null"), "{result}");
    assert!(result.contains("+++ b/src/nested/extra.rs"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("src/nested/extra.rs")).unwrap(),
        "pub fn bonus() -> u8 {\n    2\n}\n"
    );
    let snapshot_id = result
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("[SNAPSHOT] ");
    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            temp.path()
                .join(format!(".mcp-trash/{snapshot_id}/manifest.json")),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["files"][0]["existed"], false, "{manifest}");

    let result = tools
        .write(
            write("docs/empty/placeholder.txt", "", None),
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT]"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("docs/empty/placeholder.txt")).unwrap(),
        ""
    );

    // Overwrite: a stale sha is refused, the current one (or none) succeeds.
    let stale = tools
        .write(
            write(
                "src/nested/extra.rs",
                "pub fn bonus() -> u8 { 3 }\n",
                Some("00000000"),
            ),
            CancellationToken::new(),
        )
        .await;
    assert!(stale.contains("[CONFLICT]"), "{stale}");
    let read = tools.read(ReadArgs {
        items: vec![ReadItem {
            path: "src/nested/extra.rs".into(),
            start_line: None,
            end_line: None,
        }],
    });
    let sha = read.split("sha256:").nth(1).unwrap()[..16].to_owned();
    let result = tools
        .write(
            write(
                "src/nested/extra.rs",
                "pub fn bonus() -> u8 { 3 }\n",
                Some(&sha),
            ),
            CancellationToken::new(),
        )
        .await;
    assert!(result.contains("--- a/src/nested/extra.rs"), "{result}");
    assert_eq!(
        fs::read_to_string(temp.path().join("src/nested/extra.rs")).unwrap(),
        "pub fn bonus() -> u8 { 3 }\n"
    );
    let unchanged = tools
        .write(
            write("src/nested/extra.rs", "pub fn bonus() -> u8 { 3 }\n", None),
            CancellationToken::new(),
        )
        .await;
    assert!(unchanged.starts_with("[NO CHANGES]"), "{unchanged}");
    let missing = tools
        .write(
            write("absent.rs", "x\n", Some(&sha)),
            CancellationToken::new(),
        )
        .await;
    assert!(missing.contains("does not exist"), "{missing}");
    assert!(!temp.path().join("absent.rs").exists());
}

#[tokio::test]
async fn write_rejects_directories_reserved_outside_and_protected_paths() {
    let (temp, tools) = workspace();
    fs::create_dir_all(temp.path().join("existing_dir")).unwrap();
    let write = |path: &str| WriteArgs {
        path: path.into(),
        content: "nope\n".into(),
        expected_sha256: None,
    };

    let err = tools
        .write(write("existing_dir"), CancellationToken::new())
        .await;
    assert!(err.starts_with("[ERROR]"), "{err}");
    assert!(temp.path().join("existing_dir").is_dir());

    let placeholder = tools
        .write(
            WriteArgs {
                path: "leak.txt".into(),
                content: "token = [REDACTED:generic]\n".into(),
                expected_sha256: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(placeholder.starts_with("[ERROR]"), "{placeholder}");
    assert!(!temp.path().join("leak.txt").exists());

    let allowlist = allowlist_path(&temp).display().to_string();
    let secret = temp._temp.path().join("secret.key");
    fs::write(&secret, "top-secret").unwrap();
    let secret_str = secret.display().to_string();
    for bad_path in [
        ".git/new_file",
        ".mcp-trash/new_file",
        "target/new_file",
        "node_modules/new_file",
        "../outside_new.rs",
        &allowlist,
        &secret_str,
    ] {
        let err = tools.write(write(bad_path), CancellationToken::new()).await;
        assert!(err.starts_with("[ERROR]"), "{bad_path}: {err}");
    }
    assert!(!temp._temp.path().join("outside_new.rs").exists());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "top-secret");
    assert_eq!(
        fs::read_to_string(allowlist_path(&temp)).unwrap(),
        include_str!("../allowlist.toml")
    );
}

#[tokio::test]
async fn failed_ledger_commit_compensates_created_and_overwritten_files() {
    let (temp, tools) = workspace();
    fs::write(temp.path().join("a.rs"), "a-old\n").unwrap();
    // Deliberately make atomic state-file persist fail AFTER the file write.
    fs::create_dir_all(temp.path().join(".mcp-trash/state.json")).unwrap();
    for (path, content) in [
        ("nested/created.rs", "pub fn created() {}\n"),
        ("a.rs", "a-new\n"),
    ] {
        let result = tools
            .write(
                WriteArgs {
                    path: path.into(),
                    content: content.into(),
                    expected_sha256: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(
            result.contains("all applied writes restored"),
            "{path}: {result}"
        );
    }
    assert!(!temp.path().join("nested/created.rs").exists());
    assert_eq!(
        fs::read_to_string(temp.path().join("a.rs")).unwrap(),
        "a-old\n"
    );
}

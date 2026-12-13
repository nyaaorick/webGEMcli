use std::fs;

use tokio_util::sync::CancellationToken;
use webgemcli::snapshot::SnapshotManager;
use webgemcli::tools::{AgentTools, BashArgs, EditArgs, EditOp, WriteArgs};

/// A restore left unfinished by an older release (which still had rollback_last)
/// keeps blocking every mutating tool until the operator resolves it manually.
#[tokio::test]
async fn legacy_interrupted_restore_blocks_mutation_until_its_journal_is_resolved() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let allowlist = temp.path().join("allowlist.toml");
    fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
    fs::write(root.join("a.txt"), b"before").unwrap();
    let snapshots = SnapshotManager::new(&root).unwrap();
    let id = snapshots.create_snapshot(&["a.txt".into()]).unwrap();
    // Persisted state of an older release's rollback interrupted mid-way.
    let journal_path = root.join(".mcp-trash").join(&id).join("restore.json");
    let journal = serde_json::json!({
        "version": 1,
        "snapshot_id": id,
        "status": "restoring",
        "entries": [{"source": {"original_relative_path": "a.txt", "existed": true}}],
        "error": null,
    });
    fs::write(&journal_path, journal.to_string()).unwrap();
    let tools = AgentTools::new(&root, allowlist).unwrap();
    let recovery = tools.recovery_status();
    assert_eq!(recovery["pending"][0]["snapshot_id"], id);
    assert_eq!(recovery["pending"][0]["status"], "restoring");
    assert_eq!(recovery["pending"][0]["file_count"], 1);
    assert!(recovery["pending"][0].get("files").is_none());
    assert!(recovery["pending"][0]["journal_path"].is_string());
    let edit = || EditArgs {
        edits: vec![EditOp {
            path: "a.txt".into(),
            old_str: "before".into(),
            new_str: "unexpected".into(),
            expect: None,
            expected_sha256: None,
        }],
    };
    let edited = tools.edit(edit(), CancellationToken::new()).await;
    let written = tools
        .write(
            WriteArgs {
                path: "b.txt".into(),
                content: "unexpected".into(),
                expected_sha256: None,
            },
            CancellationToken::new(),
        )
        .await;
    let shell = tools
        .bash(
            BashArgs {
                command: Some("echo unexpected > marker.txt".into()),
                timeout_ms: Some(1000),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    for result in [edited, written, shell] {
        assert!(result.contains("unfinished restore"), "{result}");
    }
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"before");
    assert!(!root.join("b.txt").exists());
    assert!(!root.join("marker.txt").exists());

    // Documented manual resolution: keep the file state you want, then drop the journal.
    fs::remove_file(&journal_path).unwrap();
    assert_eq!(tools.recovery_status()["pending"], serde_json::json!([]));
    let resumed = tools.edit(edit(), CancellationToken::new()).await;
    assert!(!resumed.starts_with("[ERROR]"), "{resumed}");
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"unexpected");
}

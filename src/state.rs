use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::clock::Utc;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::guard::truncate_utf8;
use crate::redact::Redactor;
use crate::sandbox::{SandboxError, SandboxPath};

const STATE_PATH: &str = ".mcp-trash/state.json";
const RECENT_LIMIT: usize = 10;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("ledger storage must not be a symbolic link: {0}")]
    UnsafeStorage(PathBuf),
    #[error("ledger edit path must be workspace-relative: {0}")]
    InvalidPath(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EditRecord {
    pub path: String,
    pub timestamp: String,
    pub snapshot_id: String,
    pub diff: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandRecord {
    pub command: String,
    pub subpath: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LedgerData {
    /// Oldest first. This is history, not a claim about the current file contents.
    pub recent_edits: Vec<EditRecord>,
    pub recent_commands: Vec<CommandRecord>,
}

/// One instance per workspace, serialized by AgentTools' operation lock.
/// Both the on-disk file and in-memory state advance only after atomic persist.
#[derive(Debug)]
pub struct WorkspaceLedger {
    sandbox: SandboxPath,
    data: LedgerData,
    redactor: Arc<Redactor>,
}

impl WorkspaceLedger {
    pub fn load(root: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let mut ledger = Self {
            sandbox: SandboxPath::new(root)?,
            data: LedgerData::default(),
            redactor: Arc::new(Redactor::default()),
        };
        let path = ledger.storage_path()?;
        match fs::read(path) {
            Ok(bytes) => {
                ledger.data = serde_json::from_slice(&bytes)?;
                let excess = ledger.data.recent_edits.len().saturating_sub(RECENT_LIMIT);
                ledger.data.recent_edits.drain(..excess);
                let excess = ledger
                    .data
                    .recent_commands
                    .len()
                    .saturating_sub(RECENT_LIMIT);
                ledger.data.recent_commands.drain(..excess);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(ledger)
    }

    pub fn with_unrestricted(mut self, enabled: bool) -> Self {
        self.sandbox = self.sandbox.with_unrestricted(enabled);
        self
    }

    pub fn with_protected_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.sandbox = self.sandbox.with_protected_paths(paths);
        self
    }

    pub fn data(&self) -> &LedgerData {
        &self.data
    }

    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.set_redactor(redactor);
        self
    }

    pub fn set_redactor(&mut self, redactor: Arc<Redactor>) {
        self.redactor = redactor;
        if let Ok(mut value) = serde_json::to_value(&self.data) {
            self.redactor.redact_value(&mut value);
            if let Ok(data) = serde_json::from_value(value) {
                self.data = data;
            }
        }
    }

    /// Persist an entire patch's history in a single replacement of state.json.
    pub fn record_edits(
        &mut self,
        edits: &[(String, String)],
        snapshot_id: &str,
    ) -> Result<(), LedgerError> {
        let mut next = self.data.clone();
        for (path, diff) in edits {
            let relative = Path::new(path);
            let invalid = if self.sandbox.is_unrestricted() {
                relative.as_os_str().is_empty()
                    || relative.components().any(|part| {
                        matches!(part, std::path::Component::ParentDir)
                            || part
                                .as_os_str()
                                .to_string_lossy()
                                .eq_ignore_ascii_case(".mcp-trash")
                    })
            } else {
                relative.as_os_str().is_empty()
                    || relative.is_absolute()
                    || relative.components().any(|part| {
                        !matches!(part, std::path::Component::Normal(_))
                            || part
                                .as_os_str()
                                .to_string_lossy()
                                .eq_ignore_ascii_case(".mcp-trash")
                    })
            };
            if invalid {
                return Err(LedgerError::InvalidPath(path.clone()));
            }
            next.recent_edits.push(EditRecord {
                path: path.clone(),
                timestamp: now(),
                snapshot_id: snapshot_id.to_owned(),
                diff: truncate_utf8(
                    &self.redactor.redact_diff(diff).0,
                    32768,
                    "\n[diff truncated]",
                ),
            });
        }
        let excess = next.recent_edits.len().saturating_sub(RECENT_LIMIT);
        next.recent_edits.drain(..excess);
        self.commit(next)
    }

    pub fn record_command(&mut self, mut command: CommandRecord) -> Result<(), LedgerError> {
        let mut next = self.data.clone();
        command.timestamp = now();
        next.recent_commands.push(command);
        let excess = next.recent_commands.len().saturating_sub(RECENT_LIMIT);
        next.recent_commands.drain(..excess);
        self.commit(next)
    }

    pub fn render_summary(&self) -> String {
        let mut text = String::from("[WORKSPACE LEDGER]\n");
        if let Some(command) = self.data.recent_commands.last() {
            text.push_str(&format!(
                "last_shell: {} | {} ms | exit={:?} | timed_out={}\n",
                truncate_utf8(&command.command.replace(['\n', '\r'], " "), 100, "…"),
                command.duration_ms,
                command.exit_code,
                command.timed_out
            ));
        }
        text.push_str("recent_edits (newest first):\n");
        if self.data.recent_edits.is_empty() {
            text.push_str("(none)\n");
        }
        for edit in self.data.recent_edits.iter().rev() {
            text.push_str(&format!(
                "{} | {} | {}\n",
                truncate_utf8(&edit.path.replace(['\n', '\r'], " "), 100, "…"),
                edit.timestamp,
                edit.snapshot_id,
            ));
        }
        truncate_utf8(&text, 1024, "\n[ledger summary truncated]")
    }

    fn storage_path(&self) -> Result<PathBuf, LedgerError> {
        for path in [
            self.sandbox.root().join(".mcp-trash"),
            self.sandbox.root().join(STATE_PATH),
        ] {
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(LedgerError::UnsafeStorage(path));
            }
        }
        Ok(self.sandbox.resolve_for_write(STATE_PATH)?)
    }

    fn commit(&mut self, next: LedgerData) -> Result<(), LedgerError> {
        let path = self.storage_path()?;
        let parent = path.parent().expect("state path has a parent");
        fs::create_dir_all(parent)?;
        let path = self.storage_path()?;
        let mut temporary = NamedTempFile::new_in(path.parent().expect("state parent"))?;
        let mut value = serde_json::to_value(&next)?;
        self.redactor.redact_value(&mut value);
        temporary.write_all(&serde_json::to_vec_pretty(&value)?)?;
        temporary.as_file().sync_all()?;
        // Check storage again immediately before replacing it.
        if self.storage_path()? != path {
            return Err(LedgerError::UnsafeStorage(path));
        }
        temporary.persist(&path).map_err(|error| error.error)?;
        self.data = next;
        Ok(())
    }
}

fn now() -> String {
    Utc::now().to_rfc3339_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn record_edit(ledger: &mut WorkspaceLedger, path: &str) -> Result<(), LedgerError> {
        ledger.record_edits(
            &[(path.to_owned(), "-old\n+new".to_owned())],
            "20261130_120000_001",
        )
    }

    #[test]
    fn persists_rotates_and_renders_bounded_utf8_summary() {
        let temp = tempdir().unwrap();
        let mut ledger = WorkspaceLedger::load(temp.path()).unwrap();
        assert!(!temp.path().join(STATE_PATH).exists());
        for index in 0..12 {
            record_edit(&mut ledger, &format!("资料/{index}.rs")).unwrap();
        }
        ledger
            .record_command(CommandRecord {
                command: "echo 中文".repeat(100),
                subpath: ".".into(),
                timestamp: String::new(),
                duration_ms: 5,
                exit_code: Some(0),
                timed_out: false,
                cancelled: false,
                error: None,
            })
            .unwrap();
        let ledger = WorkspaceLedger::load(temp.path()).unwrap();
        assert_eq!(ledger.data().recent_edits.len(), 10);
        assert_eq!(ledger.data().recent_edits[0].path, "资料/2.rs");
        assert_eq!(ledger.data().recent_edits[9].diff, "-old\n+new");
        assert_eq!(ledger.data().recent_commands.len(), 1);
        let summary = ledger.render_summary();
        assert!(summary.len() <= 1024);
        assert!(summary.contains("last_shell: echo"));
        assert!(summary.contains("资料/11.rs"));
    }

    #[test]
    fn legacy_check_and_rollback_records_are_ignored() {
        let temp = tempdir().unwrap();
        fs::create_dir(temp.path().join(".mcp-trash")).unwrap();
        fs::write(
            temp.path().join(STATE_PATH),
            r#"{"recent_edits":[],"last_check":{"status":"pass","timestamp":"t","summary":""},"last_rollback":{"snapshot_id":"id","timestamp":"t"}}"#,
        )
        .unwrap();
        let mut ledger = WorkspaceLedger::load(temp.path()).unwrap();
        record_edit(&mut ledger, "main.rs").unwrap();
        let ledger = WorkspaceLedger::load(temp.path()).unwrap();
        assert_eq!(ledger.data().recent_edits.len(), 1);
        assert!(!ledger.render_summary().contains("last_check"));
    }

    #[test]
    fn corrupt_state_is_not_silently_overwritten() {
        let temp = tempdir().unwrap();
        fs::create_dir(temp.path().join(".mcp-trash")).unwrap();
        fs::write(temp.path().join(STATE_PATH), "not-json").unwrap();
        assert!(WorkspaceLedger::load(temp.path()).is_err());
        assert_eq!(
            fs::read_to_string(temp.path().join(STATE_PATH)).unwrap(),
            "not-json"
        );
    }

    #[test]
    fn failed_persist_does_not_advance_memory() {
        let temp = tempdir().unwrap();
        let mut ledger = WorkspaceLedger::load(temp.path()).unwrap();
        fs::create_dir_all(temp.path().join(STATE_PATH)).unwrap();
        assert!(record_edit(&mut ledger, "main.rs").is_err());
        assert!(ledger.data().recent_edits.is_empty());
    }
}

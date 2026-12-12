use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::clock::Local;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::sandbox::{SandboxError, SandboxPath};

const TRASH_DIR: &str = ".mcp-trash";
const SNAPSHOT_RETENTION: usize = 20;
const MANIFEST_FILE: &str = "manifest.json";
const CONTENT_DIR: &str = "content";
const JOURNAL: &str = "restore.json";
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 4096;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid snapshot id: {0}")]
    InvalidSnapshotId(String),
    #[error("invalid relative path in snapshot manifest: {0}")]
    InvalidManifestPath(PathBuf),
    #[error("snapshot target is not a regular file: {0}")]
    NotAFile(PathBuf),
    #[error("snapshot directory contains an unsafe symbolic link: {0}")]
    UnsafeSymlink(PathBuf),
    #[error("snapshot integrity check failed: {0}")]
    Integrity(PathBuf),
    #[error("unfinished restore: retry snapshot {0} before other mutations")]
    PendingRestore(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SnapshotManifest {
    files: Vec<SnapshotEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SnapshotEntry {
    original_relative_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_absolute_path: Option<String>,
    existed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreSummary {
    pub snapshot_id: String,
    pub status: String,
    pub pending: bool,
    pub journal_path: PathBuf,
    pub file_count: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileState {
    sha256: String,
    readonly: bool,
    mode: Option<u32>,
}

/// Restore journal written by releases that still had `rollback_last`. Only its
/// status is read: an unfinished restore blocks mutation until an operator
/// resolves it by hand.
#[derive(Deserialize)]
struct LegacyRestoreJournal {
    version: u32,
    snapshot_id: String,
    status: String,
    #[serde(default)]
    entries: Vec<serde::de::IgnoredAny>,
    error: Option<String>,
}

impl LegacyRestoreJournal {
    fn pending(&self) -> bool {
        !matches!(self.status.as_str(), "restored" | "compensated")
    }
}

/// Stores pre-write copies of files under `.mcp-trash/` as crash backups.
#[derive(Clone, Debug)]
pub struct SnapshotManager {
    sandbox: SandboxPath,
}

impl SnapshotManager {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, SnapshotError> {
        Ok(Self {
            sandbox: SandboxPath::new(root)?,
        })
    }

    pub fn with_sandbox(sandbox: SandboxPath) -> Self {
        Self { sandbox }
    }

    pub fn create_snapshot(&self, files: &[PathBuf]) -> Result<String, SnapshotError> {
        let trash_root = self.trash_root(true)?;
        let _lock = self.operation_lock(&trash_root)?;
        self.ensure_no_pending_restore()?;
        if files.len() > MAX_FILES {
            return Err(io::Error::other("too many snapshot files").into());
        }
        let (snapshot_id, snapshot_dir) = self.create_snapshot_dir(&trash_root)?;

        let result = (|| {
            let mut manifest = SnapshotManifest { files: Vec::new() };
            for (index, requested_path) in files.iter().enumerate() {
                let resolved = self.sandbox.resolve_for_write(requested_path)?;
                let (relative, original_absolute_path) = if let Ok(rel) =
                    resolved.strip_prefix(self.sandbox.root())
                {
                    let rel = rel.to_path_buf();
                    validate_relative_path(&rel)?;
                    (rel, None)
                } else if self.sandbox.is_unrestricted() {
                    let abs = crate::sandbox::strip_verbatim_prefix(&resolved)
                        .display()
                        .to_string();
                    let file_name = resolved
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .filter(|name| !name.is_empty() && !name.eq_ignore_ascii_case(TRASH_DIR))
                        .unwrap_or_else(|| "file".to_owned());
                    let safe_rel = PathBuf::from(format!("external/{index}_{file_name}"));
                    validate_relative_path(&safe_rel)?;
                    (safe_rel, Some(abs))
                } else {
                    return Err(SandboxError::OutsideRoot(resolved).into());
                };

                let exists = match fs::metadata(&resolved) {
                    Ok(metadata) if metadata.is_file() => true,
                    Ok(_) => return Err(SnapshotError::NotAFile(resolved)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error.into()),
                };

                let mut sha256 = None;
                if exists {
                    let backup = snapshot_dir.join(CONTENT_DIR).join(&relative);
                    let parent = backup
                        .parent()
                        .ok_or_else(|| SnapshotError::InvalidManifestPath(relative.clone()))?;
                    fs::create_dir_all(parent)?;
                    let before = file_state(&resolved)?;
                    self.copy_file_atomically(&resolved, &backup)?;
                    if file_state(&backup)? != before || file_state(&resolved)? != before {
                        return Err(SnapshotError::Integrity(resolved));
                    }
                    sha256 = before.map(|state| state.sha256);
                }

                manifest.files.push(SnapshotEntry {
                    original_relative_path: relative,
                    original_absolute_path,
                    existed: exists,
                    sha256,
                });
            }

            let manifest_path = snapshot_dir.join(MANIFEST_FILE);
            let manifest_bytes =
                crate::budgets::encode_json(&manifest, MAX_MANIFEST_BYTES as usize)?;
            atomic_json(&manifest_path, &manifest_bytes)?;
            Ok(())
        })();

        if let Err(error) = result {
            let _ = fs::remove_dir_all(&snapshot_dir);
            return Err(error);
        }

        self.cleanup_old_snapshots(&trash_root)?;
        Ok(snapshot_id)
    }

    /// Unfinished legacy restore journals, for `/health` diagnostics.
    pub fn pending_restore_summaries(&self) -> Result<Vec<RestoreSummary>, SnapshotError> {
        Ok(self
            .pending_journals()?
            .into_iter()
            .map(|(journal_path, journal)| RestoreSummary {
                pending: journal.pending(),
                snapshot_id: journal.snapshot_id,
                status: journal.status,
                journal_path,
                file_count: journal.entries.len(),
                error: journal.error,
            })
            .collect())
    }

    fn pending_journals(&self) -> Result<Vec<(PathBuf, LegacyRestoreJournal)>, SnapshotError> {
        let trash = self.trash_root(false)?;
        if !trash.exists() {
            return Ok(Vec::new());
        }
        let mut reports = Vec::new();
        for entry in fs::read_dir(&trash)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid_snapshot_id(&id) {
                continue;
            }
            let dir = self.snapshot_dir(&trash, &id)?;
            let path = dir.join(JOURNAL);
            if path.try_exists()? {
                let journal = self.read_journal(&path, &id)?;
                if journal.pending() {
                    reports.push((path, journal));
                }
            }
        }
        Ok(reports)
    }

    pub fn ensure_no_pending_restore(&self) -> Result<(), SnapshotError> {
        if let Some((_, journal)) = self.pending_journals()?.first() {
            return Err(SnapshotError::PendingRestore(journal.snapshot_id.clone()));
        }
        Ok(())
    }

    fn operation_lock(&self, trash: &Path) -> Result<File, SnapshotError> {
        let path = trash.join("snapshot.lock");
        self.reject_symlink_leaf(&path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        file.try_lock()
            .map_err(|e| io::Error::other(format!("snapshot operation busy: {e}")))?;
        Ok(file)
    }

    fn snapshot_dir(&self, trash: &Path, id: &str) -> Result<PathBuf, SnapshotError> {
        let path = trash.join(id);
        self.reject_symlink_leaf(&path)?;
        let canonical = fs::canonicalize(&path)?;
        if !canonical.is_dir() || canonical.parent() != Some(trash) {
            return Err(SnapshotError::InvalidSnapshotId(id.to_owned()));
        }
        Ok(canonical)
    }

    fn read_journal(&self, path: &Path, id: &str) -> Result<LegacyRestoreJournal, SnapshotError> {
        self.reject_symlink_leaf(path)?;
        let journal: LegacyRestoreJournal =
            serde_json::from_slice(&read_bounded(path, MAX_MANIFEST_BYTES)?)?;
        if journal.version != 1
            || journal.snapshot_id != id
            || journal.entries.len() > MAX_FILES
            || !matches!(
                journal.status.as_str(),
                "prepared" | "restoring" | "compensating" | "restored" | "compensated" | "blocked"
            )
        {
            return Err(SnapshotError::Integrity(path.to_owned()));
        }
        Ok(journal)
    }

    fn trash_root(&self, create: bool) -> Result<PathBuf, SnapshotError> {
        let lexical_trash = self.sandbox.root().join(TRASH_DIR);
        if fs::symlink_metadata(&lexical_trash)
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err(SnapshotError::UnsafeSymlink(lexical_trash));
        }

        let trash_root = self.sandbox.resolve_for_write(&lexical_trash)?;
        if create {
            fs::create_dir_all(&trash_root)?;
        }
        if trash_root.exists() && !trash_root.is_dir() {
            return Err(SnapshotError::NotAFile(trash_root));
        }
        Ok(trash_root)
    }

    fn create_snapshot_dir(&self, trash_root: &Path) -> Result<(String, PathBuf), SnapshotError> {
        loop {
            let snapshot_id = Local::now().format("%Y%m%d_%H%M%S_%3f").to_string();
            let snapshot_dir = trash_root.join(&snapshot_id);
            match fs::create_dir(&snapshot_dir) {
                Ok(()) => return Ok((snapshot_id, snapshot_dir)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    // Snapshot ids have millisecond precision; wait for the next
                    // tick rather than replacing an existing snapshot.
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn cleanup_old_snapshots(&self, trash_root: &Path) -> Result<(), SnapshotError> {
        let mut snapshots = Vec::new();
        for entry in fs::read_dir(trash_root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().into_owned();
            if valid_snapshot_id(&id) && entry.path().join(MANIFEST_FILE).is_file() {
                snapshots.push((id, entry.path()));
            }
        }
        snapshots.sort_by(|left, right| left.0.cmp(&right.0));
        let excess = snapshots.len().saturating_sub(SNAPSHOT_RETENTION);
        for (id, old_snapshot) in snapshots.into_iter().take(excess) {
            let journal = old_snapshot.join(JOURNAL);
            if journal.try_exists()? && self.read_journal(&journal, &id)?.pending() {
                continue;
            }
            fs::remove_dir_all(old_snapshot)?;
        }
        Ok(())
    }

    fn reject_symlink_leaf(&self, path: &Path) -> Result<(), SnapshotError> {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(SnapshotError::UnsafeSymlink(path.to_path_buf()));
        }
        Ok(())
    }

    fn copy_file_atomically(&self, source: &Path, target: &Path) -> Result<(), SnapshotError> {
        let lexical_target = self
            .sandbox
            .root()
            .join(target.strip_prefix(self.sandbox.root()).unwrap_or(target));
        self.reject_symlink_leaf(&lexical_target)?;

        let safe_target = self.sandbox.resolve_for_write(target)?;
        let parent = safe_target
            .parent()
            .ok_or_else(|| SnapshotError::InvalidManifestPath(safe_target.clone()))?;
        fs::create_dir_all(parent)?;
        // Re-resolve after creating parent directories so a newly introduced
        // symlink cannot redirect the write outside the sandbox.
        let safe_target = self.sandbox.resolve_for_write(&safe_target)?;
        let parent = safe_target
            .parent()
            .ok_or_else(|| SnapshotError::InvalidManifestPath(safe_target.clone()))?;

        let mut temporary = NamedTempFile::new_in(parent)?;
        let backup = File::open(source)?;
        let metadata = backup.metadata()?;
        if !metadata.is_file() {
            return Err(SnapshotError::NotAFile(source.to_owned()));
        }
        let permissions = metadata.permissions();
        // The source can grow after preflight. Never publish a partial or
        // oversized temporary copy over the target.
        copy_bounded(backup, &mut temporary, MAX_FILE_BYTES)?;
        temporary.as_file().set_permissions(permissions)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(&safe_target)
            .map_err(|persist_error| persist_error.error)?;
        sync_parent(&safe_target)?;
        Ok(())
    }
}

fn copy_bounded(source: impl Read, target: &mut impl Write, limit: u64) -> io::Result<()> {
    let copied = io::copy(&mut source.take(limit + 1), target)?;
    if copied > limit {
        return Err(io::Error::other("snapshot data exceeds byte budget"));
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, SnapshotError> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("snapshot data exceeds byte budget").into());
    }
    Ok(bytes)
}

fn file_state(path: &Path) -> Result<Option<FileState>, SnapshotError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(SnapshotError::NotAFile(path.to_owned()));
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = None;
    Ok(Some(FileState {
        sha256: crate::read_output::sha256_hex(&read_bounded(path, MAX_FILE_BYTES)?),
        readonly: metadata.permissions().readonly(),
        mode,
    }))
}

fn atomic_json(path: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(io::Error::other("snapshot manifest exceeds byte budget").into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| SnapshotError::InvalidManifestPath(path.to_owned()))?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    sync_parent(path)?;
    Ok(())
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn valid_snapshot_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 19
        && bytes[8] == b'_'
        && bytes[15] == b'_'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 8 || index == 15 || byte.is_ascii_digit())
}

fn validate_relative_path(path: &Path) -> Result<(), SnapshotError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            !matches!(component, Component::Normal(_))
                || component
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(TRASH_DIR)
        })
    {
        return Err(SnapshotError::InvalidManifestPath(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::SnapshotManager;

    #[test]
    fn snapshot_copy_enforces_budget_while_reading() {
        let mut output = Vec::new();
        super::copy_bounded(&b"12345678"[..], &mut output, 8).unwrap();
        assert_eq!(output, b"12345678");
        output.clear();
        assert!(super::copy_bounded(std::io::repeat(0), &mut output, 8).is_err());
        assert_eq!(output.len(), 9);
    }

    #[test]
    fn oversized_snapshot_copy_preserves_existing_target() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("oversized");
        fs::File::create(&source)
            .unwrap()
            .set_len(super::MAX_FILE_BYTES + 1)
            .unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"retain").unwrap();
        let manager = SnapshotManager::new(temp.path()).unwrap();
        assert!(manager.copy_file_atomically(&source, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"retain");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
    }

    #[test]
    fn creates_snapshot_with_verified_backup_and_permissions() {
        let temp = tempdir().unwrap();
        let file = temp.path().join("资料.txt");
        fs::write(&file, "原始内容").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let manager = SnapshotManager::new(temp.path()).unwrap();
        let id = manager
            .create_snapshot(&[PathBuf::from("资料.txt"), PathBuf::from("new.txt")])
            .unwrap();
        let dir = temp.path().join(".mcp-trash").join(&id);
        assert_eq!(
            fs::read_to_string(dir.join("content/资料.txt")).unwrap(),
            "原始内容"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("content/资料.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["files"][0]["existed"], true);
        assert!(manifest["files"][0]["sha256"].is_string());
        assert_eq!(manifest["files"][1]["existed"], false);
        assert!(!dir.join("content/new.txt").exists());
    }

    fn write_journal(root: &std::path::Path, id: &str, status: &str) -> PathBuf {
        let dir = root.join(".mcp-trash").join(id);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("restore.json");
        let journal = serde_json::json!({
            "version": 1, "snapshot_id": id, "status": status,
            "entries": [{"source": {}}], "error": null,
        });
        fs::write(&path, journal.to_string()).unwrap();
        path
    }

    #[test]
    fn unfinished_legacy_restore_blocks_snapshots_until_resolved() {
        let temp = tempdir().unwrap();
        let manager = SnapshotManager::new(temp.path()).unwrap();
        let id = "20260101_000000_000";
        let journal = write_journal(temp.path(), id, "restoring");
        let pending = manager.pending_restore_summaries().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].snapshot_id, id);
        assert_eq!(pending[0].file_count, 1);
        assert!(matches!(
            manager.create_snapshot(&[PathBuf::from("a")]),
            Err(super::SnapshotError::PendingRestore(_))
        ));
        write_journal(temp.path(), id, "restored");
        assert!(manager.pending_restore_summaries().unwrap().is_empty());
        assert!(manager.create_snapshot(&[PathBuf::from("a")]).is_ok());
        fs::write(&journal, b"not json").unwrap();
        assert!(manager.ensure_no_pending_restore().is_err());
    }

    #[test]
    fn retention_keeps_snapshots_pinned_by_an_unfinished_restore() {
        let temp = tempdir().unwrap();
        let manager = SnapshotManager::new(temp.path()).unwrap();
        let pinned = "20260101_000000_000";
        write_journal(temp.path(), pinned, "restoring");
        let trash = manager.trash_root(false).unwrap();
        fs::write(trash.join(pinned).join("manifest.json"), br#"{"files":[]}"#).unwrap();
        for index in 0..25 {
            let dir = trash.join(format!("99991231_235959_{index:03}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("manifest.json"), br#"{"files":[]}"#).unwrap();
        }
        manager.cleanup_old_snapshots(&trash).unwrap();
        assert!(trash.join(pinned).exists());
        assert!(!trash.join("99991231_235959_000").exists());
    }
}

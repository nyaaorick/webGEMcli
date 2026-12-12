use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use crate::redact::Redactor;
use crate::sandbox::{ReadRootSpec, SandboxError, SandboxPath, strip_verbatim_prefix};

use super::{DelegateError, DelegateErrorKind};

pub const MAX_ATTACHMENT_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct WorkspaceReadRoot {
    pub alias: String,
    pub root: String,
}

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct WorkspaceInfoResponse {
    pub root: String,
    #[serde(default)]
    pub unrestricted_fs: bool,
    #[serde(default)]
    pub read_roots: Vec<WorkspaceReadRoot>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub redaction: crate::redact::RedactionConfig,
    #[serde(default)]
    pub redaction_key_file: Option<PathBuf>,
}

impl WorkspaceInfoResponse {
    pub(super) fn redactor(&self) -> Result<crate::redact::Redactor, DelegateError> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let load = || -> Result<_, Box<dyn std::error::Error>> {
            let mut redactor =
                crate::redact::Redactor::new(&self.redaction, Some(Path::new(&self.root)))?;
            if let Some(path) = &self.redaction_key_file {
                if !fs::symlink_metadata(path)?.file_type().is_file() {
                    return Err(std::io::Error::other("redaction key is not a regular file").into());
                }
                let mut key = String::new();
                fs::File::open(path)?.take(46).read_to_string(&mut key)?;
                let key = key.trim_end_matches(['\r', '\n']);
                if key.len() != 43 || URL_SAFE_NO_PAD.decode(key)?.len() != 32 {
                    return Err(std::io::Error::other("invalid gateway key format").into());
                }
                redactor = redactor.with_exact_secret(key);
            }
            Ok(redactor)
        };
        load().map_err(|_| {
            DelegateError::new(
                DelegateErrorKind::LocalError,
                "unable to load the local gateway redaction policy",
            )
        })
    }
}

#[derive(Clone, Debug)]
pub struct AttachmentPolicy {
    pub workspace_root: PathBuf,
    pub read_roots: Vec<ReadRootSpec>,
    pub protected_paths: Vec<PathBuf>,
    pub unrestricted_fs: bool,
    pub attach_any: bool,
}

fn raw_has_parent_dir(raw: &str) -> bool {
    Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn map_sandbox_err(raw: &str, err: SandboxError) -> DelegateError {
    DelegateError::new(
        DelegateErrorKind::LocalError,
        format!("attachment '{raw}' rejected: {err}"),
    )
}

#[cfg(test)]
pub fn resolve_and_validate_attachments(
    raw_paths: &[String],
    policy: &AttachmentPolicy,
) -> Result<Vec<PathBuf>, DelegateError> {
    resolve_attachments(raw_paths, policy, &Redactor::default())
}

pub(super) fn resolve_attachments(
    raw_paths: &[String],
    policy: &AttachmentPolicy,
    redactor: &Redactor,
) -> Result<Vec<PathBuf>, DelegateError> {
    resolve_and_validate_attachments_with_limit(raw_paths, policy, redactor, MAX_ATTACHMENT_BYTES)
}

pub(crate) fn resolve_and_validate_attachments_with_limit(
    raw_paths: &[String],
    policy: &AttachmentPolicy,
    redactor: &Redactor,
    max_bytes: u64,
) -> Result<Vec<PathBuf>, DelegateError> {
    if raw_paths.is_empty() {
        return Ok(Vec::new());
    }

    let sandbox = SandboxPath::new(&policy.workspace_root)
        .map_err(|e| {
            DelegateError::new(
                DelegateErrorKind::LocalError,
                format!(
                    "invalid workspace root {}: {e}",
                    policy.workspace_root.display()
                ),
            )
        })?
        .with_protected_paths(policy.protected_paths.clone())
        .with_allow_broad_read_root(true)
        .with_read_roots(policy.read_roots.clone())
        .map_err(|e| {
            DelegateError::new(
                DelegateErrorKind::LocalError,
                format!("invalid read roots in attachment policy: {e}"),
            )
        })?
        .with_unrestricted(policy.unrestricted_fs || policy.attach_any);

    let mut resolved_out = Vec::with_capacity(raw_paths.len());

    for raw in raw_paths {
        if raw.trim().is_empty() {
            return Err(DelegateError::new(
                DelegateErrorKind::LocalError,
                "attachment path cannot be empty or whitespace-only",
            ));
        }

        let canonical = if !policy.attach_any {
            let resolved = if raw.starts_with('@') {
                sandbox
                    .resolve_existing_readable(raw)
                    .map_err(|e| map_sandbox_err(raw, e))?
            } else {
                match sandbox.resolve_existing_readable(raw) {
                    Ok(ok) => ok,
                    Err(SandboxError::Io(ref io_err))
                        if io_err.kind() == ErrorKind::NotFound
                            && !Path::new(raw).is_absolute()
                            && !raw_has_parent_dir(raw) =>
                    {
                        if let Some(cwd_candidate) = std::env::current_dir()
                            .ok()
                            .map(|cwd| cwd.join(raw))
                            .filter(|p| p.exists())
                        {
                            let canon = fs::canonicalize(&cwd_candidate).map_err(|e| {
                                DelegateError::new(
                                    DelegateErrorKind::LocalError,
                                    format!("attachment '{raw}' cannot be resolved: {e}"),
                                )
                            })?;
                            sandbox
                                .resolve_existing_readable(&canon)
                                .map_err(|e| map_sandbox_err(raw, e))?
                        } else {
                            return Err(map_sandbox_err(
                                raw,
                                SandboxError::Io(std::io::Error::new(
                                    ErrorKind::NotFound,
                                    io_err.to_string(),
                                )),
                            ));
                        }
                    }
                    Err(e) => return Err(map_sandbox_err(raw, e)),
                }
            };

            if redactor.is_sensitive_read(Path::new(raw), &resolved.path) {
                return Err(DelegateError::new(
                    DelegateErrorKind::LocalError,
                    format!(
                        "refusing to attach sensitive file '{raw}'; pass --attach-any to explicitly override"
                    ),
                ));
            }

            resolved.path
        } else if raw.starts_with('@') {
            sandbox
                .resolve_existing_readable(raw)
                .map_err(|e| map_sandbox_err(raw, e))?
                .path
        } else {
            let candidate = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else if let Some(cwd_candidate) = std::env::current_dir()
                .ok()
                .map(|cwd| cwd.join(raw))
                .filter(|p| p.exists())
            {
                cwd_candidate
            } else {
                policy.workspace_root.join(raw)
            };
            let canonical = fs::canonicalize(&candidate).map_err(|e| {
                DelegateError::new(
                    DelegateErrorKind::LocalError,
                    format!("attachment '{raw}' cannot be resolved: {e}"),
                )
            })?;
            if sandbox.is_protected(&canonical) {
                return Err(DelegateError::new(
                    DelegateErrorKind::LocalError,
                    format!(
                        "refusing to attach protected gateway control file '{}'",
                        strip_verbatim_prefix(&canonical).display()
                    ),
                ));
            }
            canonical
        };

        let meta = fs::metadata(&canonical).map_err(|e| {
            DelegateError::new(
                DelegateErrorKind::LocalError,
                format!("cannot stat attachment '{raw}': {e}"),
            )
        })?;
        if !meta.is_file() {
            return Err(DelegateError::new(
                DelegateErrorKind::LocalError,
                format!("attachment '{raw}' is not a regular file"),
            ));
        }
        if meta.len() > max_bytes {
            let max_mib = max_bytes / (1024 * 1024);
            return Err(DelegateError::new(
                DelegateErrorKind::LocalError,
                format!(
                    "attachment '{raw}' is {} bytes, exceeding the {max_mib} MiB ({max_bytes} bytes) limit",
                    meta.len()
                ),
            ));
        }

        resolved_out.push(strip_verbatim_prefix(canonical));
    }

    Ok(resolved_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn allows_workspace_and_extra_read_roots_and_strips_verbatim_prefix() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("ws");
        let shots = dir.path().join("shots");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&shots).unwrap();
        let ws_file = root.join("sub/note.txt");
        let shot_file = shots.join("screen.png");
        fs::write(&ws_file, "hello").unwrap();
        fs::write(&shot_file, "png").unwrap();

        let policy = AttachmentPolicy {
            workspace_root: root.clone(),
            read_roots: vec![ReadRootSpec {
                alias: Some("shots".into()),
                path: shots.clone(),
            }],
            protected_paths: vec![],
            unrestricted_fs: false,
            attach_any: false,
        };

        let resolved = resolve_and_validate_attachments(
            &[
                "sub/note.txt".into(),
                ws_file.to_string_lossy().into_owned(),
                "@shots/screen.png".into(),
                shot_file.to_string_lossy().into_owned(),
            ],
            &policy,
        )
        .unwrap();

        assert_eq!(resolved.len(), 4);
        for p in &resolved {
            assert!(!p.to_string_lossy().starts_with(r"\\?\"), "{p:?}");
        }
        assert_eq!(
            resolved[0],
            strip_verbatim_prefix(fs::canonicalize(&ws_file).unwrap())
        );
        assert_eq!(
            resolved[2],
            strip_verbatim_prefix(fs::canonicalize(&shot_file).unwrap())
        );
        assert_eq!(resolved[2], resolved[3]);
    }

    #[test]
    fn enforces_outside_root_sensitive_files_and_protected_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("ws");
        let outside = dir.path().join("outside");
        let control = dir.path().join("control");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(control.join(".runtime")).unwrap();

        let outside_file = outside.join("report.pdf");
        fs::write(&outside_file, "pdf").unwrap();

        let allowlist = control.join("allowlist.toml");
        let secret = control.join("secret.key");
        let mcp_url = control.join("current-mcp-url.txt");
        let runtime_file = control.join(".runtime/state.json");
        fs::write(&allowlist, "").unwrap();
        fs::write(&secret, "secret").unwrap();
        fs::write(&mcp_url, "http://127.0.0.1:3006").unwrap();
        fs::write(&runtime_file, "{}").unwrap();

        let sensitive_names = [
            ".env",
            ".env.local",
            "id_rsa",
            "id_ed25519",
            "cert.pem",
            "priv.key",
            "bundle.p12",
        ];
        for name in sensitive_names {
            fs::write(root.join(name), "sensitive").unwrap();
        }

        let protected = vec![
            allowlist.clone(),
            secret.clone(),
            mcp_url.clone(),
            control.join(".runtime"),
        ];

        // Default policy: outside file rejected.
        let default_policy = AttachmentPolicy {
            workspace_root: root.clone(),
            read_roots: vec![],
            protected_paths: protected.clone(),
            unrestricted_fs: false,
            attach_any: false,
        };
        let err = resolve_and_validate_attachments(
            &[outside_file.to_string_lossy().into_owned()],
            &default_policy,
        )
        .unwrap_err();
        assert_eq!(err.kind, DelegateErrorKind::LocalError);

        // Even with unrestricted_fs=true, sensitive filenames are blocked unless attach_any=true.
        let unrestricted_policy = AttachmentPolicy {
            unrestricted_fs: true,
            ..default_policy.clone()
        };
        for name in sensitive_names {
            let err =
                resolve_and_validate_attachments(&[name.into()], &unrestricted_policy).unwrap_err();
            assert_eq!(err.kind, DelegateErrorKind::LocalError);
            assert!(err.message.contains("--attach-any"), "{}", err.message);
        }

        // With attach_any=true: outside files and sensitive files are allowed.
        let any_policy = AttachmentPolicy {
            attach_any: true,
            ..default_policy.clone()
        };
        assert!(
            resolve_and_validate_attachments(
                &[outside_file.to_string_lossy().into_owned()],
                &any_policy
            )
            .is_ok()
        );
        for name in sensitive_names {
            assert!(
                resolve_and_validate_attachments(&[name.into()], &any_policy).is_ok(),
                "expected --attach-any to allow {name}"
            );
        }

        // Protected gateway control files are NEVER attachable, even with attach_any=true.
        for prot in [&allowlist, &secret, &mcp_url, &runtime_file] {
            let err = resolve_and_validate_attachments(
                &[prot.to_string_lossy().into_owned()],
                &any_policy,
            )
            .unwrap_err();
            assert_eq!(err.kind, DelegateErrorKind::LocalError);
            assert!(err.message.contains("protected"), "{}", err.message);
        }
    }

    #[test]
    fn rejects_dirs_missing_traversal_empty_and_oversized_files() {
        assert_eq!(MAX_ATTACHMENT_BYTES, 20 * 1024 * 1024);

        let dir = tempdir().unwrap();
        let root = dir.path().join("ws");
        fs::create_dir_all(root.join("subdir")).unwrap();
        let small = root.join("small.txt");
        let big = root.join("big.bin");
        fs::write(&small, "ok").unwrap();
        fs::write(&big, vec![b'x'; 64]).unwrap();

        let policy = AttachmentPolicy {
            workspace_root: root,
            read_roots: vec![],
            protected_paths: vec![],
            unrestricted_fs: false,
            attach_any: false,
        };

        for bad in ["", "   ", "subdir", "missing.txt", "../escape.txt"] {
            let err = resolve_and_validate_attachments(&[bad.into()], &policy).unwrap_err();
            assert_eq!(err.kind, DelegateErrorKind::LocalError, "bad={bad}");
        }

        let err = resolve_and_validate_attachments_with_limit(
            &["big.bin".into()],
            &policy,
            &Redactor::default(),
            32,
        )
        .unwrap_err();
        assert_eq!(err.kind, DelegateErrorKind::LocalError);
        assert!(err.message.contains("64 bytes"), "{}", err.message);

        assert!(
            resolve_and_validate_attachments_with_limit(
                &["small.txt".into()],
                &policy,
                &Redactor::default(),
                32
            )
            .is_ok()
        );
    }
}

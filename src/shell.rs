//! Free-form `sh -c` execution. Only the *initial working directory* is checked
//! by SandboxPath; this does not constrain shell commands, paths, filesystem
//! access, network access, or privileges. This is not an OS sandbox.

use std::io;
use std::path::{Component, Path, PathBuf};

use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::process::{self, ProcessResult};
use crate::sandbox::{SandboxError, SandboxPath, strip_verbatim_prefix};

pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;
pub const MAX_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_BACKGROUND_TIMEOUT_MS: u64 = 600_000;
pub const MAX_BACKGROUND_TIMEOUT_MS: u64 = 3_600_000;
pub const DEFAULT_BACKGROUND_START_WAIT_MS: u64 = 1_000;
pub const DEFAULT_BACKGROUND_POLL_WAIT_MS: u64 = 15_000;
pub const MAX_BACKGROUND_WAIT_MS: u64 = 30_000;
pub const MAX_ACCEPTANCE_TIMEOUT_MS: u64 = 600_000;
/// Each stream retains 64 KiB of raw output: 8 KiB head + 56 KiB tail.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Run a nonempty `sh -c` command in the sandbox root or an existing, safe
/// relative subpath. The timeout defaults to 60s, is capped at
/// `max_timeout_ms`, and rejects zero.
pub(crate) async fn execute_configured(
    sandbox: &SandboxPath,
    command: &str,
    subpath: Option<&str>,
    (timeout_ms, max_timeout_ms): (Option<u64>, u64),
    cancel: CancellationToken,
    cargo_target_dir: Option<&Path>,
) -> io::Result<ProcessResult> {
    let (invocation, timeout_ms) = prepare(
        sandbox,
        command,
        subpath,
        (timeout_ms, DEFAULT_TIMEOUT_MS, max_timeout_ms),
        cargo_target_dir,
    )?;
    process::run(invocation, timeout_ms, MAX_OUTPUT_BYTES, cancel).await
}

pub(crate) fn prepare(
    sandbox: &SandboxPath,
    command: &str,
    subpath: Option<&str>,
    (timeout_ms, default_timeout_ms, max_timeout_ms): (Option<u64>, u64, u64),
    cargo_target_dir: Option<&Path>,
) -> io::Result<(Command, u64)> {
    let timeout_ms =
        validate_arguments_with_limits(command, timeout_ms, default_timeout_ms, max_timeout_ms)?;
    let cwd = resolve_cwd_with_sandbox(sandbox, subpath)?;
    let mut invocation = sh_command(command);
    invocation.current_dir(strip_verbatim_prefix(cwd));
    if let Some(path) = cargo_target_dir {
        invocation.env("CARGO_TARGET_DIR", strip_verbatim_prefix(path));
    }
    Ok((invocation, timeout_ms))
}

#[cfg(test)]
fn validate_arguments_with_limit(
    command: &str,
    timeout_ms: Option<u64>,
    max_timeout_ms: u64,
) -> io::Result<u64> {
    validate_arguments_with_limits(command, timeout_ms, DEFAULT_TIMEOUT_MS, max_timeout_ms)
}

fn validate_arguments_with_limits(
    command: &str,
    timeout_ms: Option<u64>,
    default_timeout_ms: u64,
    max_timeout_ms: u64,
) -> io::Result<u64> {
    if command.trim().is_empty() {
        return Err(invalid("command must not be empty"));
    }
    if command.contains('\0') {
        return Err(invalid("command must not contain NUL"));
    }
    let timeout_ms = timeout_ms.unwrap_or(default_timeout_ms);
    if timeout_ms == 0 {
        return Err(invalid("timeout_ms must be positive"));
    }
    Ok(timeout_ms.min(max_timeout_ms))
}

#[cfg(test)]
fn resolve_cwd(root: &Path, subpath: Option<&str>) -> io::Result<PathBuf> {
    let sandbox = SandboxPath::new(root).map_err(sandbox_error)?;
    resolve_cwd_with_sandbox(&sandbox, subpath)
}

pub(crate) fn resolve_cwd_with_sandbox(
    sandbox: &SandboxPath,
    subpath: Option<&str>,
) -> io::Result<PathBuf> {
    let relative = subpath.unwrap_or(".");
    if sandbox.is_unrestricted() {
        if relative.is_empty() || relative.contains('\0') {
            return Err(invalid("subpath must not be empty or contain NUL"));
        }
    } else {
        validate_relative_subpath(relative)?;
    }
    let cwd = sandbox
        .resolve_existing_in_root(relative)
        .map_err(sandbox_error)?;
    if !cwd.is_dir() {
        return Err(invalid("subpath must name an existing directory"));
    }
    Ok(cwd)
}

fn validate_relative_subpath(subpath: &str) -> io::Result<()> {
    // Conservative checks: also reject drive-like, UNC-like and backslash '..'
    // spellings so a model cannot smuggle traversal through odd separators.
    if subpath.is_empty()
        || subpath.contains('\0')
        || subpath.contains(':')
        || subpath.starts_with(['/', '\\'])
        || subpath.split(['/', '\\']).any(|part| part == "..")
        || Path::new(subpath).components().any(|component| {
            matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::ParentDir
            )
        })
    {
        return Err(invalid(
            "subpath must be a safe relative path without parent traversal",
        ));
    }
    Ok(())
}

fn sh_command(command: &str) -> Command {
    let mut invocation = Command::new("sh");
    invocation.args(["-c", command]);
    invocation
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn sandbox_error(error: SandboxError) -> io::Error {
    match error {
        SandboxError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidInput, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_commands_and_timeout_defaults_and_cap() {
        for command in ["", " \r\n\t", "hello\0world"] {
            assert_eq!(
                validate_arguments_with_limit(command, None, MAX_TIMEOUT_MS)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            validate_arguments_with_limit("echo hi", None, MAX_TIMEOUT_MS).unwrap(),
            60_000
        );
        assert_eq!(
            validate_arguments_with_limit("echo hi", Some(u64::MAX), MAX_TIMEOUT_MS).unwrap(),
            300_000
        );
        assert!(validate_arguments_with_limit("echo hi", Some(0), MAX_TIMEOUT_MS).is_err());
        assert_eq!(
            validate_arguments_with_limit("echo hi", Some(1), MAX_TIMEOUT_MS).unwrap(),
            1
        );
    }

    #[test]
    fn rejects_absolute_drive_unc_ads_and_both_traversal_styles() {
        for path in [
            "",
            "/tmp",
            "\\tmp",
            "C:\\temp",
            "C:temp",
            "\\\\server\\share",
            "\\\\?\\C:\\temp",
            "..",
            "a/../b",
            "a\\..\\b",
            "a:stream",
            "a\0b",
        ] {
            assert!(
                validate_relative_subpath(path).is_err(),
                "accepted {path:?}"
            );
        }
        for path in [".", "a", "a/b", "资料/子目录", "a\\b", "./a"] {
            assert!(validate_relative_subpath(path).is_ok(), "rejected {path:?}");
        }
    }

    #[test]
    fn cwd_requires_existing_in_root_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("资料")).unwrap();
        std::fs::write(root.path().join("file"), "test").unwrap();
        assert_eq!(
            resolve_cwd(root.path(), None).unwrap(),
            std::fs::canonicalize(root.path()).unwrap()
        );
        assert!(
            resolve_cwd(root.path(), Some("资料"))
                .unwrap()
                .ends_with("资料")
        );
        assert!(resolve_cwd(root.path(), Some("missing")).is_err());
        assert!(resolve_cwd(root.path(), Some("file")).is_err());
        assert!(resolve_cwd(root.path(), root.path().to_str()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cwd_rejects_symlink_escape() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
        assert!(resolve_cwd(root.path(), Some("escape")).is_err());
    }

    #[test]
    fn runs_through_sh_c() {
        let command = sh_command("echo 中文");
        assert_eq!(command.as_std().get_program(), "sh");
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(args, ["-c", "echo 中文"]);
    }
}

//! Supervised process execution, not an OS/filesystem sandbox.
//!
//! Both streams are drained concurrently and continuously, including after the
//! immediate process exits. The deadline covers waiting *and* pipe EOF. Dropping
//! this future (including task abort) kills the supervised tree via an RAII guard.
//! The child runs in a new process group that is killed as a whole (a
//! deliberately daemonizing program can escape it).
//!
//! `max_bytes` is a **per-stream raw-byte** retention budget. `HeadTail` keeps
//! up to 8 KiB at the front and the remaining budget at the back (64 KiB means
//! 8 KiB + 56 KiB); an omission marker is extra. `Prefix` keeps only the first
//! `max_bytes`, without a marker, for machine-consumed output such as git diff.
//! UTF-8 cut points move inward; malformed bytes elsewhere are decoded lossily.

use std::collections::VecDeque;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const HEAD_BYTES: usize = 8 * 1024;
const CLEANUP_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaptureMode {
    #[default]
    HeadTail,
    Prefix,
}

#[derive(Debug, Serialize)]
pub struct ProcessResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub truncated: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// Raw bytes actually read, before UTF-8 decoding or truncation. On forced
    /// termination these do not include bytes a child never managed to write.
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub stdout_omitted_bytes: u64,
    pub stderr_omitted_bytes: u64,
}

/// Run with a per-stream head/tail capture budget. Stdin is closed; stdout and
/// stderr are always captured. No shell is implicitly added by this function.
pub async fn run(
    command: Command,
    timeout_ms: u64,
    max_bytes: usize,
    cancel: CancellationToken,
) -> io::Result<ProcessResult> {
    run_with_capture(
        command,
        timeout_ms,
        max_bytes,
        CaptureMode::HeadTail,
        cancel,
    )
    .await
}

/// Like `run`, with an explicit output retention policy. A zero timeout or
/// capture budget is rejected. Unlike shell::execute_configured, this generic runner does
/// not impose the shell-specific 300-second timeout cap.
pub async fn run_with_capture(
    command: Command,
    timeout_ms: u64,
    max_bytes: usize,
    capture_mode: CaptureMode,
    cancel: CancellationToken,
) -> io::Result<ProcessResult> {
    let output = ProcessOutput::new(max_bytes, capture_mode)?;
    run_with_output(command, timeout_ms, &output, cancel).await
}

/// Pollers copy only the bounded buffers. Never hold a lock across pipe I/O,
/// UTF-8 decoding, redaction, or an await.
pub(crate) struct ProcessOutput {
    started: Instant,
    stdout: Mutex<Capture>,
    stderr: Mutex<Capture>,
}

impl ProcessOutput {
    pub(crate) fn new(max_bytes: usize, mode: CaptureMode) -> io::Result<Self> {
        if max_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_bytes must be positive",
            ));
        }
        Ok(Self {
            started: Instant::now(),
            stdout: Mutex::new(Capture::new(max_bytes, mode)),
            stderr: Mutex::new(Capture::new(max_bytes, mode)),
        })
    }

    pub(crate) fn snapshot(&self) -> ProcessResult {
        let stdout = self.stdout.lock().expect("stdout capture").clone();
        let stderr = self.stderr.lock().expect("stderr capture").clone();
        make_result(stdout, stderr, self.started)
    }
}

pub(crate) struct SpawnedProcess {
    child: Child,
    tree: platform::TreeGuard,
    stdout_pipe: tokio::process::ChildStdout,
    stderr_pipe: tokio::process::ChildStderr,
    deadline: Instant,
}

pub(crate) fn spawn_with_output(
    mut command: Command,
    timeout_ms: u64,
    output: &ProcessOutput,
) -> io::Result<SpawnedProcess> {
    if timeout_ms == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout_ms must be positive",
        ));
    }
    let deadline = output
        .started
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout_ms is too large"))?;

    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // There is intentionally no await between spawn and acquiring the guard.
    let (mut child, tree) = platform::spawn(&mut command)?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
    Ok(SpawnedProcess {
        child,
        tree,
        stdout_pipe,
        stderr_pipe,
        deadline,
    })
}

impl SpawnedProcess {
    pub(crate) async fn wait(
        mut self,
        output: &ProcessOutput,
        cancel: CancellationToken,
    ) -> io::Result<ProcessResult> {
        let mut status = None;

        enum Completion {
            Finished(io::Result<()>),
            Timeout,
            Cancelled,
        }
        let completion = {
            let execution = async {
                tokio::try_join!(
                    wait(&mut self.child, &mut status),
                    drain(&mut self.stdout_pipe, &output.stdout),
                    drain(&mut self.stderr_pipe, &output.stderr),
                )?;
                Ok(())
            };
            tokio::pin!(execution);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Completion::Cancelled,
                _ = tokio::time::sleep_until(self.deadline) => Completion::Timeout,
                result = &mut execution => Completion::Finished(result),
            }
        };

        // Also kill descendants after normal completion, even if they closed their
        // inherited pipes and outlived their parent. Drop does the same if any
        // earlier operation errors or the future is dropped.
        // Cleanup is best effort so a kill failure cannot discard the child's result.
        let _ = self.tree.terminate();
        let (timed_out, cancelled) = match completion {
            Completion::Finished(result) => {
                result?;
                (false, false)
            }
            reason => {
                // Killing the tree is synchronous; reaping and final pipe draining
                // are bounded separately, never an unbounded wait after the deadline.
                let _ = self.child.start_kill();
                let _ = tokio::time::timeout(CLEANUP_TIMEOUT, async {
                    tokio::try_join!(
                        wait(&mut self.child, &mut status),
                        drain(&mut self.stdout_pipe, &output.stdout),
                        drain(&mut self.stderr_pipe, &output.stderr),
                    )
                })
                .await;
                (
                    matches!(reason, Completion::Timeout),
                    matches!(reason, Completion::Cancelled),
                )
            }
        };
        Ok(ProcessResult {
            exit_code: status.and_then(|status| status.code()),
            timed_out,
            cancelled,
            ..output.snapshot()
        })
    }
}

pub(crate) async fn run_with_output(
    command: Command,
    timeout_ms: u64,
    output: &ProcessOutput,
    cancel: CancellationToken,
) -> io::Result<ProcessResult> {
    if timeout_ms == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout_ms must be positive",
        ));
    }
    output
        .started
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout_ms is too large"))?;
    if cancel.is_cancelled() {
        return Ok(ProcessResult {
            cancelled: true,
            ..output.snapshot()
        });
    }
    spawn_with_output(command, timeout_ms, output)?
        .wait(output, cancel)
        .await
}

async fn wait(child: &mut Child, status: &mut Option<ExitStatus>) -> io::Result<()> {
    *status = Some(child.wait().await?);
    Ok(())
}

async fn drain(reader: &mut (impl AsyncRead + Unpin), capture: &Mutex<Capture>) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        capture.lock().expect("pipe capture").push(&buffer[..count]);
    }
}

fn make_result(stdout: Capture, stderr: Capture, started: Instant) -> ProcessResult {
    let stdout_total_bytes = stdout.total;
    let stderr_total_bytes = stderr.total;
    let (stdout, stdout_omitted_bytes) = stdout.finish();
    let (stderr, stderr_omitted_bytes) = stderr.finish();
    ProcessResult {
        exit_code: None,
        stdout,
        stderr,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        timed_out: false,
        cancelled: false,
        truncated: stdout_omitted_bytes != 0 || stderr_omitted_bytes != 0,
        stdout_truncated: stdout_omitted_bytes != 0,
        stderr_truncated: stderr_omitted_bytes != 0,
        stdout_total_bytes,
        stderr_total_bytes,
        stdout_omitted_bytes,
        stderr_omitted_bytes,
    }
}

#[derive(Clone)]
struct Capture {
    mode: CaptureMode,
    head_limit: usize,
    tail_limit: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: u64,
}

impl Capture {
    fn new(max_bytes: usize, mode: CaptureMode) -> Self {
        let head_limit = match mode {
            CaptureMode::HeadTail => HEAD_BYTES.min(max_bytes),
            CaptureMode::Prefix => max_bytes,
        };
        Self {
            mode,
            head_limit,
            tail_limit: max_bytes - head_limit,
            head: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        let count = (self.head_limit - self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..count]);
        let bytes = &bytes[count..];
        if self.tail_limit == 0 {
            return;
        }
        if bytes.len() >= self.tail_limit {
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - self.tail_limit..]);
        } else {
            let discard = (self.tail.len() + bytes.len()).saturating_sub(self.tail_limit);
            self.tail.drain(..discard);
            self.tail.extend(bytes);
        }
    }

    fn finish(mut self) -> (String, u64) {
        let retained = self.head.len() + self.tail.len();
        if self.total <= retained as u64 {
            // Do not decode a complete character split between the head/tail
            // buffers separately when no truncation actually happened.
            self.head.extend(self.tail);
            return (String::from_utf8_lossy(&self.head).into_owned(), 0);
        }
        let head = &self.head[..utf8_prefix_end(&self.head)];
        let tail = self.tail.make_contiguous();
        let tail_start = tail
            .iter()
            .take_while(|byte| (**byte & 0xc0) == 0x80)
            .count();
        let tail = &tail[tail_start..];
        let omitted = self.total.saturating_sub((head.len() + tail.len()) as u64);
        let mut text = String::from_utf8_lossy(head).into_owned();
        if self.mode == CaptureMode::HeadTail {
            text.push_str(&format!("\n[... {omitted} bytes omitted ...]\n"));
            text.push_str(&String::from_utf8_lossy(tail));
        }
        (text, omitted)
    }
}

/// Strip only an incomplete final UTF-8 sequence, not malformed bytes inside
/// the retained output (those are handled by from_utf8_lossy).
fn utf8_prefix_end(bytes: &[u8]) -> usize {
    let Some(mut start) = bytes.len().checked_sub(1) else {
        return 0;
    };
    while start > 0 && (bytes[start] & 0xc0) == 0x80 {
        start -= 1;
    }
    let width = match bytes[start] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 1,
    };
    if bytes.len() - start < width {
        start
    } else {
        bytes.len()
    }
}

mod platform {
    use super::*;

    pub(super) struct TreeGuard {
        process_group: Option<libc::pid_t>,
    }

    impl TreeGuard {
        pub(super) fn terminate(&mut self) -> io::Result<()> {
            if let Some(group) = self.process_group.take() {
                // SAFETY: a strictly positive child PID names its newly created
                // group. A negative PID sends SIGKILL to the entire group.
                if unsafe { libc::kill(-group, libc::SIGKILL) } == -1 {
                    let error = io::Error::last_os_error();
                    // A group that has exited (ESRCH) or cannot be signaled
                    // (EPERM, possible with Chrome helpers on macOS) is non-fatal.
                    if !is_ignorable_kill_errno(error.raw_os_error()) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        }
    }

    impl Drop for TreeGuard {
        fn drop(&mut self) {
            let _ = self.terminate();
        }
    }

    fn is_ignorable_kill_errno(errno: Option<i32>) -> bool {
        matches!(errno, Some(libc::ESRCH | libc::EPERM))
    }

    pub(super) fn spawn(command: &mut Command) -> io::Result<(Child, TreeGuard)> {
        command.process_group(0);
        let child = command.spawn()?;
        let id = child
            .id()
            .ok_or_else(|| io::Error::other("missing process id"))?;
        let process_group = libc::pid_t::try_from(id)
            .map_err(|_| io::Error::other("process id does not fit pid_t"))?;
        Ok((
            child,
            TreeGuard {
                process_group: Some(process_group),
            },
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn kill_errno_classification() {
            assert!(is_ignorable_kill_errno(Some(libc::ESRCH)));
            assert!(is_ignorable_kill_errno(Some(libc::EPERM)));
            assert!(!is_ignorable_kill_errno(Some(libc::EINVAL)));
            assert!(!is_ignorable_kill_errno(Some(libc::EIO)));
            assert!(!is_ignorable_kill_errno(None));
        }

        #[tokio::test]
        async fn terminate_clears_process_group() {
            let mut command = Command::new("sleep");
            command.arg("30").kill_on_drop(true);
            let (mut child, mut tree) = spawn(&mut command).unwrap();
            assert!(tree.process_group.is_some());

            tree.terminate().unwrap();
            assert_eq!(tree.process_group, None);
            tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .expect("process group did not terminate")
                .unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_tail_keeps_chinese_utf8_boundaries_and_exact_omission_count() {
        let input = "中文边界🙂".repeat(10_000);
        let mut capture = Capture::new(64 * 1024, CaptureMode::HeadTail);
        for chunk in input.as_bytes().chunks(997) {
            capture.push(chunk);
            assert!(capture.head.len() + capture.tail.len() <= 64 * 1024);
        }
        assert_eq!(capture.total, input.len() as u64);
        let (text, omitted) = capture.finish();
        let (head, rest) = text.split_once("\n[... ").unwrap();
        let (marker, tail) = rest.split_once(" ...]\n").unwrap();
        assert!(input.starts_with(head));
        assert!(input.ends_with(tail));
        assert!(!text.contains('\u{fffd}'));
        assert!(head.len() <= 8192 && tail.len() <= 56 * 1024);
        assert_eq!(omitted, (input.len() - head.len() - tail.len()) as u64);
        assert_eq!(marker, format!("{omitted} bytes omitted"));
    }

    #[test]
    fn prefix_does_not_add_marker_or_split_chinese() {
        let mut capture = Capture::new(8, CaptureMode::Prefix);
        capture.push("中文你好".as_bytes());
        let (text, omitted) = capture.finish();
        assert_eq!(text, "中文");
        assert_eq!(omitted, 6);
    }

    #[test]
    fn untruncated_output_decodes_across_head_tail_and_read_boundaries() {
        let input = format!("{}中文🙂", "a".repeat(8191));
        let mut capture = Capture::new(65536, CaptureMode::HeadTail);
        for byte in input.as_bytes() {
            capture.push(&[*byte]);
        }
        assert_eq!(capture.finish(), (input, 0));
    }

    #[test]
    fn tail_handles_a_single_large_read_and_prefix_stays_bounded() {
        let mut capture = Capture::new(8195, CaptureMode::HeadTail);
        capture.push(&vec![b'a'; 100_000]);
        capture.push(b"xyz");
        assert_eq!(capture.head.len() + capture.tail.len(), 8195);
        let (text, omitted) = capture.finish();
        assert!(text.ends_with("xyz"));
        assert_eq!(omitted, 100_003 - 8195);
        let mut prefix = Capture::new(2, CaptureMode::Prefix);
        prefix.push(b"abcdef");
        assert_eq!(prefix.finish(), ("ab".into(), 4));
    }

    #[tokio::test]
    async fn rejects_zero_limits_before_spawning() {
        for (timeout, bytes) in [(0, 1), (1, 0)] {
            let error = run(
                Command::new("nonexistent-program"),
                timeout,
                bytes,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn pre_cancel_does_not_spawn() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = run(Command::new("nonexistent-program"), 1000, 1, cancel)
            .await
            .unwrap();
        assert!(result.cancelled && !result.timed_out);
        assert_eq!(result.exit_code, None);
        assert!(result.stdout.is_empty());
    }
}

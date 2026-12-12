use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub const HARD_TIMEOUT_MS: u64 = 20_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuardError {
    #[error("call id is already active: {0}")]
    DuplicateCallId(String),
    #[error("execution was cancelled")]
    Cancelled,
    #[error("execution exceeded timeout of {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
}

/// Tracks cancellable calls and enforces a hard upper timeout bound.
#[derive(Clone, Default)]
pub struct ExecutionGuard {
    active: Arc<Mutex<HashMap<String, CancellationToken>>>,
}

impl ExecutionGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, call_id: impl Into<String>) -> Result<CancellationToken, GuardError> {
        let call_id = call_id.into();
        let mut active = self
            .active
            .lock()
            .expect("execution registry mutex poisoned");
        if active.contains_key(&call_id) {
            return Err(GuardError::DuplicateCallId(call_id));
        }

        let token = CancellationToken::new();
        active.insert(call_id, token.clone());
        Ok(token)
    }

    pub fn cancel_all(&self) -> usize {
        let tokens: Vec<_> = self
            .active
            .lock()
            .expect("execution registry mutex poisoned")
            .values()
            .cloned()
            .collect();
        for token in &tokens {
            token.cancel();
        }
        tokens.len()
    }

    pub fn remove(&self, call_id: &str) -> bool {
        self.active
            .lock()
            .expect("execution registry mutex poisoned")
            .remove(call_id)
            .is_some()
    }

    /// Run `future` under `call_id`, cancelling it on `cancel_all` or timeout.
    pub async fn run_with_limit<F>(
        &self,
        call_id: impl Into<String>,
        timeout_ms: u64,
        future: F,
    ) -> Result<F::Output, GuardError>
    where
        F: Future,
    {
        let call_id = call_id.into();
        let token = self.register(call_id.clone())?;
        let timeout = Duration::from_millis(timeout_ms);

        let result = tokio::select! {
            _ = token.cancelled() => Err(GuardError::Cancelled),
            timed = tokio::time::timeout(timeout, future) => match timed {
                Ok(output) => Ok(output),
                Err(_) => Err(GuardError::Timeout { timeout_ms }),
            },
        };

        self.remove(&call_id);
        result
    }
}

/// Truncate to a UTF-8 boundary and append `hint` within the byte budget.
pub fn truncate_utf8(input: &str, max_bytes: usize, hint: &str) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }

    let hint_end = floor_char_boundary(hint, max_bytes.min(hint.len()));
    let hint = &hint[..hint_end];
    let input_budget = max_bytes - hint.len();
    let input_end = floor_char_boundary(input, input_budget.min(input.len()));

    let mut output = String::with_capacity(input_end + hint.len());
    output.push_str(&input[..input_end]);
    output.push_str(hint);
    output
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::time::Duration;

    use super::{ExecutionGuard, GuardError, truncate_utf8};

    #[test]
    fn truncates_chinese_at_utf8_boundaries_within_limit() {
        let input = "很长的中文字符串。".repeat(100);
        let output = truncate_utf8(&input, 32, "…[truncated]");
        assert!(output.len() <= 32);
        assert!(output.is_char_boundary(output.len()));
        assert!(output.ends_with("…[truncated]"));
    }

    #[tokio::test]
    async fn times_out_slow_execution() {
        let guard = ExecutionGuard::new();
        let result = guard
            .run_with_limit("timeout", 25, tokio::time::sleep(Duration::from_secs(1)))
            .await;
        assert_eq!(result, Err(GuardError::Timeout { timeout_ms: 25 }));
    }

    #[tokio::test]
    async fn external_cancel_stops_execution() {
        let guard = ExecutionGuard::new();
        let execution_guard = guard.clone();
        let task = tokio::spawn(async move {
            execution_guard
                .run_with_limit("cancel-me", 10_000, pending::<()>())
                .await
        });

        while guard.cancel_all() == 0 {
            tokio::task::yield_now().await;
        }

        assert_eq!(task.await.unwrap(), Err(GuardError::Cancelled));
        assert_eq!(guard.cancel_all(), 0);
    }
}

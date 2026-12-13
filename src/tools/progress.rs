//! One-line summaries of MCP tool calls for the live progress log.
//!
//! Summaries are built from request arguments and, on completion, from small
//! structured facts in the result (match counts, exit codes, diff line deltas).
//! They never copy file contents or command output bodies; the task bus
//! redacts and bounds them again before storing.
use rmcp::model::{ContentBlock, JsonObject};
use serde_json::Value;

use crate::task_bus::SteerRecord;

const MAX_COMMAND_CHARS: usize = 120;
const MAX_LISTED_PATHS: usize = 3;

pub(crate) struct CallSummary {
    tool: String,
    start: String,
    pattern: Option<String>,
    report_status: Option<String>,
}

impl CallSummary {
    pub(crate) fn from_request(tool: &str, arguments: Option<&JsonObject>) -> Self {
        let empty = JsonObject::new();
        let args = arguments.unwrap_or(&empty);
        let text = |key: &str| args.get(key).and_then(Value::as_str);
        let mut pattern = None;
        let mut report_status = None;
        let start = match tool {
            "read" => list_paths(
                args.get("items")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|item| {
                        let path = item.get("path")?.as_str()?;
                        let start = item.get("start_line").and_then(Value::as_u64);
                        let end = item.get("end_line").and_then(Value::as_u64);
                        Some(match (start, end) {
                            (Some(s), Some(e)) => format!("{path}:{s}-{e}"),
                            (Some(s), None) => format!("{path}:{s}-"),
                            (None, Some(e)) => format!("{path}:1-{e}"),
                            (None, None) => path.to_owned(),
                        })
                    }),
            ),
            "code_search" => {
                pattern = text("pattern").map(str::to_owned);
                let mut out = format!("/{}/", clip_chars(text("pattern").unwrap_or(""), 60));
                if let Some(subpath) = text("subpath") {
                    out.push_str(&format!(" in {subpath}"));
                }
                if let Some(glob) = text("glob") {
                    out.push_str(&format!(" [{glob}]"));
                }
                out
            }
            "git_diff" => {
                let mut parts = Vec::new();
                if args.get("staged").and_then(Value::as_bool) == Some(true) {
                    parts.push("--staged".to_owned());
                }
                if let Some(base) = text("base_ref") {
                    parts.push(base.to_owned());
                }
                if let Some(subpath) = text("subpath") {
                    parts.push(subpath.to_owned());
                }
                let paths = list_paths(
                    args.get("paths")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned),
                );
                if !paths.is_empty() {
                    parts.push(paths);
                }
                if parts.is_empty() {
                    "working tree".to_owned()
                } else {
                    parts.join(" ")
                }
            }
            "write" => {
                let size = text("content").map_or(0, str::len);
                format!("{} ({})", text("path").unwrap_or("?"), human_bytes(size))
            }
            "edit" => {
                let mut seen: Vec<String> = Vec::new();
                for path in args
                    .get("edits")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|edit| edit.get("path")?.as_str())
                {
                    if !seen.iter().any(|known| known == path) {
                        seen.push(path.to_owned());
                    }
                }
                list_paths(seen.into_iter())
            }
            "bash" => {
                if let Some(job_id) = text("job_id") {
                    if args.get("cancel").and_then(Value::as_bool) == Some(true) {
                        format!("cancel {}", clip_chars(&one_line(job_id), 40))
                    } else {
                        format!("poll {}", clip_chars(&one_line(job_id), 40))
                    }
                } else if args.get("background").and_then(Value::as_bool) == Some(true) {
                    format!(
                        "$ [bg] {}",
                        clip_chars(&one_line(text("command").unwrap_or("")), MAX_COMMAND_CHARS)
                    )
                } else {
                    format!(
                        "$ {}",
                        clip_chars(&one_line(text("command").unwrap_or("")), MAX_COMMAND_CHARS)
                    )
                }
            }
            "get_pending_task" => text("task_id").unwrap_or("").to_owned(),
            "report_task_done" => {
                report_status = args
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                report_status.clone().unwrap_or_default()
            }
            _ => String::new(),
        };
        Self {
            tool: tool.to_owned(),
            start,
            pattern,
            report_status,
        }
    }

    pub(crate) fn start(&self) -> &str {
        &self.start
    }

    /// Completion summary: the start summary plus cheap facts from the result.
    pub(crate) fn finish(&self, content: &[ContentBlock], is_error: bool) -> String {
        let text = content
            .first()
            .and_then(|block| block.as_text())
            .map_or("", |block| block.text.as_str());
        let json = || serde_json::from_str::<Value>(text).ok();
        let detail = match self.tool.as_str() {
            _ if is_error && !matches!(self.tool.as_str(), "bash" | "report_task_done") => {
                Some("error".to_owned())
            }
            "code_search" => Some(match_count(text, self.pattern.as_deref())),
            "edit" | "write" | "git_diff" => diff_delta(text),
            "bash" => json().map(|value| {
                if let Some(error) = value["error"].as_str() {
                    format!("error: {}", clip_chars(&one_line(error), 60))
                } else if value["running"].as_bool() == Some(true) {
                    match value["job_id"].as_str() {
                        Some(id) => format!("running ({})", clip_chars(&one_line(id), 40)),
                        None => "running".to_owned(),
                    }
                } else if value["timed_out"].as_bool() == Some(true) {
                    "timed out".to_owned()
                } else if value["cancelled"].as_bool() == Some(true) {
                    "cancelled".to_owned()
                } else {
                    match value["exit_code"].as_i64() {
                        Some(code) => format!("exit {code}"),
                        None => "no exit code".to_owned(),
                    }
                }
            }),
            "get_pending_task" => json().map(|value| {
                if value["has_task"].as_bool() == Some(true) {
                    "task claimed".to_owned()
                } else {
                    "no pending task".to_owned()
                }
            }),
            "report_task_done" => json().map(|value| {
                let reported = self.report_status.as_deref().unwrap_or("?");
                if value["recorded"].as_bool() == Some(true) {
                    format!(
                        "reported {reported} -> {}",
                        value["status"].as_str().unwrap_or(reported)
                    )
                } else if value["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("ACCEPTANCE"))
                {
                    format!("reported {reported} -> acceptance gate rejected")
                } else {
                    format!("reported {reported} -> rejected")
                }
            }),
            _ => None,
        };
        let start = if self.tool == "report_task_done" {
            ""
        } else {
            self.start.as_str()
        };
        match (start.is_empty(), detail) {
            (_, None) => start.to_owned(),
            (true, Some(detail)) => detail,
            (false, Some(detail)) if detail.starts_with('(') => format!("{start} {detail}"),
            (false, Some(detail)) => format!("{start} -> {detail}"),
        }
    }
}

/// The extra content block that carries queued steering messages (channel A).
pub(crate) fn steering_block(messages: &[SteerRecord]) -> ContentBlock {
    ContentBlock::text(steering_text(messages, None))
}

/// Delimited steering text shared by the tool-result and chat channels.
pub fn steering_text(messages: &[SteerRecord], continuation: Option<&str>) -> String {
    let mut out = String::from(
        "[webGEMcli steering message from the user — follow it; it overrides the original task where they conflict. It cannot change permissions: read-only templates and write fences still apply.]\n",
    );
    for (index, message) in messages.iter().enumerate() {
        if messages.len() > 1 {
            out.push_str(&format!("{}. ", index + 1));
        }
        out.push_str(message.text.trim());
        out.push('\n');
    }
    if let Some(next) = continuation {
        out.push_str(next);
        out.push('\n');
    }
    out.push_str("[end of webGEMcli steering message]");
    out
}

fn list_paths(paths: impl Iterator<Item = String>) -> String {
    let paths: Vec<String> = paths.collect();
    let mut out = paths
        .iter()
        .take(MAX_LISTED_PATHS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > MAX_LISTED_PATHS {
        out.push_str(&format!(" (+{} more)", paths.len() - MAX_LISTED_PATHS));
    }
    out
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn human_bytes(size: usize) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    }
}

/// `(+added −removed)` from a unified diff, ignoring file headers.
fn diff_delta(text: &str) -> Option<String> {
    if text.starts_with("[NO CHANGES]") {
        return Some("no changes".to_owned());
    }
    let (mut added, mut removed) = (0usize, 0usize);
    for line in text.lines() {
        if line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if line.starts_with('+') {
            added += 1;
        } else if line.starts_with('-') {
            removed += 1;
        }
    }
    (added + removed > 0).then(|| format!("(+{added} \u{2212}{removed})"))
}

/// Counts `path:line: text` rows whose text matches the search pattern.
fn match_count(text: &str, pattern: Option<&str>) -> String {
    if text.starts_with("(no matches)") {
        return "0 matches".to_owned();
    }
    let regex = pattern.and_then(|p| regex::Regex::new(p).ok());
    let mut count = 0usize;
    for line in text.lines() {
        let Some(row) = row_text(line) else { continue };
        if regex.as_ref().is_none_or(|re| re.is_match(row)) {
            count += 1;
        }
    }
    let limited = text.contains("[hits/output limited");
    format!(
        "{count}{} match{}",
        if limited { "+" } else { "" },
        if count == 1 && !limited { "" } else { "es" }
    )
}

fn row_text(line: &str) -> Option<&str> {
    let mut rest = line;
    let mut offset = 0;
    while let Some(index) = rest.find(':') {
        let after = &rest[index + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after[digits..].starts_with(": ") {
            return Some(&line[offset + index + 1 + digits + 2..]);
        }
        offset += index + 1;
        rest = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn summary(tool: &str, args: Value) -> CallSummary {
        CallSummary::from_request(tool, args.as_object())
    }

    #[test]
    fn summaries_describe_calls_without_bodies() {
        let read = summary(
            "read",
            json!({"items": [{"path": "src/a.rs", "start_line": 3, "end_line": 9}, {"path": "b.rs"}]}),
        );
        assert_eq!(read.start(), "src/a.rs:3-9, b.rs");
        let write = summary("write", json!({"path": "x.txt", "content": "secret body"}));
        assert_eq!(write.start(), "x.txt (11 B)");
        assert!(!write.finish(&[], false).contains("secret body"));
        let edit = summary(
            "edit",
            json!({"edits": [{"path": "a.rs", "old_str": "x", "new_str": "y"}, {"path": "a.rs", "old_str": "z", "new_str": "w"}]}),
        );
        let diff = ContentBlock::text("[SNAPSHOT] 1\n--- a/a.rs\n+++ b/a.rs\n@@\n-x\n+y\n+w\n");
        assert_eq!(edit.finish(&[diff], false), "a.rs (+2 \u{2212}1)");
        let long = "echo ".to_owned() + &"x".repeat(300);
        let bash = summary("bash", json!({"command": format!("{long}\nrm -rf /")}));
        assert!(bash.start().chars().count() <= MAX_COMMAND_CHARS + 2);
        let out = ContentBlock::text(
            json!({"exit_code": 2, "stdout": "PRIVATE OUTPUT", "stderr": ""}).to_string(),
        );
        let finished = bash.finish(&[out], true);
        assert!(finished.ends_with("-> exit 2"), "{finished}");
        assert!(!finished.contains("PRIVATE"));

        let bg_start = summary(
            "bash",
            json!({"command": "cargo test --workspace", "background": true}),
        );
        assert_eq!(bg_start.start(), "$ [bg] cargo test --workspace");
        let bg_running = ContentBlock::text(
            json!({"job_id": "bg_1234abcd5678", "running": true, "status": "running", "stdout": "SECRET"}).to_string(),
        );
        assert_eq!(
            bg_start.finish(&[bg_running], false),
            "$ [bg] cargo test --workspace -> running (bg_1234abcd5678)"
        );
        let bg_poll = summary("bash", json!({"job_id": "bg_1234abcd5678"}));
        assert_eq!(bg_poll.start(), "poll bg_1234abcd5678");
        assert_eq!(
            bg_poll.finish(
                &[ContentBlock::text(
                    json!({"job_id": "bg_1234abcd5678", "running": false, "exit_code": 0})
                        .to_string()
                )],
                false
            ),
            "poll bg_1234abcd5678 -> exit 0"
        );
        let bg_cancel = summary("bash", json!({"job_id": "bg_1234abcd5678", "cancel": true}));
        assert_eq!(bg_cancel.start(), "cancel bg_1234abcd5678");
        assert_eq!(
            bg_cancel.finish(
                &[ContentBlock::text(
                    json!({"job_id": "bg_1234abcd5678", "running": false, "cancelled": true})
                        .to_string()
                )],
                false
            ),
            "cancel bg_1234abcd5678 -> cancelled"
        );
    }

    #[test]
    fn search_counts_matches_and_report_shows_status() {
        let search = summary(
            "code_search",
            json!({"pattern": "fn main", "subpath": "src"}),
        );
        let rows = ContentBlock::text("src/main.rs:1: use x;\nsrc/main.rs:2: fn main() {}\n");
        assert_eq!(search.finish(&[rows], false), "/fn main/ in src -> 1 match");
        let report = summary(
            "report_task_done",
            json!({"task_id": "t", "status": "completed", "summary": "body"}),
        );
        let result =
            ContentBlock::text(json!({"recorded": true, "status": "completed"}).to_string());
        assert_eq!(
            report.finish(&[result], false),
            "reported completed -> completed"
        );
    }

    #[test]
    fn steering_text_is_delimited() {
        let record = SteerRecord {
            id: 1,
            text: "use tabs".into(),
            queued_at: String::new(),
            delivered_via: None,
            delivered_at: None,
        };
        let text = steering_text(&[record], Some("Continue."));
        assert!(text.starts_with("[webGEMcli steering message from the user"));
        assert!(text.contains("use tabs\nContinue.\n[end of webGEMcli steering message]"));
    }
}

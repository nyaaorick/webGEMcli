use serde_json::Value;
use tempfile::tempdir;

use super::batch::{
    BatchDelegateReport, BatchItemCompact, aggregate_batch_exit_code, serialize_bounded_batch_json,
};
use super::review::parse_review_findings;
use super::session::{
    DelegateSession, is_fresh_gemini_app_url, is_specific_gemini_chat_url, load_session,
    maybe_update_session_chat_url, save_session,
};
use super::*;
use crate::task_bus::TaskStatus;

#[test]
fn specific_gemini_chat_url_detection() {
    assert!(is_specific_gemini_chat_url(
        "https://gemini.google.com/app/9f3eb000901ad530"
    ));
    assert!(is_specific_gemini_chat_url(
        "https://gemini.google.com/u/1/app/9f3eb000901ad530?hl=en"
    ));
    assert!(!is_specific_gemini_chat_url(
        "https://gemini.google.com/app"
    ));
    assert!(!is_specific_gemini_chat_url(
        "https://gemini.google.com/app/"
    ));
    assert!(!is_specific_gemini_chat_url(
        "https://gemini.google.com/app?hl=en"
    ));
    assert!(!is_specific_gemini_chat_url(
        "https://gemini.google.com/u/1/app"
    ));
    assert!(!is_specific_gemini_chat_url(
        "https://example.com/app/9f3eb000901ad530"
    ));
    assert!(!is_specific_gemini_chat_url("about:blank"));

    assert!(is_fresh_gemini_app_url("https://gemini.google.com/app"));
    assert!(is_fresh_gemini_app_url("https://gemini.google.com/app/"));
    assert!(is_fresh_gemini_app_url(
        "https://gemini.google.com/app?hl=en"
    ));
    assert!(is_fresh_gemini_app_url("https://gemini.google.com/u/0/app"));
    assert!(is_fresh_gemini_app_url(
        "https://gemini.google.com/u/2/app/?hl=en"
    ));
    assert!(!is_fresh_gemini_app_url(
        "https://gemini.google.com/app/9f3eb000901ad530"
    ));
    assert!(!is_fresh_gemini_app_url(
        "https://gemini.google.com/u/1/app/9f3eb000901ad530"
    ));
    assert!(!is_fresh_gemini_app_url("https://example.com/app"));
    assert!(!is_fresh_gemini_app_url("about:blank"));
}

#[test]
fn session_chat_url_updates_only_for_specific_urls_without_regression() {
    let dir = tempdir().unwrap();
    let mut session = DelegateSession {
        target_id: "TAB_1".into(),
        chat_url: "https://gemini.google.com/app".into(),
        mentioned_app: Some("webgemcli".into()),
        ui_mode: Some("task".into()),
        web_model: Some("Hydrogen".into()),
        updated_at: "t0".into(),
    };
    save_session(dir.path(), &session).unwrap();
    let mut last_saved = String::new();

    // Bare /app never overwrites.
    maybe_update_session_chat_url(
        true,
        Some(dir.path()),
        &mut session,
        &mut last_saved,
        "https://gemini.google.com/app?hl=en",
    );
    assert_eq!(session.chat_url, "https://gemini.google.com/app");
    assert!(last_saved.is_empty());

    // Redirect to specific /app/<id> updates disk and memory.
    let specific = "https://gemini.google.com/app/9f3eb000901ad530";
    maybe_update_session_chat_url(
        true,
        Some(dir.path()),
        &mut session,
        &mut last_saved,
        specific,
    );
    assert_eq!(session.chat_url, specific);
    assert_eq!(last_saved, specific);
    let reloaded = load_session(dir.path()).unwrap();
    assert_eq!(reloaded.chat_url, specific);

    // Subsequent bare /app never regresses saved specific URL.
    maybe_update_session_chat_url(
        true,
        Some(dir.path()),
        &mut session,
        &mut last_saved,
        "https://gemini.google.com/app",
    );
    assert_eq!(session.chat_url, specific);
    assert_eq!(load_session(dir.path()).unwrap().chat_url, specific);

    // persist_session = false updates in-memory only, never overwrites disk.
    let other = "https://gemini.google.com/app/1111111111111111";
    maybe_update_session_chat_url(
        false,
        Some(dir.path()),
        &mut session,
        &mut last_saved,
        other,
    );
    assert_eq!(load_session(dir.path()).unwrap().chat_url, specific);
}

#[test]
fn refined_exit_codes_and_reasons_cover_all_states() {
    assert_eq!(exit_code_for_status(TaskStatus::Completed), 0);
    assert_eq!(exit_code_for_status(TaskStatus::Failed), 2);
    assert_eq!(exit_code_for_status(TaskStatus::NeedsInput), 3);
    assert_eq!(exit_code_for_status(TaskStatus::NeedsHuman), 4);
    assert_eq!(exit_code_for_status(TaskStatus::TimedOut), 5);
    assert_eq!(exit_code_for_status(TaskStatus::Cancelled), 6);
    assert_eq!(exit_code_for_status(TaskStatus::CompletedUnreported), 7);

    assert_eq!(DelegateErrorKind::LocalError.exit_code(), 1);
    assert_eq!(DelegateErrorKind::GatewayUnreachable.exit_code(), 10);
    assert_eq!(DelegateErrorKind::WorkspaceConflict.exit_code(), 11);
    assert_eq!(DelegateErrorKind::CdpUnavailable.exit_code(), 12);
    assert_eq!(DelegateErrorKind::GateMismatch.exit_code(), 13);
    assert_eq!(exit_reason_for_code(14), "review_rejected");
}

#[test]
fn parses_candidate_models_review_findings_and_batch_priority() {
    let parsed =
        parse_web_model_candidates(&["Hydrogen, Pro".into(), "pro".into(), " , Thinking ".into()]);
    assert_eq!(parsed, vec!["Hydrogen", "Pro", "Thinking"]);

    let (v1, b1, w1) = parse_review_findings(
        "[BLOCKER] Race condition\n[WARNING] Missing doc\nVERDICT: CHANGES_REQUESTED",
    );
    assert_eq!(v1.as_deref(), Some("CHANGES_REQUESTED"));
    assert_eq!(b1, 1);
    assert_eq!(w1, 1);

    let (v2, b2, w2) = parse_review_findings("[NIT] Minor naming\nVERDICT: APPROVE");
    assert_eq!(v2.as_deref(), Some("APPROVE"));
    assert_eq!(b2, 0);
    assert_eq!(w2, 0);

    let (v3, _, _) = parse_review_findings("**VERDICT: APPROVE**");
    assert_eq!(v3.as_deref(), Some("APPROVE"));

    let (v4, _, _) = parse_review_findings("### VERDICT: CHANGES_REQUESTED");
    assert_eq!(v4.as_deref(), Some("CHANGES_REQUESTED"));

    let (v5, _, _) =
        parse_review_findings("There are no CHANGES_REQUESTED and I cannot APPROVE yet.");
    assert_eq!(v5, None);

    let (v6, _, _) = parse_review_findings("Do not APPROVE; please address the nits.");
    assert_eq!(v6, None);

    let (v7, b7, w7) = parse_review_findings(
        "Findings:\n- No [BLOCKER] or [WARNING] issues found.\n- [NIT] Minor wording.\n```\n[BLOCKER] inside code block\n```\nVERDICT: APPROVE",
    );
    assert_eq!(v7.as_deref(), Some("APPROVE"));
    assert_eq!(b7, 0);
    assert_eq!(w7, 0);

    let (v8, b8, w8) = parse_review_findings(
        "1. **[BLOCKER]** Real issue\n- [WARNING] Minor risk\nVERDICT: CHANGES_REQUESTED",
    );
    assert_eq!(v8.as_deref(), Some("CHANGES_REQUESTED"));
    assert_eq!(b8, 1);
    assert_eq!(w8, 1);

    assert_eq!(aggregate_batch_exit_code(&[0, 0]), 0);
    assert_eq!(aggregate_batch_exit_code(&[0, 2, 14, 13, 4]), 4);
    assert_eq!(aggregate_batch_exit_code(&[6, 7, 3, 5, 2, 14]), 14);

    let huge_batch = BatchDelegateReport {
        batch_id: "batch_big".into(),
        status: "failed".into(),
        exit_code: 2,
        exit_reason: "failed".into(),
        total: 2,
        succeeded: 1,
        failed: 1,
        skipped: 0,
        duration_ms: 100,
        report_path: Some("D:/ws/.mcp-trash/reports/batch_big.json".into()),
        items: (0..10)
            .map(|idx| BatchItemCompact {
                id: format!("item_{idx}"),
                index: idx,
                task_id: Some(format!("task_{idx}")),
                status: "completed".into(),
                exit_code: 0,
                exit_reason: "completed".into(),
                duration_ms: 10,
                report_path: Some(format!("D:/ws/.mcp-trash/reports/task_{idx}.json")),
                summary: Some("S".repeat(1000)),
            })
            .collect(),
    };
    let encoded = serialize_bounded_batch_json(&huge_batch, 3072);
    assert!(encoded.len() <= 3072, "len={}", encoded.len());
    let val: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(val["batch_id"], "batch_big");
    assert_eq!(val["exit_code"], 2);
}

#[test]
fn parses_and_clamps_ready_timeout_secs() {
    use super::watchdog::parse_ready_timeout_secs;
    assert_eq!(parse_ready_timeout_secs(None), 60);
    assert_eq!(parse_ready_timeout_secs(Some("")), 60);
    assert_eq!(parse_ready_timeout_secs(Some("invalid")), 60);
    assert_eq!(parse_ready_timeout_secs(Some("0")), 1);
    assert_eq!(parse_ready_timeout_secs(Some("45")), 45);
    assert_eq!(parse_ready_timeout_secs(Some("999")), 300);
}

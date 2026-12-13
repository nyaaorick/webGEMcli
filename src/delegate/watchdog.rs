use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::clock::{DateTime, Utc};
use serde_json::{Value, json};

use crate::cdp::{CdpClient, CdpTarget, activate_tab, close_tab, list_targets};
use crate::gemini_dom::{
    AutoApproval, DomError, DomSelectors, PageProbe, SentinelDone, approve_visible_card,
    attach_files, ensure_ui_mode, ensure_web_model_candidates, extract_nonce_result,
    parse_sentinel, probe_page_with_reply, probe_unblocked_page, send_follow_up, send_prompt,
    ui_mode_matches, web_model_matches,
};
use crate::local_http::{get_json, post_json};
use crate::redact::{Redactor, TextKind};
use crate::sandbox::{ReadRootSpec, strip_verbatim_prefix};
use crate::task_bus::{
    McpHeartbeat, ReportStatus, SteerRecord, TaskStatus, TaskTemplate, result_delimiters,
};
use crate::tools::progress::steering_text;

use super::attach::{AttachmentPolicy, WorkspaceInfoResponse, resolve_attachments};

use super::monitor::{Observation, observe_page, observe_reply, observe_task};
use super::progress::ProgressHandle;
use super::report::{
    DelegateReport, ReportAssemblyInput, ReportContext, ReportPersistence,
    assemble_and_persist_reports, build_final_report, build_human_report, compute_git_diff_stat,
    has_partial_output, update_persisted_full_report,
};
use super::review::run_cross_review;
use super::session::{
    DelegateSession, FinalizeRemoteInput, HealthResponse, SubmitResponse, TaskEnvelope,
    WebSessionMeta, cancel_remote, classify_dom_error, classify_http_error, finalize_remote,
    is_specific_gemini_chat_url, load_session, maybe_update_session_chat_url,
    refresh_final_chat_url, save_session, select_or_open_tab,
};
use super::{
    DelegateError, DelegateErrorKind, DelegateOptions, EXIT_NEEDS_HUMAN, EXIT_REVIEW_REJECTED,
    exit_reason_for_code,
};

const DEFAULT_READY_TIMEOUT_SEC: u64 = 60;
const DEFAULT_NUDGE_TIMEOUT_SEC: u64 = 30;
/// Consecutive auto-approvals without one card-free probe in between. Gemini needs several
/// seconds of generation between tool calls, so a card that survives this many clicks is stuck.
const MAX_UNCLEARED_AUTO_APPROVALS: u8 = 3;

pub(super) fn parse_ready_timeout_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_READY_TIMEOUT_SEC)
        .clamp(1, 300)
}

fn parse_nudge_timeout_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_NUDGE_TIMEOUT_SEC)
        .clamp(1, 120)
}

fn resolve_ready_timeout() -> Duration {
    Duration::from_secs(parse_ready_timeout_secs(
        std::env::var("WEBGEMCLI_READY_TIMEOUT_SEC").ok().as_deref(),
    ))
}

fn resolve_nudge_timeout() -> Duration {
    Duration::from_secs(parse_nudge_timeout_secs(
        std::env::var("WEBGEMCLI_NUDGE_TIMEOUT_SEC").ok().as_deref(),
    ))
}

struct DelegatePage<'a> {
    opts: &'a DelegateOptions,
    cdp: CdpClient,
    selectors: &'a DomSelectors,
    task_id: &'a str,
    current_url: String,
    web_meta: WebSessionMeta,
    workspace_root: Option<&'a Path>,
    validated_attachments: &'a [PathBuf],
    redactor: &'a Redactor,
    started: Instant,
}

#[derive(Clone, Copy)]
enum HumanBlock {
    ApprovalCard,
    Login,
    Captcha,
    RateLimited(u64),
}

impl HumanBlock {
    fn from_probe(probe: &PageProbe) -> Option<Self> {
        if probe.approval_card_visible {
            Some(Self::ApprovalCard)
        } else if probe.login_redirect {
            Some(Self::Login)
        } else if probe.captcha_required {
            Some(Self::Captcha)
        } else if probe.rate_limited {
            Some(Self::RateLimited(
                probe
                    .retry_after_sec
                    .unwrap_or(crate::runtime_state::DEFAULT_RETRY_AFTER_SEC),
            ))
        } else {
            None
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::ApprovalCard => "Gemini Web is showing an Allow/Deny approval card in Chrome.",
            Self::Login => "Chrome redirected to Google login. Sign in to Gemini Web and retry.",
            Self::Captcha => "Gemini Web displayed a captcha. Resolve it in Chrome.",
            Self::RateLimited(_) => "Gemini Web reached the selected model's rate limit.",
        }
    }
}

enum StartError {
    NeedsHuman {
        block: HumanBlock,
        url: String,
        last_reply_preview: String,
    },
    Delegate(DelegateError),
}

impl StartError {
    fn from_dom(err: DomError) -> Self {
        match err {
            DomError::ApprovalRequired {
                url,
                last_reply_preview,
            } => Self::NeedsHuman {
                block: HumanBlock::ApprovalCard,
                url,
                last_reply_preview,
            },
            _ => Self::Delegate(classify_dom_error(err)),
        }
    }
}

impl DelegatePage<'_> {
    fn report_context<'a>(&'a self, envelope: Option<&'a TaskEnvelope>) -> ReportContext<'a> {
        ReportContext {
            task_id: self.task_id,
            started: self.started,
            chat_url: Some(self.current_url.clone()),
            web_meta: &self.web_meta,
            requested_models: &self.opts.web_model_candidates,
            envelope,
            workspace_root: self.workspace_root,
            report_path_override: self.opts.report_path.as_deref(),
            redactor: self.redactor,
        }
    }

    async fn capture_reply_after(&self, baseline_replies: usize, fallback: &str) -> String {
        match probe_page_with_reply(&self.cdp, self.selectors).await {
            Ok((probe, reply)) if probe.reply_count > baseline_replies && !reply.is_empty() => {
                reply
            }
            _ => fallback.to_owned(),
        }
    }

    fn app_name(&self) -> &str {
        resolve_app_name(self.opts.mention.as_deref())
    }

    fn claim_retry_prompt(&self, read_only: bool) -> String {
        let prompt = build_claim_retry_prompt(self.app_name(), self.task_id, read_only);
        self.redactor.redact(TextKind::Source, &prompt)
    }

    async fn cdp_monitor_error(&self, err: DomError) -> DelegateError {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            cancel_remote(self.opts.port, self.task_id, false),
        )
        .await;
        classify_dom_error(err)
    }

    fn session(&self, target_id: String) -> DelegateSession {
        DelegateSession {
            target_id,
            chat_url: self.current_url.clone(),
            mentioned_app: self.opts.mention.clone(),
            ui_mode: self.web_meta.ui_mode.clone(),
            web_model: self.web_meta.web_model.clone(),
            updated_at: Utc::now().to_rfc3339_millis(),
        }
    }

    /// Clicks "Always allow" on a card raised during this task. `true` means monitoring continues;
    /// `false` (disabled, failed, or stuck behind a card that keeps reappearing) means the
    /// caller falls back to `needs_human`.
    async fn try_auto_approve(&self, uncleared: &mut u8) -> bool {
        if !self.opts.auto_approve {
            return false;
        }
        if *uncleared >= MAX_UNCLEARED_AUTO_APPROVALS {
            eprintln!(
                "[webGEMcli] Auto-approve gave up: the Allow/Deny card stayed visible after {MAX_UNCLEARED_AUTO_APPROVALS} approvals."
            );
            return false;
        }
        *uncleared += 1;
        match approve_visible_card(&self.cdp, self.selectors).await {
            Ok(outcome @ AutoApproval::Approved { .. }) => {
                eprintln!(
                    "[webGEMcli] Auto-approved a Gemini Web Allow/Deny card ({}).",
                    outcome.describe()
                );
                true
            }
            Ok(outcome) => {
                eprintln!("[webGEMcli] Auto-approve failed: {}.", outcome.describe());
                false
            }
            Err(err) => {
                eprintln!("[webGEMcli] Auto-approve failed: {err}.");
                false
            }
        }
    }

    async fn finish_human(
        &self,
        envelope: Option<&TaskEnvelope>,
        block: HumanBlock,
        baseline_replies: usize,
        reply_preview: &str,
    ) -> DelegateReport {
        if let HumanBlock::RateLimited(retry) = block {
            let model = self
                .web_meta
                .web_model
                .as_deref()
                .or_else(|| self.opts.web_model_candidates.first().map(String::as_str))
                .unwrap_or("*");
            let _ = post_json::<Value>(
                self.opts.port,
                "/local/models/cooldowns",
                &json!({"model": model, "retry_after_sec": retry}),
                Duration::from_secs(4),
            )
            .await;
            let reason = block.reason();
            let _ = finalize_remote(
                self.opts.port,
                self.task_id,
                FinalizeRemoteInput::new(TaskStatus::RateLimited, reason),
            )
            .await;
            let mut report = build_final_report(
                &self.report_context(envelope),
                TaskStatus::RateLimited,
                Some(
                    self.capture_reply_after(baseline_replies, reply_preview)
                        .await,
                ),
                Some(reason.into()),
            );
            report.retry_after_sec = Some(retry);
            update_persisted_full_report(&mut report);
            return report;
        }
        let approval_card = matches!(block, HumanBlock::ApprovalCard);
        if approval_card {
            eprintln!(
                "\x07[webGEMcli] Action required: Gemini Web is showing an Allow/Deny approval card. Switch to the debug Chrome window to approve or deny."
            );
            notify_approval_required();
        }
        let reason = block.reason();
        let blockers = [reason.to_owned()];
        let (_, reply) = tokio::join!(
            finalize_remote(
                self.opts.port,
                self.task_id,
                FinalizeRemoteInput {
                    blockers: &blockers,
                    approval_card,
                    ..FinalizeRemoteInput::new(TaskStatus::NeedsHuman, reason)
                }
            ),
            self.capture_reply_after(baseline_replies, reply_preview),
        );
        build_human_report(&self.report_context(envelope), reason, reply)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_watchdog_nudge(
        &mut self,
        nudge: &str,
        envelope: Option<&TaskEnvelope>,
        baseline_replies: usize,
        saved_partial_reply: Option<&str>,
        probe: &PageProbe,
        uncleared_approvals: &mut u8,
        session: &mut DelegateSession,
        last_saved_url: &mut String,
    ) -> FollowUpOutcome {
        match send_prompt(&self.cdp, self.selectors, None, nudge).await {
            Ok(()) => FollowUpOutcome::Sent,
            Err(DomError::ApprovalRequired {
                url,
                last_reply_preview,
            }) => {
                self.observe_chat_url(&url, session, last_saved_url);
                // The reminder is not retried: Gemini resumes work after the approval.
                if self.try_auto_approve(uncleared_approvals).await {
                    return FollowUpOutcome::ApprovedRetry;
                }
                let preview = if probe.reply_count > baseline_replies {
                    last_reply_preview.as_str()
                } else {
                    ""
                };
                let fallback = available_reply(preview, saved_partial_reply);
                FollowUpOutcome::Human(Box::new(
                    self.finish_human(
                        envelope,
                        HumanBlock::ApprovalCard,
                        baseline_replies,
                        fallback,
                    )
                    .await,
                ))
            }
            Err(_) => FollowUpOutcome::SendFailed,
        }
    }

    /// Claims undelivered steering for the chat channel and types it into the
    /// conversation. `Ok(true)` means a follow-up was sent (or may have been);
    /// `Ok(false)` means channel A already delivered everything.
    async fn deliver_steering_by_chat(&self, read_only: bool) -> Result<bool, DomError> {
        let Ok(claimed) = post_json::<Value>(
            self.opts.port,
            &format!("/local/tasks/{}/steer/claim", self.task_id),
            &json!({}),
            Duration::from_secs(3),
        )
        .await
        else {
            return Ok(false);
        };
        let messages: Vec<SteerRecord> =
            serde_json::from_value(claimed["messages"].clone()).unwrap_or_default();
        if messages.is_empty() {
            return Ok(false);
        }
        let continuation = if read_only {
            "Continue the delegated task and wrap your final result with the delimiters from get_pending_task.".to_owned()
        } else {
            format!(
                "Continue working on delegated task {} and call report_task_done when finished.",
                self.task_id
            )
        };
        let text = self.redactor.redact(
            TextKind::Source,
            &steering_text(&messages, Some(&continuation)),
        );
        match send_follow_up(&self.cdp, self.selectors, &text).await {
            Ok(()) => Ok(true),
            Err(err @ DomError::ApprovalRequired { .. }) => {
                // The page was blocked before any text was typed: re-queue.
                let ids: Vec<u64> = messages.iter().map(|m| m.id).collect();
                let _ = post_json::<Value>(
                    self.opts.port,
                    &format!("/local/tasks/{}/steer/release", self.task_id),
                    &json!({ "ids": ids }),
                    Duration::from_secs(3),
                )
                .await;
                Err(err)
            }
            Err(err) => {
                // Text may already be in the chat; never type it twice.
                eprintln!("[webGEMcli] Steering chat delivery could not be confirmed: {err}.");
                Ok(true)
            }
        }
    }

    fn observe_chat_url(
        &mut self,
        candidate: &str,
        session: &mut DelegateSession,
        last_saved_url: &mut String,
    ) {
        if !candidate.is_empty()
            && (is_specific_gemini_chat_url(candidate)
                || !is_specific_gemini_chat_url(&self.current_url))
        {
            self.current_url = candidate.to_owned();
        }
        maybe_update_session_chat_url(
            self.opts.persist_session,
            self.workspace_root,
            session,
            last_saved_url,
            candidate,
        );
    }

    async fn refresh_chat_url(
        &mut self,
        session: &mut DelegateSession,
        last_saved_url: &mut String,
    ) {
        refresh_final_chat_url(
            self.opts.persist_session,
            &self.cdp,
            &mut self.current_url,
            self.workspace_root,
            session,
            last_saved_url,
        )
        .await;
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct PreparedDelegate {
    pub(super) opts: DelegateOptions,
    pub(super) submitted: SubmitResponse,
    workspace_root: Option<PathBuf>,
    validated_attachments: Vec<PathBuf>,
    selectors: DomSelectors,
    targets: Vec<CdpTarget>,
    redaction_policy: Option<WorkspaceInfoResponse>,
}

impl PreparedDelegate {
    pub(super) fn session_url(&self) -> String {
        if self.opts.continue_chat {
            self.workspace_root
                .as_deref()
                .and_then(load_session)
                .map(|session| session.chat_url)
                .unwrap_or_else(|| super::GEMINI_APP_URL.into())
        } else {
            super::GEMINI_APP_URL.into()
        }
    }
}

pub(super) async fn execute_delegate_internal(
    opts: DelegateOptions,
) -> Result<DelegateReport, DelegateError> {
    let prepared = Box::pin(prepare_delegate(opts)).await?;
    Box::pin(execute_prepared(prepared)).await
}

pub(super) async fn prepare_delegate(
    mut opts: DelegateOptions,
) -> Result<PreparedDelegate, DelegateError> {
    let selectors = DomSelectors::load_optional(opts.selectors_path.as_deref())
        .map_err(|err| DelegateError::new(DelegateErrorKind::LocalError, err.to_string()))?;

    let health =
        match get_json::<HealthResponse>(opts.port, "/health", Duration::from_secs(3)).await {
            Ok(h) if h.status == "ok" => h,
            Ok(_) => {
                return Err(DelegateError::new(
                    DelegateErrorKind::GatewayUnreachable,
                    format!("gateway on port {} is not healthy", opts.port),
                ));
            }
            Err(err) => {
                return Err(DelegateError::new(
                    DelegateErrorKind::GatewayUnreachable,
                    format!("cannot reach gateway on 127.0.0.1:{}: {err}", opts.port),
                ));
            }
        };
    let mut workspace_root = health.root.map(PathBuf::from);
    if let Some(target_ws) = &opts.workspace {
        let canonical_target = match fs::canonicalize(target_ws) {
            Ok(p) if p.is_dir() => strip_verbatim_prefix(p),
            Ok(p) => {
                return Err(DelegateError::new(
                    DelegateErrorKind::LocalError,
                    format!("--workspace is not a directory: {}", p.display()),
                ));
            }
            Err(err) => {
                return Err(DelegateError::new(
                    DelegateErrorKind::LocalError,
                    format!("invalid --workspace {}: {err}", target_ws.display()),
                ));
            }
        };
        let current_norm = workspace_root
            .as_deref()
            .and_then(|p| fs::canonicalize(p).ok())
            .map(strip_verbatim_prefix);
        let same = current_norm.as_ref() == Some(&canonical_target);
        if !same {
            match post_json::<Value>(
                opts.port,
                "/local/workspace",
                &json!({ "root": canonical_target.display().to_string() }),
                Duration::from_secs(5),
            )
            .await
            {
                Ok(resp) => {
                    let new_root = resp
                        .get("root")
                        .and_then(Value::as_str)
                        .map(PathBuf::from)
                        .unwrap_or(canonical_target);
                    workspace_root = Some(new_root);
                }
                Err(err) => {
                    return Err(classify_http_error(
                        &err,
                        &format!(
                            "failed to switch workspace to {}",
                            canonical_target.display()
                        ),
                    ));
                }
            }
        }
    }

    let workspace_info =
        get_json::<WorkspaceInfoResponse>(opts.port, "/local/workspace", Duration::from_secs(3))
            .await;
    let redactor = match &workspace_info {
        Ok(info) => info.redactor()?,
        Err(_) if health.redaction.is_none() => Redactor::default(),
        Err(err) => {
            return Err(classify_http_error(
                err,
                "failed to fetch gateway redaction policy",
            ));
        }
    };
    redactor.redact_list(TextKind::Source, &mut opts.constraints);
    redactor.redact_list(TextKind::Source, &mut opts.acceptance_criteria);
    if let Some(feedback) = &mut opts.review_feedback {
        *feedback = redactor.redact(TextKind::Source, feedback);
    }
    let validated_attachments = if opts.attachments.is_empty() {
        Vec::new()
    } else {
        let ws_info = workspace_info
            .as_ref()
            .map_err(|err| classify_http_error(err, "failed to fetch workspace policy"))?;
        let policy = AttachmentPolicy {
            workspace_root: PathBuf::from(&ws_info.root),
            read_roots: ws_info
                .read_roots
                .iter()
                .map(|rr| ReadRootSpec {
                    alias: Some(rr.alias.clone()),
                    path: PathBuf::from(&rr.root),
                })
                .collect(),
            protected_paths: ws_info.protected_paths.iter().map(PathBuf::from).collect(),
            unrestricted_fs: ws_info.unrestricted_fs,
            attach_any: opts.attach_any,
        };
        resolve_attachments(&opts.attachments, &policy, &redactor)?
    };

    super::worker::filter_models(&mut opts, health.redaction.is_some()).await?;
    let targets = list_targets(opts.cdp_port, Duration::from_secs(3))
        .await
        .map_err(|err| {
            DelegateError::new(
                DelegateErrorKind::CdpUnavailable,
                format!(
                    "Chrome CDP on 127.0.0.1:{} unavailable ({err}). Launch Chrome with --remote-debugging-port={}",
                    opts.cdp_port, opts.cdp_port
                ),
            )
        })?;

    let mode = if opts.continue_chat {
        "continue"
    } else {
        "new"
    };
    let submitted = post_json::<SubmitResponse>(
        opts.port,
        "/local/tasks",
        &json!({
            "prompt": opts.prompt,
            "mode": mode,
            "constraints": opts.constraints,
            "acceptance_criteria": opts.acceptance_criteria,
            "acceptance_commands": opts.acceptance_commands,
            "acceptance_cwd": opts.acceptance_cwd,
            "acceptance_timeout_sec": opts.acceptance_timeout_sec,
            "max_acceptance_retries": opts.max_acceptance_retries,
            "template": opts.template,
            "context_files": opts.context_files,
            "review_feedback": opts.review_feedback,
            "batch_id": opts.batch_id,
            "batch_index": opts.batch_index,
            "allowed_write_globs": opts.allowed_write_globs,
            "forbidden_paths": opts.forbidden_paths,
            "managed": opts.managed,
            "lease_owner": opts.lease_owner,
            "workspace_root": workspace_root,
            "force": opts.force,
        }),
        Duration::from_secs(if opts.managed.is_some() { 70 } else { 5 }),
    )
    .await
    .map_err(|err| classify_http_error(&err, "failed to submit task"))?;
    if let Some(root) = &submitted.root {
        workspace_root = Some(root.clone());
    }
    if opts.managed.is_some() {
        opts.workspace = None;
        opts.persist_session &= submitted.isolation_branch.is_none();
    }
    let redaction_policy = workspace_info.ok();
    Ok(PreparedDelegate {
        opts,
        submitted,
        workspace_root,
        validated_attachments,
        selectors,
        targets,
        redaction_policy,
    })
}

pub(super) async fn execute_prepared(
    prepared: PreparedDelegate,
) -> Result<DelegateReport, DelegateError> {
    let started = Instant::now();
    let PreparedDelegate {
        mut opts,
        submitted,
        workspace_root,
        validated_attachments,
        selectors,
        targets,
        redaction_policy,
    } = prepared;
    let redactor = redaction_policy
        .as_ref()
        .map(WorkspaceInfoResponse::redactor)
        .transpose()?
        .unwrap_or_default();
    opts.prompt = redactor.redact(TextKind::Source, &opts.prompt);
    if let Some(path) = &submitted.report_path {
        opts.report_path = Some(path.clone());
    }
    let task_id = submitted.task_id;
    // Progress brackets the Gemini session only, so a cross-review's own
    // progress lines never interleave with the primary task's final events.
    let progress = ProgressHandle::spawn(
        opts.progress,
        opts.progress_label.clone(),
        opts.port,
        task_id.clone(),
    );
    let outcome = Box::pin(run_session(SessionInput {
        opts: &opts,
        task_id: &task_id,
        submitted_seq: submitted.seq,
        workspace_root: workspace_root.as_deref(),
        validated_attachments: &validated_attachments,
        selectors: &selectors,
        targets: &targets,
        redactor: &redactor,
        started,
    }))
    .await;
    if let Some(progress) = progress {
        progress.finish().await;
    }
    let mut report = outcome?;

    if opts.cross_review && report.status == TaskStatus::Completed {
        let review = Box::pin(run_cross_review(&opts, &report, workspace_root.as_deref())).await;
        let rejected = opts.fail_on_review_blocker
            && (review.blocker_count > 0 || review.verdict.as_deref() == Some("CHANGES_REQUESTED"));
        if review.status == exit_reason_for_code(EXIT_NEEDS_HUMAN) {
            report.exit_code = EXIT_NEEDS_HUMAN;
            report.exit_reason = review.status.clone();
            report.action_required = review.summary.clone();
        } else if rejected {
            report.exit_code = EXIT_REVIEW_REJECTED;
            report.exit_reason = "review_rejected".to_owned();
        }
        report.review = Some(review);
        update_persisted_full_report(&mut report);
    }

    Ok(report)
}

struct SessionInput<'a> {
    opts: &'a DelegateOptions,
    task_id: &'a str,
    submitted_seq: u64,
    workspace_root: Option<&'a Path>,
    validated_attachments: &'a [PathBuf],
    selectors: &'a DomSelectors,
    targets: &'a [CdpTarget],
    redactor: &'a Redactor,
    started: Instant,
}

async fn run_session(input: SessionInput<'_>) -> Result<DelegateReport, DelegateError> {
    let SessionInput {
        opts,
        task_id,
        submitted_seq,
        workspace_root,
        validated_attachments,
        selectors,
        targets,
        redactor,
        started,
    } = input;
    let task_id = task_id.to_owned();
    let session = if opts.continue_chat {
        workspace_root.and_then(load_session)
    } else {
        None
    };
    let (target, skip_mention, opened_new_tab) = match select_or_open_tab(
        opts.cdp_port,
        targets,
        session.as_ref(),
        opts.continue_chat,
        selectors,
    )
    .await
    {
        Ok(triple) => triple,
        Err(err) => {
            let _ = cancel_remote(opts.port, &task_id, false).await;
            return Err(DelegateError::new(DelegateErrorKind::CdpUnavailable, err));
        }
    };
    let Some(ws_url) = target.web_socket_debugger_url.as_deref() else {
        if opened_new_tab {
            let _ = close_tab(opts.cdp_port, &target.id, Duration::from_secs(2)).await;
        }
        let _ = cancel_remote(opts.port, &task_id, false).await;
        return Err(DelegateError::new(
            DelegateErrorKind::CdpUnavailable,
            "selected Chrome tab has no webSocketDebuggerUrl",
        ));
    };
    // Best-effort bring tab forward so Chrome does not throttle cold-start hydration.
    let _ = activate_tab(opts.cdp_port, &target.id, Duration::from_secs(2)).await;
    let cdp = match CdpClient::connect(ws_url, Duration::from_secs(5)).await {
        Ok(c) => c,
        Err(err) => {
            if opened_new_tab {
                let _ = close_tab(opts.cdp_port, &target.id, Duration::from_secs(2)).await;
            }
            let _ = cancel_remote(opts.port, &task_id, false).await;
            return Err(DelegateError::new(
                DelegateErrorKind::CdpUnavailable,
                format!("CDP connect failed: {err}"),
            ));
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), cdp.bring_to_front()).await;

    let mut page = DelegatePage {
        opts,
        cdp,
        selectors,
        task_id: &task_id,
        current_url: target.url.clone(),
        web_meta: WebSessionMeta::default(),
        workspace_root,
        validated_attachments,
        redactor,
        started,
    };
    let baseline_replies =
        match Box::pin(page.prepare_and_send(session.as_ref(), skip_mention)).await {
            Ok(baseline_replies) => baseline_replies,
            Err(StartError::NeedsHuman {
                block,
                url,
                last_reply_preview,
            }) => {
                if !url.is_empty() {
                    page.current_url = url;
                }
                let report = page.finish_human(None, block, 0, &last_reply_preview).await;
                if matches!(block, HumanBlock::ApprovalCard)
                    && opts.persist_session
                    && is_specific_gemini_chat_url(&page.current_url)
                    && let Some(root) = page.workspace_root
                {
                    let _ = save_session(root, &page.session(target.id));
                }
                return Ok(report);
            }
            Err(StartError::Delegate(err)) => {
                if opened_new_tab {
                    let _ = close_tab(opts.cdp_port, &target.id, Duration::from_secs(2)).await;
                }
                let _ = cancel_remote(opts.port, &task_id, false).await;
                return Err(err);
            }
        };
    let mut session_state = page.session(target.id);
    let mut last_saved_url = if is_specific_gemini_chat_url(&session_state.chat_url) {
        session_state.chat_url.clone()
    } else {
        String::new()
    };
    if opts.persist_session
        && let Some(root) = workspace_root
    {
        let _ = save_session(root, &session_state);
    }

    Box::pin(watchdog_loop(
        page,
        baseline_replies,
        submitted_seq,
        &mut session_state,
        &mut last_saved_url,
    ))
    .await
}

impl DelegatePage<'_> {
    async fn prepare_and_send(
        &mut self,
        session: Option<&DelegateSession>,
        skip_mention: bool,
    ) -> Result<usize, StartError> {
        let Self {
            opts,
            cdp,
            selectors,
            task_id,
            current_url,
            web_meta,
            validated_attachments,
            ..
        } = self;
        let ready_timeout = resolve_ready_timeout();
        let ready_deadline = Instant::now() + ready_timeout;
        let has_gates = opts.ui_mode.is_some() || !opts.web_model_candidates.is_empty();
        let mut interactive_ready_streak: u8 = 0;
        let mut complete_without_gates_since: Option<Instant> = None;
        let mut baseline_replies = loop {
            let probe = observe_page(cdp, selectors)
                .await
                .map_err(StartError::from_dom)?
                .value;
            if let Some(block) = HumanBlock::from_probe(&probe) {
                web_meta.web_model = probe.web_model;
                return Err(StartError::NeedsHuman {
                    block,
                    url: probe.url,
                    last_reply_preview: probe.last_reply_preview,
                });
            }
            if !probe.url.is_empty() {
                current_url.clone_from(&probe.url);
            }
            let fresh_chat_ok =
                opts.continue_chat || (probe.reply_count == 0 && !probe.url.starts_with("about:"));
            let gates_mounted =
                (opts.continue_chat || opts.ui_mode.is_none() || probe.ui_mode.is_some())
                    && (opts.web_model_candidates.is_empty() || probe.web_model.is_some());
            let page_complete = probe.ready_state.is_empty() || probe.ready_state == "complete";
            let page_interactive = probe.ready_state == "interactive";

            if probe.input_ready && fresh_chat_ok {
                if page_complete {
                    if gates_mounted {
                        web_meta.ui_mode = probe.ui_mode;
                        web_meta.web_model = probe.web_model;
                        break probe.reply_count;
                    }
                    let first_seen = *complete_without_gates_since.get_or_insert_with(Instant::now);
                    if first_seen.elapsed() >= Duration::from_secs(5) {
                        web_meta.ui_mode = probe.ui_mode;
                        web_meta.web_model = probe.web_model;
                        break probe.reply_count;
                    }
                } else if page_interactive {
                    // Heavy promo assets on Gemini landing pages can keep readyState="interactive"
                    // long after Angular/Quill controls are mounted. Require two consecutive
                    // responsive probes even when gates are mounted so initial hydration settles
                    // before dispatching CDP mouse clicks.
                    interactive_ready_streak = interactive_ready_streak.saturating_add(1);
                    let interactive_ok =
                        interactive_ready_streak >= 2 && (!has_gates || gates_mounted);
                    if interactive_ok {
                        web_meta.ui_mode = probe.ui_mode;
                        web_meta.web_model = probe.web_model;
                        break probe.reply_count;
                    }
                }
            } else {
                interactive_ready_streak = 0;
            }
            if Instant::now() >= ready_deadline {
                return Err(StartError::Delegate(DelegateError::new(
                    DelegateErrorKind::CdpUnavailable,
                    format!(
                        "Gemini Web input box did not become ready within {}s (ready_state={:?}, input_ready={}, ui_mode={:?}, web_model={:?}, url={:?})",
                        ready_timeout.as_secs(),
                        probe.ready_state,
                        probe.input_ready,
                        probe.ui_mode,
                        probe.web_model,
                        probe.url
                    ),
                )));
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        };
        // Hard fail-closed gate for UI mode (e.g. "task") and Web model candidates.
        if let Some(req_mode) = opts.ui_mode.as_deref() {
            if opts.continue_chat && web_meta.ui_mode.is_none() {
                let saved_mode = session.and_then(|s| s.ui_mode.as_deref());
                if ui_mode_matches(saved_mode, req_mode) {
                    web_meta.ui_mode = saved_mode.map(str::to_owned);
                } else {
                    return Err(StartError::Delegate(DelegateError::new(
                        DelegateErrorKind::GateMismatch,
                        format!(
                            "cannot verify required --ui-mode '{req_mode}' on --continue tab (saved session ui_mode: {saved_mode:?}); start a fresh tab with --new-chat"
                        ),
                    )));
                }
            } else {
                web_meta.ui_mode = Some(
                    ensure_ui_mode(cdp, selectors, req_mode)
                        .await
                        .map_err(StartError::from_dom)?,
                );
            }
        }

        if !opts.web_model_candidates.is_empty() {
            web_meta.web_model = Some(
                ensure_web_model_candidates(cdp, selectors, &opts.web_model_candidates)
                    .await
                    .map_err(StartError::from_dom)?,
            );
        }

        if opts.ui_mode.is_some() || !opts.web_model_candidates.is_empty() {
            let verify = probe_unblocked_page(cdp, selectors)
                .await
                .map_err(StartError::from_dom)?;
            if let Some(req_mode) = opts.ui_mode.as_deref()
                && (!opts.continue_chat || verify.ui_mode.is_some())
                && !ui_mode_matches(verify.ui_mode.as_deref(), req_mode)
            {
                return Err(StartError::Delegate(DelegateError::new(
                    DelegateErrorKind::GateMismatch,
                    format!(
                        "pre-send verification failed for --ui-mode '{req_mode}' (observed: {:?})",
                        verify.ui_mode
                    ),
                )));
            }
            if !opts.web_model_candidates.is_empty()
                && !opts
                    .web_model_candidates
                    .iter()
                    .any(|c| web_model_matches(verify.web_model.as_deref(), c))
            {
                return Err(StartError::Delegate(DelegateError::new(
                    DelegateErrorKind::GateMismatch,
                    format!(
                        "pre-send verification failed for --web-model {:?} (observed: {:?})",
                        opts.web_model_candidates, verify.web_model
                    ),
                )));
            }
            if verify.ui_mode.is_some() {
                web_meta.ui_mode = verify.ui_mode;
            }
            if verify.web_model.is_some() {
                web_meta.web_model = verify.web_model;
            }
            baseline_replies = verify.reply_count;
        }

        if let Some(model) = web_meta.web_model.as_deref() {
            super::worker::ensure_observed_model_ready(opts.port, model)
                .await
                .map_err(StartError::Delegate)?;
        }

        if !validated_attachments.is_empty() {
            attach_files(cdp, selectors, validated_attachments)
                .await
                .map_err(StartError::from_dom)?;
        }

        let mention_to_use = if skip_mention {
            None
        } else {
            opts.mention.as_deref()
        };
        // Name the tools after the Gemini app the user registered (--mention), not a fixed brand:
        // Gemini abandons the task when told to use a toolset name it cannot see.
        let app = resolve_app_name(opts.mention.as_deref());
        let mut trigger = if opts.template.is_some_and(TaskTemplate::is_read_only) {
            format!(
                "Please call {app} tool `get_pending_task` with task_id=\"{task_id}\" to read the full specification. Use only read-only tools and wrap the result in your final assistant message with the nonce delimiters from the task instructions."
            )
        } else if opts.allow_text_sentinel {
            format!(
                "Please call {app} tool `get_pending_task` with task_id=\"{task_id}\" to read the full specification, complete the task using {app} tools (batch edits into as few edit calls as practical and verify with bash), and call `report_task_done` with task_id=\"{task_id}\" when finished. If report_task_done is unavailable, end your final message with a single line: WEBGEMCLI_DONE: {{\"task_id\":\"{task_id}\",\"status\":\"completed\",\"summary\":\"...\"}}"
            )
        } else {
            format!(
                "Please call {app} tool `get_pending_task` with task_id=\"{task_id}\" to read the full specification, complete the task using {app} tools (batch edits into as few edit calls as practical and verify with bash), and call `report_task_done` with task_id=\"{task_id}\" when finished."
            )
        };
        if !validated_attachments.is_empty() {
            trigger.push_str(&format!(
                " Note: {} file(s) are attached directly to this message; inspect them alongside the task instructions.",
                validated_attachments.len()
            ));
        }
        let trigger = self.redactor.redact(TextKind::Source, &trigger);
        send_prompt(cdp, selectors, mention_to_use, &trigger)
            .await
            .map_err(|err| match err {
                DomError::ApprovalRequired { .. } => StartError::from_dom(err),
                _ => StartError::Delegate(DelegateError::new(
                    DelegateErrorKind::CdpUnavailable,
                    format!("failed to send trigger prompt: {err}"),
                )),
            })?;
        Ok(baseline_replies)
    }
}

#[cfg(any(test, target_os = "macos", target_os = "linux"))]
fn desktop_notify_disabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn notify_approval_required() {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::process::{Command, Stdio};

        if cfg!(test)
            || desktop_notify_disabled(std::env::var("WEBGEMCLI_NO_NOTIFY").ok().as_deref())
        {
            return;
        }

        #[cfg(target_os = "macos")]
        let mut command = {
            let mut command = Command::new("osascript");
            command.args([
                "-e",
                r#"display notification "Gemini Web is waiting for your Allow / Deny decision in Chrome." with title "webGEMcli - Approval Required""#,
            ]);
            command
        };

        #[cfg(target_os = "linux")]
        let mut command = {
            let mut command = Command::new("notify-send");
            command.args([
                "webGEMcli - Approval Required",
                "Gemini Web is waiting for your Allow / Deny decision in Chrome.",
            ]);
            command
        };

        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Dropping the child keeps the notification running and lets Tokio reap it.
        let _ = tokio::process::Command::from(command).spawn();
    }
}

#[derive(Default)]
struct ReplyStability {
    previous: Option<(usize, usize, u32, String)>,
    idle_samples: u8,
    last_idle_sample_at: Option<Instant>,
}

impl ReplyStability {
    fn observe(&mut self, probe: &PageProbe, has_new_reply: bool, busy: bool) -> bool {
        let same = self
            .previous
            .as_ref()
            .is_some_and(|(count, len, fingerprint, preview)| {
                *count == probe.reply_count
                    && *len == probe.last_reply_len
                    && *fingerprint == probe.last_reply_fingerprint
                    && *preview == probe.last_reply_preview
            });
        self.previous = Some((
            probe.reply_count,
            probe.last_reply_len,
            probe.last_reply_fingerprint,
            probe.last_reply_preview.clone(),
        ));
        if busy || probe.generating || !has_new_reply || !same {
            self.reset_idle();
            return false;
        }
        if self
            .last_idle_sample_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
        {
            self.idle_samples = self.idle_samples.saturating_add(1);
            self.last_idle_sample_at = Some(Instant::now());
        }
        self.idle_samples >= 3
    }

    fn reset_idle(&mut self) {
        self.idle_samples = 0;
        self.last_idle_sample_at = None;
    }

    fn reset_for_new_turn(&mut self) {
        self.previous = None;
        self.reset_idle();
    }

    fn last_preview_after(&self, baseline_replies: usize) -> &str {
        match &self.previous {
            Some((count, _, _, text)) if *count > baseline_replies => text.as_str(),
            _ => "",
        }
    }
}

enum FollowUpOutcome {
    Sent,
    ApprovedRetry,
    Human(Box<DelegateReport>),
    SendFailed,
}

fn resolve_app_name(mention: Option<&str>) -> &str {
    mention
        .map(|m| m.trim().trim_start_matches('@'))
        .filter(|m| !m.is_empty())
        .unwrap_or("webgemcli")
}

fn build_claim_retry_prompt(app: &str, task_id: &str, read_only: bool) -> String {
    if read_only {
        format!(
            "The {app} MCP tools are available in this chat. Please call `get_pending_task` with task_id=\"{task_id}\" now to read the specification, use only read-only tools, and wrap your result with the nonce delimiters from the task instructions."
        )
    } else {
        format!(
            "The {app} MCP tools are available in this chat. Please call `get_pending_task` with task_id=\"{task_id}\" now to read the specification, complete the task, and call `report_task_done` when finished."
        )
    }
}

fn task_is_unclaimed(envelope: Option<&TaskEnvelope>) -> bool {
    envelope.is_some_and(|env| {
        env.task.status == TaskStatus::Pending && env.mcp_heartbeat.total_calls_for_task == 0
    })
}

fn fresh_preview(probe: &PageProbe, baseline_replies: usize) -> &str {
    if probe.reply_count > baseline_replies {
        &probe.last_reply_preview
    } else {
        ""
    }
}

fn available_reply<'a>(preview: &'a str, saved_reply: Option<&'a str>) -> &'a str {
    if !preview.is_empty() {
        preview
    } else {
        saved_reply.unwrap_or("")
    }
}

/// Acceptance may outlive execution, but its allowance is fixed at first observation.
/// Wall time identifies the phase start; monotonic time enforces the frozen deadline.
struct AcceptanceDeadline {
    execution: Instant,
    execution_unix: u64,
    acceptance: Option<(u64, Instant)>,
}

impl AcceptanceDeadline {
    fn new(now: Instant, unix_now: u64, timeout_sec: u64) -> Self {
        Self {
            execution: now + Duration::from_secs(timeout_sec),
            execution_unix: unix_now.saturating_add(timeout_sec),
            acceptance: None,
        }
    }

    fn observe(
        &mut self,
        now: Instant,
        unix_now: u64,
        heartbeat: &McpHeartbeat,
        command_timeout_sec: u64,
        command_count: usize,
    ) -> Instant {
        let start = heartbeat.acceptance_started_unix;
        if heartbeat.acceptance_in_flight == 0
            || start == 0
            || start > self.execution_unix
            || start > unix_now
        {
            return self.execution;
        }
        if self
            .acceptance
            .is_none_or(|(observed_start, _)| start > observed_start)
        {
            let allowance = command_timeout_sec
                .clamp(1, 600)
                .saturating_mul(command_count.clamp(1, 16) as u64)
                .min(3600)
                .saturating_add(30);
            let remaining = allowance.saturating_sub(unix_now.saturating_sub(start));
            let deadline = (now + Duration::from_secs(remaining))
                .min(self.execution + Duration::from_secs(allowance));
            self.acceptance = Some((start, deadline));
        }
        let deadline = self.acceptance.expect("acceptance deadline initialized").1;
        self.execution.max(deadline)
    }
}

async fn watchdog_loop(
    mut page: DelegatePage<'_>,
    mut baseline_replies: usize,
    mut last_seq: u64,
    session: &mut DelegateSession,
    last_saved_url: &mut String,
) -> Result<DelegateReport, DelegateError> {
    let timeout = page.opts.timeout_sec.max(5);
    let nudge_timeout = resolve_nudge_timeout();
    let mut deadline =
        AcceptanceDeadline::new(Instant::now(), crate::runtime_state::unix_now(), timeout);
    let read_only = page.opts.template.is_some_and(TaskTemplate::is_read_only);
    let mut stability = ReplyStability::default();
    let mut saved_partial_reply: Option<String> = None;
    let mut claim_retry_sent = false;
    let mut completion_nudge_sent = false;
    let mut nudge_deadline: Option<Instant> = None;
    let mut last_envelope: Option<TaskEnvelope> = None;
    let mut uncleared_approvals: u8 = 0;

    loop {
        let iter_started = Instant::now();

        let wait_path = format!(
            "/local/tasks/{}/wait?timeout_ms=2000&after_seq={last_seq}",
            page.task_id
        );
        let wait_fut = async { Ok(observe_task(page.opts.port, &wait_path).await) };
        // Break out even when the gateway long poll has yet to return.
        let probe_fut = async {
            match observe_page(&mut page.cdp, page.selectors).await {
                Ok(probe) if probe.value.approval_card_visible => Err(probe.value),
                result => Ok(result),
            }
        };
        let round = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = cancel_remote(page.opts.port, page.task_id, true).await;
                return Ok(build_final_report(
                    &page.report_context(last_envelope.as_ref()),
                    TaskStatus::Cancelled,
                    None,
                    Some("Cancelled by Ctrl+C".into()),
                ));
            }
            result = async { tokio::try_join!(wait_fut, probe_fut) } => result,
        };
        let (wait_res, probe_res) = match round {
            Ok(pair) => pair,
            Err(probe) => {
                page.observe_chat_url(&probe.url, session, last_saved_url);
                if page.try_auto_approve(&mut uncleared_approvals).await {
                    stability.reset_idle();
                    continue;
                }
                let fallback = available_reply(
                    fresh_preview(&probe, baseline_replies),
                    saved_partial_reply.as_deref(),
                );
                return Ok(page
                    .finish_human(
                        last_envelope.as_ref(),
                        HumanBlock::ApprovalCard,
                        baseline_replies,
                        fallback,
                    )
                    .await);
            }
        };

        if let Ok(probe) = &probe_res {
            page.observe_chat_url(&probe.value.url, session, last_saved_url);
        }

        let task =
            wait_res.map_err(|err| classify_http_error(&err, "Gateway observation failed"))?;
        let env = task.value;
        last_seq = env.seq;
        if env.task.status.is_terminal() {
            page.refresh_chat_url(session, last_saved_url).await;
            let status = env.task.status;
            let reply = if has_partial_output(status) {
                let preview = probe_res
                    .as_ref()
                    .map_or(stability.last_preview_after(baseline_replies), |p| {
                        fresh_preview(&p.value, baseline_replies)
                    });
                Some(
                    page.capture_reply_after(
                        baseline_replies,
                        available_reply(preview, saved_partial_reply.as_deref()),
                    )
                    .await,
                )
            } else {
                None
            };
            return Ok(build_final_report(
                &page.report_context(Some(&env)),
                status,
                reply,
                None,
            ));
        }
        let now = Instant::now();
        let effective_deadline = deadline.observe(
            now,
            crate::runtime_state::unix_now(),
            &env.mcp_heartbeat,
            env.task.acceptance_timeout_sec,
            env.task.acceptance_commands.len(),
        );
        last_envelope = Some(env);
        if now >= effective_deadline {
            page.refresh_chat_url(session, last_saved_url).await;
            let reason = "Delegation exceeded its execution or bounded acceptance deadline";
            let blockers = [reason.to_owned()];
            let fallback = available_reply(
                stability.last_preview_after(baseline_replies),
                saved_partial_reply.as_deref(),
            );
            let (_, reply) = tokio::join!(
                finalize_remote(
                    page.opts.port,
                    page.task_id,
                    FinalizeRemoteInput {
                        blockers: &blockers,
                        abort_inflight: true,
                        ..FinalizeRemoteInput::new(TaskStatus::TimedOut, reason)
                    }
                ),
                page.capture_reply_after(baseline_replies, fallback),
            );
            return Ok(build_final_report(
                &page.report_context(last_envelope.as_ref()),
                TaskStatus::TimedOut,
                Some(reply),
                Some(reason.into()),
            ));
        }

        let probe = match probe_res {
            Ok(probe) => probe,
            Err(err) => return Err(page.cdp_monitor_error(err).await),
        };
        if task.recovered || probe.recovered {
            stability.reset_idle();
        }
        let probe = probe.value;
        if !probe.approval_card_visible {
            uncleared_approvals = 0;
        }
        let envelope = last_envelope.as_ref();
        let fallback = available_reply(
            fresh_preview(&probe, baseline_replies),
            saved_partial_reply.as_deref(),
        );
        if let Some(block) = HumanBlock::from_probe(&probe) {
            if matches!(block, HumanBlock::ApprovalCard)
                && page.try_auto_approve(&mut uncleared_approvals).await
            {
                stability.reset_idle();
                continue;
            }
            if probe.web_model.is_some() {
                page.web_meta.web_model = probe.web_model.clone();
            }
            return Ok(page
                .finish_human(envelope, block, baseline_replies, fallback)
                .await);
        }

        let heartbeat_active = envelope.is_some_and(|env| {
            env.mcp_heartbeat.in_flight_calls > 0
                || (!read_only && recent_activity(&env.mcp_heartbeat, Duration::from_secs(15)))
        });
        if (probe.generating || heartbeat_active)
            && let Some(d) = nudge_deadline.as_mut()
        {
            *d = (*d).max(Instant::now() + nudge_timeout);
        }
        let has_new_reply =
            probe.reply_count > baseline_replies && (read_only || probe.last_reply_len > 0);
        if !stability.observe(&probe, has_new_reply, heartbeat_active) {
            if !probe.generating
                && !heartbeat_active
                && nudge_deadline.is_some_and(|d| Instant::now() >= d)
            {
                page.refresh_chat_url(session, last_saved_url).await;
                return Ok(finish_with_fallback(&page, envelope, baseline_replies, fallback).await);
            }
            sleep_remainder(iter_started, Duration::from_millis(500)).await;
            continue;
        }
        nudge_deadline = None;

        // Steering channel B: Gemini stopped generating with messages still
        // queued, so no tool result can carry them. Type them into the chat.
        if envelope.is_some_and(|env| env.steering.iter().any(|m| m.delivered_via.is_none())) {
            match page.deliver_steering_by_chat(read_only).await {
                Ok(true) => {
                    // Same reset as the follow-up nudge: wait for a new reply.
                    baseline_replies = probe.reply_count;
                    stability.reset_for_new_turn();
                    if let Some(deadline) = nudge_deadline.as_mut() {
                        *deadline = (*deadline).max(Instant::now() + nudge_timeout);
                    }
                    continue;
                }
                Ok(false) => {}
                Err(DomError::ApprovalRequired {
                    url,
                    last_reply_preview,
                }) => {
                    page.observe_chat_url(&url, session, last_saved_url);
                    if page.try_auto_approve(&mut uncleared_approvals).await {
                        stability.reset_idle();
                        continue;
                    }
                    let preview = if probe.reply_count > baseline_replies {
                        last_reply_preview.as_str()
                    } else {
                        ""
                    };
                    let fallback = available_reply(preview, saved_partial_reply.as_deref());
                    return Ok(page
                        .finish_human(
                            last_envelope.as_ref(),
                            HumanBlock::ApprovalCard,
                            baseline_replies,
                            fallback,
                        )
                        .await);
                }
                Err(_) => {}
            }
        }

        // Dedicated Turn #1 retry when Gemini stops without claiming the task
        // (0 tool calls recorded, e.g. transient "tools not available"). Does not
        // consume `completion_nudge_sent` (`report_task_done` nudge).
        if task_is_unclaimed(envelope) {
            if page.opts.nudge_once && !claim_retry_sent {
                claim_retry_sent = true;
                let retry = page.claim_retry_prompt(read_only);
                match page
                    .send_watchdog_nudge(
                        &retry,
                        envelope,
                        baseline_replies,
                        saved_partial_reply.as_deref(),
                        &probe,
                        &mut uncleared_approvals,
                        session,
                        last_saved_url,
                    )
                    .await
                {
                    FollowUpOutcome::Sent => {
                        baseline_replies = probe.reply_count;
                        stability.reset_for_new_turn();
                        nudge_deadline = Some(Instant::now() + nudge_timeout);
                        continue;
                    }
                    FollowUpOutcome::ApprovedRetry => {
                        stability.reset_idle();
                        continue;
                    }
                    FollowUpOutcome::Human(report) => return Ok(*report),
                    FollowUpOutcome::SendFailed => {
                        baseline_replies = probe.reply_count;
                        stability.reset_for_new_turn();
                        page.refresh_chat_url(session, last_saved_url).await;
                        return Ok(
                            finish_with_fallback(&page, envelope, baseline_replies, "").await
                        );
                    }
                }
            }
            if !read_only {
                page.refresh_chat_url(session, last_saved_url).await;
                return Ok(finish_with_fallback(&page, envelope, baseline_replies, fallback).await);
            }
        }

        if read_only {
            let nonce = envelope.and_then(|env| env.task.nonce.as_deref());
            let Some(nonce) = nonce else {
                sleep_remainder(iter_started, Duration::from_millis(500)).await;
                continue;
            };
            let Observation {
                value: (latest, reply),
                recovered,
            } = match observe_reply(&mut page.cdp, page.selectors).await {
                Ok(observation) => observation,
                Err(err) => return Err(page.cdp_monitor_error(err).await),
            };
            if recovered {
                stability.reset_idle();
            }
            page.observe_chat_url(&latest.url, session, last_saved_url);
            if let Some(block) = HumanBlock::from_probe(&latest) {
                if matches!(block, HumanBlock::ApprovalCard)
                    && page.try_auto_approve(&mut uncleared_approvals).await
                {
                    stability.reset_idle();
                    continue;
                }
                let fresh_reply = if latest.reply_count > baseline_replies {
                    reply.as_str()
                } else {
                    ""
                };
                let fallback = available_reply(fresh_reply, saved_partial_reply.as_deref());
                return Ok(page
                    .finish_human(envelope, block, baseline_replies, fallback)
                    .await);
            }
            if !stability.observe(&latest, latest.reply_count > baseline_replies, false) {
                sleep_remainder(iter_started, Duration::from_millis(500)).await;
                continue;
            }
            if let Some(result) = extract_nonce_result(&reply, nonce) {
                page.refresh_chat_url(session, last_saved_url).await;
                return Ok(finish_nonce_report(
                    &page,
                    envelope,
                    TaskStatus::Completed,
                    result,
                    None,
                )
                .await);
            }
            if let Some(sentinel) = matching_sentinel(&page, Some(&reply)) {
                page.refresh_chat_url(session, last_saved_url).await;
                return Ok(
                    finish_with_sentinel(&page, envelope, sentinel, Some(&reply), None).await,
                );
            }
            if saved_partial_reply.is_some() {
                let warning = "Gemini Web reply still lacks a valid nonce-delimited result after one follow-up.";
                page.refresh_chat_url(session, last_saved_url).await;
                return Ok(finish_nonce_report(
                    &page,
                    envelope,
                    TaskStatus::CompletedUnreported,
                    warning,
                    Some(reply),
                )
                .await);
            }

            let checkpoint = build_nonce_report(
                &page.report_context(envelope),
                TaskStatus::CompletedUnreported,
                "Gemini Web reply lacks a valid nonce-delimited result.",
                Some(reply.clone()),
            );
            if !checkpoint.saved_to_requested_path {
                finalize_nonce_report(&page, &checkpoint.report).await;
                return Ok(checkpoint.report);
            }
            let (open, close) = result_delimiters(nonce);
            let nudge = format!("Please resend the same result wrapped with {open} and {close}.");
            match send_follow_up(&page.cdp, page.selectors, &nudge).await {
                Ok(()) => {
                    saved_partial_reply = Some(reply);
                    baseline_replies = latest.reply_count;
                    stability.reset_for_new_turn();
                }
                Err(DomError::ApprovalRequired {
                    url,
                    last_reply_preview,
                }) => {
                    page.observe_chat_url(&url, session, last_saved_url);
                    if page.try_auto_approve(&mut uncleared_approvals).await {
                        stability.reset_idle();
                        continue;
                    }
                    let fallback = available_reply(&last_reply_preview, Some(reply.as_str()));
                    return Ok(page
                        .finish_human(
                            envelope,
                            HumanBlock::ApprovalCard,
                            baseline_replies,
                            fallback,
                        )
                        .await);
                }
                Err(_) => {
                    let warning = "Gemini Web reply lacks a valid nonce-delimited result and the follow-up could not be confirmed.";
                    let latest_reply = page.capture_reply_after(baseline_replies, &reply).await;
                    return Ok(finish_nonce_report(
                        &page,
                        envelope,
                        TaskStatus::CompletedUnreported,
                        warning,
                        Some(latest_reply),
                    )
                    .await);
                }
            }
            continue;
        }

        if page.opts.nudge_once && !completion_nudge_sent {
            completion_nudge_sent = true;
            let nudge = format!(
                "Please call report_task_done for task_id=\"{}\" now.",
                page.task_id
            );
            match page
                .send_watchdog_nudge(
                    &nudge,
                    envelope,
                    baseline_replies,
                    saved_partial_reply.as_deref(),
                    &probe,
                    &mut uncleared_approvals,
                    session,
                    last_saved_url,
                )
                .await
            {
                FollowUpOutcome::Sent => {
                    baseline_replies = probe.reply_count;
                    stability.reset_for_new_turn();
                    nudge_deadline = Some(Instant::now() + nudge_timeout);
                    continue;
                }
                FollowUpOutcome::ApprovedRetry => {
                    stability.reset_idle();
                    continue;
                }
                FollowUpOutcome::Human(report) => return Ok(*report),
                FollowUpOutcome::SendFailed => {
                    baseline_replies = probe.reply_count;
                    stability.reset_for_new_turn();
                    page.refresh_chat_url(session, last_saved_url).await;
                    return Ok(finish_with_fallback(&page, envelope, baseline_replies, "").await);
                }
            }
        }

        page.refresh_chat_url(session, last_saved_url).await;
        return Ok(finish_with_fallback(&page, envelope, baseline_replies, fallback).await);
    }
}

fn build_nonce_report(
    ctx: &ReportContext<'_>,
    status: TaskStatus,
    summary: &str,
    partial_reply: Option<String>,
) -> ReportPersistence {
    let risk_points = if partial_reply.is_some() {
        vec![summary.to_owned()]
    } else {
        Vec::new()
    };
    assemble_and_persist_reports(
        ctx,
        status,
        ReportAssemblyInput {
            summary: summary.to_owned(),
            git_stat: ctx
                .workspace_root
                .map(compute_git_diff_stat)
                .unwrap_or_default(),
            risk_points,
            web_reply_excerpt: partial_reply,
            allow_compact_excerpt: true,
            ..Default::default()
        },
    )
}

async fn finish_nonce_report(
    page: &DelegatePage<'_>,
    envelope: Option<&TaskEnvelope>,
    status: TaskStatus,
    summary: &str,
    partial_reply: Option<String>,
) -> DelegateReport {
    let report = build_nonce_report(
        &page.report_context(envelope),
        status,
        summary,
        partial_reply,
    )
    .report;
    finalize_nonce_report(page, &report).await;
    report
}

async fn finalize_nonce_report(page: &DelegatePage<'_>, report: &DelegateReport) {
    let _ = finalize_remote(
        page.opts.port,
        page.task_id,
        FinalizeRemoteInput {
            blockers: &report.blockers,
            risk_points: &report.risk_points,
            ..FinalizeRemoteInput::new(report.status, &report.summary)
        },
    )
    .await;
}

async fn sleep_remainder(started: Instant, min_interval: Duration) {
    let elapsed = started.elapsed();
    if elapsed < min_interval {
        tokio::time::sleep(min_interval - elapsed).await;
    }
}

fn recent_activity(hb: &McpHeartbeat, window: Duration) -> bool {
    let Some(ts) = hb.last_activity_at.as_deref() else {
        return false;
    };
    let Ok(parsed) = ts.parse::<DateTime>() else {
        return false;
    };
    let elapsed = Utc::now() - parsed;
    elapsed.to_std().is_ok_and(|d| d < window)
}

fn matching_sentinel(page: &DelegatePage<'_>, reply: Option<&str>) -> Option<SentinelDone> {
    if !page.opts.allow_text_sentinel {
        return None;
    }
    let sentinel = reply.and_then(parse_sentinel)?;
    (sentinel.task_id.as_deref() == Some(page.task_id)).then_some(sentinel)
}

async fn finish_with_sentinel(
    page: &DelegatePage<'_>,
    envelope: Option<&TaskEnvelope>,
    sentinel: SentinelDone,
    reply: Option<&str>,
    git_stat: Option<&str>,
) -> DelegateReport {
    let has_acceptance = !page.opts.acceptance_commands.is_empty()
        || envelope.is_some_and(|e| !e.task.acceptance_commands.is_empty());
    let mut risk_points = sentinel.risk_points;
    let mut blockers = sentinel.blockers;
    let status = if has_acceptance && sentinel.status == ReportStatus::Completed {
        let reason = "report_task_done was skipped, so the server-side acceptance gate did not run"
            .to_owned();
        if !risk_points.iter().any(|r| r == &reason) {
            risk_points.push(reason.clone());
        }
        if !blockers.iter().any(|b| b == &reason) {
            blockers.push(reason);
        }
        TaskStatus::CompletedUnreported
    } else {
        sentinel.status.into()
    };
    let git_stat = git_stat.map(str::to_owned).unwrap_or_else(|| {
        page.workspace_root
            .map(compute_git_diff_stat)
            .unwrap_or_default()
    });
    let _ = finalize_remote(
        page.opts.port,
        page.task_id,
        FinalizeRemoteInput {
            changed_files: &sentinel.changed_files,
            verification: sentinel.verification.as_deref(),
            blockers: &blockers,
            questions: &sentinel.questions,
            ..FinalizeRemoteInput::new(status, &sentinel.summary)
        },
    )
    .await;
    assemble_and_persist_reports(
        &page.report_context(envelope),
        status,
        ReportAssemblyInput {
            summary: sentinel.summary,
            changed_files: sentinel.changed_files,
            verification: sentinel.verification,
            git_stat,
            risk_points,
            questions: sentinel.questions,
            blockers,
            web_reply_excerpt: reply.map(str::to_owned),
            action_required: None,
            allow_compact_excerpt: false,
        },
    )
    .report
}

async fn finish_with_fallback(
    page: &DelegatePage<'_>,
    envelope: Option<&TaskEnvelope>,
    baseline_replies: usize,
    reply_preview: &str,
) -> DelegateReport {
    let reply = match probe_page_with_reply(&page.cdp, page.selectors).await {
        Ok((probe, text)) if probe.reply_count > baseline_replies && !text.trim().is_empty() => {
            Some(text)
        }
        _ => None,
    };
    let git_stat = page
        .workspace_root
        .map(compute_git_diff_stat)
        .unwrap_or_default();
    if let Some(sentinel) = matching_sentinel(page, reply.as_deref()) {
        return finish_with_sentinel(page, envelope, sentinel, reply.as_deref(), Some(&git_stat))
            .await;
    }

    let looks_like_question = git_stat.trim().is_empty()
        && reply
            .as_deref()
            .is_some_and(|text| text.trim_end().ends_with(['?', '？']));
    let status = if looks_like_question {
        TaskStatus::NeedsInput
    } else {
        TaskStatus::CompletedUnreported
    };
    let fallback_summary = if looks_like_question {
        "Gemini Web asked a clarifying question; see web_reply_excerpt."
    } else {
        "Gemini Web finished without calling report_task_done; see web_reply_excerpt and git_diff_stat."
    };
    let _ = finalize_remote(
        page.opts.port,
        page.task_id,
        FinalizeRemoteInput::new(status, fallback_summary),
    )
    .await;
    let excerpt =
        reply.or_else(|| (!reply_preview.trim().is_empty()).then(|| reply_preview.to_owned()));
    build_final_report(&page.report_context(envelope), status, excerpt, None)
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptanceDeadline, Duration, HumanBlock, Instant, McpHeartbeat, PageProbe, ReplyStability,
        desktop_notify_disabled,
    };

    #[test]
    fn healthy_acceptance_extends_deadline_without_heartbeat_renewal() {
        let start = Instant::now();
        let mut budget = AcceptanceDeadline::new(start, 1000, 60);
        let mut heartbeat = McpHeartbeat {
            acceptance_in_flight: 1,
            acceptance_started_unix: 1050,
            ..Default::default()
        };
        // First fresh observation can arrive after the execution timeout.
        let deadline = budget.observe(start + Duration::from_secs(62), 1062, &heartbeat, 600, 2);
        assert_eq!(deadline, start + Duration::from_secs(1280));
        assert_eq!(
            budget.observe(start + Duration::from_secs(600), 1600, &heartbeat, 600, 2),
            deadline
        );
        // Concurrent reads cannot hide the dedicated acceptance state.
        heartbeat.last_tool_name = Some("read".into());
        assert_eq!(
            budget.observe(start + Duration::from_secs(601), 1601, &heartbeat, 600, 2),
            deadline
        );
        // Wall-clock rollback cannot renew the same phase's frozen allowance.
        assert_eq!(
            budget.observe(start + Duration::from_secs(700), 1060, &heartbeat, 600, 2),
            deadline
        );
        assert!(start + Duration::from_secs(1281) > deadline);
    }

    #[test]
    fn acceptance_retry_before_execution_deadline_gets_its_own_bounded_phase() {
        let now = Instant::now();
        let mut budget = AcceptanceDeadline::new(now, 1000, 600);
        let mut heartbeat = McpHeartbeat {
            acceptance_in_flight: 1,
            acceptance_started_unix: 1010,
            ..Default::default()
        };
        let first = budget.observe(now + Duration::from_secs(11), 1011, &heartbeat, 600, 2);
        heartbeat.acceptance_started_unix = 1500;
        let second = budget.observe(now + Duration::from_secs(501), 1501, &heartbeat, 600, 2);
        assert!(second > first);
        assert_eq!(second, now + Duration::from_secs(1730));
        heartbeat.acceptance_started_unix = 1601;
        assert_eq!(
            budget.observe(now + Duration::from_secs(602), 1602, &heartbeat, 600, 2),
            now + Duration::from_secs(600)
        );
    }

    #[test]
    fn ordinary_activity_late_acceptance_and_finished_acceptance_do_not_extend() {
        let now = Instant::now();
        let mut budget = AcceptanceDeadline::new(now, 1000, 60);
        let mut heartbeat = McpHeartbeat {
            in_flight_calls: 3,
            completed_calls: 100,
            last_tool_name: Some("report_task_done".into()),
            ..Default::default()
        };
        let execution = now + Duration::from_secs(60);
        assert_eq!(budget.observe(now, 1000, &heartbeat, 600, 16), execution);
        heartbeat.acceptance_in_flight = 1;
        heartbeat.acceptance_started_unix = 1061;
        assert_eq!(
            budget.observe(now + Duration::from_secs(62), 1062, &heartbeat, 600, 16),
            execution
        );
        heartbeat.acceptance_started_unix = 1050;
        assert!(
            budget.observe(now + Duration::from_secs(63), 1063, &heartbeat, 600, 16) > execution
        );
        heartbeat.acceptance_in_flight = 0;
        assert_eq!(
            budget.observe(now + Duration::from_secs(64), 1064, &heartbeat, 600, 16),
            execution
        );
    }

    #[test]
    fn acceptance_budget_is_capped_and_expired_phase_cannot_gain_time() {
        let now = Instant::now();
        let heartbeat = McpHeartbeat {
            acceptance_in_flight: 1,
            acceptance_started_unix: 1050,
            ..Default::default()
        };
        let mut budget = AcceptanceDeadline::new(now, 1000, 60);
        assert_eq!(
            budget.observe(
                now + Duration::from_secs(62),
                1062,
                &heartbeat,
                u64::MAX,
                usize::MAX
            ),
            now + Duration::from_secs(3680)
        );
        let mut expired = AcceptanceDeadline::new(now, 1000, 60);
        let observed = now + Duration::from_secs(4000);
        assert_eq!(
            expired.observe(observed, 5000, &heartbeat, 600, 16),
            observed.min(now + Duration::from_secs(3690))
        );
    }

    #[test]
    fn approval_card_takes_precedence_over_other_page_states() {
        let probe = PageProbe {
            approval_card_visible: true,
            login_redirect: true,
            captcha_required: true,
            generating: true,
            ..Default::default()
        };
        assert!(matches!(
            HumanBlock::from_probe(&probe),
            Some(HumanBlock::ApprovalCard)
        ));
    }

    #[test]
    fn reply_stability_requires_three_idle_samples_and_resets_on_content_changes() {
        let mut stability = ReplyStability::default();
        let mut probe = PageProbe {
            generating: true,
            reply_count: 1,
            last_reply_len: 4,
            last_reply_preview: "abcd".into(),
            ..Default::default()
        };
        for _ in 0..3 {
            assert!(!stability.observe(&probe, true, false));
        }
        probe.generating = false;
        assert!(!stability.observe(&probe, true, false));
        stability.last_idle_sample_at = Some(Instant::now() - Duration::from_secs(2));
        assert!(!stability.observe(&probe, true, false));
        probe.last_reply_preview = "efgh".into();
        assert!(!stability.observe(&probe, true, false));
        for expected in [false, false, true] {
            stability.last_idle_sample_at = Some(Instant::now() - Duration::from_secs(2));
            assert_eq!(stability.observe(&probe, true, false), expected);
        }
    }

    #[test]
    fn reply_stability_resets_when_only_the_full_reply_fingerprint_changes() {
        let mut stability = ReplyStability::default();
        let mut probe = PageProbe {
            reply_count: 1,
            last_reply_len: 300,
            last_reply_fingerprint: 1,
            last_reply_preview: "x".repeat(240),
            ..Default::default()
        };
        assert!(!stability.observe(&probe, true, false));
        for expected in [false, false, true] {
            stability.last_idle_sample_at = Some(Instant::now() - Duration::from_secs(2));
            assert_eq!(stability.observe(&probe, true, false), expected);
        }
        probe.last_reply_fingerprint = 2;
        assert!(!stability.observe(&probe, true, false));
        assert_eq!(stability.idle_samples, 0);
    }

    #[test]
    fn desktop_notify_disabled_parses_env_values() {
        for value in ["1", "true", "TRUE", "TrUe"] {
            assert!(desktop_notify_disabled(Some(value)), "{value}");
        }
        assert!(!desktop_notify_disabled(Some("0")));
        assert!(!desktop_notify_disabled(None));
    }

    #[test]
    fn unclaimed_detection_and_claim_retry_prompt_separate_turn1_from_completion() {
        use super::{
            TaskEnvelope, TaskStatus, build_claim_retry_prompt, fresh_preview,
            parse_nudge_timeout_secs, resolve_app_name, task_is_unclaimed,
        };

        assert_eq!(resolve_app_name(Some(" @CustomApp ")), "CustomApp");
        assert_eq!(resolve_app_name(Some("@")), "webgemcli");
        assert_eq!(resolve_app_name(None), "webgemcli");
        assert_eq!(parse_nudge_timeout_secs(None), 30);
        assert_eq!(parse_nudge_timeout_secs(Some("0")), 1);
        assert_eq!(parse_nudge_timeout_secs(Some("5")), 5);
        assert_eq!(parse_nudge_timeout_secs(Some("999")), 120);

        let write_retry = build_claim_retry_prompt("CustomApp", "task_123", false);
        assert!(write_retry.contains("CustomApp"));
        assert!(write_retry.contains("get_pending_task"));
        assert!(write_retry.contains("task_id=\"task_123\""));
        assert!(!write_retry.starts_with("Please call report_task_done"));

        let ro_retry = build_claim_retry_prompt("CustomApp", "task_ro", true);
        assert!(ro_retry.contains("get_pending_task"));
        assert!(ro_retry.contains("nonce delimiters"));
        assert!(!ro_retry.contains("report_task_done"));

        assert!(!task_is_unclaimed(None));
        let mut env: TaskEnvelope = serde_json::from_value(serde_json::json!({
            "task": {
                "task_id": "task_123",
                "mode": "new",
                "status": "pending",
                "prompt": "do work",
                "created_at": "t0",
                "updated_at": "t0"
            },
            "mcp_heartbeat": {
                "in_flight_calls": 0,
                "total_calls_for_task": 0,
                "recent_tools": []
            },
            "seq": 1
        }))
        .unwrap();
        assert!(task_is_unclaimed(Some(&env)));

        env.mcp_heartbeat.total_calls_for_task = 1;
        assert!(!task_is_unclaimed(Some(&env)));

        env.mcp_heartbeat.total_calls_for_task = 0;
        env.task.status = TaskStatus::Claimed;
        assert!(!task_is_unclaimed(Some(&env)));

        let probe = PageProbe {
            reply_count: 1,
            last_reply_len: 12,
            last_reply_preview: "stale turn 1".into(),
            ..Default::default()
        };
        assert_eq!(fresh_preview(&probe, 0), "stale turn 1");
        assert_eq!(fresh_preview(&probe, 1), "");

        let mut stability = ReplyStability::default();
        let _ = stability.observe(&probe, true, false);
        assert_eq!(stability.last_preview_after(0), "stale turn 1");
        assert_eq!(stability.last_preview_after(1), "");
        stability.reset_for_new_turn();
        assert_eq!(stability.last_preview_after(0), "");
    }
}

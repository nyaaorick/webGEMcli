use serde::Serialize;

use crate::gemini_dom::PageProbe;

use super::{
    CdpProbeResult, DoctorCheck, DoctorCheckStatus, DoctorOptions, DoctorReport, HealthResponse,
};
use DoctorCheckStatus::{Fail, Pass, Skip, Warn};

const CDP_CHECKS: [&str; 4] = [
    "gemini_tab",
    "gemini_language",
    "gemini_login",
    "gemini_input",
];

#[derive(Clone, Debug, Serialize)]
pub(super) struct TunnelProbe {
    /// `None` for a named tunnel, whose hostname cloudflared does not report.
    pub public_origin: Option<String>,
    pub metrics_port: u16,
    pub ready_status: Option<u16>,
    pub ready_connections: Option<u64>,
}

impl TunnelProbe {
    pub(super) fn is_ready(&self) -> bool {
        self.ready_status == Some(200) && self.ready_connections.is_some_and(|count| count > 0)
    }
}

pub(super) fn build_doctor_report(
    opts: &DoctorOptions,
    health_res: Result<HealthResponse, String>,
    tunnel_res: Option<TunnelProbe>,
    cdp_res: Option<Result<CdpProbeResult, String>>,
) -> DoctorReport {
    let mut checks = vec![
        gateway_check(opts.port, &health_res),
        tunnel_check(tunnel_res.as_ref()),
    ];
    if let Ok(health) = &health_res {
        let pending = health.snapshot_recovery.as_ref().is_some_and(|v| {
            v.get("error").is_some()
                || v.get("pending")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|a| !a.is_empty())
        });
        if pending
            || health
                .managed_recovery
                .as_ref()
                .is_some_and(|v| !v.is_null())
            || health.lease_error.is_some()
        {
            checks.push(check("recovery", Fail, format!("managed={:?}; snapshots={:?}; lease={:?}", health.managed_recovery, health.snapshot_recovery, health.lease_error),
                Some("Inspect /health recovery records. Restore pending snapshots manually from .mcp-trash/<snapshot_id>/content, then remove its restore.json; for retained worktrees preserve the raw artifacts and stop the identified worker before retrying recovery.".into())));
        }
    }
    append_cdp_checks(&mut checks, opts, cdp_res.as_ref());
    let ok = !checks.iter().any(|c| c.status == Fail);
    let next_steps = checks
        .iter()
        .filter(|c| matches!(c.status, Fail | Warn))
        .filter_map(|c| c.hint.clone())
        .collect();

    DoctorReport {
        ok,
        port: opts.port,
        cdp_port: opts.cdp_port,
        skip_cdp: opts.skip_cdp,
        gateway: health_res.ok(),
        tunnel: tunnel_res,
        cdp: cdp_res.and_then(Result::ok),
        checks,
        next_steps,
    }
}

fn check(
    name: &str,
    status: DoctorCheckStatus,
    detail: impl Into<String>,
    hint: Option<String>,
) -> DoctorCheck {
    DoctorCheck {
        name: name.into(),
        status,
        detail: detail.into(),
        hint,
    }
}

fn gateway_check(port: u16, health: &Result<HealthResponse, String>) -> DoctorCheck {
    match health {
        Ok(h) if h.status == "ok" => {
            let ver = h.version.as_deref().unwrap_or("unknown");
            let root = h.root.as_deref().unwrap_or("unknown");
            let fs_mode = h.fs_mode.as_deref().unwrap_or("unknown");
            let tools = h
                .tools
                .map_or_else(|| "unknown".to_owned(), |t| t.to_string());
            check(
                "gateway",
                Pass,
                format!(
                    "reachable on 127.0.0.1:{port} (version={ver}, tools={tools}, fs_mode={fs_mode}, root={root})"
                ),
                None,
            )
        }
        Ok(h) => check(
            "gateway",
            Fail,
            format!("gateway returned status='{}' on 127.0.0.1:{port}", h.status),
            Some(format!(
                "Restart webgemcli gateway on port {port} (e.g. webgemcli --root <dir> --port {port})."
            )),
        ),
        Err(err) => check(
            "gateway",
            Fail,
            format!("unreachable on 127.0.0.1:{port}: {err}"),
            Some(format!(
                "Start the gateway first: webgemcli --root <dir> --port {port}."
            )),
        ),
    }
}

fn tunnel_check(tunnel: Option<&TunnelProbe>) -> DoctorCheck {
    match tunnel {
        Some(t) if !t.is_ready() => {
            let status = t.ready_status
                .map_or_else(|| "unreachable".into(), |s| format!("HTTP {s}"));
            let count = t.ready_connections
                .map_or_else(|| "unknown".into(), |n| n.to_string());
            check(
                "tunnel",
                Warn,
                format!("cloudflared on port {} is not ready (/ready {status}, readyConnections: {count})", t.metrics_port),
                Some("Check cloudflared logs and retry with --protocol http2 to avoid QUIC stalls. Verify /ready before using the public HTTPS tunnel.".into()),
            )
        }
        Some(t) => {
            let detail = match &t.public_origin {
                Some(origin) => format!("cloudflared active ({origin})"),
                None => format!("cloudflared active (named tunnel, metrics port {})", t.metrics_port),
            };
            check("tunnel", Pass, detail, None)
        }
        None => check(
            "tunnel",
            Warn,
            "no local cloudflared tunnel detected (metrics ports 20241-20245)",
            Some("Gemini Web requires a public HTTPS tunnel (localhost is not accepted). Start cloudflared tunnel --protocol http2 --url http://127.0.0.1:<port>.".into()),
        ),
    }
}

fn cdp_launch_hint(cdp_port: u16) -> String {
    format!(
        "Start Chrome with a dedicated profile (Chrome 136+ requires --user-data-dir). macOS: open -na \"Google Chrome\" --args --remote-debugging-port={cdp_port} --user-data-dir=\"$HOME/.webgemcli-chrome-profile\"; Linux: google-chrome --remote-debugging-port={cdp_port} --user-data-dir=\"$HOME/.webgemcli-chrome-profile\""
    )
}

fn cdp_connection_check(
    opts: &DoctorOptions,
    cdp: Option<&Result<CdpProbeResult, String>>,
) -> DoctorCheck {
    let port = opts.cdp_port;
    let (status, detail) = match cdp.filter(|_| !opts.skip_cdp) {
        Some(Ok(cdp)) if cdp.error.is_none() || cdp.page_tabs > 0 || cdp.gemini_tab_found => (
            Pass,
            format!(
                "connected to 127.0.0.1:{port} ({} page tab(s))",
                cdp.page_tabs
            ),
        ),
        Some(Ok(cdp)) => (
            Fail,
            format!(
                "cannot connect to 127.0.0.1:{port}: {}",
                cdp.error.as_deref().unwrap_or("CDP unavailable")
            ),
        ),
        Some(Err(err)) => (Fail, format!("CDP probe failed: {err}")),
        None if opts.skip_cdp => (Skip, "skipped (--skip-cdp)".into()),
        None => (Skip, "CDP connection was not probed".into()),
    };
    check(
        "cdp_connection",
        status,
        detail,
        (status == Fail).then(|| cdp_launch_hint(port)),
    )
}

fn gemini_tab_check(cdp: &CdpProbeResult) -> DoctorCheck {
    if cdp.gemini_tab_found {
        let detail = cdp.gemini_tab.as_ref().map_or_else(
            || "found".to_owned(),
            |tab| format!("found '{}' ({})", tab.title, tab.url),
        );
        check("gemini_tab", Pass, detail, None)
    } else {
        check(
            "gemini_tab",
            Fail,
            "no gemini.google.com page tab found",
            Some("Open https://gemini.google.com/app in the debug Chrome window.".into()),
        )
    }
}

fn gemini_language_check(probe: &PageProbe) -> DoctorCheck {
    let Some(lang) = probe.page_lang.as_deref().filter(|lang| !lang.is_empty()) else {
        return check(
            "gemini_language",
            Skip,
            "page lang attribute not reported",
            None,
        );
    };
    let lower = lang.to_ascii_lowercase();
    if lower == "en" || lower.starts_with("en-") {
        check(
            "gemini_language",
            Pass,
            format!("page lang='{lang}' (English UI)"),
            None,
        )
    } else {
        check(
            "gemini_language",
            Warn,
            format!("page lang='{lang}' (non-English UI)"),
            Some("Google hides '</> Developer Mode' unless Google Account / Gemini UI language is set to English (United States). Switch language at myaccount.google.com/language and reload Gemini.".into()),
        )
    }
}

fn gemini_login_check(probe: &PageProbe) -> DoctorCheck {
    if probe.rate_limited {
        check(
            "gemini_login",
            Warn,
            "Gemini Web model limit detected",
            Some(format!(
                "Retry after {} seconds.",
                probe
                    .retry_after_sec
                    .unwrap_or(crate::runtime_state::DEFAULT_RETRY_AFTER_SEC)
            )),
        )
    } else if probe.captcha_required {
        check(
            "gemini_login",
            Fail,
            "CAPTCHA prompt detected",
            Some(
                "Complete the verification challenge in the debug Chrome window and retry.".into(),
            ),
        )
    } else if probe.logged_in && !probe.login_redirect {
        check(
            "gemini_login",
            Pass,
            format!("logged in (ready_state={})", probe.ready_state),
            None,
        )
    } else {
        check(
            "gemini_login",
            Fail,
            format!("not signed in (logged_in={}, login_redirect={})", probe.logged_in, probe.login_redirect),
            Some("Sign in to your personal Google account at https://gemini.google.com/app in the debug Chrome profile.".into()),
        )
    }
}

fn gemini_input_check(probe: &PageProbe, login_ok: bool) -> DoctorCheck {
    if !login_ok {
        check(
            "gemini_input",
            Skip,
            "skipped because Gemini login check failed",
            None,
        )
    } else if probe.input_ready {
        let ui_mode = probe.ui_mode.as_deref().unwrap_or("unknown");
        let web_model = probe.web_model.as_deref().unwrap_or("unknown");
        check(
            "gemini_input",
            Pass,
            format!(
                "input_ready=true, ui_mode={ui_mode}, web_model={web_model}, url={}",
                probe.url
            ),
            None,
        )
    } else {
        check(
            "gemini_input",
            Fail,
            format!("input box not ready at {}", probe.url),
            Some("Refresh https://gemini.google.com/app or pass --selectors <path> if Gemini Web DOM changed.".into()),
        )
    }
}

fn append_cdp_checks(
    checks: &mut Vec<DoctorCheck>,
    opts: &DoctorOptions,
    cdp: Option<&Result<CdpProbeResult, String>>,
) {
    let connection = cdp_connection_check(opts, cdp);
    let connected = connection.status == Pass;
    checks.push(connection);
    let Some(Ok(cdp)) = cdp.filter(|_| connected) else {
        let reason = if opts.skip_cdp {
            "skipped (--skip-cdp)"
        } else {
            "skipped because CDP connection is unavailable"
        };
        checks.extend(CDP_CHECKS.map(|name| check(name, Skip, reason, None)));
        return;
    };

    checks.push(gemini_tab_check(cdp));
    if !cdp.gemini_tab_found {
        checks.extend(CDP_CHECKS[1..].iter().map(|name| {
            check(
                name,
                Skip,
                "skipped because gemini.google.com tab was not found",
                None,
            )
        }));
        return;
    }

    match (&cdp.error, &cdp.probe) {
        (Some(err), _) => checks.extend([
            check(
                "gemini_language",
                Skip,
                "skipped because DOM probe failed",
                None,
            ),
            check(
                "gemini_login",
                Fail,
                format!("failed to probe Gemini tab: {err}"),
                Some("Reload https://gemini.google.com/app in Chrome and retry.".into()),
            ),
            check(
                "gemini_input",
                Skip,
                "skipped because DOM probe failed",
                None,
            ),
        ]),
        (None, Some(probe)) => {
            let login = gemini_login_check(probe);
            let input = gemini_input_check(probe, login.status == Pass);
            checks.extend([gemini_language_check(probe), login, input]);
        }
        (None, None) => checks.extend(
            CDP_CHECKS[1..]
                .iter()
                .map(|name| check(name, Skip, "Gemini DOM probe unavailable", None)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate::DoctorFormat;

    fn options(skip_cdp: bool) -> DoctorOptions {
        DoctorOptions {
            port: 3006,
            cdp_port: 9222,
            selectors_path: None,
            format: DoctorFormat::Json,
            skip_cdp,
        }
    }

    fn healthy_gateway() -> Result<HealthResponse, String> {
        Ok(HealthResponse {
            managed_recovery: None,
            snapshot_recovery: None,
            lease_error: None,
            status: "ok".into(),
            version: Some("0.5.1".into()),
            tools: Some(10),
            redaction: None,
            root: Some("/repo".into()),
            fs_mode: Some("sandbox".into()),
        })
    }

    fn ready_cdp(lang: Option<&str>) -> CdpProbeResult {
        CdpProbeResult {
            ok: true,
            cdp_port: 9222,
            page_tabs: 1,
            gemini_tab_found: true,
            gemini_tab: None,
            probe: Some(PageProbe {
                url: "https://gemini.google.com/app/abc".into(),
                ready_state: "complete".into(),
                logged_in: true,
                input_ready: true,
                ui_mode: Some("task".into()),
                web_model: Some("Hydrogen".into()),
                page_lang: lang.map(str::to_owned),
                ..Default::default()
            }),
            error: None,
            hint: None,
        }
    }

    fn named_check<'a>(report: &'a DoctorReport, name: &str) -> &'a DoctorCheck {
        report.checks.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn recovery_records_fail_doctor_even_if_gateway_is_healthy() {
        for snapshot in [
            serde_json::json!({"pending": [{"snapshot_id": "20260101_000000_000"}]}),
            serde_json::json!({"error": "journal unreadable"}),
        ] {
            let mut health = healthy_gateway().unwrap();
            health.snapshot_recovery = Some(snapshot);
            let report = build_doctor_report(&options(true), Ok(health), None, None);
            assert!(!report.ok);
            assert_eq!(named_check(&report, "gateway").status, Pass);
            assert_eq!(named_check(&report, "recovery").status, Fail);
        }
        let mut health = healthy_gateway().unwrap();
        health.snapshot_recovery = Some(serde_json::json!({"pending": []}));
        assert!(build_doctor_report(&options(true), Ok(health), None, None).ok);
    }

    #[test]
    fn tunnel_absence_warns_without_failing_even_when_cdp_is_skipped() {
        let report = build_doctor_report(&options(true), healthy_gateway(), None, None);
        assert!(report.ok);
        assert_eq!(named_check(&report, "gateway").status, Pass);
        let tunnel = named_check(&report, "tunnel");
        assert_eq!(tunnel.status, Warn);
        assert!(
            tunnel
                .hint
                .as_deref()
                .unwrap()
                .contains("public HTTPS tunnel")
        );
        assert!(report.checks[2..].iter().all(|check| check.status == Skip));
        assert_eq!(report.next_steps, [tunnel.hint.clone().unwrap()]);
        assert!(
            serde_json::to_value(report)
                .unwrap()
                .get("tunnel")
                .is_none()
        );
    }

    #[test]
    fn disconnected_tunnel_warns_with_readiness_and_http2_hint() {
        let tunnel = TunnelProbe {
            public_origin: None,
            metrics_port: 20241,
            ready_status: Some(503),
            ready_connections: Some(0),
        };
        let check = tunnel_check(Some(&tunnel));
        assert_eq!(check.status, Warn);
        assert!(check.detail.contains("/ready HTTP 503"));
        assert!(check.detail.contains("readyConnections: 0"));
        assert!(check.hint.unwrap().contains("--protocol http2"));
    }

    #[test]
    fn active_tunnel_passes_and_serializes_origin_and_metrics_port() {
        let tunnel = TunnelProbe {
            public_origin: Some("https://test.trycloudflare.com".into()),
            metrics_port: 20241,
            ready_status: Some(200),
            ready_connections: Some(1),
        };
        let report = build_doctor_report(&options(true), healthy_gateway(), Some(tunnel), None);
        assert!(report.ok);
        let check = named_check(&report, "tunnel");
        assert_eq!(check.status, Pass);
        assert!(check.detail.contains("cloudflared"));
        assert!(check.detail.contains("https://test.trycloudflare.com"));
        assert!(report.next_steps.is_empty());
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(
            json["tunnel"]["public_origin"],
            "https://test.trycloudflare.com"
        );
        assert_eq!(json["tunnel"]["metrics_port"], 20241);
    }

    #[test]
    fn detects_language_without_making_non_english_ui_a_failure() {
        for (lang, expected) in [
            (Some("en-US"), Pass),
            (Some("EN"), Pass),
            (Some("zh-CN"), Warn),
            (Some("english"), Warn),
            (Some(""), Skip),
            (None, Skip),
        ] {
            let report = build_doctor_report(
                &options(false),
                healthy_gateway(),
                None,
                Some(Ok(ready_cdp(lang))),
            );
            assert!(report.ok);
            let language = named_check(&report, "gemini_language");
            assert_eq!(language.status, expected, "{lang:?}");
            if expected == Warn {
                assert!(
                    language
                        .hint
                        .as_deref()
                        .unwrap()
                        .contains("myaccount.google.com/language")
                );
            }
            let input = named_check(&report, "gemini_input");
            assert_eq!(input.status, Pass);
            assert!(input.detail.contains("ui_mode=task"));
            assert!(input.detail.contains("web_model=Hydrogen"));
        }
    }

    #[test]
    fn skips_language_when_cdp_tab_or_dom_probe_is_unavailable() {
        let mut unreachable = ready_cdp(None);
        unreachable.page_tabs = 0;
        unreachable.gemini_tab_found = false;
        unreachable.probe = None;
        unreachable.error = Some("connection refused".into());
        unreachable.hint = Some("generic launch hint".into());
        let report = build_doctor_report(
            &options(false),
            healthy_gateway(),
            None,
            Some(Ok(unreachable)),
        );
        assert!(!report.ok);
        assert_eq!(named_check(&report, "gemini_language").status, Skip);
        let connection = named_check(&report, "cdp_connection");
        assert_eq!(connection.status, Fail);
        let hint = connection.hint.as_deref().unwrap();
        assert!(hint.contains("--remote-debugging-port=9222"));
        assert!(hint.contains("--user-data-dir"));
        assert!(hint.contains("open -na \"Google Chrome\""));
        assert!(hint.contains("google-chrome --remote-debugging-port"));

        let mut tab_missing = ready_cdp(None);
        tab_missing.gemini_tab_found = false;
        tab_missing.probe = None;
        let mut dom_error = ready_cdp(None);
        dom_error.probe = None;
        dom_error.error = Some("DOM error".into());
        for cdp in [Ok(tab_missing), Ok(dom_error), Err("CDP error".into())] {
            let report = build_doctor_report(&options(false), healthy_gateway(), None, Some(cdp));
            assert!(!report.ok);
            assert_eq!(named_check(&report, "gemini_language").status, Skip);
        }
    }
}

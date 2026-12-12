mod checks;

use std::path::PathBuf;
use std::time::Duration;

use axum::http::uri::Authority;
use serde::{Deserialize, Serialize};

use crate::local_http::get_json;

use super::session::HealthResponse;
use super::{CdpProbeResult, probe_cdp_status};
use checks::{TunnelProbe, build_doctor_report};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoctorFormat {
    Text,
    Json,
}

#[derive(Clone, Debug)]
pub struct DoctorOptions {
    pub port: u16,
    pub cdp_port: u16,
    pub selectors_path: Option<PathBuf>,
    pub format: DoctorFormat,
    pub skip_cdp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl DoctorCheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    port: u16,
    cdp_port: u16,
    skip_cdp: bool,
    gateway: Option<HealthResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<TunnelProbe>,
    cdp: Option<CdpProbeResult>,
    checks: Vec<DoctorCheck>,
    next_steps: Vec<String>,
}

/// cloudflared binds its metrics server to the first free port in this range.
const CLOUDFLARED_METRICS_PORTS: std::ops::RangeInclusive<u16> = 20241..=20245;

/// Response of cloudflared's `/quicktunnel` metrics endpoint. Named tunnels
/// report an empty hostname.
#[derive(Deserialize)]
struct QuickTunnel {
    hostname: String,
}

fn https_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let raw_authority = rest.split(['/', '?', '#']).next()?;
    if raw_authority.contains(['@', '\\', '%']) {
        return None;
    }
    let authority: Authority = raw_authority.parse().ok()?;
    if authority.host().is_empty()
        || (authority.as_str() != authority.host() && authority.port_u16().is_none())
    {
        return None;
    }
    Some(format!("https://{authority}"))
}

async fn probe_cloudflared(port: u16) -> Option<TunnelProbe> {
    let tunnel: QuickTunnel = get_json(port, "/quicktunnel", Duration::from_millis(500))
        .await
        .ok()?;
    let hostname = tunnel.hostname.trim();
    Some(TunnelProbe {
        public_origin: (!hostname.is_empty())
            .then(|| https_origin(&format!("https://{hostname}")))
            .flatten(),
        metrics_port: port,
    })
}

async fn probe_local_tunnel() -> Option<TunnelProbe> {
    for port in CLOUDFLARED_METRICS_PORTS {
        if let Some(tunnel) = probe_cloudflared(port).await {
            return Some(tunnel);
        }
    }
    None
}

pub async fn run_doctor(opts: DoctorOptions) -> i32 {
    let health_res = get_json::<HealthResponse>(opts.port, "/health", Duration::from_secs(2))
        .await
        .map_err(|e| e.to_string());
    let (tunnel_res, cdp_res) = tokio::join!(probe_local_tunnel(), async {
        if opts.skip_cdp {
            None
        } else {
            Some(probe_cdp_status(opts.cdp_port, opts.selectors_path.as_deref()).await)
        }
    });
    let report = build_doctor_report(&opts, health_res, tunnel_res, cdp_res);

    match opts.format {
        DoctorFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        DoctorFormat::Text => print_text_report(&report),
    }

    if report.ok { 0 } else { 1 }
}

fn print_text_report(report: &DoctorReport) {
    for check in &report.checks {
        println!(
            "[{}] {}: {}",
            check.status.label(),
            check.name,
            check.detail
        );
        if let Some(hint) = &check.hint {
            println!("  Hint: {hint}");
        }
    }
    if report.ok {
        let warnings = report
            .checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Warn)
            .count();
        let ports = format!(
            "port={}, cdp_port={}, skip_cdp={}",
            report.port, report.cdp_port, report.skip_cdp
        );
        if warnings == 0 {
            println!("Summary: all active checks passed ({ports}).");
        } else {
            println!("Summary: all required checks passed ({ports}, warnings={warnings}).");
        }
    } else {
        let failures = report
            .checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Fail)
            .count();
        println!(
            "Summary: {failures} check(s) failed; resolve the Hint(s) above and re-run `webgemcli doctor`."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn serve_once(body: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            assert_eq!(request, "GET /quicktunnel HTTP/1.1\r\n");
            loop {
                request.clear();
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
                if request == "\r\n" {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        (port, server)
    }

    #[tokio::test]
    async fn cloudflared_probe_reports_the_quick_tunnel_https_origin() {
        let (port, server) = serve_once(r#"{"hostname":"quick-name.trycloudflare.com"}"#).await;
        let tunnel = probe_cloudflared(port).await.unwrap();
        assert_eq!(
            tunnel.public_origin.as_deref(),
            Some("https://quick-name.trycloudflare.com")
        );
        assert_eq!(tunnel.metrics_port, port);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cloudflared_probe_accepts_named_tunnels_and_rejects_bad_hostnames() {
        for body in [r#"{"hostname":""}"#, r#"{"hostname":"user@evil.example"}"#] {
            let (port, server) = serve_once(body).await;
            let tunnel = probe_cloudflared(port).await.unwrap();
            assert!(tunnel.public_origin.is_none(), "{body}");
            server.await.unwrap();
        }
        let (port, server) = serve_once(r#"{"tunnels":[]}"#).await;
        assert!(probe_cloudflared(port).await.is_none());
        server.await.unwrap();
    }

    #[test]
    fn https_origin_keeps_only_scheme_host_and_port() {
        assert_eq!(
            https_origin("HTTPS://public.example:8443/some/path?tag=private#fragment").as_deref(),
            Some("https://public.example:8443")
        );
        for bad in [
            "http://insecure.example",
            "https://account@invalid.example/",
            "https://",
        ] {
            assert!(https_origin(bad).is_none(), "{bad}");
        }
    }
}

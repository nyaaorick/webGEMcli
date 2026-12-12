use std::time::Duration;

use tokio::time::{sleep, timeout};

use crate::cdp::{CdpClient, CdpError};
use crate::gemini_dom::{DomError, DomSelectors, PageProbe, probe_page, probe_page_with_reply};
use crate::local_http::{LocalHttpError, get_json};

use super::session::TaskEnvelope;

const GRACE: Duration = Duration::from_secs(15);
const INITIAL_TIMEOUT: Duration = Duration::from_secs(3);
const RETRY_TIMEOUT: Duration = Duration::from_millis(2500);
const BACKOFF: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

pub(super) struct Observation<T> {
    pub(super) value: T,
    pub(super) recovered: bool,
}

async fn retry_read<T, E>(
    mut read: impl AsyncFnMut(bool, Duration) -> Result<T, E>,
    is_transient: impl Fn(&E) -> bool,
    timed_out: impl Fn(Duration) -> E,
) -> Result<Observation<T>, E> {
    let run = async {
        let mut result = timeout(INITIAL_TIMEOUT, read(false, INITIAL_TIMEOUT))
            .await
            .unwrap_or_else(|_| Err(timed_out(INITIAL_TIMEOUT)));
        let mut recovered = false;
        for delay in BACKOFF {
            if !result.as_ref().err().is_some_and(&is_transient) {
                break;
            }
            sleep(delay).await;
            result = timeout(RETRY_TIMEOUT, read(true, RETRY_TIMEOUT))
                .await
                .unwrap_or_else(|_| Err(timed_out(RETRY_TIMEOUT)));
            recovered = true;
        }
        result.map(|value| Observation { value, recovered })
    };
    timeout(GRACE, run)
        .await
        .unwrap_or_else(|_| Err(timed_out(GRACE)))
}

pub(super) async fn observe_task(
    port: u16,
    path: &str,
) -> Result<Observation<TaskEnvelope>, LocalHttpError> {
    // Keep the transport futures off the CLI stack while the watchdog awaits both.
    Box::pin(retry_read(
        async |_, limit| get_json(port, path, limit).await,
        |err| {
            matches!(
                err,
                LocalHttpError::Io(_)
                    | LocalHttpError::Timeout(_)
                    | LocalHttpError::HttpStatus {
                        status: 502..=504,
                        ..
                    }
            )
        },
        |limit| LocalHttpError::Timeout(limit.as_millis() as u64),
    ))
    .await
}

pub(super) async fn observe_page(
    cdp: &mut CdpClient,
    selectors: &DomSelectors,
) -> Result<Observation<PageProbe>, DomError> {
    observe_cdp(cdp, async |client| probe_page(client, selectors).await).await
}

pub(super) async fn observe_reply(
    cdp: &mut CdpClient,
    selectors: &DomSelectors,
) -> Result<Observation<(PageProbe, String)>, DomError> {
    observe_cdp(cdp, async |client| {
        probe_page_with_reply(client, selectors).await
    })
    .await
}

async fn observe_cdp<T>(
    cdp: &mut CdpClient,
    mut probe: impl AsyncFnMut(&CdpClient) -> Result<T, DomError>,
) -> Result<Observation<T>, DomError> {
    Box::pin(retry_read(
        async |reconnect, limit| {
            if reconnect {
                cdp.reconnect_for_observation(limit).await?;
            }
            probe(cdp).await
        },
        |err| matches!(err, DomError::Cdp(err) if err.is_connection_fault()),
        |limit| {
            DomError::Cdp(CdpError::Timeout {
                method: "Runtime.evaluate".into(),
                timeout_ms: limit.as_millis() as u64,
            })
        },
    ))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn cdp_reconnects_after_a_dropped_observation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}/devtools/page/original",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            for should_reply in [false, true] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let Message::Text(frame) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected a JSON CDP command");
                };
                let request: Value = serde_json::from_str(&frame).unwrap();
                assert_eq!(request["method"], "Runtime.evaluate");
                if !should_reply {
                    ws.close(None).await.unwrap();
                    continue;
                }
                let response = json!({
                    "id": request["id"],
                    "result": { "result": { "value": PageProbe {
                        url: "https://gemini.google.com/app/original".into(),
                        approval_card_visible: true,
                        ..Default::default()
                    }}}
                });
                ws.send(Message::Text(response.to_string().into()))
                    .await
                    .unwrap();
            }
        });
        let mut client = CdpClient::connect(&url, INITIAL_TIMEOUT).await.unwrap();
        let observation = observe_page(&mut client, &DomSelectors::default())
            .await
            .unwrap();
        assert!(observation.recovered);
        assert!(observation.value.approval_card_visible);
        assert_eq!(
            observation.value.url,
            "https://gemini.google.com/app/original"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_cdp_observation_stops_after_three_reconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}/devtools/page/original",
            listener.local_addr().unwrap()
        );
        let attempts = AtomicUsize::new(0);
        let server = async {
            let mut stalled = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let Message::Text(frame) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected a JSON CDP command");
                };
                let request: Value = serde_json::from_str(&frame).unwrap();
                assert_eq!(request["method"], "Runtime.evaluate");
                attempts.fetch_add(1, Ordering::Relaxed);
                stalled.push(ws);
            }
        };
        let client = async {
            let mut client = CdpClient::connect(&url, INITIAL_TIMEOUT).await.unwrap();
            let started = Instant::now();
            let result = observe_page(&mut client, &DomSelectors::default()).await;
            assert!(matches!(
                result,
                Err(DomError::Cdp(CdpError::Timeout {
                    timeout_ms: 2500,
                    ..
                }))
            ));
            assert!(started.elapsed() <= GRACE);
        };
        tokio::select! {
            _ = server => panic!("CDP fixture stopped unexpectedly"),
            _ = client => {}
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn gateway_retries_a_truncated_get_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let path = "/local/tasks/task-test/wait";
        let server = tokio::spawn(async move {
            let body = json!({
                "seq": 1,
                "task": {
                    "task_id": "task-test", "mode": "new", "status": "pending",
                    "prompt": "Test", "created_at": "", "updated_at": ""
                },
                "mcp_heartbeat": {
                    "in_flight_calls": 0, "total_calls_for_task": 0, "recent_tools": []
                }
            })
            .to_string();
            for complete in [false, true] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                let len = stream.read(&mut buf).await.unwrap();
                let request = std::str::from_utf8(&buf[..len]).unwrap();
                assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                let payload = if complete { body.as_str() } else { "{" };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let observation = observe_task(port, path).await.unwrap();
        assert!(observation.recovered);
        assert_eq!(observation.value.task.task_id, "task-test");
        server.await.unwrap();
    }
}

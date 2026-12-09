use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use proxy_domain::{FlowTiming, StreamDirection, StreamFrameKind, WsStreamDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::proxy::{ProxyRuntimeState, now_unix_ms, wait_for_shutdown};

const WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const WS_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const WS_PUMP_BUF_SIZE: usize = 16 * 1024;

/// Return `true` if `headers` represent an HTTP/1.1 WebSocket upgrade request
/// (`Connection` contains `upgrade` and `Upgrade` contains `websocket`, ASCII case-insensitive).
#[must_use]
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_conn_upgrade = headers.get_all(header::CONNECTION).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
    });
    if !has_conn_upgrade {
        return false;
    }
    headers.get_all(header::UPGRADE).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        })
    })
}

/// Return `true` if a response `Content-Type` header is `text/event-stream` (ASCII case-insensitive).
#[must_use]
pub fn is_sse_content_type(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
    })
}

pub struct WsBridgeCtx {
    pub flow_id: Option<u64>,
    pub started_at: Instant,
    pub ttfb_at: Instant,
    pub dns_connect_ms: u64,
    pub ttfb_ms: u64,
    pub state: Arc<ProxyRuntimeState>,
    pub shutdown_rx: watch::Receiver<bool>,
}

/// Bridge an upgraded downstream WebSocket connection and upstream WebSocket connection,
/// relaying raw bytes bidirectionally with zero stall while decoding RFC 6455 frames live
/// into `FlowStore`.
pub async fn bridge_websocket(
    downstream_on_upgrade: OnUpgrade,
    upstream_on_upgrade: OnUpgrade,
    ctx: WsBridgeCtx,
) {
    let mut upgrade_shutdown = ctx.shutdown_rx.clone();
    let upgrades = tokio::select! {
        res = tokio::time::timeout(WS_UPGRADE_TIMEOUT, async {
            tokio::join!(downstream_on_upgrade, upstream_on_upgrade)
        }) => Some(res),
        () = wait_for_shutdown(&mut upgrade_shutdown) => None,
    };

    let Some(upgrades) = upgrades else {
        finish_ws_flow(
            &ctx,
            Some("websocket closed: listener shut down".to_string()),
        );
        return;
    };

    let (down_upgraded, up_upgraded) = match upgrades {
        Ok((Ok(down), Ok(up))) => (down, up),
        Ok((Err(err), _)) => {
            finish_ws_flow(
                &ctx,
                Some(format!("downstream websocket upgrade failed: {err}")),
            );
            return;
        }
        Ok((_, Err(err))) => {
            finish_ws_flow(
                &ctx,
                Some(format!("upstream websocket upgrade failed: {err}")),
            );
            return;
        }
        Err(_) => {
            finish_ws_flow(&ctx, Some("websocket upgrade timed out".to_string()));
            return;
        }
    };

    bridge_ws_io_with_timeout(
        TokioIo::new(down_upgraded),
        TokioIo::new(up_upgraded),
        ctx,
        WS_HALF_CLOSE_DRAIN_TIMEOUT,
    )
    .await;
}

pub(crate) async fn bridge_ws_io_with_timeout<D, U>(
    down_io: D,
    up_io: U,
    ctx: WsBridgeCtx,
    drain_timeout: Duration,
) where
    D: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut down_r, mut down_w) = tokio::io::split(down_io);
    let (mut up_r, mut up_w) = tokio::io::split(up_io);
    let saw_close = AtomicBool::new(false);

    let bridge_err = {
        let c2s = pump_ws_direction(
            &mut down_r,
            &mut up_w,
            StreamDirection::ClientToServer,
            ctx.flow_id,
            &ctx.state,
            &saw_close,
        );
        let s2c = pump_ws_direction(
            &mut up_r,
            &mut down_w,
            StreamDirection::ServerToClient,
            ctx.flow_id,
            &ctx.state,
            &saw_close,
        );
        tokio::pin!(c2s);
        tokio::pin!(s2c);

        let mut shutdown_rx = ctx.shutdown_rx.clone();
        let (err1, err2) = tokio::select! {
            r1 = &mut c2s => {
                let r2 = tokio::select! {
                    res = tokio::time::timeout(drain_timeout, &mut s2c) => res.ok(),
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                };
                (r1.1, r2.and_then(|r| r.1))
            }
            r2 = &mut s2c => {
                let r1 = tokio::select! {
                    res = tokio::time::timeout(drain_timeout, &mut c2s) => res.ok(),
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                };
                (r1.and_then(|r| r.1), r2.1)
            }
            () = wait_for_shutdown(&mut shutdown_rx) => (None, None),
        };

        if saw_close.load(Ordering::Relaxed) {
            None
        } else {
            err1.or(err2)
        }
    };

    drop((down_r, down_w, up_r, up_w));
    finish_ws_flow(&ctx, bridge_err);
}

async fn pump_ws_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    direction: StreamDirection,
    flow_id: Option<u64>,
    state: &ProxyRuntimeState,
    saw_close: &AtomicBool,
) -> (u64, Option<String>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; WS_PUMP_BUF_SIZE];
    let mut decoder = WsStreamDecoder::new();
    let mut local_seq = 1u32;
    let mut total_bytes = 0u64;
    let mut error = None;

    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                let _ = writer.shutdown().await;
                break;
            }
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                let chunk = &buf[..n];

                // Decode and append frames to in-memory FlowStore BEFORE forwarding bytes to the
                // peer so causal ordering (ClientToServer before echoed ServerToClient) is exact
                // and frames are immediately visible when the peer receives the bytes.
                if let Some(id) = flow_id {
                    let frames = decoder.feed(chunk, direction, now_unix_ms(), &mut local_seq);
                    if frames.iter().any(|f| f.kind == StreamFrameKind::WsClose) {
                        saw_close.store(true, Ordering::Relaxed);
                    }
                    let (req_delta, res_delta) = match direction {
                        StreamDirection::ClientToServer => (n as u64, 0),
                        StreamDirection::ServerToClient => (0, n as u64),
                    };
                    let _ = state
                        .store
                        .append_stream_frames_with_bytes(id, frames, req_delta, res_delta);
                }

                if let Err(err) = writer.write_all(chunk).await {
                    error = Some(err.to_string());
                    break;
                }
                if let Err(err) = writer.flush().await {
                    error = Some(err.to_string());
                    break;
                }
            }
            Err(err) => {
                error = Some(err.to_string());
                let _ = writer.shutdown().await;
                break;
            }
        }
    }

    (total_bytes, error)
}

fn finish_ws_flow(ctx: &WsBridgeCtx, error: Option<String>) {
    let Some(id) = ctx.flow_id else {
        return;
    };
    let total_ms = u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let transfer_ms = u64::try_from(ctx.ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let failed = error.is_some();
    if let Some(summary) = ctx.state.store.complete_flow(
        id,
        Some(StatusCode::SWITCHING_PROTOCOLS.as_u16()),
        total_ms,
        FlowTiming {
            dns_connect_ms: Some(ctx.dns_connect_ms),
            ttfb_ms: Some(ctx.ttfb_ms),
            transfer_ms: Some(transfer_ms),
            total_ms: Some(total_ms),
        },
        error,
        failed,
    ) {
        let _ = ctx.state.event_tx.send(summary);
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use flow_store::NewFlowInput;
    use proxy_domain::{FlowKind, FlowState};
    use tokio::io::ReadBuf;

    use super::*;
    use crate::{ProxyServer, ProxyServerConfig};

    struct ErrorAfterBytesIo {
        initial: Vec<u8>,
        pos: usize,
        err_kind: io::ErrorKind,
    }

    impl AsyncRead for ErrorAfterBytesIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.initial.len() {
                let take = (self.initial.len() - self.pos).min(buf.remaining());
                buf.put_slice(&self.initial[self.pos..self.pos + take]);
                self.pos += take;
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(io::Error::new(
                self.err_kind,
                "simulated mid-stream connection reset",
            )))
        }
    }

    impl AsyncWrite for ErrorAfterBytesIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn start_test_server(
        label: &str,
    ) -> Result<(ProxyServer, std::path::PathBuf), Box<dyn std::error::Error + Send + Sync>> {
        let dir = std::env::temp_dir().join(format!(
            "netpane-ws-unit-{label}-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(dir.clone()),
            ca_dir: Some(dir.join("ca")),
            ..ProxyServerConfig::default()
        })
        .await?;
        Ok((server, dir))
    }

    #[tokio::test]
    async fn half_close_websocket_completes_within_grace_bound_without_hanging()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (server, dir) = start_test_server("half-close").await?;
        let state = server.state_for_tests();
        let flow_id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "ws".to_string(),
            host: "ws.halfclose.test".to_string(),
            port: 80,
            path: "/stream".to_string(),
            client_addr: "127.0.0.1:50000".to_string(),
            started_at_ms: now_unix_ms(),
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        let _ = state.store.set_stream_kind(flow_id, "websocket");

        let (mut client_end, down_io) = tokio::io::duplex(4096);
        let (_server_end_kept_open, up_io) = tokio::io::duplex(4096);

        let now = Instant::now();
        let ctx = WsBridgeCtx {
            flow_id: Some(flow_id),
            started_at: now,
            ttfb_at: now,
            dns_connect_ms: 1,
            ttfb_ms: 2,
            state: Arc::clone(&state),
            shutdown_rx: state.shutdown_tx.subscribe(),
        };

        // Client sends one unmasked text frame then closes its write half; server never sends FIN.
        client_end.write_all(&[0x81, 0x02, b'h', b'i']).await?;
        client_end.shutdown().await?;

        let started = Instant::now();
        bridge_ws_io_with_timeout(down_io, up_io, ctx, Duration::from_millis(120)).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(800),
            "half-close bridge should complete within grace bound, took {elapsed:?}"
        );
        let summary = state.store.get_summary(flow_id)?;
        assert_eq!(summary.state, FlowState::Completed);
        assert_eq!(summary.stream_frame_count, 1);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn mid_stream_io_error_propagates_unless_clean_ws_close_seen()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (server, dir) = start_test_server("mid-err").await?;
        let state = server.state_for_tests();

        // 1. Mid-stream error after text bytes with NO WsClose -> FlowState::Failed
        let flow_err_id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "ws".to_string(),
            host: "ws.err.test".to_string(),
            port: 80,
            path: "/err".to_string(),
            client_addr: "127.0.0.1:50001".to_string(),
            started_at_ms: now_unix_ms(),
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        let (_client_open, down_io) = tokio::io::duplex(4096);
        let up_err_io = ErrorAfterBytesIo {
            initial: vec![0x81, 0x05, b'h', b'e', b'l', b'l', b'o'],
            pos: 0,
            err_kind: io::ErrorKind::ConnectionReset,
        };
        let now = Instant::now();
        bridge_ws_io_with_timeout(
            down_io,
            up_err_io,
            WsBridgeCtx {
                flow_id: Some(flow_err_id),
                started_at: now,
                ttfb_at: now,
                dns_connect_ms: 1,
                ttfb_ms: 2,
                state: Arc::clone(&state),
                shutdown_rx: state.shutdown_tx.subscribe(),
            },
            Duration::from_millis(80),
        )
        .await;
        let err_summary = state.store.get_summary(flow_err_id)?;
        assert_eq!(err_summary.state, FlowState::Failed);
        assert!(
            err_summary
                .error
                .as_deref()
                .is_some_and(|e| e.contains("simulated mid-stream connection reset"))
        );

        // 2. Teardown error AFTER a clean WsClose frame -> FlowState::Completed (no false error)
        let flow_close_id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "ws".to_string(),
            host: "ws.close.test".to_string(),
            port: 80,
            path: "/close".to_string(),
            client_addr: "127.0.0.1:50002".to_string(),
            started_at_ms: now_unix_ms(),
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        let (_client_open2, down_io2) = tokio::io::duplex(4096);
        // Server sends text + WsClose(1000), then resets socket
        let up_close_io = ErrorAfterBytesIo {
            initial: vec![0x81, 0x02, b'o', b'k', 0x88, 0x02, 0x03, 0xE8],
            pos: 0,
            err_kind: io::ErrorKind::ConnectionReset,
        };
        bridge_ws_io_with_timeout(
            down_io2,
            up_close_io,
            WsBridgeCtx {
                flow_id: Some(flow_close_id),
                started_at: now,
                ttfb_at: now,
                dns_connect_ms: 1,
                ttfb_ms: 2,
                state: Arc::clone(&state),
                shutdown_rx: state.shutdown_tx.subscribe(),
            },
            Duration::from_millis(80),
        )
        .await;
        let close_summary = state.store.get_summary(flow_close_id)?;
        assert_eq!(close_summary.state, FlowState::Completed);
        assert_eq!(close_summary.error, None);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use http::{HeaderName, HeaderValue, Response, StatusCode, Version, header};
use proxy_domain::{NetworkPresetId, ThrottleProfile};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;

use crate::tee_body::ProxyBody;

const MAX_SLICE_BYTES: usize = 4096;
const MAX_LIVE_UNNOTIFIED_SLEEP_SECS: f64 = 0.05;

static PRNG_STATE: OnceLock<AtomicU64> = OnceLock::new();

fn next_rand_u64() -> u64 {
    let cell = PRNG_STATE.get_or_init(|| {
        let mut seed_bytes = [0u8; 8];
        if getrandom::fill(&mut seed_bytes).is_err() {
            seed_bytes = [0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15];
        }
        let seed = u64::from_le_bytes(seed_bytes);
        AtomicU64::new(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    });
    // Lock-free splitmix64 step over an atomic counter
    let mut z = cell.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleDropReason {
    Offline,
    PacketLoss,
}

impl ThrottleDropReason {
    #[must_use]
    pub const fn header_value(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::PacketLoss => "packet_loss",
        }
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Offline => "503 Service Unavailable: simulated offline network condition",
            Self::PacketLoss => "503 Service Unavailable: simulated network packet loss",
        }
    }
}

/// Evaluate whether an active `ThrottleProfile` should drop this request with `503`.
#[must_use]
pub fn check_drop(profile: &ThrottleProfile) -> Option<ThrottleDropReason> {
    if !profile.enabled {
        return None;
    }
    if profile.preset == NetworkPresetId::Offline {
        return Some(ThrottleDropReason::Offline);
    }
    if profile.packet_loss_pct >= 100 {
        return Some(ThrottleDropReason::PacketLoss);
    }
    if profile.packet_loss_pct > 0 && (next_rand_u64() % 100) < u64::from(profile.packet_loss_pct) {
        return Some(ThrottleDropReason::PacketLoss);
    }
    None
}

/// Compute simulated latency delay (`latency_ms + uniform(0..=jitter_ms)`) for an active profile.
#[must_use]
pub fn compute_delay_ms(profile: &ThrottleProfile) -> u64 {
    if !profile.enabled {
        return 0;
    }
    let jitter = if profile.jitter_ms > 0 {
        next_rand_u64() % (profile.jitter_ms.saturating_add(1))
    } else {
        0
    };
    profile.latency_ms.saturating_add(jitter)
}

pub struct ThrottledDropResponse {
    pub status: StatusCode,
    pub response_headers: Vec<(String, String)>,
    pub body_bytes: Vec<u8>,
    pub response: Response<ProxyBody>,
}

#[must_use]
pub fn build_throttled_drop_response(
    reason: ThrottleDropReason,
    downstream_is_h2: bool,
) -> ThrottledDropResponse {
    let status = StatusCode::SERVICE_UNAVAILABLE;
    let body_text = reason.message();
    let body_bytes = body_text.as_bytes().to_vec();
    let throttle_val = reason.header_value();

    let mut resp = Response::new(ProxyBody::full(body_bytes.clone()));
    *resp.status_mut() = status;
    *resp.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    resp.headers_mut().insert(
        HeaderName::from_static("x-netpane-throttle"),
        HeaderValue::from_static(throttle_val),
    );

    let response_headers = vec![
        (
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("content-length".to_string(), body_bytes.len().to_string()),
        ("x-netpane-throttle".to_string(), throttle_val.to_string()),
    ];

    ThrottledDropResponse {
        status,
        response_headers,
        body_bytes,
        response: resp,
    }
}

struct TokenBucket {
    kbps: u64,
    rate_bytes_per_sec: f64,
    max_burst_bytes: f64,
    refill_target_bytes: f64,
    tokens: f64,
    last_refill: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl std::fmt::Debug for TokenBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBucket")
            .field("kbps", &self.kbps)
            .field("rate_bytes_per_sec", &self.rate_bytes_per_sec)
            .field("tokens", &self.tokens)
            .finish_non_exhaustive()
    }
}

impl TokenBucket {
    fn new(kbps: u64) -> Self {
        let rate_bytes_per_sec = ((kbps as f64) * 1000.0 / 8.0).max(1.0);
        let max_burst_bytes = (rate_bytes_per_sec * 0.05).max(MAX_SLICE_BYTES as f64);
        let refill_target_bytes = (rate_bytes_per_sec * 0.032).clamp(64.0, MAX_SLICE_BYTES as f64);
        let initial_tokens = (rate_bytes_per_sec * 0.032).clamp(64.0, 2048.0);
        Self {
            kbps,
            rate_bytes_per_sec,
            max_burst_bytes,
            refill_target_bytes,
            tokens: initial_tokens,
            last_refill: tokio::time::Instant::now(),
            sleep: None,
        }
    }

    fn reconfigure(&mut self, kbps: u64) {
        if self.kbps == kbps {
            return;
        }
        let now = tokio::time::Instant::now();
        self.refill(now);
        let rate_bytes_per_sec = ((kbps as f64) * 1000.0 / 8.0).max(1.0);
        let max_burst_bytes = (rate_bytes_per_sec * 0.05).max(MAX_SLICE_BYTES as f64);
        let refill_target_bytes = (rate_bytes_per_sec * 0.032).clamp(64.0, MAX_SLICE_BYTES as f64);
        self.kbps = kbps;
        self.rate_bytes_per_sec = rate_bytes_per_sec;
        self.max_burst_bytes = max_burst_bytes;
        self.refill_target_bytes = refill_target_bytes;
        self.tokens = self.tokens.min(self.max_burst_bytes);
        self.sleep = None;
    }

    fn refill(&mut self, now: tokio::time::Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        if elapsed > 0.0 {
            self.tokens =
                (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.max_burst_bytes);
        }
    }

    fn poll_available(&mut self, cx: &mut Context<'_>, max_sleep_secs: Option<f64>) -> Poll<usize> {
        if let Some(sleep) = self.sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    self.sleep = None;
                }
            }
        }

        let now = tokio::time::Instant::now();
        self.refill(now);

        if self.tokens >= 1.0 {
            let allowed = (self.tokens.floor() as usize).clamp(1, MAX_SLICE_BYTES);
            return Poll::Ready(allowed);
        }

        let deficit = (self.refill_target_bytes - self.tokens).max(1.0);
        let mut wait_secs = (deficit / self.rate_bytes_per_sec).max(0.001);
        if let Some(cap) = max_sleep_secs {
            wait_secs = wait_secs.min(cap);
        }
        let deadline = now + Duration::from_secs_f64(wait_secs);
        let mut sleep = Box::pin(tokio::time::sleep_until(deadline));
        match sleep.as_mut().poll(cx) {
            Poll::Pending => {
                self.sleep = Some(sleep);
                Poll::Pending
            }
            Poll::Ready(()) => {
                let now2 = tokio::time::Instant::now();
                self.refill(now2);
                let allowed = (self.tokens.floor() as usize).clamp(1, MAX_SLICE_BYTES);
                Poll::Ready(allowed)
            }
        }
    }

    fn consume(&mut self, bytes: usize) {
        self.tokens -= bytes as f64;
    }
}

/// Token-bucket `AsyncRead + AsyncWrite` bandwidth shaper wrapping outbound `TcpStream`s.
/// Zero-overhead passthrough when no download/upload rate limit is enabled, and supports
/// live hot-reload / hot-disable when backed by a global `Arc<ArcSwap<ThrottleProfile>>`.
pub struct ThrottledIo<S> {
    inner: S,
    live_profile: Option<Arc<ArcSwap<ThrottleProfile>>>,
    live_notify: Option<Arc<Notify>>,
    read_notify_fut: Option<Pin<Box<OwnedNotified>>>,
    write_notify_fut: Option<Pin<Box<OwnedNotified>>>,
    read_bucket: Option<TokenBucket>,
    write_bucket: Option<TokenBucket>,
    read_scratch: Option<Box<[u8; MAX_SLICE_BYTES]>>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for ThrottledIo<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThrottledIo")
            .field("inner", &self.inner)
            .field("live", &self.live_profile.is_some())
            .field("read_bucket", &self.read_bucket)
            .field("write_bucket", &self.write_bucket)
            .finish_non_exhaustive()
    }
}

impl<S> ThrottledIo<S> {
    #[must_use]
    pub fn passthrough(inner: S) -> Self {
        Self {
            inner,
            live_profile: None,
            live_notify: None,
            read_notify_fut: None,
            write_notify_fut: None,
            read_bucket: None,
            write_bucket: None,
            read_scratch: None,
        }
    }

    #[must_use]
    pub fn new(inner: S, profile: &ThrottleProfile) -> Self {
        if !profile.enabled {
            return Self::passthrough(inner);
        }
        let read_bucket =
            (profile.download_kbps > 0).then(|| TokenBucket::new(profile.download_kbps));
        let write_bucket = (profile.upload_kbps > 0).then(|| TokenBucket::new(profile.upload_kbps));
        let read_scratch = read_bucket
            .is_some()
            .then(|| Box::new([0u8; MAX_SLICE_BYTES]));
        Self {
            inner,
            live_profile: None,
            live_notify: None,
            read_notify_fut: None,
            write_notify_fut: None,
            read_bucket,
            write_bucket,
            read_scratch,
        }
    }

    #[must_use]
    pub fn new_live(inner: S, live_profile: Arc<ArcSwap<ThrottleProfile>>) -> Self {
        Self::new_live_opt_notify(inner, live_profile, None)
    }

    #[must_use]
    pub fn new_live_with_notify(
        inner: S,
        live_profile: Arc<ArcSwap<ThrottleProfile>>,
        live_notify: Arc<Notify>,
    ) -> Self {
        Self::new_live_opt_notify(inner, live_profile, Some(live_notify))
    }

    fn new_live_opt_notify(
        inner: S,
        live_profile: Arc<ArcSwap<ThrottleProfile>>,
        live_notify: Option<Arc<Notify>>,
    ) -> Self {
        let initial = **live_profile.load();
        let read_bucket = (initial.enabled && initial.download_kbps > 0)
            .then(|| TokenBucket::new(initial.download_kbps));
        let write_bucket = (initial.enabled && initial.upload_kbps > 0)
            .then(|| TokenBucket::new(initial.upload_kbps));
        let read_scratch = read_bucket
            .is_some()
            .then(|| Box::new([0u8; MAX_SLICE_BYTES]));
        Self {
            inner,
            live_profile: Some(live_profile),
            live_notify,
            read_notify_fut: None,
            write_notify_fut: None,
            read_bucket,
            write_bucket,
            read_scratch,
        }
    }

    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ThrottledIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let max_sleep = if this.live_profile.is_some() && this.live_notify.is_none() {
            Some(MAX_LIVE_UNNOTIFIED_SLEEP_SECS)
        } else {
            None
        };

        let allowed = loop {
            let live_kbps = if let Some(ref live) = this.live_profile {
                let prof = **live.load();
                let kbps = if prof.enabled { prof.download_kbps } else { 0 };
                if kbps == 0 {
                    if let Some(bucket) = this.read_bucket.as_mut() {
                        bucket.sleep = None;
                    }
                    this.read_notify_fut = None;
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                match this.read_bucket.as_mut() {
                    Some(bucket) => bucket.reconfigure(kbps),
                    None => this.read_bucket = Some(TokenBucket::new(kbps)),
                }
                if this.read_scratch.is_none() {
                    this.read_scratch = Some(Box::new([0u8; MAX_SLICE_BYTES]));
                }
                Some(kbps)
            } else {
                None
            };

            let Some(bucket) = this.read_bucket.as_mut() else {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            };

            match bucket.poll_available(cx, max_sleep) {
                Poll::Ready(n) => {
                    this.read_notify_fut = None;
                    break n;
                }
                Poll::Pending => {
                    if let (Some(live), Some(notify)) =
                        (this.live_profile.as_ref(), this.live_notify.as_ref())
                    {
                        let fut = this
                            .read_notify_fut
                            .get_or_insert_with(|| Box::pin(Arc::clone(notify).notified_owned()));
                        if fut.as_mut().poll(cx).is_ready() {
                            this.read_notify_fut = None;
                            continue;
                        }
                        let after = **live.load();
                        let after_kbps = if after.enabled {
                            after.download_kbps
                        } else {
                            0
                        };
                        if Some(after_kbps) != live_kbps {
                            this.read_notify_fut = None;
                            continue;
                        }
                    }
                    return Poll::Pending;
                }
            }
        };

        let (Some(bucket), Some(scratch)) = (this.read_bucket.as_mut(), this.read_scratch.as_mut())
        else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };

        let cap = allowed.min(buf.remaining()).min(MAX_SLICE_BYTES);
        let mut sub_buf = ReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut sub_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let n = sub_buf.filled().len();
                if n > 0 {
                    bucket.consume(n);
                    buf.put_slice(&scratch[..n]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ThrottledIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let max_sleep = if this.live_profile.is_some() && this.live_notify.is_none() {
            Some(MAX_LIVE_UNNOTIFIED_SLEEP_SECS)
        } else {
            None
        };

        let allowed = loop {
            let live_kbps = if let Some(ref live) = this.live_profile {
                let prof = **live.load();
                let kbps = if prof.enabled { prof.upload_kbps } else { 0 };
                if kbps == 0 {
                    if let Some(bucket) = this.write_bucket.as_mut() {
                        bucket.sleep = None;
                    }
                    this.write_notify_fut = None;
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                match this.write_bucket.as_mut() {
                    Some(bucket) => bucket.reconfigure(kbps),
                    None => this.write_bucket = Some(TokenBucket::new(kbps)),
                }
                Some(kbps)
            } else {
                None
            };

            let Some(bucket) = this.write_bucket.as_mut() else {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            };

            match bucket.poll_available(cx, max_sleep) {
                Poll::Ready(n) => {
                    this.write_notify_fut = None;
                    break n;
                }
                Poll::Pending => {
                    if let (Some(live), Some(notify)) =
                        (this.live_profile.as_ref(), this.live_notify.as_ref())
                    {
                        let fut = this
                            .write_notify_fut
                            .get_or_insert_with(|| Box::pin(Arc::clone(notify).notified_owned()));
                        if fut.as_mut().poll(cx).is_ready() {
                            this.write_notify_fut = None;
                            continue;
                        }
                        let after = **live.load();
                        let after_kbps = if after.enabled { after.upload_kbps } else { 0 };
                        if Some(after_kbps) != live_kbps {
                            this.write_notify_fut = None;
                            continue;
                        }
                    }
                    return Poll::Pending;
                }
            }
        };

        let Some(bucket) = this.write_bucket.as_mut() else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };

        let cap = allowed.min(buf.len()).min(MAX_SLICE_BYTES);
        match Pin::new(&mut this.inner).poll_write(cx, &buf[..cap]) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    bucket.consume(n);
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn token_bucket_shapes_500kbps_within_8_percent() -> io::Result<()> {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let profile = ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Custom,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 500, // 62,500 B/s
            upload_kbps: 0,
            packet_loss_pct: 0,
        };
        let mut throttled_reader = ThrottledIo::new(server, &profile);

        let payload = vec![0x5Au8; 125_000];
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await?;
            client.shutdown().await?;
            Ok::<_, io::Error>(())
        });

        let started = tokio::time::Instant::now();
        let mut received = Vec::with_capacity(125_000);
        throttled_reader.read_to_end(&mut received).await?;
        let elapsed = started.elapsed().as_secs_f64();

        writer.await.map_err(io::Error::other)??;
        assert_eq!(received.len(), 125_000);
        // Expected: 125,000 / 62,500 = 2.00s; ±8% = [1.84s, 2.16s]
        assert!(
            (1.84..=2.16).contains(&elapsed),
            "expected 500 kbps transfer of 125,000 bytes in 1.84..=2.16s, got {elapsed:.3}s"
        );
        Ok(())
    }

    #[test]
    fn offline_and_100pct_loss_always_drop() {
        let offline = proxy_domain::preset_profile(NetworkPresetId::Offline);
        assert_eq!(check_drop(&offline), Some(ThrottleDropReason::Offline));

        let loss100 = ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Custom,
            packet_loss_pct: 100,
            ..ThrottleProfile::default()
        };
        assert_eq!(check_drop(&loss100), Some(ThrottleDropReason::PacketLoss));

        let disabled = ThrottleProfile {
            enabled: false,
            preset: NetworkPresetId::Offline,
            packet_loss_pct: 100,
            ..ThrottleProfile::default()
        };
        assert_eq!(check_drop(&disabled), None);
    }

    #[tokio::test]
    async fn live_hot_disable_from_1kbps_finishes_queued_transfer_under_250ms() -> io::Result<()> {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let initial = ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Custom,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 1, // 125 B/s -> 64 KiB would take > 500 seconds without hot-disable
            upload_kbps: 0,
            packet_loss_pct: 0,
        };
        let live = Arc::new(ArcSwap::from_pointee(initial));
        let notify = Arc::new(Notify::new());
        let mut throttled_reader =
            ThrottledIo::new_live_with_notify(server, Arc::clone(&live), Arc::clone(&notify));

        let payload = vec![0xA5u8; 64 * 1024];
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await?;
            client.shutdown().await?;
            Ok::<_, io::Error>(())
        });

        let live_disabler = Arc::clone(&live);
        let notify_disabler = Arc::clone(&notify);
        let disabled_at_tx = tokio::sync::oneshot::channel::<tokio::time::Instant>();
        let (tx, rx) = disabled_at_tx;
        tokio::spawn(async move {
            // Let the reader consume initial burst and enter the 1 kbps sleep timer
            tokio::time::sleep(Duration::from_millis(40)).await;
            let t = tokio::time::Instant::now();
            live_disabler.store(Arc::new(ThrottleProfile::default()));
            notify_disabler.notify_waiters();
            let _ = tx.send(t);
        });

        let mut received = Vec::with_capacity(64 * 1024);
        throttled_reader.read_to_end(&mut received).await?;
        let disabled_at = rx.await.map_err(io::Error::other)?;
        let finish_after_disable = disabled_at.elapsed();

        writer.await.map_err(io::Error::other)??;
        assert_eq!(received.len(), 64 * 1024);
        assert!(
            finish_after_disable < Duration::from_millis(250),
            "expected queued 1 kbps transfer to finish in <250ms after hot-disable, took {finish_after_disable:?}"
        );
        Ok(())
    }
}

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flate2::{Decompress, DecompressError, FlushDecompress, Status};
use flow_store::{BodyPart, FlowStore};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use pin_project_lite::pin_project;
use proxy_domain::{FlowId, FlowRowSummary, FlowTiming, SseStreamDecoder, StreamFrameRecord};
use tokio::sync::broadcast;

const SSE_INFLATE_SCRATCH_BYTES: usize = 16 * 1024;
const SSE_MAX_INFLATE_PER_CHUNK: usize = 1024 * 1024;
const SSE_MAX_GZIP_HEADER_BYTES: usize = 16 * 1024;

fn tee_now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

enum GzipPhase {
    Header(Vec<u8>),
    Body(Decompress),
    Trailer { remaining: usize },
    Disabled,
}

enum DeflatePhase {
    Auto { pending: Vec<u8> },
    Active(Decompress),
    Disabled,
}

enum SseInflateMode {
    Identity,
    Gzip(GzipPhase),
    Deflate(DeflatePhase),
}

fn parse_gzip_header_len(buf: &[u8]) -> Result<Option<usize>, ()> {
    if buf.len() < 10 {
        return Ok(None);
    }
    if buf[0] != 0x1f || buf[1] != 0x8b || buf[2] != 0x08 {
        return Err(());
    }
    let flg = buf[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        let xlen = usize::from(u16::from_le_bytes([buf[pos], buf[pos + 1]]));
        pos = pos.saturating_add(2).saturating_add(xlen);
        if buf.len() < pos {
            return Ok(None);
        }
    }
    if (flg & 0x08) != 0 {
        let Some(rel) = buf[pos..].iter().position(|&b| b == 0) else {
            return Ok(None);
        };
        pos = pos.saturating_add(rel).saturating_add(1);
    }
    if (flg & 0x10) != 0 {
        let Some(rel) = buf[pos..].iter().position(|&b| b == 0) else {
            return Ok(None);
        };
        pos = pos.saturating_add(rel).saturating_add(1);
    }
    if (flg & 0x02) != 0 {
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        pos = pos.saturating_add(2);
    }
    Ok(Some(pos))
}

fn inflate_chunk_bounded(
    decomp: &mut Decompress,
    input: &[u8],
    produced_total: &mut usize,
    mut on_plain: impl FnMut(&[u8]),
) -> Result<(usize, Status), DecompressError> {
    let mut in_pos = 0usize;
    let mut scratch = [0u8; SSE_INFLATE_SCRATCH_BYTES];
    loop {
        if *produced_total >= SSE_MAX_INFLATE_PER_CHUNK {
            return Ok((in_pos, Status::Ok));
        }
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let status = decomp.decompress(&input[in_pos..], &mut scratch, FlushDecompress::Sync)?;
        let consumed = usize::try_from(decomp.total_in().saturating_sub(before_in)).unwrap_or(0);
        let written = usize::try_from(decomp.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);
        if written > 0 {
            *produced_total = produced_total.saturating_add(written);
            on_plain(&scratch[..written]);
        }
        match status {
            Status::StreamEnd => return Ok((in_pos, status)),
            Status::Ok | Status::BufError => {
                if (consumed == 0 && written == 0)
                    || (in_pos >= input.len() && written < scratch.len())
                {
                    return Ok((in_pos, status));
                }
            }
        }
    }
}

pub struct SseTeeCtx {
    pub decoder: SseStreamDecoder,
    pub next_seq: u32,
    inflate: SseInflateMode,
}

impl SseTeeCtx {
    #[must_use]
    pub fn new(content_encoding: Option<&str>) -> Self {
        let encodings: Vec<String> = content_encoding
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "identity")
            .collect();
        let inflate = match encodings.as_slice() {
            [enc] if enc == "gzip" || enc == "x-gzip" => {
                SseInflateMode::Gzip(GzipPhase::Header(Vec::new()))
            }
            [enc] if enc == "deflate" => SseInflateMode::Deflate(DeflatePhase::Auto {
                pending: Vec::new(),
            }),
            _ => SseInflateMode::Identity,
        };
        Self {
            decoder: SseStreamDecoder::new(),
            next_seq: 1,
            inflate,
        }
    }

    pub fn feed_wire_chunk(
        &mut self,
        data: &[u8],
        timestamp_unix_ms: u64,
    ) -> Vec<StreamFrameRecord> {
        if data.is_empty() {
            return Vec::new();
        }
        match &mut self.inflate {
            SseInflateMode::Identity => {
                self.decoder
                    .feed(data, timestamp_unix_ms, &mut self.next_seq)
            }
            SseInflateMode::Gzip(phase) => {
                let mut frames = Vec::new();
                let mut offset = 0usize;
                let mut produced_total = 0usize;
                while offset < data.len() && produced_total < SSE_MAX_INFLATE_PER_CHUNK {
                    match phase {
                        GzipPhase::Disabled => break,
                        GzipPhase::Trailer { remaining } => {
                            let skip = (*remaining).min(data.len() - offset);
                            offset += skip;
                            *remaining -= skip;
                            if *remaining == 0 {
                                *phase = GzipPhase::Header(Vec::new());
                            }
                        }
                        GzipPhase::Header(hdr) => {
                            let prev_len = hdr.len();
                            let room = SSE_MAX_GZIP_HEADER_BYTES.saturating_sub(prev_len);
                            if room == 0 {
                                *phase = GzipPhase::Disabled;
                                break;
                            }
                            let take = room.min(data.len() - offset);
                            hdr.extend_from_slice(&data[offset..offset + take]);
                            match parse_gzip_header_len(hdr) {
                                Ok(Some(hdr_len)) => {
                                    let consumed = hdr_len.saturating_sub(prev_len);
                                    offset += consumed;
                                    *phase = GzipPhase::Body(Decompress::new(false));
                                }
                                Ok(None) => {
                                    offset += take;
                                    if hdr.len() >= SSE_MAX_GZIP_HEADER_BYTES {
                                        *phase = GzipPhase::Disabled;
                                    }
                                }
                                Err(()) => {
                                    *phase = GzipPhase::Disabled;
                                }
                            }
                        }
                        GzipPhase::Body(decomp) => {
                            let decoder = &mut self.decoder;
                            let next_seq = &mut self.next_seq;
                            match inflate_chunk_bounded(
                                decomp,
                                &data[offset..],
                                &mut produced_total,
                                |plain| {
                                    frames.extend(decoder.feed(plain, timestamp_unix_ms, next_seq));
                                },
                            ) {
                                Ok((consumed, Status::StreamEnd)) => {
                                    offset += consumed;
                                    *phase = GzipPhase::Trailer { remaining: 8 };
                                }
                                Ok((consumed, _)) => {
                                    offset += consumed;
                                    if consumed == 0 {
                                        break;
                                    }
                                }
                                Err(_) => {
                                    *phase = GzipPhase::Disabled;
                                }
                            }
                        }
                    }
                }
                frames
            }
            SseInflateMode::Deflate(phase) => {
                let mut frames = Vec::new();
                let mut produced_total = 0usize;
                match phase {
                    DeflatePhase::Disabled => {}
                    DeflatePhase::Auto { pending } => {
                        pending.extend_from_slice(data);
                        if pending.len() < 2 {
                            return frames;
                        }
                        let buffered = std::mem::take(pending);
                        let mut zlib = Decompress::new(true);
                        let mut zlib_plain = Vec::new();
                        let mut zlib_produced = 0usize;
                        if inflate_chunk_bounded(
                            &mut zlib,
                            &buffered,
                            &mut zlib_produced,
                            |plain| {
                                zlib_plain.extend_from_slice(plain);
                            },
                        )
                        .is_ok()
                        {
                            if !zlib_plain.is_empty() {
                                frames.extend(self.decoder.feed(
                                    &zlib_plain,
                                    timestamp_unix_ms,
                                    &mut self.next_seq,
                                ));
                            }
                            *phase = DeflatePhase::Active(zlib);
                        } else {
                            let mut raw = Decompress::new(false);
                            let decoder = &mut self.decoder;
                            let next_seq = &mut self.next_seq;
                            if inflate_chunk_bounded(
                                &mut raw,
                                &buffered,
                                &mut produced_total,
                                |plain| {
                                    frames.extend(decoder.feed(plain, timestamp_unix_ms, next_seq));
                                },
                            )
                            .is_ok()
                            {
                                *phase = DeflatePhase::Active(raw);
                            } else {
                                *phase = DeflatePhase::Disabled;
                            }
                        }
                    }
                    DeflatePhase::Active(decomp) => {
                        let decoder = &mut self.decoder;
                        let next_seq = &mut self.next_seq;
                        if inflate_chunk_bounded(decomp, data, &mut produced_total, |plain| {
                            frames.extend(decoder.feed(plain, timestamp_unix_ms, next_seq));
                        })
                        .is_err()
                        {
                            *phase = DeflatePhase::Disabled;
                        }
                    }
                }
                frames
            }
        }
    }
}

pub struct ResponseFinishCtx {
    pub store: Arc<FlowStore>,
    pub flow_id: FlowId,
    pub started_at: Instant,
    pub ttfb_at: Instant,
    pub dns_connect_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub status_code: u16,
    pub app_radar: Option<Arc<crate::app_radar::AppRadarTracker>>,
    pub event_tx: broadcast::Sender<FlowRowSummary>,
}

fn finish_response(ctx: ResponseFinishCtx, error: Option<String>) {
    let total_ms = u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let transfer_ms = u64::try_from(ctx.ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let failed = error.is_some();
    let timing = FlowTiming {
        dns_connect_ms: ctx.dns_connect_ms,
        ttfb_ms: ctx.ttfb_ms,
        transfer_ms: Some(transfer_ms),
        total_ms: Some(total_ms),
    };
    if let Some(summary) = ctx.store.complete_flow(
        ctx.flow_id,
        Some(ctx.status_code),
        total_ms,
        timing,
        error,
        failed,
    ) {
        if let Some(ref tracker) = ctx.app_radar
            && (summary.client_pid.is_some() || summary.client_app_id.is_some())
        {
            tracker.record_flow_bytes_with_app(
                summary.client_pid.unwrap_or(0),
                summary.client_app_id.as_deref(),
                summary.req_body_bytes.max(1),
                summary.res_body_bytes.max(1),
            );
        }
        let _ = ctx.event_tx.send(summary);
    }
}

pin_project! {
    /// Zero-stall poll-level tee stream that forwards every `Frame::data` and `Frame::trailers`
    /// immediately while teeing up to the FlowStore capture cap (16 MiB) into the blob arena
    /// and recording trailers into `FlowDetail`.
    pub struct TeeBody<B>
    where
        B: Body,
    {
        #[pin]
        inner: B,
        store: Arc<FlowStore>,
        flow_id: Option<FlowId>,
        part: BodyPart,
        eof_reached: bool,
        finish_ctx: Option<ResponseFinishCtx>,
        sse_ctx: Option<SseTeeCtx>,
    }

    impl<B> PinnedDrop for TeeBody<B>
    where
        B: Body,
    {
        fn drop(this: Pin<&mut Self>) {
            let projected = this.project();
            if let Some(ctx) = projected.finish_ctx.take() {
                if *projected.eof_reached || projected.inner.is_end_stream() {
                    finish_response(ctx, None);
                } else {
                    finish_response(ctx, Some("stream aborted before completion".to_string()));
                }
            }
        }
    }
}

impl<B: Body> TeeBody<B> {
    #[must_use]
    pub fn new_request(inner: B, store: Arc<FlowStore>, flow_id: Option<FlowId>) -> Self {
        let eof_reached = inner.is_end_stream();
        Self {
            inner,
            store,
            flow_id,
            part: BodyPart::Request,
            eof_reached,
            finish_ctx: None,
            sse_ctx: None,
        }
    }

    #[must_use]
    pub fn new_response(
        inner: B,
        store: Arc<FlowStore>,
        flow_id: Option<FlowId>,
        finish_ctx: Option<ResponseFinishCtx>,
    ) -> Self {
        Self::new_response_with_sse(inner, store, flow_id, finish_ctx, None)
    }

    #[must_use]
    pub fn new_response_with_sse(
        inner: B,
        store: Arc<FlowStore>,
        flow_id: Option<FlowId>,
        finish_ctx: Option<ResponseFinishCtx>,
        sse_ctx: Option<SseTeeCtx>,
    ) -> Self {
        let eof_reached = inner.is_end_stream();
        Self {
            inner,
            store,
            flow_id,
            part: BodyPart::Response,
            eof_reached,
            finish_ctx,
            sse_ctx,
        }
    }
}

impl<B> Body for TeeBody<B>
where
    B: Body<Data = Bytes>,
    B::Error: std::fmt::Display,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(flow_id) = *this.flow_id {
                    if let Some(data) = frame.data_ref() {
                        let _ = this.store.append_body_chunk(flow_id, *this.part, data);
                        if let Some(sse) = this.sse_ctx.as_mut() {
                            let frames = sse.feed_wire_chunk(data, tee_now_unix_ms());
                            if !frames.is_empty() {
                                let _ = this.store.append_stream_frames(flow_id, frames);
                            }
                        }
                    }
                    if let Some(trailers) = frame.trailers_ref() {
                        let pairs: Vec<(String, String)> = trailers
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_string(),
                                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                                )
                            })
                            .collect();
                        this.store.append_trailers(flow_id, *this.part, pairs);
                    }
                }
                // Trailers are always the terminal frame of an HTTP/1.1 or HTTP/2 body; hyper may
                // drop the body immediately after writing trailers without polling for None.
                if frame.is_trailers() {
                    *this.eof_reached = true;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                *this.eof_reached = true;
                if let Some(ctx) = this.finish_ctx.take() {
                    finish_response(ctx, Some(err.to_string()));
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                *this.eof_reached = true;
                if let Some(ctx) = this.finish_ctx.take() {
                    finish_response(ctx, None);
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Non-truncating streaming body used when mid-flight breakpoint buffering overflows
    /// `MAX_BREAKPOINT_BODY_BYTES`: yields the already-buffered `prefix`, then the triggering
    /// `next_frame`, and finally streams the live `remainder` `Incoming` body untouched.
    pub struct ChainedIncomingBody {
        prefix: Option<Bytes>,
        next_frame: Option<Frame<Bytes>>,
        #[pin]
        remainder: hyper::body::Incoming,
    }
}

impl ChainedIncomingBody {
    #[must_use]
    pub fn new(prefix: Bytes, next_frame: Frame<Bytes>, remainder: hyper::body::Incoming) -> Self {
        Self {
            prefix: if prefix.is_empty() {
                None
            } else {
                Some(prefix)
            },
            next_frame: Some(next_frame),
            remainder,
        }
    }
}

impl Body for ChainedIncomingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        if let Some(prefix) = this.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        if let Some(frame) = this.next_frame.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        this.remainder.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_none() && self.next_frame.is_none() && self.remainder.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let buffered = self.prefix.as_ref().map_or(0u64, |b| b.len() as u64)
            + self
                .next_frame
                .as_ref()
                .and_then(Frame::data_ref)
                .map_or(0u64, |b| b.len() as u64);
        let rem = self.remainder.size_hint();
        let mut out = SizeHint::new();
        out.set_lower(rem.lower().saturating_add(buffered));
        if let Some(upper) = rem.upper()
            && let Some(sum) = upper.checked_add(buffered)
        {
            out.set_upper(sum);
        }
        out
    }
}

pin_project! {
    #[project = ProxyBodyProj]
    pub enum ProxyBody {
        Full {
            #[pin]
            body: Full<Bytes>,
        },
        Tee {
            #[pin]
            body: TeeBody<hyper::body::Incoming>,
        },
        TeeChained {
            #[pin]
            body: TeeBody<ChainedIncomingBody>,
        },
    }
}

impl ProxyBody {
    #[must_use]
    pub fn full(bytes: impl Into<Bytes>) -> Self {
        Self::Full {
            body: Full::new(bytes.into()),
        }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self::Full {
            body: Full::new(Bytes::new()),
        }
    }

    #[must_use]
    pub fn tee(body: TeeBody<hyper::body::Incoming>) -> Self {
        Self::Tee { body }
    }

    #[must_use]
    pub fn tee_chained(body: TeeBody<ChainedIncomingBody>) -> Self {
        Self::TeeChained { body }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.project() {
            ProxyBodyProj::Full { body } => match body.poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
            },
            ProxyBodyProj::Tee { body } => body.poll_frame(cx),
            ProxyBodyProj::TeeChained { body } => body.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full { body } => body.is_end_stream(),
            Self::Tee { body } => body.is_end_stream(),
            Self::TeeChained { body } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full { body } => body.size_hint(),
            Self::Tee { body } => body.size_hint(),
            Self::TeeChained { body } => body.size_hint(),
        }
    }
}

pin_project! {
    /// Request body sent to upstream servers: either a zero-stall streaming `Incoming` body,
    /// an in-memory buffered/mutated `Full<Bytes>` body (used after request breakpoint pause),
    /// or a non-truncating `ChainedIncomingBody` when breakpoint buffering overflows 16 MiB.
    #[project = ProxyReqBodyProj]
    pub enum ProxyReqBody {
        Incoming {
            #[pin]
            body: hyper::body::Incoming,
        },
        Full {
            #[pin]
            body: Full<Bytes>,
        },
        Chained {
            #[pin]
            body: ChainedIncomingBody,
        },
    }
}

impl ProxyReqBody {
    #[must_use]
    pub fn incoming(body: hyper::body::Incoming) -> Self {
        Self::Incoming { body }
    }

    #[must_use]
    pub fn full(bytes: impl Into<Bytes>) -> Self {
        Self::Full {
            body: Full::new(bytes.into()),
        }
    }

    #[must_use]
    pub fn chained(
        prefix: Bytes,
        next_frame: Frame<Bytes>,
        remainder: hyper::body::Incoming,
    ) -> Self {
        Self::Chained {
            body: ChainedIncomingBody::new(prefix, next_frame, remainder),
        }
    }
}

impl Body for ProxyReqBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.project() {
            ProxyReqBodyProj::Incoming { body } => body.poll_frame(cx),
            ProxyReqBodyProj::Full { body } => match body.poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
            },
            ProxyReqBodyProj::Chained { body } => body.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Incoming { body } => body.is_end_stream(),
            Self::Full { body } => body.is_end_stream(),
            Self::Chained { body } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Incoming { body } => body.size_hint(),
            Self::Full { body } => body.size_hint(),
            Self::Chained { body } => body.size_hint(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

    use super::*;

    #[test]
    fn sse_tee_ctx_incrementally_inflates_gzip_with_split_header_and_flushed_chunks()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"event: token\nid: 1\ndata: hello\n\n")?;
        encoder.flush()?;
        let chunk1 = std::mem::take(encoder.get_mut());

        encoder.write_all(b"data: world\n\n")?;
        let chunk2 = encoder.finish()?;

        let mut ctx = SseTeeCtx::new(Some("gzip"));
        // Split the 10-byte gzip header across tiny slices to verify incremental header assembly.
        let mut live_frames = Vec::new();
        live_frames.extend(ctx.feed_wire_chunk(&chunk1[..4], 10));
        live_frames.extend(ctx.feed_wire_chunk(&chunk1[4..], 11));
        assert_eq!(live_frames.len(), 1);
        assert_eq!(live_frames[0].sse_event_name.as_deref(), Some("token"));
        assert_eq!(live_frames[0].sse_event_id.as_deref(), Some("1"));
        assert_eq!(live_frames[0].payload_utf8.as_deref(), Some("hello"));

        let second = ctx.feed_wire_chunk(&chunk2, 12);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].payload_utf8.as_deref(), Some("world"));
        Ok(())
    }

    #[test]
    fn sse_tee_ctx_incrementally_inflates_zlib_and_raw_deflate()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Standard zlib-wrapped deflate
        let mut z_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        z_enc.write_all(b"event: z\ndata: zlib-ok\n\n")?;
        z_enc.flush()?;
        let z_chunk = std::mem::take(z_enc.get_mut());
        let mut z_ctx = SseTeeCtx::new(Some("deflate"));
        let z_frames = z_ctx.feed_wire_chunk(&z_chunk, 20);
        assert_eq!(z_frames.len(), 1);
        assert_eq!(z_frames[0].sse_event_name.as_deref(), Some("z"));
        assert_eq!(z_frames[0].payload_utf8.as_deref(), Some("zlib-ok"));

        // 2. Raw RFC 1951 deflate fallback
        let mut raw_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        raw_enc.write_all(b"event: r\ndata: raw-ok\n\n")?;
        raw_enc.flush()?;
        let raw_chunk = std::mem::take(raw_enc.get_mut());
        let mut raw_ctx = SseTeeCtx::new(Some("deflate"));
        let raw_frames = raw_ctx.feed_wire_chunk(&raw_chunk, 21);
        assert_eq!(raw_frames.len(), 1);
        assert_eq!(raw_frames[0].sse_event_name.as_deref(), Some("r"));
        assert_eq!(raw_frames[0].payload_utf8.as_deref(), Some("raw-ok"));
        Ok(())
    }
}

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

pub const MAX_FRAME_PREVIEW_BYTES: usize = 65_536;
pub const MAX_WS_MESSAGE_ACCUM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SSE_META_BYTES: usize = 1024;
const MAX_WS_SINGLE_FRAME_SKIP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SSE_LINE_BYTES: usize = MAX_FRAME_PREVIEW_BYTES + MAX_SSE_META_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamFrameKind {
    WsText,
    WsBinary,
    WsPing,
    WsPong,
    WsClose,
    SseEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StreamFrameRecord {
    pub seq: u32,
    pub timestamp_unix_ms: u64,
    pub direction: StreamDirection,
    pub kind: StreamFrameKind,
    pub byte_len: u64,
    #[serde(default)]
    pub sse_event_name: Option<String>,
    #[serde(default)]
    pub sse_event_id: Option<String>,
    #[serde(default)]
    pub close_code: Option<u16>,
    #[serde(default)]
    pub payload_utf8: Option<String>,
    #[serde(default)]
    pub payload_base64: Option<String>,
    pub payload_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StreamFramesResponse {
    pub flow_id: u64,
    pub stream_kind: Option<String>,
    pub total_frames: u32,
    pub frames: Vec<StreamFrameRecord>,
}

fn alloc_seq(next_seq: &mut u32) -> u32 {
    if *next_seq == 0 {
        *next_seq = 1;
    }
    let seq = *next_seq;
    *next_seq = next_seq.saturating_add(1);
    seq
}

fn decode_text_or_base64(preview: &[u8], truncated: bool) -> (Option<String>, Option<String>) {
    match std::str::from_utf8(preview) {
        Ok(s) => (Some(s.to_string()), None),
        Err(err) if truncated && err.error_len().is_none() => {
            if let Ok(s) = std::str::from_utf8(&preview[..err.valid_up_to()]) {
                (Some(s.to_string()), None)
            } else {
                (None, Some(BASE64_STANDARD.encode(preview)))
            }
        }
        Err(_) => (None, Some(BASE64_STANDARD.encode(preview))),
    }
}

fn take_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone)]
struct ActiveWsFrame {
    fin: bool,
    opcode: u8,
    mask_key: Option<[u8; 4]>,
    total_len: u64,
    consumed: u64,
    preview_cap: usize,
    preview: Vec<u8>,
}

#[derive(Debug, Clone)]
enum WsParseState {
    Header(Vec<u8>),
    Payload(ActiveWsFrame),
}

/// Pure, streaming RFC 6455 WebSocket frame decoder supporting arbitrary chunk boundaries,
/// masking/unmasking, fragmented message reassembly, and interleaved control frames.
#[derive(Debug, Clone)]
pub struct WsStreamDecoder {
    state: WsParseState,
    frag_kind: Option<StreamFrameKind>,
    frag_preview: Vec<u8>,
    frag_total_len: u64,
    disabled: bool,
}

impl Default for WsStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WsStreamDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: WsParseState::Header(Vec::with_capacity(14)),
            frag_kind: None,
            frag_preview: Vec::new(),
            frag_total_len: 0,
            disabled: false,
        }
    }

    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Feed an arbitrary slice of wire bytes for one direction of a WebSocket stream and return
    /// all completed frames/messages decoded from the stream so far.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        direction: StreamDirection,
        timestamp_unix_ms: u64,
        next_seq: &mut u32,
    ) -> Vec<StreamFrameRecord> {
        if self.disabled || chunk.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut pos = 0usize;

        while pos < chunk.len() && !self.disabled {
            match &mut self.state {
                WsParseState::Header(hdr) => {
                    // Need at least 2 bytes to know the full header length.
                    if hdr.len() < 2 {
                        let need = 2 - hdr.len();
                        let take = need.min(chunk.len() - pos);
                        hdr.extend_from_slice(&chunk[pos..pos + take]);
                        pos += take;
                        if hdr.len() < 2 {
                            break;
                        }
                    }

                    let b0 = hdr[0];
                    let b1 = hdr[1];
                    let fin = (b0 & 0x80) != 0;
                    let opcode = b0 & 0x0F;
                    let masked = (b1 & 0x80) != 0;
                    let len7 = b1 & 0x7F;

                    let ext_len_bytes = match len7 {
                        126 => 2usize,
                        127 => 8usize,
                        _ => 0usize,
                    };
                    let mask_bytes = if masked { 4usize } else { 0usize };
                    let total_hdr_len = 2 + ext_len_bytes + mask_bytes;

                    if hdr.len() < total_hdr_len {
                        let need = total_hdr_len - hdr.len();
                        let take = need.min(chunk.len() - pos);
                        hdr.extend_from_slice(&chunk[pos..pos + take]);
                        pos += take;
                        if hdr.len() < total_hdr_len {
                            break;
                        }
                    }

                    let payload_len = match len7 {
                        126 => u64::from(u16::from_be_bytes([hdr[2], hdr[3]])),
                        127 => {
                            let len64 = u64::from_be_bytes([
                                hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9],
                            ]);
                            if (len64 & (1u64 << 63)) != 0 {
                                self.disabled = true;
                                break;
                            }
                            len64
                        }
                        n => u64::from(n),
                    };

                    let is_valid_opcode = matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA);
                    let is_control = opcode >= 0x8;
                    if !is_valid_opcode
                        || (is_control && (!fin || payload_len > 125))
                        || payload_len > MAX_WS_SINGLE_FRAME_SKIP_BYTES
                    {
                        self.disabled = true;
                        break;
                    }

                    let mask_key = if masked {
                        let m = 2 + ext_len_bytes;
                        Some([hdr[m], hdr[m + 1], hdr[m + 2], hdr[m + 3]])
                    } else {
                        None
                    };

                    let preview_cap = if opcode == 0x8 {
                        2 + MAX_FRAME_PREVIEW_BYTES
                    } else {
                        MAX_FRAME_PREVIEW_BYTES
                    };

                    let frame = ActiveWsFrame {
                        fin,
                        opcode,
                        mask_key,
                        total_len: payload_len,
                        consumed: 0,
                        preview_cap,
                        preview: Vec::new(),
                    };

                    if payload_len == 0 {
                        self.state = WsParseState::Header(Vec::with_capacity(14));
                        if let Some(rec) =
                            self.finish_frame(frame, direction, timestamp_unix_ms, next_seq)
                        {
                            out.push(rec);
                        }
                    } else {
                        self.state = WsParseState::Payload(frame);
                    }
                }
                WsParseState::Payload(frame) => {
                    let remaining_payload = frame.total_len.saturating_sub(frame.consumed);
                    let avail = chunk.len() - pos;
                    let take = usize::try_from(remaining_payload)
                        .unwrap_or(usize::MAX)
                        .min(avail);

                    if frame.preview.len() < frame.preview_cap {
                        let capture = take.min(frame.preview_cap - frame.preview.len());
                        let base_offset = frame.consumed;
                        let start_len = frame.preview.len();
                        frame.preview.extend_from_slice(&chunk[pos..pos + capture]);
                        if let Some(mask) = frame.mask_key {
                            for (i, byte) in frame.preview[start_len..].iter_mut().enumerate() {
                                let mask_idx = ((base_offset.wrapping_add(i as u64)) & 3) as usize;
                                *byte ^= mask[mask_idx];
                            }
                        }
                    }

                    frame.consumed = frame.consumed.saturating_add(take as u64);
                    pos += take;

                    if frame.consumed >= frame.total_len {
                        let finished_state = std::mem::replace(
                            &mut self.state,
                            WsParseState::Header(Vec::with_capacity(14)),
                        );
                        if let WsParseState::Payload(finished) = finished_state
                            && let Some(rec) =
                                self.finish_frame(finished, direction, timestamp_unix_ms, next_seq)
                        {
                            out.push(rec);
                        }
                    }
                }
            }
        }

        out
    }

    fn finish_frame(
        &mut self,
        frame: ActiveWsFrame,
        direction: StreamDirection,
        timestamp_unix_ms: u64,
        next_seq: &mut u32,
    ) -> Option<StreamFrameRecord> {
        match frame.opcode {
            0x8 => {
                // WsClose (control frame, always emitted immediately)
                let (close_code, payload_utf8, payload_base64, payload_truncated) =
                    if frame.preview.len() < 2 {
                        (None, None, None, false)
                    } else {
                        let code = u16::from_be_bytes([frame.preview[0], frame.preview[1]]);
                        let reason = &frame.preview[2..];
                        if reason.is_empty() {
                            (Some(code), None, None, false)
                        } else {
                            let reason_total = frame.total_len.saturating_sub(2);
                            let trunc = reason_total > MAX_FRAME_PREVIEW_BYTES as u64;
                            let (utf8, b64) = decode_text_or_base64(reason, trunc);
                            (Some(code), utf8, b64, trunc)
                        }
                    };
                Some(StreamFrameRecord {
                    seq: alloc_seq(next_seq),
                    timestamp_unix_ms,
                    direction,
                    kind: StreamFrameKind::WsClose,
                    byte_len: frame.total_len,
                    sse_event_name: None,
                    sse_event_id: None,
                    close_code,
                    payload_utf8,
                    payload_base64,
                    payload_truncated,
                })
            }
            0x9 | 0xA => {
                let kind = if frame.opcode == 0x9 {
                    StreamFrameKind::WsPing
                } else {
                    StreamFrameKind::WsPong
                };
                let truncated = frame.total_len > MAX_FRAME_PREVIEW_BYTES as u64;
                let (payload_utf8, payload_base64) =
                    decode_text_or_base64(&frame.preview, truncated);
                Some(StreamFrameRecord {
                    seq: alloc_seq(next_seq),
                    timestamp_unix_ms,
                    direction,
                    kind,
                    byte_len: frame.total_len,
                    sse_event_name: None,
                    sse_event_id: None,
                    close_code: None,
                    payload_utf8,
                    payload_base64,
                    payload_truncated: truncated,
                })
            }
            0x1 | 0x2 => {
                let kind = if frame.opcode == 0x1 {
                    StreamFrameKind::WsText
                } else {
                    StreamFrameKind::WsBinary
                };
                if frame.fin {
                    self.frag_kind = None;
                    self.frag_preview.clear();
                    self.frag_total_len = 0;
                    Some(build_data_record(
                        kind,
                        direction,
                        timestamp_unix_ms,
                        next_seq,
                        frame.total_len,
                        &frame.preview,
                    ))
                } else {
                    self.frag_kind = Some(kind);
                    self.frag_preview = frame.preview;
                    self.frag_total_len = frame.total_len;
                    None
                }
            }
            0x0 => {
                let kind = self.frag_kind?;
                if self.frag_preview.len() < MAX_FRAME_PREVIEW_BYTES {
                    let room = MAX_FRAME_PREVIEW_BYTES - self.frag_preview.len();
                    let copy_n = room.min(frame.preview.len());
                    self.frag_preview
                        .extend_from_slice(&frame.preview[..copy_n]);
                }
                self.frag_total_len = self.frag_total_len.saturating_add(frame.total_len);
                if frame.fin {
                    let total_len = self.frag_total_len;
                    let preview = std::mem::take(&mut self.frag_preview);
                    self.frag_kind = None;
                    self.frag_total_len = 0;
                    Some(build_data_record(
                        kind,
                        direction,
                        timestamp_unix_ms,
                        next_seq,
                        total_len,
                        &preview,
                    ))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

fn build_data_record(
    kind: StreamFrameKind,
    direction: StreamDirection,
    timestamp_unix_ms: u64,
    next_seq: &mut u32,
    total_len: u64,
    preview: &[u8],
) -> StreamFrameRecord {
    let payload_truncated = total_len > MAX_FRAME_PREVIEW_BYTES as u64;
    let (payload_utf8, payload_base64) = match kind {
        StreamFrameKind::WsBinary => (None, Some(BASE64_STANDARD.encode(preview))),
        StreamFrameKind::WsText => decode_text_or_base64(preview, payload_truncated),
        _ => (None, None),
    };
    StreamFrameRecord {
        seq: alloc_seq(next_seq),
        timestamp_unix_ms,
        direction,
        kind,
        byte_len: total_len,
        sse_event_name: None,
        sse_event_id: None,
        close_code: None,
        payload_utf8,
        payload_base64,
        payload_truncated,
    }
}

/// Pure, streaming WHATWG Server-Sent Events (`text/event-stream`) parser supporting arbitrary
/// chunk splits across `\r\n`, `\n`, and `\r` line endings.
#[derive(Debug, Clone)]
pub struct SseStreamDecoder {
    line_buf: Vec<u8>,
    line_overflow_bytes: u64,
    line_has_nul: bool,
    pending_lf: bool,
    seen_first_line: bool,
    cur_event_name: Option<String>,
    cur_event_id: Option<String>,
    has_data: bool,
    cur_data_preview: String,
    cur_data_total_len: u64,
    cur_data_truncated: bool,
}

impl Default for SseStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseStreamDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            line_overflow_bytes: 0,
            line_has_nul: false,
            pending_lf: false,
            seen_first_line: false,
            cur_event_name: None,
            cur_event_id: None,
            has_data: false,
            cur_data_preview: String::new(),
            cur_data_total_len: 0,
            cur_data_truncated: false,
        }
    }

    /// Feed an arbitrary chunk of `text/event-stream` response bytes and return all SSE events
    /// dispatched by blank-line separators inside this chunk.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        timestamp_unix_ms: u64,
        next_seq: &mut u32,
    ) -> Vec<StreamFrameRecord> {
        if chunk.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for &b in chunk {
            if self.pending_lf {
                self.pending_lf = false;
                if b == b'\n' {
                    continue;
                }
            }

            if b == b'\r' {
                self.pending_lf = true;
                if let Some(rec) = self.process_line(timestamp_unix_ms, next_seq) {
                    out.push(rec);
                }
            } else if b == b'\n' {
                if let Some(rec) = self.process_line(timestamp_unix_ms, next_seq) {
                    out.push(rec);
                }
            } else {
                if b == 0 {
                    self.line_has_nul = true;
                }
                if self.line_buf.len() < MAX_SSE_LINE_BYTES {
                    self.line_buf.push(b);
                } else {
                    self.line_overflow_bytes = self.line_overflow_bytes.saturating_add(1);
                }
            }
        }
        out
    }

    fn reset_event(&mut self) {
        self.cur_event_name = None;
        self.cur_event_id = None;
        self.has_data = false;
        self.cur_data_preview.clear();
        self.cur_data_total_len = 0;
        self.cur_data_truncated = false;
    }

    fn process_line(
        &mut self,
        timestamp_unix_ms: u64,
        next_seq: &mut u32,
    ) -> Option<StreamFrameRecord> {
        let raw_bytes = std::mem::take(&mut self.line_buf);
        let overflow_bytes = self.line_overflow_bytes;
        self.line_overflow_bytes = 0;
        let has_nul = self.line_has_nul;
        self.line_has_nul = false;
        let overflowed = overflow_bytes > 0;

        let raw_slice: &[u8] = if !self.seen_first_line {
            self.seen_first_line = true;
            raw_bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&raw_bytes)
        } else {
            &raw_bytes
        };
        let line_cow = String::from_utf8_lossy(raw_slice);
        let line: &str = &line_cow;

        if line.is_empty() && !overflowed {
            if !self.has_data {
                self.reset_event();
                return None;
            }
            let byte_len = self.cur_data_total_len;
            let payload_truncated =
                self.cur_data_truncated || byte_len > MAX_FRAME_PREVIEW_BYTES as u64;
            let payload_utf8 = Some(std::mem::take(&mut self.cur_data_preview));
            let sse_event_name = self.cur_event_name.take();
            let sse_event_id = self.cur_event_id.take();
            self.reset_event();

            return Some(StreamFrameRecord {
                seq: alloc_seq(next_seq),
                timestamp_unix_ms,
                direction: StreamDirection::ServerToClient,
                kind: StreamFrameKind::SseEvent,
                byte_len,
                sse_event_name,
                sse_event_id,
                close_code: None,
                payload_utf8,
                payload_base64: None,
                payload_truncated,
            });
        }

        if line.starts_with(':') {
            return None;
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "event" => {
                self.cur_event_name = Some(take_utf8_prefix(value, MAX_SSE_META_BYTES).to_string());
            }
            "id" => {
                if !has_nul && !value.contains('\0') {
                    self.cur_event_id =
                        Some(take_utf8_prefix(value, MAX_SSE_META_BYTES).to_string());
                }
            }
            "data" => {
                if self.has_data {
                    self.cur_data_total_len = self.cur_data_total_len.saturating_add(1);
                    if !self.cur_data_truncated {
                        if self.cur_data_preview.len() < MAX_FRAME_PREVIEW_BYTES {
                            self.cur_data_preview.push('\n');
                        } else {
                            self.cur_data_truncated = true;
                        }
                    }
                }
                self.has_data = true;
                let line_data_len = if overflowed {
                    let raw_val_len = raw_slice
                        .strip_prefix(b"data:")
                        .map_or(value.len(), |r| r.strip_prefix(b" ").unwrap_or(r).len());
                    (raw_val_len as u64).saturating_add(overflow_bytes)
                } else {
                    value.len() as u64
                };
                self.cur_data_total_len = self.cur_data_total_len.saturating_add(line_data_len);
                if !self.cur_data_truncated {
                    let room = MAX_FRAME_PREVIEW_BYTES.saturating_sub(self.cur_data_preview.len());
                    if value.len() <= room {
                        self.cur_data_preview.push_str(value);
                    } else {
                        let prefix = take_utf8_prefix(value, room);
                        self.cur_data_preview.push_str(prefix);
                        self.cur_data_truncated = true;
                    }
                }
                if overflowed {
                    self.cur_data_truncated = true;
                }
            }
            _ => {}
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ws_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let b0 = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F);
        out.push(b0);
        let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
        if payload.len() <= 125 {
            out.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if let Some(m) = mask {
            out.extend_from_slice(&m);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ m[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    #[test]
    fn decodes_masked_ws_frames_split_byte_by_byte() {
        let mut wire = Vec::new();
        wire.extend(encode_ws_frame(
            true,
            0x1,
            Some([0x37, 0xfa, 0x21, 0x3d]),
            b"Hello",
        ));
        wire.extend(encode_ws_frame(true, 0x2, None, &[0xde, 0xad, 0xbe, 0xef]));
        wire.extend(encode_ws_frame(true, 0x8, None, &[0x03, 0xe8, b'o', b'k']));

        let mut dec = WsStreamDecoder::new();
        let mut seq = 1u32;
        let mut frames = Vec::new();
        for b in &wire {
            frames.extend(dec.feed(
                std::slice::from_ref(b),
                StreamDirection::ClientToServer,
                42,
                &mut seq,
            ));
        }

        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].seq, 1);
        assert_eq!(frames[0].kind, StreamFrameKind::WsText);
        assert_eq!(frames[0].payload_utf8.as_deref(), Some("Hello"));
        assert_eq!(frames[0].payload_base64, None);
        assert_eq!(frames[0].byte_len, 5);

        assert_eq!(frames[1].seq, 2);
        assert_eq!(frames[1].kind, StreamFrameKind::WsBinary);
        assert_eq!(frames[1].payload_utf8, None);
        assert_eq!(frames[1].payload_base64.as_deref(), Some("3q2+7w=="));
        assert_eq!(frames[1].byte_len, 4);

        assert_eq!(frames[2].seq, 3);
        assert_eq!(frames[2].kind, StreamFrameKind::WsClose);
        assert_eq!(frames[2].close_code, Some(1000));
        assert_eq!(frames[2].payload_utf8.as_deref(), Some("ok"));
        assert_eq!(frames[2].byte_len, 4);
    }

    #[test]
    fn reassembles_fragmented_ws_message_with_interleaved_ping_and_pong() {
        let mut wire = Vec::new();
        wire.extend(encode_ws_frame(false, 0x1, None, b"Hel"));
        wire.extend(encode_ws_frame(true, 0x9, None, b"ping1"));
        wire.extend(encode_ws_frame(false, 0x0, None, b"lo "));
        wire.extend(encode_ws_frame(true, 0xA, None, b"pong1"));
        wire.extend(encode_ws_frame(true, 0x0, None, b"World"));

        let mut dec = WsStreamDecoder::new();
        let mut seq = 1u32;
        let frames = dec.feed(&wire, StreamDirection::ServerToClient, 0, &mut seq);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].kind, StreamFrameKind::WsPing);
        assert_eq!(frames[0].payload_utf8.as_deref(), Some("ping1"));
        assert_eq!(frames[1].kind, StreamFrameKind::WsPong);
        assert_eq!(frames[1].payload_utf8.as_deref(), Some("pong1"));
        assert_eq!(frames[2].kind, StreamFrameKind::WsText);
        assert_eq!(frames[2].payload_utf8.as_deref(), Some("Hello World"));
        assert_eq!(frames[2].byte_len, 11);
    }

    #[test]
    fn truncates_large_ws_frame_preview_and_keeps_sync() {
        let large = vec![b'A'; MAX_FRAME_PREVIEW_BYTES + 1000];
        let mut wire = encode_ws_frame(true, 0x1, None, &large);
        wire.extend(encode_ws_frame(true, 0x1, None, b"after"));

        let mut dec = WsStreamDecoder::new();
        let mut seq = 1u32;
        let frames = dec.feed(&wire, StreamDirection::ServerToClient, 0, &mut seq);
        assert_eq!(frames.len(), 2);
        assert!(frames[0].payload_truncated);
        assert_eq!(frames[0].byte_len, (MAX_FRAME_PREVIEW_BYTES + 1000) as u64);
        assert_eq!(
            frames[0].payload_utf8.as_ref().map(String::len),
            Some(MAX_FRAME_PREVIEW_BYTES)
        );
        assert_eq!(frames[1].payload_utf8.as_deref(), Some("after"));
        assert!(!frames[1].payload_truncated);
    }

    #[test]
    fn parses_sse_events_across_crlf_chunk_splits_and_resets_fields() {
        let mut dec = SseStreamDecoder::new();
        let mut seq = 1u32;
        let chunks: &[&[u8]] = &[
            b"\xEF\xBB\xBF: keep-alive\r",
            b"\nevent: token\r\nid: 42\r\ndata: line 1\r",
            b"\ndata:  indented\r\n\r",
            b"\ndata: second\n\n",
            b"event: ignored-without-data\nid: 99\n\n",
            b"data: third\n\n",
        ];

        let mut frames = Vec::new();
        for c in chunks {
            frames.extend(dec.feed(c, 0, &mut seq));
        }

        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].seq, 1);
        assert_eq!(frames[0].sse_event_name.as_deref(), Some("token"));
        assert_eq!(frames[0].sse_event_id.as_deref(), Some("42"));
        assert_eq!(frames[0].payload_utf8.as_deref(), Some("line 1\n indented"));
        assert_eq!(frames[0].byte_len, 16);

        assert_eq!(frames[1].seq, 2);
        assert_eq!(frames[1].sse_event_name, None);
        assert_eq!(frames[1].sse_event_id, None);
        assert_eq!(frames[1].payload_utf8.as_deref(), Some("second"));

        assert_eq!(frames[2].seq, 3);
        assert_eq!(frames[2].sse_event_name, None);
        assert_eq!(frames[2].sse_event_id, None);
        assert_eq!(frames[2].payload_utf8.as_deref(), Some("third"));
    }

    #[test]
    fn bounds_sse_event_name_id_to_1kib_and_tracks_overflowing_data_line_bytes() {
        let mut dec = SseStreamDecoder::new();
        let mut seq = 1u32;

        // Multi-byte UTF-8 ('é' = 2 bytes, '🚀' = 4 bytes) straddling the 1024-byte boundary
        let long_event = format!("{}{}", "a".repeat(1022), "🚀".repeat(500));
        let long_id = format!("{}{}", "b".repeat(1023), "é".repeat(500));
        let large_data_len = MAX_SSE_LINE_BYTES + 12_345;
        let large_data = "X".repeat(large_data_len);

        let mut wire = Vec::new();
        wire.extend_from_slice(b"event: ");
        wire.extend_from_slice(long_event.as_bytes());
        wire.extend_from_slice(b"\nid: ");
        wire.extend_from_slice(long_id.as_bytes());
        wire.extend_from_slice(b"\ndata: ");
        wire.extend_from_slice(large_data.as_bytes());
        wire.extend_from_slice(b"\n\nevent: ok\ndata: after\n\n");

        let frames = dec.feed(&wire, 100, &mut seq);
        assert_eq!(frames.len(), 2);

        let f0 = &frames[0];
        let name = f0.sse_event_name.as_deref().unwrap_or("");
        let id = f0.sse_event_id.as_deref().unwrap_or("");
        assert!(name.len() <= MAX_SSE_META_BYTES);
        assert_eq!(name.len(), 1022); // 1022 'a's; 4-byte emoji at 1022..1026 cleanly excluded
        assert!(id.len() <= MAX_SSE_META_BYTES);
        assert_eq!(id.len(), 1023); // 1023 'b's; 2-byte 'é' at 1023..1025 cleanly excluded
        assert!(f0.payload_truncated);
        assert_eq!(f0.byte_len, large_data_len as u64);
        assert_eq!(
            f0.payload_utf8.as_ref().map(String::len),
            Some(MAX_FRAME_PREVIEW_BYTES)
        );

        let f1 = &frames[1];
        assert_eq!(f1.sse_event_name.as_deref(), Some("ok"));
        assert_eq!(f1.payload_utf8.as_deref(), Some("after"));
        assert!(!f1.payload_truncated);
        assert_eq!(f1.byte_len, 5);
    }
}

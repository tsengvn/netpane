use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_HEADER_SNIFF_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;

pub type WireHeaderQueue = Arc<Mutex<VecDeque<Vec<(String, String)>>>>;

#[must_use]
pub fn new_wire_header_queue() -> WireHeaderQueue {
    Arc::new(Mutex::new(VecDeque::new()))
}

#[must_use]
pub fn pop_wire_headers(queue: &WireHeaderQueue) -> Option<Vec<(String, String)>> {
    queue
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffMode {
    ClientRequests,
    SingleUpstreamResponse,
    UpstreamResponses,
}

#[derive(Debug)]
enum ChunkSkipState {
    SizeLine(Vec<u8>),
    Data(usize),
    Trailers(Vec<u8>),
}

#[derive(Debug)]
enum SniffState {
    CapturingHead(Vec<u8>),
    SkippingFixed(usize),
    SkippingChunked(ChunkSkipState),
    Passthrough,
}

/// Transparent `AsyncRead + AsyncWrite` wrapper that observes HTTP/1.1 wire header blocks
/// as `hyper` reads them, preserving exact wire header casing and duplicate header order
/// for `FlowDetail` without adding buffering or extra syscalls.
#[derive(Debug)]
pub struct WireHeaderSniffer<S> {
    inner: S,
    mode: SniffMode,
    queue: WireHeaderQueue,
    state: SniffState,
}

impl<S> WireHeaderSniffer<S> {
    #[must_use]
    pub fn new(inner: S, mode: SniffMode, queue: WireHeaderQueue) -> Self {
        Self {
            inner,
            mode,
            queue,
            state: SniffState::CapturingHead(Vec::new()),
        }
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            match &mut self.state {
                SniffState::Passthrough => return,
                SniffState::SkippingFixed(remaining) => {
                    let take = data.len().min(*remaining);
                    *remaining -= take;
                    data = &data[take..];
                    if *remaining == 0 {
                        self.state = SniffState::CapturingHead(Vec::new());
                    }
                }
                SniffState::SkippingChunked(chunk_state) => {
                    let (consumed, done) = advance_chunked(chunk_state, data);
                    data = &data[consumed..];
                    if done {
                        self.state = SniffState::CapturingHead(Vec::new());
                    } else if consumed == 0 {
                        self.state = SniffState::Passthrough;
                        return;
                    }
                }
                SniffState::CapturingHead(buf) => {
                    if buf.len().saturating_add(data.len()) > MAX_HEADER_SNIFF_BYTES {
                        self.state = SniffState::Passthrough;
                        return;
                    }
                    buf.extend_from_slice(data);

                    // RFC 9112 §2.2: ignore any leading empty CRLF lines preceding the start-line
                    while buf.starts_with(b"\r\n") {
                        buf.drain(..2);
                    }
                    if buf.is_empty() || buf.as_slice() == b"\r" {
                        return;
                    }

                    let Some(head_end) = find_crlf_crlf(buf) else {
                        return;
                    };
                    let after_head = head_end + 4;
                    let leftover_len = buf.len() - after_head;
                    let consumed_from_data = data.len().saturating_sub(leftover_len);
                    let head_bytes = buf[..head_end].to_vec();

                    let next_state = self.handle_head_block(&head_bytes);
                    self.state = next_state;
                    data = &data[consumed_from_data..];
                }
            }
        }
    }

    fn handle_head_block(&self, head_bytes: &[u8]) -> SniffState {
        let head_str = String::from_utf8_lossy(head_bytes);
        let mut lines = head_str.split("\r\n");
        let start_line = lines.next().unwrap_or("");

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut has_upgrade = false;

        for line in lines {
            if let Some((raw_name, raw_val)) = line.split_once(':') {
                let name = raw_name.trim().to_string();
                let val = raw_val.trim().to_string();
                if name.eq_ignore_ascii_case("content-length") {
                    if let Ok(n) = val.parse::<usize>() {
                        content_length = Some(n);
                    }
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if name.eq_ignore_ascii_case("upgrade") {
                    has_upgrade = true;
                }
                headers.push((name, val));
            }
        }

        match self.mode {
            SniffMode::SingleUpstreamResponse => {
                // Skip interim 1xx informational responses (e.g. 100 Continue), but NOT 101 Switching Protocols!
                if is_skip_informational_status_line(start_line) {
                    return SniffState::CapturingHead(Vec::new());
                }
                self.queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_back(headers);
                SniffState::Passthrough
            }
            SniffMode::UpstreamResponses => {
                if is_skip_informational_status_line(start_line) {
                    return SniffState::CapturingHead(Vec::new());
                }
                self.queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_back(headers);
                let status_code = parse_status_code(start_line);
                if status_code == Some(101) {
                    SniffState::Passthrough
                } else if matches!(status_code, Some(204 | 304)) {
                    SniffState::CapturingHead(Vec::new())
                } else if is_chunked {
                    SniffState::SkippingChunked(ChunkSkipState::SizeLine(Vec::new()))
                } else if let Some(cl) = content_length {
                    if cl > 0 {
                        SniffState::SkippingFixed(cl)
                    } else {
                        SniffState::CapturingHead(Vec::new())
                    }
                } else {
                    // Close-delimited HTTP/1.1 response: connection cannot be reused anyway.
                    SniffState::Passthrough
                }
            }
            SniffMode::ClientRequests => {
                self.queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_back(headers);
                let is_connect = start_line
                    .get(..8)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("CONNECT "));
                if is_connect || has_upgrade {
                    SniffState::Passthrough
                } else if is_chunked {
                    SniffState::SkippingChunked(ChunkSkipState::SizeLine(Vec::new()))
                } else if let Some(cl) = content_length
                    && cl > 0
                {
                    SniffState::SkippingFixed(cl)
                } else {
                    SniffState::CapturingHead(Vec::new())
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WireHeaderSniffer<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before && !matches!(self.state, SniffState::Passthrough) {
                let slice = &filled[before..];
                self.feed(slice);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WireHeaderSniffer<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn parse_status_code(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let _proto = parts.next();
    parts.next()?.parse::<u16>().ok()
}

/// Returns true for interim 1xx status lines that precede a final response (100, 102..=199),
/// excluding 101 Switching Protocols which terminates HTTP framing and upgrades the socket.
fn is_skip_informational_status_line(line: &str) -> bool {
    matches!(parse_status_code(line), Some(100 | 102..=199))
}

fn advance_chunked(state: &mut ChunkSkipState, data: &[u8]) -> (usize, bool) {
    match state {
        ChunkSkipState::Data(rem) => {
            let take = data.len().min(*rem);
            *rem -= take;
            if *rem == 0 {
                *state = ChunkSkipState::SizeLine(Vec::new());
            }
            (take, false)
        }
        ChunkSkipState::SizeLine(line_buf) => {
            if line_buf.len().saturating_add(data.len()) > MAX_CHUNK_LINE_BYTES {
                return (0, false);
            }
            let prev = line_buf.len();
            line_buf.extend_from_slice(data);
            let search_start = prev.saturating_sub(1);
            let Some(rel) = find_crlf(&line_buf[search_start..]) else {
                return (data.len(), false);
            };
            let line_end = search_start + rel;
            let after = line_end + 2;
            let leftover = line_buf.len() - after;
            let consumed = data.len().saturating_sub(leftover);

            let size_text = String::from_utf8_lossy(&line_buf[..line_end]);
            let hex_part = size_text.split(';').next().unwrap_or("").trim();
            let Ok(chunk_size) = usize::from_str_radix(hex_part, 16) else {
                return (0, false);
            };

            if chunk_size == 0 {
                *state = ChunkSkipState::Trailers(Vec::new());
            } else {
                // Skip chunk payload plus trailing \r\n
                *state = ChunkSkipState::Data(chunk_size.saturating_add(2));
            }
            (consumed, false)
        }
        ChunkSkipState::Trailers(line_buf) => {
            if line_buf.len().saturating_add(data.len()) > MAX_HEADER_SNIFF_BYTES {
                return (0, false);
            }
            let prev = line_buf.len();
            line_buf.extend_from_slice(data);
            let search_start = prev.saturating_sub(1);
            let Some(rel) = find_crlf(&line_buf[search_start..]) else {
                return (data.len(), false);
            };
            let line_end = search_start + rel;
            let after = line_end + 2;
            let leftover = line_buf.len() - after;
            let consumed = data.len().saturating_sub(leftover);

            if line_end == 0 {
                // Empty trailer line ends chunked body
                (consumed, true)
            } else {
                line_buf.clear();
                (consumed, false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_leading_empty_crlf_lines_between_keep_alive_requests() {
        let q = new_wire_header_queue();
        let mut sniffer =
            WireHeaderSniffer::new(io::empty(), SniffMode::ClientRequests, Arc::clone(&q));

        // Request 1 with fixed body, followed by a stray leading \r\n before Request 2
        let wire = concat!(
            "POST http://example.com/one HTTP/1.1\r\n",
            "X-First-Case: One\r\n",
            "Content-Length: 4\r\n",
            "\r\n",
            "body",
            "\r\n",
            "GET http://example.com/two HTTP/1.1\r\n",
            "X-Second-Case: Two\r\n",
            "\r\n"
        );
        // Feed in small split chunks to exercise boundary handling
        for chunk in wire.as_bytes().chunks(7) {
            sniffer.feed(chunk);
        }

        let first = pop_wire_headers(&q);
        assert_eq!(
            first,
            Some(vec![
                ("X-First-Case".to_string(), "One".to_string()),
                ("Content-Length".to_string(), "4".to_string()),
            ])
        );
        let second = pop_wire_headers(&q);
        assert_eq!(
            second,
            Some(vec![("X-Second-Case".to_string(), "Two".to_string())])
        );
    }

    #[test]
    fn transitions_to_passthrough_on_case_insensitive_connect_and_upgrade() {
        let q1 = new_wire_header_queue();
        let mut s1 =
            WireHeaderSniffer::new(io::empty(), SniffMode::ClientRequests, Arc::clone(&q1));
        s1.feed(b"connect example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nBINARY\r\n\r\n");
        assert_eq!(
            pop_wire_headers(&q1),
            Some(vec![("Host".to_string(), "example.com:443".to_string())])
        );
        assert!(pop_wire_headers(&q1).is_none());

        let q2 = new_wire_header_queue();
        let mut s2 =
            WireHeaderSniffer::new(io::empty(), SniffMode::ClientRequests, Arc::clone(&q2));
        s2.feed(
            b"GET http://example.com/ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFake: Header\r\n\r\n",
        );
        assert!(pop_wire_headers(&q2).is_some());
        assert!(pop_wire_headers(&q2).is_none());

        let q3 = new_wire_header_queue();
        let mut s3 = WireHeaderSniffer::new(
            io::empty(),
            SniffMode::SingleUpstreamResponse,
            Arc::clone(&q3),
        );
        s3.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nX-Frame: Ignored\r\n\r\n",
        );
        assert_eq!(
            pop_wire_headers(&q3),
            Some(vec![("Upgrade".to_string(), "websocket".to_string())])
        );
        assert!(pop_wire_headers(&q3).is_none());
    }

    #[test]
    fn upstream_responses_stays_active_on_keep_alive_after_200_with_upgrade_header() {
        let q = new_wire_header_queue();
        let mut sniffer =
            WireHeaderSniffer::new(io::empty(), SniffMode::UpstreamResponses, Arc::clone(&q));

        let wire = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Upgrade: h2\r\n",
            "X-First-Resp: Alpha\r\n",
            "Content-Length: 2\r\n",
            "\r\n",
            "ok",
            "HTTP/1.1 200 OK\r\n",
            "X-Second-Resp: Beta\r\n",
            "Content-Length: 3\r\n",
            "\r\n",
            "yes"
        );
        sniffer.feed(wire.as_bytes());

        assert_eq!(
            pop_wire_headers(&q),
            Some(vec![
                ("Upgrade".to_string(), "h2".to_string()),
                ("X-First-Resp".to_string(), "Alpha".to_string()),
                ("Content-Length".to_string(), "2".to_string()),
            ])
        );
        assert_eq!(
            pop_wire_headers(&q),
            Some(vec![
                ("X-Second-Resp".to_string(), "Beta".to_string()),
                ("Content-Length".to_string(), "3".to_string()),
            ])
        );
    }
}

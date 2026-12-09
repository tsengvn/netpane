use std::borrow::Cow;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_ALPN: u16 = 0x0010;
const TLS_SNI_HOST_NAME: u8 = 0x00;
const MAX_COALESCED_HANDSHAKE_BYTES: usize = 64 * 1024;
const MAX_SNI_HOST_LEN: usize = 255;

#[inline]
fn is_valid_tls_record_version(major: u8, minor: u8) -> bool {
    major == 0x03 && minor <= 0x04
}

#[inline]
fn read_u16_be(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes = slice.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[inline]
fn read_u24_be(slice: &[u8], offset: usize) -> Option<usize> {
    let bytes = slice.get(offset..offset.checked_add(3)?)?;
    Some(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize))
}

fn validate_and_normalize_sni_host(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_SNI_HOST_LEN {
        return None;
    }
    if raw.starts_with(b".") || raw.ends_with(b".") || raw.windows(2).any(|w| w == b"..") {
        return None;
    }
    if !raw
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    Some(s.to_ascii_lowercase())
}

/// Extract the TLS Server Name Indication (SNI) hostname from a raw TLS ClientHello buffer.
///
/// Supports single-record and coalesced multi-record TLS Handshake fragments (SSL 3.0 through
/// TLS 1.3 legacy record versions `0x0300..=0x0304`). Returns `None` cleanly on plaintext HTTP,
/// SSLv2, truncated records, missing SNI, or malformed lengths.
#[must_use]
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    let handshake = extract_client_hello_handshake(buf)?;
    let hs_len = read_u24_be(&handshake, 1)?;
    let total_hs = 4usize.checked_add(hs_len)?;
    let client_hello = handshake.get(4..total_hs)?;
    let ext_data = find_client_hello_extension(client_hello, TLS_EXT_SERVER_NAME)?;
    parse_sni_extension(ext_data)
}

/// Inspect a raw TLS ClientHello buffer's ALPN extension (`0x0010`) and return `true`
/// iff the client explicitly advertises `"h2"`.
///
/// Clients offering only `"http/1.1"` or omitting ALPN (e.g. `wss://` WebSocket clients,
/// `curl --http1.1`, or Python `http.client`) return `false`.
#[must_use]
pub fn client_hello_offers_h2(buf: &[u8]) -> bool {
    let Some(handshake) = extract_client_hello_handshake(buf) else {
        return false;
    };
    let Some(hs_len) = read_u24_be(&handshake, 1) else {
        return false;
    };
    let Some(total_hs) = 4usize.checked_add(hs_len) else {
        return false;
    };
    let Some(client_hello) = handshake.get(4..total_hs) else {
        return false;
    };
    let Some(ext_data) = find_client_hello_extension(client_hello, TLS_EXT_ALPN) else {
        return false;
    };
    parse_alpn_offers_h2(ext_data)
}

fn extract_client_hello_handshake(buf: &[u8]) -> Option<Cow<'_, [u8]>> {
    let first_header = buf.get(0..5)?;
    if first_header[0] != TLS_CONTENT_TYPE_HANDSHAKE
        || !is_valid_tls_record_version(first_header[1], first_header[2])
    {
        return None;
    }

    let first_rec_len = usize::from(u16::from_be_bytes([first_header[3], first_header[4]]));
    if first_rec_len == 0 {
        return None;
    }
    let first_end = 5usize.checked_add(first_rec_len)?;
    let first_payload = buf.get(5..first_end)?;

    // Determine whether we have the complete ClientHello in the first record or need to coalesce
    // subsequent contiguous TLS Handshake records present in `buf`.
    let handshake_bytes: Cow<'_, [u8]> = if first_payload.len() >= 4 {
        if first_payload[0] != TLS_HANDSHAKE_CLIENT_HELLO {
            return None;
        }
        let hs_len = read_u24_be(first_payload, 1)?;
        let needed = 4usize.checked_add(hs_len)?;
        if needed <= first_payload.len() {
            Cow::Borrowed(&first_payload[..needed])
        } else {
            coalesce_handshake_records(buf, needed)?
        }
    } else {
        // First record fragment had fewer than 4 bytes (fragmented handshake header).
        coalesce_handshake_records(buf, 4)?
    };

    if handshake_bytes.len() < 4 || handshake_bytes[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    Some(handshake_bytes)
}

fn coalesce_handshake_records(buf: &[u8], initial_needed: usize) -> Option<Cow<'_, [u8]>> {
    let mut assembled = Vec::with_capacity(initial_needed.min(4096));
    let mut offset = 0usize;
    let mut target_total: Option<usize> = None;

    while offset < buf.len() {
        let hdr = buf.get(offset..offset.checked_add(5)?)?;
        if hdr[0] != TLS_CONTENT_TYPE_HANDSHAKE || !is_valid_tls_record_version(hdr[1], hdr[2]) {
            break;
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rec_len == 0 {
            return None;
        }
        let rec_start = offset.checked_add(5)?;
        let rec_end = rec_start.checked_add(rec_len)?;
        let fragment = buf.get(rec_start..rec_end)?;

        if assembled.len().saturating_add(fragment.len()) > MAX_COALESCED_HANDSHAKE_BYTES {
            return None;
        }
        assembled.extend_from_slice(fragment);
        offset = rec_end;

        if target_total.is_none() && assembled.len() >= 4 {
            if assembled[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return None;
            }
            let hs_len = read_u24_be(&assembled, 1)?;
            let needed = 4usize.checked_add(hs_len)?;
            if needed > MAX_COALESCED_HANDSHAKE_BYTES {
                return None;
            }
            target_total = Some(needed);
        }

        if let Some(needed) = target_total
            && assembled.len() >= needed
        {
            assembled.truncate(needed);
            return Some(Cow::Owned(assembled));
        }
    }

    None
}

fn find_client_hello_extension(ch: &[u8], target_ext_type: u16) -> Option<&[u8]> {
    // client_version (2) + random (32) = 34 bytes
    let mut pos = 34usize;
    if ch.len() < pos {
        return None;
    }

    // session_id: 1-byte length + bytes
    let sid_len = usize::from(*ch.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos > ch.len() {
        return None;
    }

    // cipher_suites: 2-byte length + bytes (each suite is 2 bytes)
    let cs_len = usize::from(read_u16_be(ch, pos)?);
    if cs_len == 0 || !cs_len.is_multiple_of(2) {
        return None;
    }
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos > ch.len() {
        return None;
    }

    // compression_methods: 1-byte length + bytes
    let cm_len = usize::from(*ch.get(pos)?);
    if cm_len == 0 {
        return None;
    }
    pos = pos.checked_add(1)?.checked_add(cm_len)?;
    if pos > ch.len() {
        return None;
    }

    // Extensions are optional in SSLv3/TLS1.0 ClientHello
    if pos == ch.len() {
        return None;
    }

    let exts_len = usize::from(read_u16_be(ch, pos)?);
    pos = pos.checked_add(2)?;
    let exts_end = pos.checked_add(exts_len)?;
    let exts = ch.get(pos..exts_end)?;

    let mut ext_pos = 0usize;
    while ext_pos < exts.len() {
        let ext_type = read_u16_be(exts, ext_pos)?;
        let ext_len = usize::from(read_u16_be(exts, ext_pos.checked_add(2)?)?);
        let data_start = ext_pos.checked_add(4)?;
        let data_end = data_start.checked_add(ext_len)?;
        let ext_data = exts.get(data_start..data_end)?;

        if ext_type == target_ext_type {
            return Some(ext_data);
        }

        ext_pos = data_end;
    }

    None
}

fn parse_alpn_offers_h2(ext_data: &[u8]) -> bool {
    let Some(list_len) = read_u16_be(ext_data, 0).map(usize::from) else {
        return false;
    };
    let Some(list_end) = 2usize.checked_add(list_len) else {
        return false;
    };
    let Some(list) = ext_data.get(2..list_end) else {
        return false;
    };

    let mut pos = 0usize;
    while pos < list.len() {
        let Some(&proto_len_u8) = list.get(pos) else {
            return false;
        };
        let proto_len = usize::from(proto_len_u8);
        if proto_len == 0 {
            return false;
        }
        let Some(proto_start) = pos.checked_add(1) else {
            return false;
        };
        let Some(proto_end) = proto_start.checked_add(proto_len) else {
            return false;
        };
        let Some(proto) = list.get(proto_start..proto_end) else {
            return false;
        };
        if proto == b"h2" {
            return true;
        }
        pos = proto_end;
    }

    false
}

fn parse_sni_extension(ext_data: &[u8]) -> Option<String> {
    let list_len = usize::from(read_u16_be(ext_data, 0)?);
    let list_end = 2usize.checked_add(list_len)?;
    let list = ext_data.get(2..list_end)?;

    let mut pos = 0usize;
    while pos < list.len() {
        let name_type = *list.get(pos)?;
        let name_len = usize::from(read_u16_be(list, pos.checked_add(1)?)?);
        let name_start = pos.checked_add(3)?;
        let name_end = name_start.checked_add(name_len)?;
        let name_bytes = list.get(name_start..name_end)?;

        if name_type == TLS_SNI_HOST_NAME {
            return validate_and_normalize_sni_host(name_bytes);
        }

        pos = name_end;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: Option<&[u8]>, extra_prefix_ext: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if extra_prefix_ext {
            // GREASE extension 0x0a0a, length 0
            exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]);
            // ALPN-like dummy extension 0x0010, length 3
            exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x03, 0x01, 0x02, 0x03]);
        }
        if let Some(host) = sni {
            let name_len = host.len() as u16;
            let list_len = (3 + host.len()) as u16;
            let ext_len = (2 + 3 + host.len()) as u16;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&name_len.to_be_bytes());
            exts.extend_from_slice(host);
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        ch.extend_from_slice(&[0xAA; 32]); // random
        ch.push(0x00); // session_id len
        ch.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // 2 cipher suites
        ch.extend_from_slice(&[0x01, 0x00]); // compression methods: null
        if !exts.is_empty() {
            ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            ch.extend_from_slice(&exts);
        }

        let hs_len = ch.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake, TLS 1.0 legacy record
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn extracts_and_lowercases_standard_sni() {
        let pkt = build_client_hello(Some(b"API.Example-01.COM"), true);
        assert_eq!(
            extract_tls_client_hello_sni(&pkt),
            Some("api.example-01.com".to_string())
        );
    }

    #[test]
    fn extracts_sni_from_coalesced_multi_record_fragments() {
        let single = build_client_hello(Some(b"stream_v1.netpane.dev"), true);
        let hs_payload = &single[5..];

        // Split handshake payload across 3 TLS Handshake records (even splitting the 4-byte header)
        let mut coalesced = Vec::new();
        let chunks = [&hs_payload[..2], &hs_payload[2..25], &hs_payload[25..]];
        for chunk in chunks {
            coalesced.extend_from_slice(&[0x16, 0x03, 0x03]);
            coalesced.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            coalesced.extend_from_slice(chunk);
        }

        assert_eq!(
            extract_tls_client_hello_sni(&coalesced),
            Some("stream_v1.netpane.dev".to_string())
        );
    }

    #[test]
    fn returns_none_when_sni_extension_absent() {
        let pkt = build_client_hello(None, true);
        assert_eq!(extract_tls_client_hello_sni(&pkt), None);

        let pkt_no_exts = build_client_hello(None, false);
        assert_eq!(extract_tls_client_hello_sni(&pkt_no_exts), None);
    }

    #[test]
    fn rejects_http_sslv2_and_truncated_inputs() {
        assert_eq!(
            extract_tls_client_hello_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            None
        );
        // SSLv2 ClientHello
        assert_eq!(
            extract_tls_client_hello_sni(&[0x80, 0x2e, 0x01, 0x03, 0x01, 0x00, 0x15]),
            None
        );
        assert_eq!(extract_tls_client_hello_sni(&[]), None);

        let valid = build_client_hello(Some(b"example.com"), false);
        for cut in 0..valid.len() {
            assert_eq!(extract_tls_client_hello_sni(&valid[..cut]), None);
        }
    }

    #[test]
    fn rejects_invalid_sni_hostnames() {
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b""), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b"bad host.com"), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b"bad\x00.com"), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b"bad\r\n.com"), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b".leading.com"), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b"trailing.com."), false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_client_hello(Some(b"a..b.com"), false)),
            None
        );
    }

    #[test]
    fn rejects_non_client_hello_and_bad_record_version() {
        let mut server_hello = build_client_hello(Some(b"example.com"), false);
        server_hello[5] = 0x02; // ServerHello instead of ClientHello
        assert_eq!(extract_tls_client_hello_sni(&server_hello), None);

        let mut bad_ver = build_client_hello(Some(b"example.com"), false);
        bad_ver[2] = 0x05; // 0x0305 invalid
        assert_eq!(extract_tls_client_hello_sni(&bad_ver), None);
    }

    fn build_client_hello_with_alpn(alpn_protos: &[&[u8]]) -> Vec<u8> {
        let mut proto_list = Vec::new();
        for p in alpn_protos {
            proto_list.push(p.len() as u8);
            proto_list.extend_from_slice(p);
        }
        let mut exts = Vec::new();
        if !alpn_protos.is_empty() {
            let ext_len = (2 + proto_list.len()) as u16;
            exts.extend_from_slice(&TLS_EXT_ALPN.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&proto_list);
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0xBB; 32]);
        ch.push(0x00);
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        ch.extend_from_slice(&[0x01, 0x00]);
        if !exts.is_empty() {
            ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            ch.extend_from_slice(&exts);
        }

        let hs_len = ch.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn detects_h2_alpn_in_client_hello_and_rejects_h1_only_or_absent() {
        assert!(client_hello_offers_h2(&build_client_hello_with_alpn(&[
            b"h2",
            b"http/1.1"
        ])));
        assert!(client_hello_offers_h2(&build_client_hello_with_alpn(&[
            b"http/1.1",
            b"h2"
        ])));
        assert!(!client_hello_offers_h2(&build_client_hello_with_alpn(&[
            b"http/1.1"
        ])));
        assert!(!client_hello_offers_h2(&build_client_hello_with_alpn(&[])));
        assert!(!client_hello_offers_h2(b"GET / HTTP/1.1\r\n\r\n"));
    }
}

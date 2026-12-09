use std::io::{self, Cursor, Read};

use brotli::Decompressor as BrotliDecompressor;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use ruzstd::StreamingDecoder as ZstdDecoder;

pub const DEFAULT_MAX_DECODED_BYTES: usize = 16 * 1024 * 1024;
pub const HEX_PREVIEW_MAX_BYTES: usize = 512;
pub const MAX_CONTENT_ENCODING_LAYERS: usize = 4;

/// Return true if the `Content-Encoding` header represents uncompressed / identity bytes.
#[must_use]
pub fn is_uncompressed_encoding(content_encoding: Option<&str>) -> bool {
    let Some(raw) = content_encoding else {
        return true;
    };
    raw.split(',')
        .map(str::trim)
        .all(|tok| tok.is_empty() || tok.eq_ignore_ascii_case("identity"))
}

/// Format up to the first 512 bytes as lowercase space-separated hex (e.g. `"1f 8b 08 00"`).
#[must_use]
pub fn format_hex_preview(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let slice = &bytes[..bytes.len().min(HEX_PREVIEW_MAX_BYTES)];
    let mut out = String::with_capacity(slice.len().saturating_mul(3));
    for (idx, &b) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Some(out)
}

/// Lazily decode wire-compressed HTTP body bytes (`gzip`, `x-gzip`, `deflate` with raw RFC 1951
/// fallback, `br`, `zstd`) using 100% pure-Rust decoders with a strict decompression-bomb cap.
pub fn decode_body_bytes(
    raw: &[u8],
    content_encoding: Option<&str>,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    if raw.is_empty() || is_uncompressed_encoding(content_encoding) {
        return Ok(raw.to_vec());
    }

    let raw_enc = content_encoding.unwrap_or("");
    let encodings: Vec<String> = raw_enc
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();

    if encodings.is_empty() {
        return Ok(raw.to_vec());
    }
    if encodings.len() > MAX_CONTENT_ENCODING_LAYERS {
        return Err("too many content-encoding layers".to_string());
    }

    // RFC 9110: Content-Encoding lists codings in the order applied; decode in reverse order.
    let mut current: Option<Vec<u8>> = None;
    for encoding in encodings.iter().rev() {
        let input: &[u8] = current.as_deref().unwrap_or(raw);
        current = Some(decode_single_layer(input, encoding, max_out)?);
    }

    Ok(current.unwrap_or_else(|| raw.to_vec()))
}

fn decode_single_layer(data: &[u8], encoding: &str, max_out: usize) -> Result<Vec<u8>, String> {
    match encoding {
        "gzip" | "x-gzip" => {
            let decoder = GzDecoder::new(Cursor::new(data));
            read_bounded(decoder, max_out, "gzip")
        }
        "deflate" => {
            // HTTP `deflate` in the wild is sometimes RFC 1950 zlib-wrapped and sometimes raw RFC 1951.
            let zlib_decoder = ZlibDecoder::new(Cursor::new(data));
            match read_bounded(zlib_decoder, max_out, "deflate") {
                Ok(out) => Ok(out),
                Err(zlib_err) if zlib_err.contains("exceeds") => Err(zlib_err),
                Err(_) => {
                    let raw_decoder = DeflateDecoder::new(Cursor::new(data));
                    read_bounded(raw_decoder, max_out, "deflate")
                }
            }
        }
        "br" => {
            let decoder = BrotliDecompressor::new(Cursor::new(data), 4096);
            read_bounded(decoder, max_out, "brotli")
        }
        "zstd" | "x-zstd" => {
            let decoder = ZstdDecoder::new(Cursor::new(data))
                .map_err(|err| format!("zstd header error: {err}"))?;
            read_bounded(decoder, max_out, "zstd")
        }
        other => Err(format!("unsupported content-encoding: {other}")),
    }
}

fn read_bounded<R: Read>(reader: R, max_out: usize, label: &str) -> Result<Vec<u8>, String> {
    let limit = (max_out as u64).saturating_add(1);
    let mut limited = reader.take(limit);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > max_out {
                    if max_out == DEFAULT_MAX_DECODED_BYTES {
                        return Err("decompressed payload exceeds 16 MiB limit".to_string());
                    }
                    return Err(format!("decompressed payload exceeds {max_out} byte limit"));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                // Salvage already-decoded bytes from truncated/pending streams cleanly.
                break;
            }
            Err(err) => return Err(format!("{label} decode error: {err}")),
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

    use super::*;

    fn compress_gzip(input: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(input)?;
        enc.finish()
    }

    fn compress_zlib(input: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(input)?;
        enc.finish()
    }

    fn compress_raw_deflate(input: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(input)?;
        enc.finish()
    }

    fn compress_brotli(input: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut out = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            writer.write_all(input)?;
        }
        Ok(out)
    }

    /// Build a valid uncompressed RFC 8878 Zstandard frame (raw block) without needing a C encoder.
    fn build_raw_zstd_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(6 + 3 + payload.len());
        // Zstd magic number (little-endian 0xFD2FB528)
        frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        // Frame_Header_Descriptor: Single_Segment_Flag=1 (bit 5 = 0x20), FCS_Field_Size=0 (1-byte size)
        frame.push(0x20);
        // Frame_Content_Size (1 byte, valid for payload.len() <= 255)
        frame.push(payload.len() as u8);
        // Block_Header (24-bit little-endian): Last_Block=1 (bit 0), Block_Type=0 (Raw, bits 1-2),
        // Block_Size = payload.len() (bits 3-23)
        let block_hdr: u32 = 1u32 | ((payload.len() as u32) << 3);
        frame.push((block_hdr & 0xff) as u8);
        frame.push(((block_hdr >> 8) & 0xff) as u8);
        frame.push(((block_hdr >> 16) & 0xff) as u8);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn decodes_gzip_zlib_raw_deflate_brotli_and_zstd() -> Result<(), Box<dyn std::error::Error>> {
        let sample = br#"{"service":"netpane","phase":3,"ok":true}"#;

        let gz = compress_gzip(sample)?;
        assert_eq!(
            decode_body_bytes(&gz, Some("gzip"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );
        assert_eq!(
            decode_body_bytes(&gz, Some("x-gzip"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );

        let zlib = compress_zlib(sample)?;
        assert_eq!(
            decode_body_bytes(&zlib, Some("deflate"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );

        let raw_deflate = compress_raw_deflate(sample)?;
        assert_eq!(
            decode_body_bytes(&raw_deflate, Some("deflate"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );

        let br = compress_brotli(sample)?;
        assert_eq!(
            decode_body_bytes(&br, Some("br"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );

        let zstd = build_raw_zstd_frame(sample);
        assert_eq!(
            decode_body_bytes(&zstd, Some("zstd"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );

        assert_eq!(
            decode_body_bytes(sample, Some("identity"), DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );
        assert_eq!(
            decode_body_bytes(sample, None, DEFAULT_MAX_DECODED_BYTES)?,
            sample
        );
        Ok(())
    }

    #[test]
    fn rejects_gzip_decompression_bomb_over_16mib() -> Result<(), Box<dyn std::error::Error>> {
        // Compress 17 MiB of zeros into a tiny ~17 KiB gzip stream
        let zeros = vec![0u8; 17 * 1024 * 1024];
        let bomb = compress_gzip(&zeros)?;
        assert!(bomb.len() < 64 * 1024);

        let err = decode_body_bytes(&bomb, Some("gzip"), DEFAULT_MAX_DECODED_BYTES);
        let Err(msg) = err else {
            return Err("expected 16 MiB gzip bomb to be rejected".into());
        };
        assert!(msg.contains("16 MiB"), "unexpected error: {msg}");
        Ok(())
    }

    #[test]
    fn formats_hex_preview_bounded_to_512_bytes() {
        assert_eq!(format_hex_preview(&[]), None);
        assert_eq!(
            format_hex_preview(&[0x1f, 0x8b, 0x08, 0x00]),
            Some("1f 8b 08 00".to_string())
        );

        let big = vec![0xab; 1024];
        let preview = format_hex_preview(&big);
        assert_eq!(preview.as_deref().map(|s| s.split(' ').count()), Some(512));
    }

    #[test]
    fn rejects_excessive_content_encoding_layers_and_salvages_truncated_gzip()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = b"hello-netpane-truncated-stream-payload-0123456789".repeat(32);
        let gz = compress_gzip(&payload)?;

        // > 4 layers must be rejected immediately
        let err = decode_body_bytes(
            &gz,
            Some("gzip, gzip, gzip, gzip, gzip"),
            DEFAULT_MAX_DECODED_BYTES,
        );
        let Err(msg) = err else {
            return Err("expected >4 content-encoding layers to be rejected".into());
        };
        assert!(
            msg.contains("too many content-encoding layers"),
            "unexpected error: {msg}"
        );

        // Truncated gzip stream that already produced decoded bytes salvages partial output
        let truncated = &gz[..gz.len().saturating_sub(10)];
        let salvaged = decode_body_bytes(truncated, Some("gzip"), DEFAULT_MAX_DECODED_BYTES)?;
        assert!(!salvaged.is_empty());
        assert!(payload.starts_with(&salvaged));
        Ok(())
    }
}

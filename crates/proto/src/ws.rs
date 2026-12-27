//! Bounded, allocation-capped parsers for HTTP/1.1 WebSocket Upgrade headers
//! (8 KiB bound) and RFC 6455 frame headers (64 KiB payload bound).
//!
//! Shared by `mtevil-data-plane::ws_egress` and fuzzed directly in `fuzz/`.

use anyhow::{bail, ensure, Result};
use std::net::IpAddr;

/// Hard upper bound on HTTP/1.1 WebSocket Upgrade request/response header block.
pub const MAX_WS_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Hard upper bound on a single inbound RFC 6455 WebSocket frame payload.
pub const MAX_WS_FRAME_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWsUpgradeRequest {
    pub hdr_end: usize,
    pub path: String,
    pub has_upgrade_websocket: bool,
    pub ws_key: Option<String>,
    pub forwarded_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsFrameDecision {
    Incomplete,
    Header(ParsedWsFrameHeader),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedWsFrameHeader {
    pub fin: bool,
    pub opcode: u8,
    pub mask_key: Option<[u8; 4]>,
    pub payload_start_rel: usize,
    pub payload_len: usize,
    pub total_len: usize,
}

pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn find_ws_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn ws_header(line: &str) -> Result<(&str, &str)> {
    let Some((name, value)) = line.split_once(':') else {
        bail!("malformed WebSocket HTTP header");
    };
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)),
        "invalid WebSocket HTTP field name"
    );
    ensure!(
        value.bytes().all(|b| b == b'\t' || !b.is_ascii_control()),
        "invalid WebSocket HTTP field value"
    );
    Ok((name, value.trim_matches([' ', '\t'])))
}

// A 16-byte nonce encodes to 21 full Base64 digits, two significant
// bits in the last digit, and two padding characters (RFC 6455 §4.2.1).
fn valid_ws_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 24
        && bytes[..21]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(b))
        && b"AQgw".contains(&bytes[21])
        && bytes.ends_with(b"==")
}

/// Parse an HTTP/1.1 WebSocket Upgrade request header block (bounded to 8 KiB).
///
/// Returns `Ok(None)` if the `\r\n\r\n` terminator has not been received yet and
/// `raw.len() <= MAX_WS_HTTP_HEADER_BYTES`. Returns `Err` if malformed or > 8 KiB.
pub fn parse_ws_upgrade_request(
    raw: &[u8],
    trust_forwarded_headers: bool,
) -> Result<Option<ParsedWsUpgradeRequest>> {
    let Some(hdr_end) = find_ws_http_header_end(&raw[..raw.len().min(MAX_WS_HTTP_HEADER_BYTES)])
    else {
        ensure!(
            raw.len() <= MAX_WS_HTTP_HEADER_BYTES,
            "inbound HTTP headers on egress exceeded 8 KiB bound"
        );
        return Ok(None);
    };
    let hdr_text =
        std::str::from_utf8(&raw[..hdr_end]).context_utf8("non-UTF8 HTTP header on egress")?;
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split(' ');
    let method = req_parts.next().unwrap_or("");
    let raw_target = req_parts.next().unwrap_or("");
    ensure!(
        req_parts.next() == Some("HTTP/1.1") && req_parts.next().is_none(),
        "invalid WebSocket request line"
    );
    ensure!(
        method == "GET",
        "unsupported HTTP method for WebSocket upgrade"
    );
    let req_path = raw_target.split('?').next().unwrap_or("");
    ensure!(
        req_path.starts_with('/')
            && raw_target
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#'),
        "invalid HTTP request target for WebSocket upgrade"
    );

    let mut has_host = false;
    let mut version = None;
    let mut has_content_length = false;
    let mut has_upgrade_websocket = false;
    let mut has_conn_upgrade = false;
    let mut ws_key: Option<String> = None;
    let mut real_ip: Option<IpAddr> = None;
    let mut xff_ip: Option<IpAddr> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, v) = ws_header(line)?;
        if name.eq_ignore_ascii_case("host") {
            ensure!(
                !has_host && !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic() && b != b','),
                "invalid or repeated Host"
            );
            has_host = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            ensure!(version.replace(v).is_none(), "repeated WebSocket version");
        } else if name.eq_ignore_ascii_case("content-length") {
            ensure!(
                !has_content_length && v == "0",
                "invalid WebSocket request length"
            );
            has_content_length = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            bail!("WebSocket upgrade does not support a request body");
        } else if name.eq_ignore_ascii_case("upgrade") {
            ensure!(
                !has_upgrade_websocket && v.eq_ignore_ascii_case("websocket"),
                "invalid WebSocket Upgrade header"
            );
            has_upgrade_websocket = true;
        } else if name.eq_ignore_ascii_case("connection")
            && v.split(',').any(|tok| {
                tok.trim_matches([' ', '\t'])
                    .eq_ignore_ascii_case("upgrade")
            })
        {
            has_conn_upgrade = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            ensure!(
                ws_key.is_none() && valid_ws_key(v),
                "invalid or repeated WebSocket key"
            );
            ws_key = Some(v.to_string());
        } else if trust_forwarded_headers && name.eq_ignore_ascii_case("x-real-ip") {
            if let Ok(ip) = v.parse::<IpAddr>() {
                real_ip = Some(ip);
            }
        } else if trust_forwarded_headers
            && xff_ip.is_none()
            && name.eq_ignore_ascii_case("x-forwarded-for")
        {
            if let Some(first_hop) = v.split(',').next() {
                if let Ok(ip) = first_hop.trim().parse::<IpAddr>() {
                    xff_ip = Some(ip);
                }
            }
        }
    }

    ensure!(has_host, "missing WebSocket Host");
    Ok(Some(ParsedWsUpgradeRequest {
        hdr_end,
        path: req_path.to_string(),
        has_upgrade_websocket: has_upgrade_websocket && has_conn_upgrade && version == Some("13"),
        ws_key,
        forwarded_ip: real_ip.or(xff_ip),
    }))
}

trait StrResultExt<T> {
    fn context_utf8(self, msg: &'static str) -> Result<T>;
}

impl<T> StrResultExt<T> for std::result::Result<T, std::str::Utf8Error> {
    fn context_utf8(self, msg: &'static str) -> Result<T> {
        self.map_err(|e| anyhow::anyhow!("{msg}: {e}"))
    }
}

/// Parse and validate an HTTP/1.1 101 Switching Protocols response (bounded to 8 KiB).
pub fn parse_ws_upgrade_response(raw: &[u8], expected_accept: &str) -> Result<Option<usize>> {
    let Some(hdr_end) = find_ws_http_header_end(&raw[..raw.len().min(MAX_WS_HTTP_HEADER_BYTES)])
    else {
        ensure!(
            raw.len() <= MAX_WS_HTTP_HEADER_BYTES,
            "WebSocket response headers exceeded 8 KiB bound"
        );
        return Ok(None);
    };
    let hdr_text =
        std::str::from_utf8(&raw[..hdr_end]).context_utf8("non-UTF8 WebSocket HTTP response")?;
    let mut lines = hdr_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status = status_line.splitn(3, ' ');
    ensure!(
        status.next() == Some("HTTP/1.1") && !status_line.bytes().any(|b| b.is_ascii_control()),
        "invalid WebSocket HTTP status line"
    );
    let code = status.next().unwrap_or("");
    ensure!(
        code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
        "invalid WebSocket status code"
    );
    // Upstream reason phrases can include the secret request URI.
    ensure!(
        code == "101",
        "WebSocket upgrade rejected with HTTP status {code}"
    );

    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut accept = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, v) = ws_header(line)?;
        if name.eq_ignore_ascii_case("upgrade") {
            ensure!(
                !has_upgrade_ws && v.eq_ignore_ascii_case("websocket"),
                "invalid WebSocket Upgrade header"
            );
            has_upgrade_ws = true;
        } else if name.eq_ignore_ascii_case("connection")
            && v.split(',').any(|tok| {
                tok.trim_matches([' ', '\t'])
                    .eq_ignore_ascii_case("upgrade")
            })
        {
            has_conn_upgrade = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            ensure!(accept.replace(v).is_none(), "repeated WebSocket accept");
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions")
            || name.eq_ignore_ascii_case("sec-websocket-protocol")
        {
            bail!("unsolicited WebSocket extension or subprotocol");
        }
    }
    ensure!(
        has_upgrade_ws && has_conn_upgrade,
        "WebSocket 101 response missing Upgrade/Connection headers"
    );
    ensure!(
        accept.is_some_and(|v| ct_eq_bytes(v.as_bytes(), expected_accept.as_bytes())),
        "WebSocket Sec-WebSocket-Accept mismatch"
    );
    Ok(Some(hdr_end))
}

/// Parse one RFC 6455 frame header (bounded to `MAX_WS_FRAME_PAYLOAD` = 64 KiB).
pub fn parse_ws_frame_header(avail: &[u8], is_client: bool) -> Result<WsFrameDecision> {
    if avail.len() < 2 {
        return Ok(WsFrameDecision::Incomplete);
    }
    let b0 = avail[0];
    let b1 = avail[1];
    ensure!((b0 & 0x70) == 0, "WebSocket RSV bits must be zero");
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    ensure!(
        matches!(opcode, 0x0..=0x2 | 0x8..=0xA),
        "unsupported WebSocket opcode"
    );
    if opcode >= 0x8 {
        ensure!(fin, "WebSocket control frames must not be fragmented");
    }
    let masked = (b1 & 0x80) != 0;
    // RFC 6455 §5.1: server MUST reject unmasked client frames; client MUST reject masked server frames.
    if is_client && masked {
        bail!("server sent masked WebSocket frame");
    }
    if !is_client && !masked {
        bail!("client sent unmasked WebSocket frame");
    }

    let len_code = usize::from(b1 & 0x7f);
    let (payload_len, mut hdr_len) = if len_code < 126 {
        (len_code, 2usize)
    } else if len_code == 126 {
        if avail.len() < 4 {
            return Ok(WsFrameDecision::Incomplete);
        }
        let n = usize::from(u16::from_be_bytes([avail[2], avail[3]]));
        ensure!(n >= 126, "non-minimal 16-bit WebSocket length encoding");
        (n, 4usize)
    } else {
        if avail.len() < 10 {
            return Ok(WsFrameDecision::Incomplete);
        }
        let mut raw8 = [0u8; 8];
        raw8.copy_from_slice(&avail[2..10]);
        ensure!((raw8[0] & 0x80) == 0, "WebSocket 64-bit length MSB set");
        let n64 = u64::from_be_bytes(raw8);
        ensure!(n64 >= 65536, "non-minimal 64-bit WebSocket length encoding");
        ensure!(
            n64 <= MAX_WS_FRAME_PAYLOAD as u64,
            "WebSocket frame exceeds 64 KiB bound"
        );
        (n64 as usize, 10usize)
    };
    ensure!(
        payload_len <= MAX_WS_FRAME_PAYLOAD,
        "WebSocket frame exceeds 64 KiB bound"
    );
    if opcode >= 0x8 {
        ensure!(
            payload_len <= 125,
            "WebSocket control frame payload > 125 bytes"
        );
        if opcode == 0x8 {
            ensure!(
                payload_len != 1,
                "WebSocket Close frame payload length 1 is invalid"
            );
        }
    }

    let mask_key = if masked {
        if avail.len() < hdr_len + 4 {
            return Ok(WsFrameDecision::Incomplete);
        }
        let m = [
            avail[hdr_len],
            avail[hdr_len + 1],
            avail[hdr_len + 2],
            avail[hdr_len + 3],
        ];
        hdr_len += 4;
        Some(m)
    } else {
        None
    };

    let Some(total_len) = hdr_len.checked_add(payload_len) else {
        bail!("WebSocket frame total length overflow");
    };
    if avail.len() < total_len {
        return Ok(WsFrameDecision::Incomplete);
    }

    Ok(WsFrameDecision::Header(ParsedWsFrameHeader {
        fin,
        opcode,
        mask_key,
        payload_start_rel: hdr_len,
        payload_len,
        total_len,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = "GET /stream?x=1 HTTP/1.1\r\nHost: example.org\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Real-IP: 192.0.2.1\r\n\r\n";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    const RESPONSE: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

    #[test]
    fn ws_upgrade_split_headers_and_coalesced_frame() -> Result<()> {
        for end in 0..REQUEST.len() {
            assert!(parse_ws_upgrade_request(&REQUEST.as_bytes()[..end], true)?.is_none());
        }
        for end in 0..RESPONSE.len() {
            assert!(parse_ws_upgrade_response(&RESPONSE.as_bytes()[..end], ACCEPT)?.is_none());
        }
        let trailing = vec![0xff; MAX_WS_HTTP_HEADER_BYTES];
        let raw = [REQUEST.as_bytes(), &trailing].concat();
        for trust in [true, false] {
            let req = parse_ws_upgrade_request(&raw, trust)?
                .ok_or_else(|| anyhow::anyhow!("incomplete"))?;
            assert_eq!(req.hdr_end, REQUEST.len());
            assert_eq!(req.path, "/stream");
            assert!(req.has_upgrade_websocket && req.ws_key.is_some());
            assert_eq!(req.forwarded_ip, trust.then_some("192.0.2.1".parse()?));
        }
        let response = [RESPONSE.as_bytes(), &trailing].concat();
        assert_eq!(
            parse_ws_upgrade_response(&response, ACCEPT)?,
            Some(RESPONSE.len())
        );
        Ok(())
    }

    #[test]
    fn ws_upgrade_requires_unambiguous_binary_handshake() {
        for (from, to) in [
            ("HTTP/1.1", "HTTP/1.0"),
            ("HTTP/1.1", "HTTP/1.1 extra"),
            ("Host: example.org\r\n", ""),
            ("Host:", "Host: a\r\nhost:"),
            ("Host:", "Host :"),
            ("Upgrade:", "Upgrade: websocket\r\nUpgrade:"),
            ("Version: 13", "Version: 12"),
            ("Version: 13", "Version: 13\r\nsec-websocket-version: 13"),
            ("Sec-WebSocket-Version: 13\r\n", ""),
            ("dGhlIHNhbXBsZSBub25jZQ==", "AA=="),
            ("ZQ==", "Z/=="),
            ("ZQ==", "!Q=="),
            (
                "ZQ==",
                "ZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            ),
            ("Host:", "Transfer-Encoding: chunked\r\nHost:"),
            ("Host:", "Content-Length: 1\r\nHost:"),
            ("Host:", "X-Bad: x\nY: z\r\nHost:"),
        ] {
            let raw = REQUEST.replace(from, to);
            assert!(
                !matches!(parse_ws_upgrade_request(raw.as_bytes(), false),
                Ok(Some(req)) if req.has_upgrade_websocket && req.ws_key.is_some()),
                "{to:?}"
            );
        }
    }

    #[test]
    fn ws_response_rejects_unsolicited_negotiation_and_redacts_errors() {
        for (from, to) in [
            ("HTTP/1.1", "HTTP/1.0"),
            ("101", "0101"),
            (
                "Upgrade:",
                "Sec-WebSocket-Extensions: permessage-deflate\r\nUpgrade:",
            ),
            ("Upgrade:", "Sec-WebSocket-Protocol: chat\r\nUpgrade:"),
            ("Upgrade:", "Sec-WebSocket-Accept: wrong\r\nUpgrade:"),
            ("Upgrade:", "Bad header\r\nUpgrade:"),
            ("101 Switching Protocols", "403 /private-path"),
        ] {
            let raw = RESPONSE.replace(from, to);
            let error = parse_ws_upgrade_response(raw.as_bytes(), ACCEPT).err();
            assert!(
                error.is_some_and(|e| !e.to_string().contains("private-path")),
                "{to:?}"
            );
        }
    }
}

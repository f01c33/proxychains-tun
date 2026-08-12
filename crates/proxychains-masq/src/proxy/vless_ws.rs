use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use anyhow::{bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
};

use super::{tls, BoxStream};

// ─── WsStream ─────────────────────────────────────────────────────────────────

/// A WebSocket stream implementing [`AsyncRead`] + [`AsyncWrite`].
///
/// Reads transparently decode incoming WebSocket frames (binary or text data
/// frames, skipping control frames). Writes encode data as masked binary frames,
/// as required by RFC 6455 for client-to-server messages.
pub struct WsStream {
    reader: BufReader<tokio::io::ReadHalf<BoxStream>>,
    writer: tokio::io::WriteHalf<BoxStream>,

    // ── Receive state ──────────────────────────────────────────────────────
    /// Header accumulation buffer (max 10 bytes: 2 fixed + 8 extended length).
    hdr: [u8; 10],
    /// Bytes accumulated in `hdr` so far.
    hdr_have: usize,
    /// Total bytes needed for the current frame header (2, 4, or 10).
    hdr_need: usize,
    /// True once the header bytes have been parsed into `data_remain` / `skip_frame`.
    hdr_parsed: bool,
    /// Payload bytes remaining in the current frame.
    data_remain: u64,
    /// True if the current frame's payload should be discarded (control frame).
    skip_frame: bool,
    /// True when the remote sent a Close frame or the connection reached EOF.
    eof: bool,

    // ── Send state ─────────────────────────────────────────────────────────
    /// Encoded WebSocket frame bytes waiting to be written to the upload stream.
    pending: Vec<u8>,
    pending_offset: usize,
    /// Length of the original `buf` encoded into the current pending frame.
    pending_data_len: usize,
}

impl WsStream {
    fn new(stream: BoxStream) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(rh),
            writer: wh,
            hdr: [0u8; 10],
            hdr_have: 0,
            hdr_need: 2,
            hdr_parsed: false,
            data_remain: 0,
            skip_frame: false,
            eof: false,
            pending: Vec::new(),
            pending_offset: 0,
            pending_data_len: 0,
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Phase 1 — accumulate frame header bytes into `this.hdr`.
            while this.hdr_have < this.hdr_need {
                let filled = ready!(Pin::new(&mut this.reader).poll_fill_buf(cx))?;
                if filled.is_empty() {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = filled.len().min(this.hdr_need - this.hdr_have);
                this.hdr[this.hdr_have..this.hdr_have + n].copy_from_slice(&filled[..n]);
                Pin::new(&mut this.reader).consume(n);
                this.hdr_have += n;
            }

            // Phase 2 — parse header once fully buffered.
            if !this.hdr_parsed {
                let pl = this.hdr[1] & 0x7F; // payload length indicator (server never masks)
                let opcode = this.hdr[0] & 0x0F;

                match this.hdr_need {
                    2 => match pl {
                        126 => {
                            this.hdr_need = 4;
                            continue;
                        }
                        127 => {
                            this.hdr_need = 10;
                            continue;
                        }
                        n => {
                            this.data_remain = n as u64;
                        }
                    },
                    4 => {
                        this.data_remain = u16::from_be_bytes([this.hdr[2], this.hdr[3]]) as u64;
                    }
                    _ => {
                        this.data_remain = u64::from_be_bytes(this.hdr[2..10].try_into().unwrap());
                    }
                }
                // Control frames (close=0x8, ping=0x9, pong=0xA): discard payload.
                this.skip_frame = matches!(opcode, 0x8..=0xA);
                this.hdr_parsed = true;

                if this.data_remain == 0 {
                    if opcode == 0x8 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    // Empty frame: reset for the next one.
                    this.hdr_have = 0;
                    this.hdr_need = 2;
                    this.hdr_parsed = false;
                    continue;
                }
            }

            // Phase 3 — consume frame payload.
            if this.data_remain == 0 {
                let opcode = this.hdr[0] & 0x0F;
                if opcode == 0x8 {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                this.hdr_have = 0;
                this.hdr_need = 2;
                this.hdr_parsed = false;
                continue;
            }

            if this.skip_frame {
                // Discard control-frame bytes without surfacing them to the caller.
                let filled = ready!(Pin::new(&mut this.reader).poll_fill_buf(cx))?;
                if filled.is_empty() {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = filled.len().min(this.data_remain as usize);
                Pin::new(&mut this.reader).consume(n);
                this.data_remain -= n as u64;
                continue;
            }

            // Data frame — surface bytes to caller.
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let filled = ready!(Pin::new(&mut this.reader).poll_fill_buf(cx))?;
            if filled.is_empty() {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            let n = filled
                .len()
                .min(this.data_remain as usize)
                .min(buf.remaining());
            buf.put_slice(&filled[..n]);
            Pin::new(&mut this.reader).consume(n);
            this.data_remain -= n as u64;
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();

        // Encode buf as a masked binary WebSocket frame on the first call.
        if this.pending.is_empty() {
            encode_frame_to(&mut this.pending, buf);
            this.pending_offset = 0;
            this.pending_data_len = buf.len();
        }

        // Drain the encoded frame to the writer.
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.writer).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ws: write returned 0",
                )));
            }
            this.pending_offset += n;
        }

        let consumed = this.pending_data_len;
        this.pending.clear();
        this.pending_offset = 0;
        this.pending_data_len = 0;
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.writer).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            this.pending_offset += n;
        }
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.eof && this.pending.is_empty() {
            // Send WebSocket Close frame (opcode 0x8, masked, no payload).
            this.pending = encode_close();
            this.pending_offset = 0;
            this.pending_data_len = 0;
        }
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.writer).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            this.pending_offset += n;
        }
        ready!(Pin::new(&mut this.writer).poll_flush(cx))?;
        Pin::new(&mut this.writer).poll_shutdown(cx)
    }
}

// ─── Public connect API ───────────────────────────────────────────────────────

/// Establish a WebSocket transport connection for VLESS.
///
/// When `use_tls` is `true`, wraps `stream` in TLS before the HTTP Upgrade
/// handshake (standard `security=tls`). When `false`, performs the upgrade
/// directly on the plain stream (`security=none`).
///
/// The returned [`WsStream`] sits after the HTTP 101 response, transparently
/// encoding all writes as masked binary frames and decoding all reads from
/// incoming frames.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the proxy server
/// * `sni` — TLS SNI hostname (used only when `use_tls` is `true`)
/// * `path` — WebSocket request path (from URI `path=` query param)
/// * `host_header` — `Host:` header value (from `host=` param or SNI fallback)
/// * `use_tls` — whether to wrap the stream in TLS before the WS upgrade
///
/// # Errors
///
/// Returns an error if TLS negotiation fails (when `use_tls`) or the server
/// responds with a status other than 101 Switching Protocols.
pub async fn connect(
    stream: BoxStream,
    sni: &str,
    path: &str,
    host_header: &str,
    use_tls: bool,
) -> Result<WsStream> {
    if use_tls {
        // Advertise ALPN = ["http/1.1"]: required by CDN-backed servers (e.g. Cloudflare)
        // that reject TLS connections with no ALPN for WebSocket upgrade paths.
        let connector = tls::insecure_connector_http11();
        let domain = tls::server_name(sni).context("ws")?;
        let tls_stream = connector
            .connect(domain, stream)
            .await
            .context("ws: TLS handshake")?;
        ws_upgrade(Box::new(tls_stream), path, host_header).await
    } else {
        ws_upgrade(stream, path, host_header).await
    }
}

/// Establish an HTTP Upgrade transport for VLESS (`type=httpupgrade`).
///
/// Performs the same HTTP/1.1 Upgrade handshake as the WebSocket transport but
/// returns the raw stream after the 101 response — no WebSocket frame encoding.
/// This is compatible with Xray/V2Ray `httpupgrade` transport which tunnels
/// VLESS over a plain HTTP connection after the upgrade.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the proxy server
/// * `sni` — TLS SNI hostname (used only when `use_tls` is `true`)
/// * `path` — HTTP request path (from URI `path=` query param)
/// * `host_header` — `Host:` header value
/// * `use_tls` — whether to wrap the stream in TLS before the upgrade
///
/// # Errors
///
/// Returns an error if TLS negotiation fails or the server returns a status
/// other than 101 Switching Protocols.
pub async fn connect_httpupgrade(
    stream: BoxStream,
    sni: &str,
    path: &str,
    host_header: &str,
    use_tls: bool,
) -> Result<BoxStream> {
    if use_tls {
        let connector = tls::insecure_connector_http11();
        let domain = tls::server_name(sni).context("httpupgrade")?;
        let tls_stream = connector
            .connect(domain, stream)
            .await
            .context("httpupgrade: TLS handshake")?;
        httpupgrade_upgrade(Box::new(tls_stream), path, host_header).await
    } else {
        httpupgrade_upgrade(stream, path, host_header).await
    }
}

/// Perform the HTTP Upgrade handshake and return the raw post-upgrade stream.
async fn httpupgrade_upgrade(
    mut stream: BoxStream,
    path: &str,
    host_header: &str,
) -> Result<BoxStream> {
    let encoded = percent_encode_path(path);
    let path = encoded.as_ref();
    let path_buf;
    let req_path = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        path_buf = format!("/{path}");
        &path_buf
    };

    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let key = B64.encode(key_bytes);

    let req = format!(
        "GET {req_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .context("httpupgrade: send upgrade request")?;
    stream.flush().await.context("httpupgrade: flush")?;

    let (rh, wh) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(rh);

    let status = read_status(&mut buf_reader)
        .await
        .context("httpupgrade: read upgrade response")?;
    if status != 101 {
        bail!("httpupgrade: server returned HTTP {status} (expected 101)");
    }
    skip_headers(&mut buf_reader)
        .await
        .context("httpupgrade: skip response headers")?;

    Ok(buf_reader.into_inner().unsplit(wh))
}

/// Same as [`connect`] but opens its own TCP connection using `proxy_host:proxy_port`.
///
/// Used when the WebSocket proxy is not the first hop and the initial stream
/// has already been consumed by an outer protocol.
pub async fn connect_fresh(
    proxy_host: &str,
    proxy_port: u16,
    sni: &str,
    path: &str,
    host_header: &str,
    use_tls: bool,
) -> Result<WsStream> {
    let tcp = TcpStream::connect((proxy_host, proxy_port))
        .await
        .context("ws: TCP connect")?;
    connect(Box::new(tcp), sni, path, host_header, use_tls).await
}

/// Percent-encode non-ASCII bytes in an HTTP path component.
///
/// HTTP request-targets must be ASCII; proxy share-links sometimes embed
/// emoji or other non-ASCII characters in the `path=` parameter.  This
/// function encodes any byte with value ≥ 0x80 as `%XX` so the resulting
/// string is a valid HTTP request-target.  Pure-ASCII paths are returned
/// as-is via `Cow::Borrowed` with no allocation.
fn percent_encode_path(path: &str) -> std::borrow::Cow<'_, str> {
    if path.is_ascii() {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len() * 3);
    for byte in path.bytes() {
        if byte.is_ascii() {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = b"0123456789ABCDEF"[(byte >> 4) as usize] as char;
            let lo = b"0123456789ABCDEF"[(byte & 0xf) as usize] as char;
            out.push(hi);
            out.push(lo);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Perform the HTTP WebSocket upgrade handshake on `stream` and return a [`WsStream`].
async fn ws_upgrade(mut stream: BoxStream, path: &str, host_header: &str) -> Result<WsStream> {
    // Ensure path is a valid HTTP request-target (must start with '/') and
    // percent-encode any non-ASCII bytes so the request line is valid HTTP.
    let encoded = percent_encode_path(path);
    let path = encoded.as_ref();
    let path_buf;
    let ws_path = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        path_buf = format!("/{path}");
        &path_buf
    };

    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let key = B64.encode(key_bytes);

    let upgrade_req = format!(
        "GET {ws_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream
        .write_all(upgrade_req.as_bytes())
        .await
        .context("ws: send upgrade request")?;
    stream.flush().await.context("ws: flush upgrade request")?;

    let (rh, wh) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(rh);

    let status = read_status(&mut buf_reader)
        .await
        .context("ws: read upgrade response")?;
    if status != 101 {
        bail!("ws: server returned HTTP {status} (expected 101 Switching Protocols)");
    }
    skip_headers(&mut buf_reader)
        .await
        .context("ws: skip upgrade headers")?;

    let inner = buf_reader.into_inner().unsplit(wh);
    Ok(WsStream::new(inner))
}

// ─── Frame helpers ────────────────────────────────────────────────────────────

/// Encode `payload` as a masked RFC 6455 binary frame (opcode 0x2, FIN=1),
/// appending the frame to `out`.
///
/// `out` is only appended to, so the relay can reuse one buffer across
/// writes (the caller clears it between frames).
pub fn encode_frame_to(out: &mut Vec<u8>, payload: &[u8]) {
    let plen = payload.len();
    out.reserve(10 + plen);

    out.push(0x82); // FIN=1, opcode=binary(2)

    // Payload length with the mask bit (0x80) set.
    if plen <= 125 {
        out.push(0x80 | plen as u8);
    } else if plen <= 65535 {
        out.push(0x80 | 126u8);
        out.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127u8);
        out.extend_from_slice(&(plen as u64).to_be_bytes());
    }

    // Random 4-byte masking key; client MUST mask (RFC 6455 §5.3).
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    out.extend_from_slice(&mask);

    // Mask the payload.
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
}

/// Encode `payload` as a masked RFC 6455 binary frame into a fresh buffer.
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    encode_frame_to(&mut frame, payload);
    frame
}

/// Encode a masked WebSocket Close frame (opcode 0x8, no payload).
fn encode_close() -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    vec![0x88, 0x80, mask[0], mask[1], mask[2], mask[3]]
}

/// Read the HTTP status line and return the numeric status code.
async fn read_status<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<u16> {
    let mut line = String::new();
    r.read_line(&mut line).await.context("read status line")?;
    line.split_whitespace()
        .nth(1)
        .context("malformed HTTP status line")?
        .parse::<u16>()
        .context("invalid HTTP status code")
}

/// Consume HTTP header lines up to and including the blank separator.
async fn skip_headers<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        r.read_line(&mut line).await?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            return Ok(());
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// Build a mock WebSocket server stream containing the given frames.
    fn mock_ws_data(frames: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        for payload in frames {
            // Unmasked binary frame (server-to-client, no masking).
            let plen = payload.len();
            data.push(0x82);
            if plen <= 125 {
                data.push(plen as u8);
            } else {
                data.push(126);
                data.extend_from_slice(&(plen as u16).to_be_bytes());
            }
            data.extend_from_slice(payload);
        }
        // Close frame.
        data.extend_from_slice(&[0x88, 0x00]);
        data
    }

    /// Wrap raw bytes as a mock server stream and return a WsStream-like reader
    /// backed by the bytes (for testing poll_read only).
    struct MockWsReader {
        inner: BufReader<std::io::Cursor<Vec<u8>>>,
        hdr: [u8; 10],
        hdr_have: usize,
        hdr_need: usize,
        hdr_parsed: bool,
        data_remain: u64,
        skip_frame: bool,
        eof: bool,
    }

    impl MockWsReader {
        fn new(data: Vec<u8>) -> Self {
            Self {
                inner: BufReader::new(std::io::Cursor::new(data)),
                hdr: [0u8; 10],
                hdr_have: 0,
                hdr_need: 2,
                hdr_parsed: false,
                data_remain: 0,
                skip_frame: false,
                eof: false,
            }
        }
    }

    impl AsyncRead for MockWsReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            loop {
                if this.eof {
                    return Poll::Ready(Ok(()));
                }
                while this.hdr_have < this.hdr_need {
                    let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let n = filled.len().min(this.hdr_need - this.hdr_have);
                    this.hdr[this.hdr_have..this.hdr_have + n].copy_from_slice(&filled[..n]);
                    Pin::new(&mut this.inner).consume(n);
                    this.hdr_have += n;
                }
                if !this.hdr_parsed {
                    let pl = this.hdr[1] & 0x7F;
                    let opcode = this.hdr[0] & 0x0F;
                    match this.hdr_need {
                        2 => match pl {
                            126 => {
                                this.hdr_need = 4;
                                continue;
                            }
                            127 => {
                                this.hdr_need = 10;
                                continue;
                            }
                            n => {
                                this.data_remain = n as u64;
                            }
                        },
                        4 => {
                            this.data_remain =
                                u16::from_be_bytes([this.hdr[2], this.hdr[3]]) as u64;
                        }
                        _ => {
                            this.data_remain =
                                u64::from_be_bytes(this.hdr[2..10].try_into().unwrap());
                        }
                    }
                    this.skip_frame = matches!(opcode, 0x8..=0xA);
                    this.hdr_parsed = true;
                    if this.data_remain == 0 {
                        if opcode == 0x8 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.hdr_have = 0;
                        this.hdr_need = 2;
                        this.hdr_parsed = false;
                        continue;
                    }
                }
                if this.data_remain == 0 {
                    let opcode = this.hdr[0] & 0x0F;
                    if opcode == 0x8 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.hdr_have = 0;
                    this.hdr_need = 2;
                    this.hdr_parsed = false;
                    continue;
                }
                if this.skip_frame {
                    let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let n = filled.len().min(this.data_remain as usize);
                    Pin::new(&mut this.inner).consume(n);
                    this.data_remain -= n as u64;
                    continue;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                if filled.is_empty() {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = filled
                    .len()
                    .min(this.data_remain as usize)
                    .min(buf.remaining());
                buf.put_slice(&filled[..n]);
                Pin::new(&mut this.inner).consume(n);
                this.data_remain -= n as u64;
                return Poll::Ready(Ok(()));
            }
        }
    }

    #[tokio::test]
    async fn test_ws_decode_single_frame() {
        let data = mock_ws_data(&[b"hello"]);
        let mut r = MockWsReader::new(data);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello");
    }

    #[tokio::test]
    async fn test_ws_decode_multiple_frames() {
        let data = mock_ws_data(&[b"foo", b"bar", b"baz"]);
        let mut r = MockWsReader::new(data);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"foobarbaz");
    }

    #[tokio::test]
    async fn test_ws_decode_16bit_length() {
        let payload = b"x".repeat(200);
        let data = mock_ws_data(&[&payload]);
        let mut r = MockWsReader::new(data);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    }

    #[tokio::test]
    async fn test_ws_encode_frame_roundtrip() {
        let original = b"test payload";
        let frame = encode_frame(original);
        // Frame starts: 0x82, len_byte (0x80|12), 4 mask bytes, masked payload
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 0x80 | 12u8);
        let mask = &frame[2..6];
        let masked = &frame[6..];
        let decoded: Vec<u8> = masked
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[i & 3])
            .collect();
        assert_eq!(decoded, original);
    }

    #[tokio::test]
    async fn test_ws_encode_large_frame() {
        let payload = b"y".repeat(300);
        let frame = encode_frame(&payload);
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 0x80 | 126u8); // 16-bit extended length
        let len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        assert_eq!(len, 300);
    }
}

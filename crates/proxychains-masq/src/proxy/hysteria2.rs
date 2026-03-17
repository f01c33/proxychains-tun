//! Hysteria2 protocol: HTTP/3 CONNECT over QUIC.
//!
//! Hysteria2 uses QUIC with HTTP/3 CONNECT semantics.  Per RFC 9114, the
//! client must open a control stream and send a SETTINGS frame before issuing
//! any request.  The CONNECT request is sent as a QPACK-encoded HEADERS frame
//! on a bidirectional stream; after a 200 response the stream is a transparent
//! TCP tunnel.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::chain::ProxyEntry;
use crate::proxy::{BoxStream, Target};

// ─── TLS certificate verifier ────────────────────────────────────────────────

#[derive(Debug)]
struct SkipCertVerify;

impl ServerCertVerifier for SkipCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ─── QUIC stream adapter with HTTP/3 DATA framing ────────────────────────────

/// Wraps a QUIC bidirectional stream for HTTP/3 CONNECT tunnelling.
///
/// After a 200 response to an HTTP/3 CONNECT request, payload bytes are
/// exchanged as HTTP/3 DATA frames (RFC 9114 §4.4):
/// `[type=0x00 varint][length varint][payload bytes]`.
///
/// This type transparently adds DATA-frame headers on the write path and
/// strips them on the read path, presenting a plain byte-stream interface.
///
/// Holds `_ctrl`, `_conn`, and `_endpoint` to keep the QUIC connection alive:
/// - `_ctrl`: dropping a `SendStream` sends RESET_STREAM → H3_CLOSED_CRITICAL_STREAM
/// - `_conn`: keeps the QUIC connection's refcount > 0
/// - `_endpoint`: keeps the UDP socket open
struct Http3DataStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _ctrl: quinn::SendStream,
    _conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    /// Bytes buffered from the receive stream, waiting to be frame-parsed.
    read_buf: BytesMut,
    /// Payload bytes remaining in the current DATA frame (0 = need new header).
    data_remaining: u64,
    /// Bytes remaining to discard in the current non-DATA frame.
    skip_remaining: u64,
    /// In-progress write frame (header + data encoded together); written to
    /// completion before a new `poll_write` payload is accepted.
    write_frame: Option<(Bytes, usize)>,
}

/// Parse an HTTP/3 variable-length integer from the front of a byte slice.
///
/// Returns `(value, bytes_consumed)`, or `None` if the slice is too short.
fn parse_h3_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let need = 1usize << prefix;
    if buf.len() < need {
        return None;
    }
    let val = match prefix {
        0 => (first & 0x3f) as u64,
        1 => (((first & 0x3f) as u64) << 8) | buf[1] as u64,
        2 => {
            (((first & 0x3f) as u64) << 24)
                | ((buf[1] as u64) << 16)
                | ((buf[2] as u64) << 8)
                | buf[3] as u64
        }
        _ => {
            (((first & 0x3f) as u64) << 56)
                | ((buf[1] as u64) << 48)
                | ((buf[2] as u64) << 40)
                | ((buf[3] as u64) << 32)
                | ((buf[4] as u64) << 24)
                | ((buf[5] as u64) << 16)
                | ((buf[6] as u64) << 8)
                | buf[7] as u64
        }
    };
    Some((val, need))
}

/// Encode an HTTP/3 DATA frame header: `[type=0x00][length varint]`.
fn h3_data_frame_header(data_len: u64) -> Vec<u8> {
    let mut h = encode_h3_varint(0x00);
    h.extend(encode_h3_varint(data_len));
    h
}

impl AsyncRead for Http3DataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Discard bytes belonging to a non-DATA frame.
            if this.skip_remaining > 0 {
                let n = (this.skip_remaining as usize).min(this.read_buf.len());
                if n > 0 {
                    this.read_buf.advance(n);
                    this.skip_remaining -= n as u64;
                    continue;
                }
                // Need more bytes to finish skipping — fall through to read.
            }

            // Serve payload bytes from the current DATA frame.
            if this.data_remaining > 0 && !this.read_buf.is_empty() {
                let n = (this.data_remaining as usize)
                    .min(this.read_buf.len())
                    .min(buf.remaining());
                buf.put_slice(&this.read_buf[..n]);
                this.read_buf.advance(n);
                this.data_remaining -= n as u64;
                return Poll::Ready(Ok(()));
            }

            // Parse the next frame header when no frame is active.
            if this.data_remaining == 0 && this.skip_remaining == 0 {
                if let Some((frame_type, t_sz)) = parse_h3_varint(&this.read_buf) {
                    if let Some((frame_len, l_sz)) = parse_h3_varint(&this.read_buf[t_sz..]) {
                        this.read_buf.advance(t_sz + l_sz);
                        if frame_type == 0x00 {
                            this.data_remaining = frame_len;
                        } else {
                            // HEADERS, GOAWAY, padding, etc. — skip the payload.
                            this.skip_remaining = frame_len;
                        }
                        continue;
                    }
                }
                // Not enough buffered bytes to parse a complete frame header.
            }

            // Pull more bytes from the QUIC receive stream.
            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.recv).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    this.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for Http3DataStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        // Encode a new DATA frame if no write is already in flight.
        // On retry (after Pending), `write_frame` is still `Some`, so we skip
        // re-encoding and continue flushing the same frame.
        if this.write_frame.is_none() {
            let header = h3_data_frame_header(buf.len() as u64);
            let mut frame = BytesMut::with_capacity(header.len() + buf.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(buf);
            this.write_frame = Some((frame.freeze(), 0));
        }

        // Drive the encoded frame to full transmission.
        let (frame, offset) = this.write_frame.as_mut().unwrap();
        while *offset < frame.len() {
            match <quinn::SendStream as AsyncWrite>::poll_write(
                Pin::new(&mut this.send),
                cx,
                &frame[*offset..],
            ) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "QUIC send returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => *offset += n,
                Poll::Ready(Err(e)) => {
                    this.write_frame = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        this.write_frame = None;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ─── QUIC client endpoint ─────────────────────────────────────────────────────

fn build_quic_client_endpoint(skip_verify: bool, proxy_addr: SocketAddr) -> Result<Endpoint> {
    let mut tls_config = if skip_verify {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipCertVerify))
        .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let native_certs = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(native_certs.certs);
        if added == 0 {
            bail!("no trusted CA certificates found");
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth()
    };

    // ALPN must be "h3" — Hysteria2 servers are HTTP/3 endpoints.
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .context("QUIC client config")?;
    let client_config = ClientConfig::new(Arc::new(quic_config));

    let bind_addr: SocketAddr = if proxy_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let mut endpoint = Endpoint::client(bind_addr).context("QUIC client endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

// ─── QPACK helpers ───────────────────────────────────────────────────────────

fn encode_integer(value: usize, prefix_bits: u8) -> Vec<u8> {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        return vec![value as u8];
    }
    let mut out = vec![max as u8];
    let mut n = value - max;
    while n >= 128 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut len_enc = encode_integer(s.len(), 7);
    len_enc[0] &= 0x7f; // H=0 (no Huffman)
    len_enc.extend_from_slice(s);
    len_enc
}

fn encode_literal_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // RFC 9204 §4.5.6: 0b001_N_H_nnn — N=0 (not sensitive), H=0 (no Huffman),
    // NameLen uses a 3-bit prefix.  Bit 3 is the H flag, NOT part of the length,
    // so the mask must be 0x07 (not 0x0f).
    let name_len_enc = encode_integer(name.len(), 3);
    out.push(0b0010_0000 | (name_len_enc[0] & 0x07));
    out.extend_from_slice(&name_len_enc[1..]);
    out.extend_from_slice(name);
    out.extend(encode_string(value));
    out
}

fn encode_h3_varint(n: u64) -> Vec<u8> {
    match n {
        0..=63 => vec![n as u8],
        64..=16383 => {
            let n = n | 0x4000;
            vec![(n >> 8) as u8, n as u8]
        }
        16384..=1_073_741_823 => {
            let n = n | 0x8000_0000;
            vec![(n >> 24) as u8, (n >> 16) as u8, (n >> 8) as u8, n as u8]
        }
        _ => {
            let n = n | 0xC000_0000_0000_0000;
            n.to_be_bytes().to_vec()
        }
    }
}

fn build_connect_frame(authority: &str, proxy_auth: Option<&str>) -> Bytes {
    // QPACK field section: [RIC=0x00][delta_base=0x00][field lines...]
    let mut qpack = vec![0x00, 0x00];
    // Use static table indexed field line for :method: CONNECT (static index 15).
    // Indexed field line with T=1 (static): 0b11xxxxxx | index
    qpack.push(0xC0 | 15u8); // 0xCF = :method: CONNECT
    qpack.extend(encode_literal_header(b":authority", authority.as_bytes()));
    if let Some(auth) = proxy_auth {
        qpack.extend(encode_literal_header(
            b"proxy-authorization",
            auth.as_bytes(),
        ));
    }
    // Wrap in HTTP/3 HEADERS frame (type 0x01).
    let mut frame = encode_h3_varint(0x01);
    frame.extend(encode_h3_varint(qpack.len() as u64));
    frame.extend(qpack);
    Bytes::from(frame)
}

/// Read an HTTP/3 variable-length integer from a QUIC receive stream.
async fn read_h3_varint(stream: &mut quinn::RecvStream) -> Result<u64> {
    let mut b = [0u8; 1];
    stream
        .read_exact(&mut b)
        .await
        .context("h3 varint byte 1")?;
    let prefix = b[0] >> 6;
    let val = (b[0] & 0x3f) as u64;
    match prefix {
        0 => Ok(val),
        1 => {
            stream
                .read_exact(&mut b)
                .await
                .context("h3 varint byte 2")?;
            Ok((val << 8) | b[0] as u64)
        }
        2 => {
            let mut rest = [0u8; 3];
            stream
                .read_exact(&mut rest)
                .await
                .context("h3 varint bytes 2-4")?;
            Ok((val << 24) | ((rest[0] as u64) << 16) | ((rest[1] as u64) << 8) | rest[2] as u64)
        }
        _ => {
            let mut rest = [0u8; 7];
            stream
                .read_exact(&mut rest)
                .await
                .context("h3 varint bytes 2-8")?;
            let mut n = val;
            for byte in rest {
                n = (n << 8) | byte as u64;
            }
            Ok(n)
        }
    }
}

/// Decode the HTTP status code from a QPACK-encoded field section.
///
/// Recognises the indexed static field lines used by quic-go's QPACK encoder
/// (`0b11xx_xxxx | index`) for the common status codes in the static table,
/// and falls back to scanning for a literal `":status"` field.
fn decode_qpack_status(payload: &[u8]) -> Option<u16> {
    if payload.len() < 3 {
        return None;
    }
    // Skip the 2-byte QPACK prefix (Required Insert Count + Delta Base).
    let first = payload[2];
    // Indexed static field line: top two bits are `11`.
    if first & 0xc0 == 0xc0 {
        // 6-bit integer prefix: if all 6 bits are set (0x3f), the index
        // overflows into the next byte (RFC 9204 §3.2.1 integer encoding).
        let idx: usize = if first & 0x3f == 0x3f {
            if payload.len() < 4 {
                return None;
            }
            0x3f + payload[3] as usize
        } else {
            (first & 0x3f) as usize
        };
        // QPACK static table :status entries (RFC 9204 Appendix A).
        return match idx {
            24 => Some(103),
            25 => Some(200),
            26 => Some(304),
            27 => Some(404),
            28 => Some(503),
            64 => Some(100),
            65 => Some(204),
            66 => Some(206),
            67 => Some(302),
            68 => Some(400),
            69 => Some(403),
            70 => Some(421),
            71 => Some(425),
            72 => Some(500),
            _ => None,
        };
    }
    // Fallback: scan for a literal ":status" name with an ASCII value.
    // Format: length-prefixed name + length-prefixed value (no Huffman).
    let fields = &payload[2..];
    let prefix = b"\x06:status\x03";
    fields.windows(prefix.len() + 3).find_map(|w| {
        if w.starts_with(prefix) {
            let v = &w[prefix.len()..prefix.len() + 3];
            std::str::from_utf8(v).ok().and_then(|s| s.parse().ok())
        } else {
            None
        }
    })
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Connect to a Hysteria2 proxy and open a tunnelled stream to `target`.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the Hysteria2 proxy server.
/// * `target` - Destination host/port to forward to.
/// * `entry` - Proxy configuration.
///   - `username` — proxy password (sent as `proxy-authorization: Basic :<pw>`).
///   - `extra["sni"]` — TLS SNI override (defaults to proxy hostname/IP).
///   - `extra["skip-verify"]` — `"true"` to skip TLS cert validation.
/// * `tls_skip_verify` - Skips TLS cert validation when `true` (CLI `-k` flag).
///
/// # Errors
///
/// Returns an error if the QUIC or HTTP/3 handshake fails.
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let skip_verify = tls_skip_verify
        || entry
            .extra
            .get("skip-verify")
            .map(|v| v == "true")
            .unwrap_or(false);
    let sni_raw = entry.extra.get("sni").map(String::as_str).unwrap_or("");
    let sni = if sni_raw.is_empty() {
        entry.addr.as_str()
    } else {
        sni_raw
    };

    let endpoint = build_quic_client_endpoint(skip_verify, proxy_addr)?;
    tracing::debug!("hy2: dialing {proxy_addr} (sni={sni})");
    let conn: quinn::Connection = endpoint
        .connect(proxy_addr, sni)
        .context("QUIC connect")?
        .await
        .context("QUIC handshake")?;
    tracing::debug!("hy2: QUIC handshake done");

    // RFC 9114 §6.2.1: open a control stream and send SETTINGS before any
    // request streams.  quic-go (used by Hysteria2 servers) enforces this and
    // resets request streams with H3_MESSAGE_ERROR (0x10E) otherwise.
    //
    // Wire layout: [0x00 = control stream type][0x04 = SETTINGS type][0x00 = length 0]
    let mut ctrl = conn.open_uni().await.context("open h3 control stream")?;
    ctrl.write_all(&[0x00, 0x04, 0x00])
        .await
        .context("send SETTINGS")?;

    // Accept the server's control stream in the background so its flow-control
    // window never stalls our request stream.
    let conn_bg = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut stream) = conn_bg.accept_uni().await {
            // Drain the server's unidirectional streams (control + QPACK tables).
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while stream.read(&mut buf).await.ok().flatten().is_some() {}
            });
        }
    });

    let authority = match target {
        Target::Ip(IpAddr::V4(ip), port) => format!("{ip}:{port}"),
        Target::Ip(IpAddr::V6(ip), port) => format!("[{ip}]:{port}"),
        Target::Host(h, port) => format!("{h}:{port}"),
    };

    let proxy_auth_header;
    let proxy_auth = if let Some(pw) = entry.username.as_deref() {
        proxy_auth_header = format!("Basic {}", BASE64.encode(format!(":{pw}")));
        Some(proxy_auth_header.as_str())
    } else {
        None
    };

    let (mut send, mut recv) = conn.open_bi().await.context("open request stream")?;
    tracing::debug!("hy2: sending CONNECT {authority}");
    send.write_all(&build_connect_frame(&authority, proxy_auth))
        .await
        .context("send CONNECT headers")?;

    // Read and validate the response HEADERS frame.
    let frame_type = read_h3_varint(&mut recv)
        .await
        .context("response frame type")?;
    if frame_type != 0x01 {
        bail!("hysteria2: expected HEADERS frame (0x01), got {frame_type:#x}");
    }
    let frame_len = read_h3_varint(&mut recv)
        .await
        .context("response frame len")?;
    if frame_len > 4096 {
        bail!("hysteria2: response HEADERS frame too large ({frame_len} bytes)");
    }
    let mut payload = vec![0u8; frame_len as usize];
    recv.read_exact(&mut payload)
        .await
        .context("read response HEADERS")?;

    tracing::debug!(
        "hy2: response frame type={frame_type:#x} len={frame_len} payload={payload:02x?}"
    );
    let status = decode_qpack_status(&payload);
    if status != Some(200) {
        let status_str = status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        bail!("hysteria2: proxy returned {status_str} (expected 200)");
    }
    // A genuine Hysteria2 server waits for client data before sending anything.
    // Masquerade servers push a rejection body (e.g. "AccessDenied") immediately
    // after the 200 HEADERS — arriving in the QUIC receive buffer before we write
    // a single byte.  A 1 ms probe distinguishes them without harming latency on
    // real connections.
    match tokio::time::timeout(Duration::from_millis(1), recv.read(&mut [0u8; 1])).await {
        Err(_) => {} // timeout → server is waiting for us (genuine connection)
        Ok(_) => bail!("hysteria2: server sent data before client (masquerade / auth rejected)"),
    }

    tracing::debug!("hy2: tunnel established to {authority}");

    Ok(Box::new(Http3DataStream {
        send,
        recv,
        _ctrl: ctrl,
        _conn: conn,
        _endpoint: endpoint,
        read_buf: BytesMut::new(),
        data_remaining: 0,
        skip_remaining: 0,
        write_frame: None,
    }))
}

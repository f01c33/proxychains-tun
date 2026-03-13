//! Hysteria2 protocol: HTTP/3 CONNECT over QUIC.
//!
//! Hysteria2 uses a QUIC transport with HTTP/3 CONNECT semantics.  The client
//! opens a bidirectional QUIC stream, sends an HTTP/3 HEADERS frame encoding a
//! CONNECT request (with optional `proxy-authorization`), waits for a `:status:
//! 200` response, and then treats the stream as a transparent TCP tunnel.
//!
//! QPACK encoding uses only the static table and no Huffman compression, which
//! avoids a dependency on a full HTTP/3 library while remaining fully spec
//! compliant for the subset of headers required here.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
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

// ─── QUIC stream adapter ──────────────────────────────────────────────────────

/// Wraps a QUIC bidirectional stream as an [`AsyncRead`] + [`AsyncWrite`] stream.
struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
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

fn build_quic_client_endpoint(skip_verify: bool) -> Result<Endpoint> {
    let tls_config = if skip_verify {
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

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .context("QUIC client config")?;
    let client_config = ClientConfig::new(Arc::new(quic_config));

    let mut endpoint =
        Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0))).context("QUIC client endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

// ─── QPACK / HTTP/3 helpers ───────────────────────────────────────────────────

/// Encode an integer with a given bit-prefix length (RFC 9204 §4.1.1).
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

/// Encode a QPACK literal string without Huffman compression.
fn encode_string(s: &[u8]) -> Vec<u8> {
    // H=0 flag is the top bit of the length prefix (7-bit).
    let mut len_enc = encode_integer(s.len(), 7);
    len_enc[0] &= 0x7f; // ensure H=0
    len_enc.extend_from_slice(s);
    len_enc
}

/// Encode a literal field line with a literal name (RFC 9204 §4.5.6).
fn encode_literal_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Prefix: 0b001 N=0 H=0, 4-bit name-length prefix.
    let name_len_enc = encode_integer(name.len(), 4);
    // Top 4 bits: 0b0010 (literal field line with literal name, N=0).
    out.push(0b0010_0000 | (name_len_enc[0] & 0x0f));
    out.extend_from_slice(&name_len_enc[1..]);
    out.extend_from_slice(name);
    out.extend(encode_string(value));
    out
}

/// Build a QPACK-encoded field section for an HTTP/3 CONNECT request.
///
/// Sends `:method: CONNECT`, `:authority: <host>:<port>`, and optionally
/// `proxy-authorization: Basic <b64>` if `proxy_auth` is supplied.
pub fn build_connect_headers(authority: &str, proxy_auth: Option<&str>) -> Vec<u8> {
    // Required Insert Count = 0, S=0, Delta Base = 0.
    let mut payload = vec![0x00, 0x00];
    payload.extend(encode_literal_header(b":method", b"CONNECT"));
    payload.extend(encode_literal_header(b":authority", authority.as_bytes()));
    if let Some(auth) = proxy_auth {
        payload.extend(encode_literal_header(
            b"proxy-authorization",
            auth.as_bytes(),
        ));
    }
    payload
}

/// Encode an HTTP/3 variable-length integer (RFC 9000 §16).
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

/// Build a complete HTTP/3 HEADERS frame (type 0x01).
fn build_headers_frame(qpack_payload: Vec<u8>) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend(encode_h3_varint(0x01));
    frame.extend(encode_h3_varint(qpack_payload.len() as u64));
    frame.extend(qpack_payload);
    frame
}

/// Read an HTTP/3 variable-length integer from a QUIC receive stream.
async fn read_h3_varint(stream: &mut quinn::RecvStream) -> Result<u64> {
    let mut b = [0u8; 1];
    stream
        .read_exact(&mut b)
        .await
        .context("h3 varint first byte")?;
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

// ─── Public API ───────────────────────────────────────────────────────────────

/// Connect to a Hysteria2 proxy and open a tunnelled stream to `target`.
///
/// Hysteria2 uses HTTP/3 CONNECT over QUIC.  The client opens a bidirectional
/// QUIC stream, sends an HTTP/3 HEADERS frame, and waits for `:status: 200`.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the Hysteria2 proxy server.
/// * `target` - Destination host/port to forward to.
/// * `entry` - Proxy configuration.
///   - `username` — proxy password (sent as HTTP Basic auth).
///   - `extra["sni"]` — TLS SNI override (defaults to `"localhost"`).
///   - `extra["skip-verify"]` — set to `"true"` to disable cert validation.
///
/// # Returns
///
/// A [`BoxStream`] wrapping the QUIC stream, ready for tunnelled traffic.
///
/// # Errors
///
/// Returns an error if the QUIC connection, HTTP/3 handshake, or auth fails.
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
) -> Result<BoxStream> {
    let skip_verify = entry
        .extra
        .get("skip-verify")
        .map(|v| v == "true")
        .unwrap_or(false);
    let sni = entry
        .extra
        .get("sni")
        .map(String::as_str)
        .unwrap_or("localhost");

    let endpoint = build_quic_client_endpoint(skip_verify)?;
    let conn = endpoint
        .connect(proxy_addr, sni)
        .context("QUIC connect")?
        .await
        .context("QUIC handshake")?;

    let (mut send, mut recv) = conn.open_bi().await.context("open QUIC stream")?;

    // Build `:authority` as `host:port`.
    let authority = match target {
        Target::Ip(IpAddr::V4(ip), port) => format!("{ip}:{port}"),
        Target::Ip(IpAddr::V6(ip), port) => format!("[{ip}]:{port}"),
        Target::Host(h, port) => format!("{h}:{port}"),
    };

    // Build proxy-authorization header if a password/username is provided.
    let proxy_auth_header;
    let proxy_auth: Option<&str> = if let Some(pw) = entry.username.as_deref() {
        let credentials = BASE64.encode(format!(":{pw}"));
        proxy_auth_header = format!("Basic {credentials}");
        Some(&proxy_auth_header)
    } else {
        None
    };

    let qpack = build_connect_headers(&authority, proxy_auth);
    let frame = build_headers_frame(qpack);
    send.write_all(&frame).await.context("send HEADERS frame")?;

    // Read response HEADERS frame and check for :status: 200.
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
        .context("read response HEADERS payload")?;

    // QPACK payload: 2 mandatory bytes (Required Insert Count, Base), then field lines.
    // Check for 0xd8 = indexed static table entry 24 = `:status: 200`.
    let status_ok = payload.len() >= 3 && payload[2..].contains(&0xd8);
    if !status_ok {
        bail!(
            "hysteria2: proxy did not return :status: 200 (payload: {:?})",
            &payload
        );
    }

    Ok(Box::new(QuicStream { send, recv }))
}

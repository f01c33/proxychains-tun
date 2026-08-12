//! TUIC v5 protocol over QUIC.
//!
//! TUIC v5 authentication and TCP proxying:
//! 1. Open a QUIC connection.
//! 2. Send the Authenticate packet on a unidirectional stream:
//!    `[0x05][0x00][uuid (16 bytes)][token (32 bytes)]`
//!    where `token = HMAC-SHA256(key=password, data=uuid_bytes)`.
//! 3. Open a bidirectional stream for each TCP CONNECT request and send:
//!    `[0x05][0x08][addr_type][addr][port (big-endian u16)]`
//! 4. Return the stream as a transparent tunnel.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::chain::ProxyEntry;
use crate::proxy::{BoxStream, Target};

// ─── TLS certificate verifier ─────────────────────────────────────────────────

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
///
/// Holds `_conn` and `_endpoint` to keep the UDP socket and QUIC connection
/// alive for the relay's lifetime.
struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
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

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Compute the TUIC v5 auth token: `HMAC-SHA256(key=password, data=uuid_bytes)`.
/// Compute the tuic auth token: HMAC-SHA256(password, uuid_bytes).
pub fn compute_token(uuid_bytes: &[u8; 16], password: &str) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(password.as_bytes()).expect("HMAC accepts any key length");
    mac.update(uuid_bytes);
    mac.finalize().into_bytes().into()
}

/// Parse a UUID string (with or without dashes) into 16 raw bytes.
/// Parse a canonical `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` UUID string.
pub fn parse_uuid(uuid_str: &str) -> Result<[u8; 16]> {
    let no_dashes: String = uuid_str.chars().filter(|c| *c != '-').collect();
    if no_dashes.len() != 32 {
        bail!("invalid UUID length: {}", uuid_str);
    }
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid UUID hex at position {i}"))?;
    }
    Ok(bytes)
}

fn build_quic_client_config(skip_verify: bool, use_bbr: bool) -> Result<ClientConfig> {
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
    let mut client_config = ClientConfig::new(Arc::new(quic_config));

    if use_bbr {
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        client_config.transport_config(Arc::new(transport));
    }
    Ok(client_config)
}

fn build_quic_client_endpoint(
    skip_verify: bool,
    use_bbr: bool,
    proxy_addr: SocketAddr,
) -> Result<Endpoint> {
    let client_config = build_quic_client_config(skip_verify, use_bbr)?;

    let bind_addr: SocketAddr = if proxy_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let mut endpoint = Endpoint::client(bind_addr).context("QUIC client endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Connect to a TUIC v5 proxy and open a tunnelled stream to `target`.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the TUIC proxy server.
/// * `target` - Destination host/port to forward to.
/// * `entry` - Proxy configuration.
///   - `username` — UUID string (with or without dashes).
///   - `password` — authentication password for the HMAC-SHA256 token.
///   - `extra["skip-verify"]` — `"true"` to skip TLS cert validation.
///   - `extra["congestion-controller"]` — `"bbr"` to use BBR; default is Cubic.
///   - `extra["sni"]` — TLS SNI override (defaults to proxy hostname/IP).
/// * `tls_skip_verify` - When `true`, skips TLS certificate verification
///   (overrides `extra["skip-verify"]`; e.g. set by the CLI `-k` flag).
///
/// # Returns
///
/// A [`BoxStream`] ready for tunnelled traffic.
///
/// # Errors
///
/// Returns an error if QUIC connect, auth send, or TCP request fails.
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
    let use_bbr = entry
        .extra
        .get("congestion-controller")
        .map(|v| v == "bbr")
        .unwrap_or(false);
    let endpoint = build_quic_client_endpoint(skip_verify, use_bbr, proxy_addr)?;
    connect_with_endpoint(endpoint, proxy_addr, target, entry, tls_skip_verify).await
}

/// Connect to a TUIC proxy reached as an *inner* chain hop: the stream
/// `stream` was already relayed by the preceding hop to the QUIC server's
/// address, so the QUIC datagrams ride it (see [`super::quic_stream`])
/// instead of opening a fresh local UDP socket (which would bypass the chain).
pub async fn connect_over_stream(
    stream: BoxStream,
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
    let use_bbr = entry
        .extra
        .get("congestion-controller")
        .map(|v| v == "bbr")
        .unwrap_or(false);
    let client_config = build_quic_client_config(skip_verify, use_bbr)?;
    let (endpoint, peer) = super::quic_stream::endpoint_over_stream(client_config, stream).await?;
    connect_with_endpoint(endpoint, peer, target, entry, tls_skip_verify).await
}

/// Shared TUIC v5 handshake: connect, authenticate, and open the CONNECT
/// stream to `target`.  `server_addr` is the address the QUIC layer dials
/// (the real proxy address, or the loopback bridge peer for stream-carried
/// sessions).
async fn connect_with_endpoint(
    endpoint: Endpoint,
    server_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let _ = tls_skip_verify; // endpoint config is built by the callers
    let sni_raw = entry.extra.get("sni").map(String::as_str).unwrap_or("");
    let sni = if sni_raw.is_empty() {
        entry.addr.as_str()
    } else {
        sni_raw
    };

    let uuid_str = entry
        .username
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tuic: missing UUID (username)"))?;
    let password = entry
        .password
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tuic: missing password"))?;

    let uuid_bytes = parse_uuid(uuid_str)?;

    let conn = endpoint
        .connect(server_addr, sni)
        .context("QUIC connect")?
        .await
        .context("QUIC handshake")?;

    // TUIC v5 auth token: RFC 5705 TLS exporter keyed by the UUID label with
    // the password as context (session-bound, per the current sing-box / tuic
    // spec).  The legacy HMAC-SHA256 token is rejected by modern servers.
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, &uuid_bytes, password.as_bytes())
        .map_err(|e| anyhow::anyhow!("tuic: export keying material: {e:?}"))?;

    // Send Authenticate packet on a unidirectional stream.
    // Format: [version=0x05][cmd=0x00][uuid (16)][token (32)]
    let mut auth_stream = conn.open_uni().await.context("open auth uni-stream")?;
    let mut auth_packet = Vec::with_capacity(50);
    auth_packet.push(0x05u8); // TUIC version
    auth_packet.push(0x00u8); // Authenticate command
    auth_packet.extend_from_slice(&uuid_bytes);
    auth_packet.extend_from_slice(&token);
    auth_stream
        .write_all(&auth_packet)
        .await
        .context("send Authenticate packet")?;
    auth_stream.finish().context("finish auth stream")?;

    // Open bidirectional stream for the TCP CONNECT request.
    let (mut send, recv) = conn.open_bi().await.context("open data bi-stream")?;

    // Build the Connect packet.
    // Format: [version=0x05][cmd=0x01][addr_type][addr][port (BE u16)]
    // Address types per the current spec (sing-quic): 0x00=FQDN, 0x01=IPv4,
    // 0x02=IPv6.
    let mut connect_packet = Vec::with_capacity(32);
    connect_packet.push(0x05u8); // TUIC version
    connect_packet.push(0x01u8); // Connect command
    match target {
        Target::Ip(IpAddr::V4(ip), port) => {
            connect_packet.push(0x01); // IPv4
            connect_packet.extend_from_slice(&ip.octets());
            connect_packet.extend_from_slice(&port.to_be_bytes());
        }
        Target::Ip(IpAddr::V6(ip), port) => {
            connect_packet.push(0x02); // IPv6
            connect_packet.extend_from_slice(&ip.octets());
            connect_packet.extend_from_slice(&port.to_be_bytes());
        }
        Target::Host(host, port) => {
            let host_bytes = host.as_bytes();
            if host_bytes.len() > 255 {
                bail!("tuic: hostname too long: {} bytes", host_bytes.len());
            }
            connect_packet.push(0x00); // FQDN (domain)
            connect_packet.push(host_bytes.len() as u8);
            connect_packet.extend_from_slice(host_bytes);
            connect_packet.extend_from_slice(&port.to_be_bytes());
        }
    }
    send.write_all(&connect_packet)
        .await
        .context("send Connect packet")?;

    Ok(Box::new(QuicStream {
        send,
        recv,
        _conn: conn,
        _endpoint: endpoint,
    }))
}

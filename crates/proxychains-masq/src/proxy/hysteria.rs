//! Hysteria v1 protocol over QUIC.
//!
//! Hysteria is a QUIC-based proxy protocol. The client establishes a QUIC connection,
//! sends a JSON auth message on the first stream, reads the server response `{"ok": true, ...}`,
//! then for each TCP connection opens a new QUIC stream and writes a Hysteria TCP-request frame
//! (1-byte type + 2-byte host-len + host + 2-byte port).

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{bail, Context, Result};
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::chain::ProxyEntry;
use crate::proxy::{BoxStream, Target};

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

/// Build a Quinn client endpoint with optional certificate verification skip.
///
/// # Arguments
///
/// * `skip_verify` - When `true`, certificate validation is skipped entirely.
///
/// # Errors
///
/// Returns an error if the endpoint cannot be created.
pub fn build_quic_client_endpoint(skip_verify: bool, proxy_addr: SocketAddr) -> Result<Endpoint> {
    let tls_config = if skip_verify {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("Failed to set TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipCertVerify))
        .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let native_certs = rustls_native_certs::load_native_certs();
        let (added, _failed) = roots.add_parsable_certificates(native_certs.certs);
        if added == 0 {
            bail!("No trusted CA certificates found in the system store");
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("Failed to set TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth()
    };

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .context("Failed to create QUIC client config")?;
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

/// Connect to a Hysteria v1 proxy and open a data stream to `target`.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the Hysteria proxy server.
/// * `target` - Destination host/port to forward to.
/// * `entry` - Proxy configuration; `username` is used as the auth string.
///   `extra["sni"]` overrides the TLS SNI (defaults to proxy hostname/IP).
///   `extra["skip-verify"]` set to `"true"` disables certificate validation.
/// * `tls_skip_verify` - When `true`, skips TLS certificate verification
///   (overrides `extra["skip-verify"]`; e.g. set by the CLI `-k` flag).
///
/// # Returns
///
/// A [`BoxStream`] wrapping the QUIC bidirectional data stream, ready for
/// tunnelled traffic.
///
/// # Errors
///
/// Returns an error if QUIC connection, auth handshake, or TCP-request frame
/// fails.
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
    let auth_str = entry.username.as_deref().unwrap_or("");

    let endpoint = build_quic_client_endpoint(skip_verify, proxy_addr)?;
    let conn = endpoint
        .connect(proxy_addr, sni)
        .context("QUIC connect")?
        .await
        .context("QUIC handshake")?;

    // Auth stream: send JSON, verify server responds with {"ok": true}.
    let (mut auth_send, mut auth_recv) = conn.open_bi().await.context("open auth stream")?;
    let auth_json = format!(
        r#"{{"auth":"{auth_str}","recv_window":15728640,"recv_window_conn":9437184,"auth_str":"{auth_str}"}}"#
    );
    auth_send
        .write_all(auth_json.as_bytes())
        .await
        .context("write auth")?;
    // Half-close: signal end of our write so the server knows we're done.
    auth_send.finish().context("finish auth stream")?;

    let mut resp_buf = vec![0u8; 256];
    let n = auth_recv
        .read(&mut resp_buf)
        .await
        .context("read auth response")?
        .unwrap_or(0);
    let resp = std::str::from_utf8(&resp_buf[..n]).unwrap_or("");
    if !resp.contains("\"ok\":true") && !resp.contains("\"ok\": true") {
        bail!("hysteria auth rejected: {resp}");
    }

    // Data stream: send TCP-request frame, then return the stream.
    let (data_send, data_recv) = conn.open_bi().await.context("open data stream")?;
    let mut frame = Vec::with_capacity(64);
    let host = match target {
        Target::Ip(IpAddr::V4(ip), _) => ip.to_string(),
        Target::Ip(IpAddr::V6(ip), _) => ip.to_string(),
        Target::Host(h, _) => h.clone(),
    };
    let port = target.port();
    let host_bytes = host.as_bytes();
    frame.push(0x01u8);
    frame.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(host_bytes);
    frame.extend_from_slice(&port.to_be_bytes());

    // We need mutable access to data_send for the initial write.
    let mut data_send = data_send;
    data_send
        .write_all(&frame)
        .await
        .context("write TCP request frame")?;

    Ok(Box::new(QuicStream {
        send: data_send,
        recv: data_recv,
        _conn: conn,
        _endpoint: endpoint,
    }))
}

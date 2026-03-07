//! HTTP CONNECT over TLS (HTTPS proxy).
//!
//! Establishes a TLS session to the proxy, then performs a standard HTTP CONNECT
//! handshake inside that session.  Certificate verification is intentionally
//! disabled so that self-signed or internal-CA certificates are accepted — a
//! common requirement for corporate HTTPS proxies.

use std::{net::IpAddr, sync::Arc};

use anyhow::{Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, IpAddr as PkiIpAddr, ServerName, UnixTime},
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use tokio_rustls::TlsConnector;

use super::{http, BoxStream, Target};

// ─── Insecure certificate verifier ───────────────────────────────────────────

/// A [`ServerCertVerifier`] that accepts any certificate without validation.
///
/// This deliberately skips all certificate chain and hostname checks, making
/// TLS connections immune to self-signed or otherwise untrusted proxy certs.
/// Use only when the proxy host and network path are trusted by other means.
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
        // Accept all schemes that rustls (ring provider) supports.
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Connect through an HTTPS CONNECT proxy.
///
/// 1. Wraps `stream` in a TLS session directed at the proxy (cert validation skipped).
/// 2. Sends an HTTP `CONNECT target HTTP/1.0` request over the TLS channel.
/// 3. Returns the TLS stream positioned after the proxy's `200` response,
///    ready to relay tunnel traffic.
///
/// # Arguments
///
/// * `stream` — a connected TCP stream to the proxy's HTTPS port.
/// * `target` — the tunnel destination requested in the CONNECT line.
/// * `username` / `password` — optional `Proxy-Authorization: Basic` credentials.
/// * `proxy_addr` — the proxy's IP address, used as the TLS SNI value.
///
/// # Errors
///
/// Returns an error if the TLS handshake or HTTP CONNECT negotiation fails.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    username: Option<&str>,
    password: Option<&str>,
    proxy_addr: IpAddr,
) -> Result<BoxStream> {
    let tls_stream = tls_wrap(stream, proxy_addr).await?;
    // HTTP CONNECT over the TLS channel is identical to plain HTTP CONNECT.
    http::connect(Box::new(tls_stream), target, username, password).await
}

// ─── TLS helpers ─────────────────────────────────────────────────────────────

async fn tls_wrap(
    stream: BoxStream,
    proxy_addr: IpAddr,
) -> Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerify))
            .with_no_client_auth(),
    );

    let server_name: ServerName<'static> = match proxy_addr {
        IpAddr::V4(v4) => ServerName::IpAddress(PkiIpAddr::V4(v4.octets().into())),
        IpAddr::V6(v6) => ServerName::IpAddress(PkiIpAddr::V6(v6.into())),
    };

    TlsConnector::from(config)
        .connect(server_name, stream)
        .await
        .context("HTTPS proxy: TLS handshake failed")
}

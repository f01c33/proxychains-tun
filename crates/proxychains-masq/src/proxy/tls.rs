use std::sync::Arc;

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified},
    DigitallySignedStruct, SignatureScheme,
};
use tokio_rustls::TlsConnector;

/// Build a [`TlsConnector`] that skips all certificate verification.
///
/// Used for proxy protocols (VLESS, Trojan, xhttp) where the proxy server
/// certificate may be self-signed or issued by an internal CA, and the
/// connection security is established by other means (e.g. the proxy
/// authentication itself).
pub fn insecure_connector() -> TlsConnector {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Build a [`TlsConnector`] that skips certificate verification and advertises HTTP/1.1.
///
/// Sets `ALPN = ["http/1.1"]` so that TLS negotiates HTTP/1.1.  WebSocket and
/// HTTP-Upgrade transports require HTTP/1.1; without ALPN some CDN-backed servers
/// (e.g. Cloudflare) send a fatal `HandshakeFailure` alert because they require
/// an explicit protocol negotiation.
pub fn insecure_connector_http11() -> TlsConnector {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// Build a [`TlsConnector`] that skips certificate verification and negotiates HTTP/2.
///
/// Identical to [`insecure_connector`] but sets `ALPN = ["h2"]` so that TLS
/// negotiates HTTP/2 rather than HTTP/1.1.  Required for gRPC over TLS because
/// h2 handshake fails immediately when the server expects ALPN `"h2"` but the
/// client sends none.
pub fn insecure_connector_h2() -> TlsConnector {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// Build a [`TlsConnector`] that verifies server certificates using the system's
/// native CA store.
///
/// # Errors
///
/// Returns an error if no trusted CA certificates are found.
pub fn verifying_connector() -> anyhow::Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    anyhow::ensure!(added > 0, "no trusted CA certificates found");
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Return `true` when `port` is a well-known HTTPS/TLS port.
///
/// Includes the standard 443 plus Cloudflare's alternative HTTPS ports
/// (2053, 2083, 2087, 2096, 8443).  Used to infer TLS usage from port
/// when the proxy share-link does not include an explicit `security` parameter.
pub fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 2053 | 2083 | 2087 | 2096 | 8443)
}

/// Parse a TLS [`ServerName`](rustls::pki_types::ServerName) from a string.
///
/// Accepts hostnames and IP address literals.
///
/// # Errors
///
/// Returns an error if `sni` is not a valid DNS name or IP address.
pub fn server_name(sni: &str) -> anyhow::Result<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(sni.to_owned())
        .map_err(|_| anyhow::anyhow!("invalid SNI / server name: {sni:?}"))
}

#[derive(Debug)]
struct InsecureVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

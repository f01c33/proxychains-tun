use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use super::{BoxStream, Target};

/// Establish a Trojan proxy tunnel over an existing TLS-wrapped stream.
///
/// Sends the Trojan handshake (SHA-224 password hash + CONNECT request) for
/// `target` and returns the same stream ready for transparent data forwarding.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the Trojan server
/// * `target` — ultimate destination the server should proxy to
/// * `password` — Trojan authentication password
/// * `sni` — SNI hostname for TLS negotiation
/// * `_skip_verify` — TLS certificate verification is always skipped (insecure verifier)
///
/// # Errors
///
/// Returns an error if TLS negotiation fails or any write to the stream fails.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    password: &str,
    sni: &str,
    _skip_verify: bool,
) -> Result<BoxStream> {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(InsecureVerifier))
        .with_no_client_auth();

    let connector = TlsConnector::from(std::sync::Arc::new(config));

    let domain = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|_| anyhow!("invalid SNI"))?;

    let mut tls_stream = connector
        .connect(domain, stream)
        .await
        .context("tls connect")?;

    let auth_hash = format!("{:x}", Sha224::digest(password.as_bytes()));

    tls_stream
        .write_all(auth_hash.as_bytes())
        .await
        .context("trojan: send auth")?;
    tls_stream
        .write_all(b"\r\n")
        .await
        .context("trojan: send crlf")?;

    let port = target.port();
    let (addr_type, addr_bytes) = match target {
        Target::Ip(ip, _) => match ip {
            std::net::IpAddr::V4(ipv4) => (0x01, ipv4.octets().to_vec()),
            std::net::IpAddr::V6(ipv6) => (0x04, ipv6.octets().to_vec()),
        },
        Target::Host(host, _) => {
            let mut bytes = vec![host.len() as u8];
            bytes.extend_from_slice(host.as_bytes());
            (0x03, bytes)
        }
    };

    let port_bytes = port.to_be_bytes();

    tls_stream
        .write_all(&[0x01, addr_type])
        .await
        .context("trojan: send cmd/atyp")?;
    tls_stream
        .write_all(&addr_bytes)
        .await
        .context("trojan: send addr")?;
    tls_stream
        .write_all(&port_bytes)
        .await
        .context("trojan: send port")?;
    tls_stream
        .write_all(b"\r\n")
        .await
        .context("trojan: send crlf")?;
    tls_stream.flush().await.context("trojan: flush")?;

    Ok(Box::new(tls_stream))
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

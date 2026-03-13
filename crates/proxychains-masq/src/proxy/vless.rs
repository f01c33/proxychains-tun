use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use super::{BoxStream, Target};

/// Parse a VLESS UUID string into 16 raw bytes.
///
/// Accepts standard UUID format (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`),
/// hex string without dashes (`xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`), or a
/// raw byte string (truncated/zero-padded to 16 bytes).
fn parse_vless_uuid(uuid: &str) -> Result<Vec<u8>> {
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 {
        (0..16)
            .map(|i| {
                u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                    .with_context(|| format!("invalid UUID hex at byte {i}"))
            })
            .collect()
    } else {
        // Raw string fallback: truncate or zero-pad to 16 bytes.
        let src = uuid.as_bytes();
        let mut bytes = vec![0u8; 16];
        bytes[..src.len().min(16)].copy_from_slice(&src[..src.len().min(16)]);
        Ok(bytes)
    }
}

/// Establish a VLESS proxy tunnel over an existing TLS-wrapped stream.
///
/// Sends the VLESS handshake (UUID + version + CONNECT request) for `target`
/// and returns the same stream ready for transparent data forwarding.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the VLESS server
/// * `target` — ultimate destination the server should proxy to
/// * `uuid` — VLESS user UUID (standard dashed format or 32-char hex)
/// * `sni` — SNI hostname for TLS negotiation
/// * `_skip_verify` — TLS certificate verification is always skipped (insecure verifier)
///
/// # Errors
///
/// Returns an error if TLS negotiation fails, the UUID is malformed, or any
/// write to the stream fails.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    uuid: &str,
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

    let uuid_bytes = parse_vless_uuid(uuid).context("vless: parse UUID")?;

    tls_stream
        .write_all(&uuid_bytes)
        .await
        .context("vless: send uuid")?;

    // Version byte
    tls_stream
        .write_all(&[0x01])
        .await
        .context("vless: send version")?;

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

    let port_bytes = target.port().to_be_bytes();

    tls_stream
        .write_all(&[0x01, addr_type])
        .await
        .context("vless: send cmd/atyp")?;
    tls_stream
        .write_all(&addr_bytes)
        .await
        .context("vless: send addr")?;
    tls_stream
        .write_all(&port_bytes)
        .await
        .context("vless: send port")?;
    tls_stream.flush().await.context("vless: flush")?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vless_uuid_dashed() {
        let bytes = parse_vless_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            bytes,
            vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
    }

    #[test]
    fn test_parse_vless_uuid_hex32() {
        let bytes = parse_vless_uuid("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(
            bytes,
            vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
    }

    #[test]
    fn test_parse_vless_uuid_dashed_and_hex_produce_same_bytes() {
        let dashed = parse_vless_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let hex = parse_vless_uuid("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(dashed, hex);
    }

    #[test]
    fn test_parse_vless_uuid_raw_fallback_zero_pads() {
        let bytes = parse_vless_uuid("hi").unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[..2], b"hi");
        assert_eq!(&bytes[2..], &[0u8; 14]);
    }

    #[test]
    fn test_parse_vless_uuid_invalid_hex_errors() {
        let result = parse_vless_uuid("zz112233445566778899aabbccddeeff");
        assert!(
            result.is_err(),
            "non-hex chars in 32-char string should error"
        );
    }
}

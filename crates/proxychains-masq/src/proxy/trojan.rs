use anyhow::{Context, Result};
use indexmap::IndexMap;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use super::{tls, vless_ws, BoxStream, Target};

/// Establish a Trojan proxy tunnel.
///
/// Dispatches on `extra["type"]` to select the transport layer:
/// - `"ws"` / `"websocket"`: Trojan-over-WebSocket (CDN-compatible)
/// - anything else: raw Trojan-over-TLS (the default)
///
/// # Arguments
///
/// * `stream` — established TCP connection to the Trojan proxy server
/// * `target` — destination the Trojan server should proxy to
/// * `password` — Trojan authentication password
/// * `sni` — TLS SNI hostname
/// * `extra` — URI query parameters (type, host, path, …)
/// * `_skip_verify` — TLS certificate verification is always skipped (insecure verifier)
///
/// # Errors
///
/// Returns an error if TLS negotiation, WS upgrade, or the Trojan handshake fails.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    password: &str,
    sni: &str,
    extra: &IndexMap<String, String>,
    _skip_verify: bool,
) -> Result<BoxStream> {
    let transport = extra.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    // security=none means no TLS; anything else (tls, default) wraps in TLS.
    let security = extra.get("security").map(|s| s.as_str()).unwrap_or("tls");
    let use_tls = security != "none";
    let host_raw = extra.get("host").map(|s| s.as_str()).unwrap_or("");
    let host_header = if host_raw.is_empty() { sni } else { host_raw };
    let path = extra.get("path").map(|s| s.as_str()).unwrap_or("/");

    match transport {
        "ws" | "websocket" => {
            let ws = vless_ws::connect(stream, sni, path, host_header, use_tls)
                .await
                .context("trojan-ws")?;
            let mut ws: BoxStream = Box::new(ws);
            send_handshake(&mut ws, password, target).await?;
            Ok(ws)
        }
        _ => {
            if use_tls {
                let connector = tls::insecure_connector();
                let domain = tls::server_name(sni).context("trojan")?;
                let mut tls_stream = connector
                    .connect(domain, stream)
                    .await
                    .context("trojan: TLS connect")?;
                send_handshake(&mut tls_stream, password, target).await?;
                Ok(Box::new(tls_stream))
            } else {
                let mut stream = stream;
                send_handshake(&mut stream, password, target).await?;
                Ok(stream)
            }
        }
    }
}

/// Write the Trojan request header (auth hash + CONNECT request) to `stream`.
async fn send_handshake<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    password: &str,
    target: &Target,
) -> Result<()> {
    stream
        .write_all(&build_request_header(password, target))
        .await
        .context("trojan: send header")?;
    stream.flush().await.context("trojan: flush")?;
    Ok(())
}

/// Build the Trojan request header:
/// `[56 hex chars of SHA-224(password)]\r\n[0x01][addr_type][addr][port BE]\r\n`.
///
/// * `addr_type` — `0x01` IPv4, `0x03` domain (len-prefixed), `0x04` IPv6
pub fn build_request_header(password: &str, target: &Target) -> Vec<u8> {
    let auth_hash = format!("{:x}", Sha224::digest(password.as_bytes()));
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

    let mut header = Vec::with_capacity(56 + 2 + 2 + addr_bytes.len() + 2 + 2);
    header.extend_from_slice(auth_hash.as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(0x01);
    header.push(addr_type);
    header.extend_from_slice(&addr_bytes);
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(b"\r\n");
    header
}

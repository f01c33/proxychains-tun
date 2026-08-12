use anyhow::{Context, Result};
use indexmap::IndexMap;
use std::{
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{tls, tls::is_tls_port, vless_grpc, vless_ws, vless_xhttp, BoxStream, Target};

/// Configuration for a VLESS proxy connection.
///
/// Consolidates the parameters that vary across transport types so the
/// [`connect`] signature stays within the 5-parameter guideline.
pub struct VlessConfig<'a> {
    /// VLESS user UUID (dashed or 32-char hex).
    pub uuid: &'a str,
    /// TLS SNI hostname for the proxy connection.
    pub sni: &'a str,
    /// Skip TLS certificate verification.
    pub skip_verify: bool,
    /// Proxy hostname used for the upload TCP connection in xhttp mode.
    pub proxy_host: &'a str,
    /// Proxy port used for the upload TCP connection in xhttp mode.
    pub proxy_port: u16,
    /// Extra parameters from the VLESS URI query string (e.g. `type`, `path`, `host`).
    pub extra: &'a IndexMap<String, String>,
}

/// Establish a VLESS proxy tunnel.
///
/// Selects the appropriate transport based on `cfg.extra["type"]`:
/// - `"xhttp"` / `"splithttp"`: SplitHTTP transport (GET download + POST upload)
/// - anything else (default): raw TLS CONNECT
///
/// In both cases the VLESS protocol handshake (UUID + CONNECT request) is
/// performed over the transport before returning the stream.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the VLESS proxy server
/// * `target` — destination the VLESS server should proxy to
/// * `cfg` — VLESS connection parameters
///
/// # Errors
///
/// Returns an error if the TLS handshake fails, the UUID is malformed, the
/// transport cannot be established, or the VLESS server returns an unexpected
/// response version.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    cfg: &VlessConfig<'_>,
) -> Result<BoxStream> {
    let transport = cfg.extra.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    // Determine whether to use TLS based on the `security` query parameter:
    // - "none" or "" (empty, from HTML-encoded `&` splits) → plaintext
    // - "tls" or "reality" → TLS (reality uses the same TLS stack in our implementation)
    // - absent + WS/httpupgrade transport → infer from port (port 80 → plaintext, 443 → TLS).
    //   Share-links for WS on port 80 often omit `security` when they mean plaintext.
    // - absent + TCP/other transport → default to TLS (VLESS over raw TCP almost always uses TLS).
    let use_tls = match cfg.extra.get("security").map(|s| s.as_str()) {
        Some("none") | Some("") => false,
        Some(_) => true,
        None => match transport {
            "ws" | "websocket" | "httpupgrade" => is_tls_port(cfg.proxy_port),
            _ => true,
        },
    };
    let host_raw = cfg.extra.get("host").map(|s| s.as_str()).unwrap_or("");
    let host_header = if host_raw.is_empty() {
        cfg.sni
    } else {
        host_raw
    };
    let path = cfg.extra.get("path").map(|s| s.as_str()).unwrap_or("/");

    let uuid_bytes = parse_uuid(cfg.uuid).context("vless: parse UUID")?;
    let header = build_request_header(&uuid_bytes, target);

    match transport {
        "xhttp" | "splithttp" => {
            let mut xhttp = vless_xhttp::connect(
                stream,
                cfg.proxy_host,
                cfg.proxy_port,
                cfg.sni,
                path,
                host_header,
                use_tls,
            )
            .await?;
            do_handshake(&mut xhttp, &header).await?;
            Ok(Box::new(VlessResp::new(xhttp)))
        }
        "ws" | "websocket" => {
            let mut ws = vless_ws::connect(stream, cfg.sni, path, host_header, use_tls).await?;
            do_handshake(&mut ws, &header).await?;
            Ok(Box::new(VlessResp::new(ws)))
        }
        "httpupgrade" => {
            let mut hu =
                vless_ws::connect_httpupgrade(stream, cfg.sni, path, host_header, use_tls).await?;
            do_handshake(&mut hu, &header).await?;
            Ok(Box::new(VlessResp::new(hu)))
        }
        // Raw TCP (explicit or absent type field).
        "tcp" | "" => {
            if use_tls {
                let connector = tls::insecure_connector();
                let domain = tls::server_name(cfg.sni).context("vless")?;
                let mut tls_stream = connector
                    .connect(domain, stream)
                    .await
                    .context("vless: TLS handshake")?;
                do_handshake(&mut tls_stream, &header).await?;
                Ok(Box::new(VlessResp::new(tls_stream)))
            } else {
                // security=none: send VLESS header over the plain TCP stream.
                let mut stream = stream;
                do_handshake(&mut stream, &header).await?;
                Ok(Box::new(VlessResp::new(stream)))
            }
        }
        "grpc" => {
            let service_name = cfg
                .extra
                .get("serviceName")
                .map(|s| s.as_str())
                .unwrap_or("");
            let mut grpc =
                vless_grpc::connect(stream, cfg.sni, service_name, host_header, use_tls).await?;
            do_handshake(&mut grpc, &header).await?;
            Ok(Box::new(VlessResp::new(grpc)))
        }
        // Unsupported transports (h2, quic, kcp, …): bail so the chain engine
        // records this proxy as failed and skips it on the next attempt.
        other => anyhow::bail!("vless: unsupported transport type {:?}", other),
    }
}

// ─── VLESS protocol helpers ───────────────────────────────────────────────────

/// Send the VLESS request header.
///
/// Does NOT read the server's response header here: real servers (Xray)
/// transmit it lazily, only once they start relaying data back, so blocking on
/// it before the caller sends any payload would deadlock.  The response header
/// is consumed by the [`VlessResp`] wrapper on the first read instead.
///
/// # Errors
///
/// Returns an error if the write or flush fails.
async fn do_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    header: &[u8],
) -> Result<()> {
    stream
        .write_all(header)
        .await
        .context("vless: send request header")?;
    stream.flush().await.context("vless: flush")?;
    Ok(())
}

/// Strips the VLESS response header (`[version 1B][addon_len 1B][addon]`) from
/// the front of the stream on the first read.
///
/// The version byte must be `0x00`; any other value means the remote is not a
/// VLESS server (e.g. it returned an HTTP error) and the stream is corrupt.
/// The header may arrive eagerly (mock servers) or lazily with the first data
/// payload (real Xray) — either way it is consumed before any data is served.
struct VlessResp<S> {
    inner: S,
    /// Accumulated first two bytes: version + addon length.
    hdr: [u8; 2],
    hdr_got: usize,
    /// Response addon bytes still to consume (after `hdr` is complete).
    addon_remaining: usize,
}

impl<S> VlessResp<S> {
    fn new(inner: S) -> Self {
        VlessResp {
            inner,
            hdr: [0u8; 2],
            hdr_got: 0,
            addon_remaining: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessResp<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        // Phase 1: accumulate the 2-byte response header.
        while this.hdr_got < 2 {
            let mut tmp = [0u8; 2];
            let mut rb = ReadBuf::new(&mut tmp[this.hdr_got..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "vless: EOF before response header",
                        )));
                    }
                    this.hdr[this.hdr_got..this.hdr_got + filled.len()].copy_from_slice(filled);
                    this.hdr_got += filled.len();
                }
            }
        }
        if this.hdr_got == 2 {
            this.hdr_got += 1; // mark header phase done (never re-entered)
            let version = this.hdr[0];
            if version != 0x00 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "vless: unexpected response version 0x{version:02x} (not a VLESS server?)"
                    ),
                )));
            }
            this.addon_remaining = this.hdr[1] as usize;
        }

        // Phase 2: consume any response addon bytes.
        while this.addon_remaining > 0 {
            let n = this.addon_remaining.min(256);
            let mut tmp = vec![0u8; n];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "vless: EOF in response addon",
                        )));
                    }
                    this.addon_remaining -= filled.len();
                }
            }
        }

        // Phase 3: serve data from the inner stream.
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessResp<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Build the binary VLESS v0 request header.
///
/// Format: `[0x00][UUID 16B][addon_len=0x00][cmd=0x01][port 2B BE][addr_type][addr]`
///
/// Address types: `0x01` = IPv4, `0x02` = domain (1-byte length prefix), `0x03` = IPv6.
/// Build the VLESS request header (version 0, no addons): the 16-byte UUID,
/// command byte, and address/port of `target`.
pub fn build_request_header(uuid_bytes: &[u8; 16], target: &Target) -> Vec<u8> {
    let port_bytes = target.port().to_be_bytes();
    let (addr_type, addr_bytes): (u8, Vec<u8>) = match target {
        Target::Ip(ip, _) => match ip {
            std::net::IpAddr::V4(v4) => (0x01, v4.octets().to_vec()),
            std::net::IpAddr::V6(v6) => (0x03, v6.octets().to_vec()),
        },
        Target::Host(host, _) => {
            let mut b = vec![host.len() as u8];
            b.extend_from_slice(host.as_bytes());
            (0x02, b)
        }
    };

    let mut h = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + addr_bytes.len());
    h.push(0x00); // version
    h.extend_from_slice(uuid_bytes);
    h.push(0x00); // addon length (no addons)
    h.push(0x01); // command: TCP CONNECT
    h.extend_from_slice(&port_bytes);
    h.push(addr_type);
    h.extend_from_slice(&addr_bytes);
    h
}

/// Parse a VLESS UUID string into 16 raw bytes.
///
/// Accepts standard dashed UUID format (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`),
/// 32-char hex without dashes, or a raw byte string (truncated/zero-padded to
/// 16 bytes as a last-resort fallback).
/// Parse a canonical `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` UUID string.
pub fn parse_uuid(uuid: &str) -> Result<[u8; 16]> {
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 {
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .with_context(|| format!("invalid UUID hex at byte {i}"))?;
        }
        Ok(out)
    } else {
        let src = uuid.as_bytes();
        let mut out = [0u8; 16];
        out[..src.len().min(16)].copy_from_slice(&src[..src.len().min(16)]);
        Ok(out)
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_uuid_dashed() {
        let bytes = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            bytes,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
    }

    #[test]
    fn test_parse_uuid_hex32() {
        let dashed = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let hex = parse_uuid("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(dashed, hex);
    }

    #[test]
    fn test_parse_uuid_raw_fallback_zero_pads() {
        let bytes = parse_uuid("hi").unwrap();
        assert_eq!(&bytes[..2], b"hi");
        assert_eq!(&bytes[2..], &[0u8; 14]);
    }

    #[test]
    fn test_parse_uuid_invalid_hex_errors() {
        assert!(parse_uuid("zz112233445566778899aabbccddeeff").is_err());
    }

    #[test]
    fn test_build_request_header_ipv4() {
        let uuid = [0u8; 16];
        let target = Target::Ip("1.2.3.4".parse().unwrap(), 443);
        let h = build_request_header(&uuid, &target);
        // version=0, 16 uuid bytes, addon_len=0, cmd=1, port=[1,187], atyp=1, 4 octets
        assert_eq!(h[0], 0x00);
        assert_eq!(h[17], 0x00); // addon_len
        assert_eq!(h[18], 0x01); // cmd CONNECT
        assert_eq!(&h[19..21], &443u16.to_be_bytes());
        assert_eq!(h[21], 0x01); // IPv4
        assert_eq!(&h[22..], &[1, 2, 3, 4]);
    }

    #[test]
    fn test_build_request_header_domain() {
        let uuid = [0u8; 16];
        let target = Target::Host("example.com".to_owned(), 80);
        let h = build_request_header(&uuid, &target);
        assert_eq!(h[21], 0x02); // domain
        assert_eq!(h[22], 11); // length of "example.com"
        assert_eq!(&h[23..], b"example.com");
    }
}

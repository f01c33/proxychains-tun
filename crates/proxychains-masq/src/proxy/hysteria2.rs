//! Hysteria2 protocol: HTTP/3 over QUIC (two-step handshake).
//!
//! Hysteria2 uses QUIC with HTTP/3 semantics.  Per PROTOCOL.md each connection
//! must first authenticate via an HTTP/3 `POST /auth` (host `hysteria`); the
//! server answers `:status: 233` on success.  Proxy requests then go out on
//! fresh bidirectional streams as a TCPRequest message
//! (`[varint 0x401][addr][padding]`) and the server replies with a raw
//! TCPResponse status byte before forwarding data.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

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

// ─── QUIC client endpoint ─────────────────────────────────────────────────────

fn build_quic_client_config(skip_verify: bool) -> Result<ClientConfig> {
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
    Ok(ClientConfig::new(Arc::new(quic_config)))
}

fn build_quic_client_endpoint(skip_verify: bool, proxy_addr: SocketAddr) -> Result<Endpoint> {
    let client_config = build_quic_client_config(skip_verify)?;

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

/// Encode `n` as an HTTP/3 variable-length integer (RFC 9000 §16).
pub fn encode_h3_varint(n: u64) -> Vec<u8> {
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

/// Build the HTTP/3 HEADERS frame for the authentication request
/// (`POST /auth`, `Host: hysteria`) — the mandatory first exchange with a
/// Hysteria2 server (PROTOCOL.md §Authentication).
/// Build the client AUTH frame (`0x0008` + varint auth length + auth bytes).
pub fn build_auth_frame(auth: &str) -> Bytes {
    // QPACK field section: [RIC=0x00][delta_base=0x00][field lines...]
    let mut qpack = vec![0x00, 0x00];
    // Indexed static field lines (RFC 9204 Appendix A):
    //   index 20 = :method: POST, index 23 = :scheme: https
    qpack.push(0xC0 | 20u8);
    qpack.push(0xC0 | 23u8);
    qpack.extend(encode_literal_header(b":path", b"/auth"));
    qpack.extend(encode_literal_header(b":authority", b"hysteria"));
    qpack.extend(encode_literal_header(b"hysteria-auth", auth.as_bytes()));
    qpack.extend(encode_literal_header(b"hysteria-cc-rx", b"0"));
    // Wrap in HTTP/3 HEADERS frame (type 0x01).
    let mut frame = encode_h3_varint(0x01);
    frame.extend(encode_h3_varint(qpack.len() as u64));
    frame.extend(qpack);
    Bytes::from(frame)
}

/// Build the Hysteria2 TCPRequest message (PROTOCOL.md §Proxy Requests/TCP):
/// `[varint 0x401][varint addr_len][addr string][varint pad_len][pad]`.
/// Build the TCP open-request frame (`0x0401` + varint authority + padding).
pub fn build_tcp_request_frame(authority: &str) -> Bytes {
    let mut f = encode_h3_varint(0x401);
    f.extend(encode_h3_varint(authority.len() as u64));
    f.extend_from_slice(authority.as_bytes());
    f.extend(encode_h3_varint(0)); // no padding
    Bytes::from(f)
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

/// Huffman code table (RFC 7541 Appendix B): `(num-bits, bits)` per symbol,
/// index 256 is EOS.  Generated verbatim from the h2 crate's table
/// (canonical values, Apache-2.0); codes fit in 30 bits.
#[rustfmt::skip]
const HUFFMAN_ENCODE: [(u8, u32); 257] = [
    (13, 0x1FF8,),
    (23, 0x007FFFD8,),
    (28, 0x0FFFFFE2,),
    (28, 0x0FFFFFE3,),
    (28, 0x0FFFFFE4,),
    (28, 0x0FFFFFE5,),
    (28, 0x0FFFFFE6,),
    (28, 0x0FFFFFE7,),
    (28, 0x0FFFFFE8,),
    (24, 0x00FFFFEA,),
    (30, 0x3FFFFFFC,),
    (28, 0x0FFFFFE9,),
    (28, 0x0FFFFFEA,),
    (30, 0x3FFFFFFD,),
    (28, 0x0FFFFFEB,),
    (28, 0x0FFFFFEC,),
    (28, 0x0FFFFFED,),
    (28, 0x0FFFFFEE,),
    (28, 0x0FFFFFEF,),
    (28, 0x0FFFFFF0,),
    (28, 0x0FFFFFF1,),
    (28, 0x0FFFFFF2,),
    (30, 0x3FFFFFFE,),
    (28, 0x0FFFFFF3,),
    (28, 0x0FFFFFF4,),
    (28, 0x0FFFFFF5,),
    (28, 0x0FFFFFF6,),
    (28, 0x0FFFFFF7,),
    (28, 0x0FFFFFF8,),
    (28, 0x0FFFFFF9,),
    (28, 0x0FFFFFFA,),
    (28, 0x0FFFFFFB,),
    (6, 0x14,),
    (10, 0x3F8,),
    (10, 0x3F9,),
    (12, 0xFFA,),
    (13, 0x1FF9,),
    (6, 0x15,),
    (8, 0xF8,),
    (11, 0x7FA,),
    (10, 0x3FA,),
    (10, 0x3FB,),
    (8, 0xF9,),
    (11, 0x7FB,),
    (8, 0xFA,),
    (6, 0x16,),
    (6, 0x17,),
    (6, 0x18,),
    (5, 0x0,),
    (5, 0x1,),
    (5, 0x2,),
    (6, 0x19,),
    (6, 0x1A,),
    (6, 0x1B,),
    (6, 0x1C,),
    (6, 0x1D,),
    (6, 0x1E,),
    (6, 0x1F,),
    (7, 0x5C,),
    (8, 0xFB,),
    (15, 0x7FFC,),
    (6, 0x20,),
    (12, 0xFFB,),
    (10, 0x3FC,),
    (13, 0x1FFA,),
    (6, 0x21,),
    (7, 0x5D,),
    (7, 0x5E,),
    (7, 0x5F,),
    (7, 0x60,),
    (7, 0x61,),
    (7, 0x62,),
    (7, 0x63,),
    (7, 0x64,),
    (7, 0x65,),
    (7, 0x66,),
    (7, 0x67,),
    (7, 0x68,),
    (7, 0x69,),
    (7, 0x6A,),
    (7, 0x6B,),
    (7, 0x6C,),
    (7, 0x6D,),
    (7, 0x6E,),
    (7, 0x6F,),
    (7, 0x70,),
    (7, 0x71,),
    (7, 0x72,),
    (8, 0xFC,),
    (7, 0x73,),
    (8, 0xFD,),
    (13, 0x1FFB,),
    (19, 0x7FFF0,),
    (13, 0x1FFC,),
    (14, 0x3FFC,),
    (6, 0x22,),
    (15, 0x7FFD,),
    (5, 0x3,),
    (6, 0x23,),
    (5, 0x4,),
    (6, 0x24,),
    (5, 0x5,),
    (6, 0x25,),
    (6, 0x26,),
    (6, 0x27,),
    (5, 0x6,),
    (7, 0x74,),
    (7, 0x75,),
    (6, 0x28,),
    (6, 0x29,),
    (6, 0x2A,),
    (5, 0x7,),
    (6, 0x2B,),
    (7, 0x76,),
    (6, 0x2C,),
    (5, 0x8,),
    (5, 0x9,),
    (6, 0x2D,),
    (7, 0x77,),
    (7, 0x78,),
    (7, 0x79,),
    (7, 0x7A,),
    (7, 0x7B,),
    (15, 0x7FFE,),
    (11, 0x7FC,),
    (14, 0x3FFD,),
    (13, 0x1FFD,),
    (28, 0x0FFFFFFC,),
    (20, 0xFFFE6,),
    (22, 0x003FFFD2,),
    (20, 0xFFFE7,),
    (20, 0xFFFE8,),
    (22, 0x003FFFD3,),
    (22, 0x003FFFD4,),
    (22, 0x003FFFD5,),
    (23, 0x007FFFD9,),
    (22, 0x003FFFD6,),
    (23, 0x007FFFDA,),
    (23, 0x007FFFDB,),
    (23, 0x007FFFDC,),
    (23, 0x007FFFDD,),
    (23, 0x007FFFDE,),
    (24, 0x00FFFFEB,),
    (23, 0x007FFFDF,),
    (24, 0x00FFFFEC,),
    (24, 0x00FFFFED,),
    (22, 0x003FFFD7,),
    (23, 0x007FFFE0,),
    (24, 0x00FFFFEE,),
    (23, 0x007FFFE1,),
    (23, 0x007FFFE2,),
    (23, 0x007FFFE3,),
    (23, 0x007FFFE4,),
    (21, 0x001FFFDC,),
    (22, 0x003FFFD8,),
    (23, 0x007FFFE5,),
    (22, 0x003FFFD9,),
    (23, 0x007FFFE6,),
    (23, 0x007FFFE7,),
    (24, 0x00FFFFEF,),
    (22, 0x003FFFDA,),
    (21, 0x001FFFDD,),
    (20, 0xFFFE9,),
    (22, 0x003FFFDB,),
    (22, 0x003FFFDC,),
    (23, 0x007FFFE8,),
    (23, 0x007FFFE9,),
    (21, 0x001FFFDE,),
    (23, 0x007FFFEA,),
    (22, 0x003FFFDD,),
    (22, 0x003FFFDE,),
    (24, 0x00FFFFF0,),
    (21, 0x001FFFDF,),
    (22, 0x003FFFDF,),
    (23, 0x007FFFEB,),
    (23, 0x007FFFEC,),
    (21, 0x001FFFE0,),
    (21, 0x001FFFE1,),
    (22, 0x003FFFE0,),
    (21, 0x001FFFE2,),
    (23, 0x007FFFED,),
    (22, 0x003FFFE1,),
    (23, 0x007FFFEE,),
    (23, 0x007FFFEF,),
    (20, 0xFFFEA,),
    (22, 0x003FFFE2,),
    (22, 0x003FFFE3,),
    (22, 0x003FFFE4,),
    (23, 0x007FFFF0,),
    (22, 0x003FFFE5,),
    (22, 0x003FFFE6,),
    (23, 0x007FFFF1,),
    (26, 0x03FFFFE0,),
    (26, 0x03FFFFE1,),
    (20, 0xFFFEB,),
    (19, 0x7FFF1,),
    (22, 0x003FFFE7,),
    (23, 0x007FFFF2,),
    (22, 0x003FFFE8,),
    (25, 0x01FFFFEC,),
    (26, 0x03FFFFE2,),
    (26, 0x03FFFFE3,),
    (26, 0x03FFFFE4,),
    (27, 0x07FFFFDE,),
    (27, 0x07FFFFDF,),
    (26, 0x03FFFFE5,),
    (24, 0x00FFFFF1,),
    (25, 0x01FFFFED,),
    (19, 0x7FFF2,),
    (21, 0x001FFFE3,),
    (26, 0x03FFFFE6,),
    (27, 0x07FFFFE0,),
    (27, 0x07FFFFE1,),
    (26, 0x03FFFFE7,),
    (27, 0x07FFFFE2,),
    (24, 0x00FFFFF2,),
    (21, 0x001FFFE4,),
    (21, 0x001FFFE5,),
    (26, 0x03FFFFE8,),
    (26, 0x03FFFFE9,),
    (28, 0x0FFFFFFD,),
    (27, 0x07FFFFE3,),
    (27, 0x07FFFFE4,),
    (27, 0x07FFFFE5,),
    (20, 0xFFFEC,),
    (24, 0x00FFFFF3,),
    (20, 0xFFFED,),
    (21, 0x001FFFE6,),
    (22, 0x003FFFE9,),
    (21, 0x001FFFE7,),
    (21, 0x001FFFE8,),
    (23, 0x007FFFF3,),
    (22, 0x003FFFEA,),
    (22, 0x003FFFEB,),
    (25, 0x01FFFFEE,),
    (25, 0x01FFFFEF,),
    (24, 0x00FFFFF4,),
    (24, 0x00FFFFF5,),
    (26, 0x03FFFFEA,),
    (23, 0x007FFFF4,),
    (26, 0x03FFFFEB,),
    (27, 0x07FFFFE6,),
    (26, 0x03FFFFEC,),
    (26, 0x03FFFFED,),
    (27, 0x07FFFFE7,),
    (27, 0x07FFFFE8,),
    (27, 0x07FFFFE9,),
    (27, 0x07FFFFEA,),
    (27, 0x07FFFFEB,),
    (28, 0x0FFFFFFE,),
    (27, 0x07FFFFEC,),
    (27, 0x07FFFFED,),
    (27, 0x07FFFFEE,),
    (27, 0x07FFFFEF,),
    (27, 0x07FFFFF0,),
    (26, 0x03FFFFEE,),
    (30, 0x3FFFFFFF,),
];

/// QPACK/HPACK variable-length integer (RFC 9204 §3.2.1).  `prefix_bits` is
/// the number of bits of the first octet that carry the value.
fn qp_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<u64> {
    let max = (1u64 << prefix_bits) - 1;
    let cur = *buf.get(*pos)?;
    *pos += 1;
    let mask = max as u8;
    let mut val = (cur & mask) as u64;
    if val < max || prefix_bits == 0 {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        let cur = *buf.get(*pos)?;
        *pos += 1;
        val += ((cur & 0x7f) as u64) << shift;
        if cur & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

// ─── Huffman decoding (RFC 7541 Appendix B) ──────────────────────────────────

#[derive(Clone, Copy)]
struct HuffNode {
    left: i32,
    right: i32,
    sym: i16, // 0..=255 = symbol, -1 = internal, -2 = EOS
}

fn huff_trie() -> &'static [HuffNode] {
    use std::sync::LazyLock;
    static TRIE: LazyLock<Vec<HuffNode>> = LazyLock::new(|| {
        let mut nodes = vec![HuffNode {
            left: -1,
            right: -1,
            sym: -1,
        }];
        for (sym, &(bits, code)) in HUFFMAN_ENCODE.iter().enumerate() {
            let mut node = 0i32;
            for i in (0..bits).rev() {
                let bit = ((code >> i) & 1) as usize;
                let child = if bit == 0 {
                    nodes[node as usize].left
                } else {
                    nodes[node as usize].right
                };
                let idx = if child >= 0 {
                    child as usize
                } else {
                    let idx = nodes.len() as i32;
                    nodes.push(HuffNode {
                        left: -1,
                        right: -1,
                        sym: -1,
                    });
                    if bit == 0 {
                        nodes[node as usize].left = idx;
                    } else {
                        nodes[node as usize].right = idx;
                    }
                    idx as usize
                };
                node = idx as i32;
            }
            nodes[node as usize].sym = if sym == 256 { -2 } else { sym as i16 };
        }
        nodes
    });
    &TRIE
}

/// Decode a Huffman-encoded string (RFC 7541 §5.2).  Trailing padding bits
/// that form a prefix of the EOS symbol are accepted.
fn decode_huffman(input: &[u8]) -> Option<Vec<u8>> {
    let nodes = huff_trie();
    let mut out = Vec::with_capacity(input.len());
    let mut node = 0i32;
    for b in input {
        for i in (0..8).rev() {
            let bit = ((b >> i) & 1) as usize;
            let child = if bit == 0 {
                nodes[node as usize].left
            } else {
                nodes[node as usize].right
            };
            if child < 0 {
                return None;
            }
            match nodes[child as usize].sym {
                s if s >= 0 => {
                    out.push(s as u8);
                    node = 0i32;
                }
                -2 => return None, // EOS mid-stream
                _ => node = child,
            }
        }
    }
    if node == 0 {
        return Some(out);
    }
    // Partial code left over: must be a prefix of the all-ones EOS padding.
    let mut n = node;
    loop {
        let right = nodes[n as usize].right;
        if right < 0 {
            return None;
        }
        match nodes[right as usize].sym {
            -2 => return Some(out), // padding terminated at EOS
            s if s >= 0 => return None,
            _ => n = right,
        }
    }
}

/// Decode the HTTP status code from a QPACK-encoded field section.
///
/// The client advertises no QPACK table capacity (empty SETTINGS), so the
/// server may only use static-table references and literal field lines — this
/// decoder skips those forms and rejects dynamic references.  Both plain and
/// Huffman-encoded names/values are handled; quic-go's encoder always
/// Huffman-encodes strings (hysteria's server is quic-go based).
fn decode_qpack_status(payload: &[u8]) -> Option<u16> {
    let mut pos = 0usize;
    // Header block prefix: Required Insert Count (8-bit prefix) + Delta Base
    // (7-bit prefix).
    qp_int(payload, &mut pos, 8)?;
    qp_int(payload, &mut pos, 7)?;
    while pos < payload.len() {
        let b = payload[pos];
        if b & 0x80 != 0 {
            // 1xxxxxxx: indexed field line; T=1 → static.
            if b & 0x40 == 0 {
                return None; // dynamic reference: no table granted
            }
            let idx = qp_int(payload, &mut pos, 6)?;
            return static_status(idx);
        }
        if b & 0xc0 == 0x40 {
            // 01xxxxxx: literal with name reference; T=1 → static.
            if b & 0x10 == 0 {
                return None; // dynamic reference: no table granted
            }
            let name_idx = qp_int(payload, &mut pos, 4)?;
            let h = payload.get(pos)? & 0x80 != 0;
            let len = qp_int(payload, &mut pos, 7)? as usize;
            let raw = payload.get(pos..pos + len)?;
            pos += len;
            if (24..=28).contains(&name_idx) {
                // ":status"
                let value = if h {
                    decode_huffman(raw)?
                } else {
                    raw.to_vec()
                };
                let s = std::str::from_utf8(&value).ok()?;
                return s.parse().ok();
            }
            continue;
        }
        if b & 0xe0 == 0x20 {
            // 001xxxxx: literal with literal name; H flag at bit 3.
            let h_name = b & 0x08 != 0;
            let name_len = qp_int(payload, &mut pos, 3)? as usize;
            let raw_name = payload.get(pos..pos + name_len)?;
            pos += name_len;
            let name = if h_name {
                decode_huffman(raw_name)?
            } else {
                raw_name.to_vec()
            };
            let h_val = payload.get(pos)? & 0x80 != 0;
            let val_len = qp_int(payload, &mut pos, 7)? as usize;
            let raw_val = payload.get(pos..pos + val_len)?;
            if name == b":status" {
                let value = if h_val {
                    decode_huffman(raw_val)?
                } else {
                    raw_val.to_vec()
                };
                let s = std::str::from_utf8(&value).ok()?;
                return s.parse().ok();
            }
            pos += val_len;
            continue;
        }
        return None; // post-base / encoder-stream forms never appear here
    }
    None
}

/// Resolve a QPACK static-table index to an HTTP status code, for the
/// `:status` entries (RFC 9204 Appendix A: 24-28 and 63-71 in this table).
fn static_status(idx: u64) -> Option<u16> {
    Some(match idx {
        24 => 103,
        25 => 200,
        26 => 304,
        27 => 404,
        28 => 503,
        63 => 100,
        64 => 204,
        65 => 206,
        66 => 302,
        67 => 400,
        68 => 403,
        69 => 421,
        70 => 425,
        71 => 500,
        _ => return None,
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
///   - `username`/`password` — joined as the `Hysteria-Auth` value
///     (`hy2://pass@` or `hy2://user:pass@`).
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
    let endpoint = build_quic_client_endpoint(skip_verify, proxy_addr)?;
    connect_with_endpoint(endpoint, proxy_addr, target, entry, tls_skip_verify).await
}

/// Connect to a Hysteria2 proxy reached as an *inner* chain hop: the stream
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
    let client_config = build_quic_client_config(skip_verify)?;
    let (endpoint, peer) = super::quic_stream::endpoint_over_stream(client_config, stream).await?;
    connect_with_endpoint(endpoint, peer, target, entry, tls_skip_verify).await
}

/// Shared QUIC/HTTP3 handshake: connect, authenticate, and open a TCPRequest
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

    tracing::debug!("hy2: dialing {server_addr} (sni={sni})");
    let conn: quinn::Connection = endpoint
        .connect(server_addr, sni)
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

    // Hysteria2 has no per-stream username/password framing: the whole
    // userinfo string is the `Hysteria-Auth` value.  `hy2://pass@` and
    // `hy2://user:pass@` both map onto it verbatim.
    let auth = match (&entry.username, &entry.password) {
        (Some(u), Some(p)) => format!("{u}:{p}"),
        (Some(u), None) | (None, Some(u)) => u.clone(),
        _ => String::new(),
    };

    // ── 1. Authenticate: HTTP/3 `POST /auth` (host: hysteria) ──────────────
    // The server treats the connection as a proxy connection only after this
    // exchange; every other request hits its HTTP masquerade (404).  The auth
    // response is identified by `:status: 233` (HyOK).
    let (mut a_send, mut a_recv) = conn.open_bi().await.context("open h3 auth stream")?;
    tracing::debug!("hy2: sending auth ({} bytes)", auth.len());
    a_send
        .write_all(&build_auth_frame(&auth))
        .await
        .context("send auth request")?;
    // Half-close: the auth request has no body.
    a_send.finish().context("finish auth stream")?;

    let frame_type = read_h3_varint(&mut a_recv)
        .await
        .context("auth frame type")?;
    if frame_type != 0x01 {
        bail!("hysteria2: auth response not HEADERS ({frame_type:#x})");
    }
    let frame_len = read_h3_varint(&mut a_recv)
        .await
        .context("auth frame len")?;
    if frame_len > 4096 {
        bail!("hysteria2: auth HEADERS too large ({frame_len} bytes)");
    }
    let mut payload = vec![0u8; frame_len as usize];
    a_recv
        .read_exact(&mut payload)
        .await
        .context("read auth HEADERS")?;
    let status = decode_qpack_status(&payload).context(format!(
        "hysteria2: auth response missing :status (reply {payload:02x?})"
    ))?;
    if status != 233 {
        bail!("hysteria2: auth rejected (status {status}, expected 233; reply {payload:02x?})");
    }
    tracing::debug!("hy2: authenticated");

    // ── 2. TCP request on a fresh stream ───────────────────────────────────
    let (mut send, mut recv) = conn.open_bi().await.context("open tcp request stream")?;
    tracing::debug!("hy2: sending TCPRequest {authority}");
    send.write_all(&build_tcp_request_frame(&authority))
        .await
        .context("send TCPRequest")?;

    // TCPResponse: [u8 status][varint msg_len][msg][varint pad_len][pad].  The
    // server always sends the trailing message + padding (even on success), so
    // consume the whole response before the stream becomes a raw relay.
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .context("read TCPResponse status")?;
    let msg_len = read_h3_varint(&mut recv).await.unwrap_or(0).min(1024) as usize;
    let mut msg = vec![0u8; msg_len];
    let _ = recv.read_exact(&mut msg).await;
    let pad_len = read_h3_varint(&mut recv).await.unwrap_or(0).min(4096) as usize;
    let mut pad = vec![0u8; pad_len];
    let _ = recv.read_exact(&mut pad).await;
    if status[0] != 0x00 {
        bail!(
            "hysteria2: proxy refused (status {:?}, {})",
            status[0],
            String::from_utf8_lossy(&msg)
        );
    }

    tracing::debug!("hy2: tunnel established to {authority}");

    Ok(Box::new(crate::proxy::hysteria::QuicStream {
        send,
        recv,
        _conn: conn,
        _endpoint: endpoint,
        _ctrl: Some(ctrl),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_roundtrip_all_symbols() {
        let input: Vec<u8> = (0u8..=255).collect();
        // Encode with the same table (encode side is trivial bit packing).
        let mut bits: Vec<u8> = Vec::new();
        for &sym in &input {
            let (nb, code) = HUFFMAN_ENCODE[sym as usize];
            for i in (0..nb).rev() {
                bits.push(((code >> i) & 1) as u8);
            }
        }
        // Pad to a byte boundary with EOS prefix (ones).
        while !bits.len().is_multiple_of(8) {
            bits.push(1);
        }
        let encoded: Vec<u8> = bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |acc, &b| (acc << 1) | b))
            .collect();
        let decoded = decode_huffman(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    // RFC 7541 §C.4.1: Huffman encoding of "www.example.com".
    #[test]
    fn huffman_rfc7541_example() {
        let encoded = [
            0xf1u8, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(decode_huffman(&encoded).unwrap(), b"www.example.com");
    }

    // The bytes quic-go's QPACK encoder produces for `:status: 233`: indexed
    // name reference 24 (4-bit integer: 15 + cont 9), Huffman-encoded value.
    #[test]
    fn qpack_status_family() {
        let mut huff = Vec::new();
        for c in b"233" {
            let (nb, code) = HUFFMAN_ENCODE[*c as usize];
            for i in (0..nb).rev() {
                huff.push(((code >> i) & 1) as u8);
            }
        }
        while !huff.len().is_multiple_of(8) {
            huff.push(1);
        }
        let huff_bytes: Vec<u8> = huff
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |acc, &b| (acc << 1) | b))
            .collect();
        let mut quic_go = vec![0x00u8, 0x00, 0x5f, 0x09, 0x80 | huff_bytes.len() as u8];
        quic_go.extend_from_slice(&huff_bytes);
        assert_eq!(decode_qpack_status(&quic_go), Some(233));

        // Helper form: literal name :status, plain value "233".
        let mut literal = vec![0x00u8, 0x00];
        literal.extend(encode_literal_header(b":status", b"233"));
        assert_eq!(decode_qpack_status(&literal), Some(233));

        // Indexed static: 0xDB = :status: 404.
        assert_eq!(decode_qpack_status(&[0x00, 0x00, 0xdb]), Some(404));

        // Missing :status returns None.
        assert_eq!(decode_qpack_status(&[0x00, 0x00]), None);
    }

    #[test]
    fn qpack_varint_continuations() {
        // 24 with a 4-bit prefix: 15 + cont 9.
        let buf = vec![0x0f, 0x09];
        let mut pos = 0;
        assert_eq!(qp_int(&buf, &mut pos, 4), Some(24));
        assert_eq!(pos, 2);
        // 7 with a 3-bit prefix is exactly 2^3-1 → continuation byte 0.
        let mut pos = 0;
        assert_eq!(qp_int(&[0x07, 0x00], &mut pos, 3), Some(7));
        assert_eq!(pos, 2);
        // Bare single-byte form.
        let mut pos = 0;
        assert_eq!(qp_int(&[0x03], &mut pos, 3), Some(3));
        assert_eq!(pos, 1);
    }

    #[test]
    fn auth_frame_has_post_and_ccrx() {
        let f = build_auth_frame("sec");
        // Frame type 0x01 (HEADERS), QPACK RIC/delta, indexed POST (0xD4 = 0xC0|20).
        assert_eq!(f[0], 0x01);
        let payload = &f[3..];
        assert_eq!(payload[0], 0x00);
        assert_eq!(payload[1], 0x00);
        assert_eq!(payload[2], 0xd4);
        // hysteria-cc-rx present.
        let cc = extract_literal_name(payload, b"hysteria-cc-rx");
        assert_eq!(cc.as_deref(), Some("0"));
    }

    fn extract_literal_name(payload: &[u8], name: &[u8]) -> Option<String> {
        let mut pos = 2usize;
        while pos < payload.len() {
            let b = payload[pos];
            if b >> 5 != 0b001 {
                pos += 1;
                continue;
            }
            let (len, n) = {
                let mut p = pos;
                let l = qp_int(payload, &mut p, 3)?;
                (l as usize, p)
            };
            pos = n;
            let found = payload.get(pos..pos + len)?;
            pos += len;
            let _h = payload.get(pos)? & 0x80 != 0;
            let vlen = qp_int(payload, &mut pos, 7)? as usize;
            let value = payload.get(pos..pos + vlen)?;
            pos += vlen;
            if found == name {
                return std::str::from_utf8(value).ok().map(String::from);
            }
        }
        None
    }

    #[test]
    fn tcp_request_frame_wire_format() {
        let f = build_tcp_request_frame("1.2.3.4:443").to_vec();
        // [QUIC varint 0x401][varint 10]["1.2.3.4:443"][varint 0]
        assert_eq!(&f[..2], &[0x44, 0x01]);
        assert_eq!(f[2], 11);
        assert_eq!(&f[3..14], b"1.2.3.4:443");
        assert_eq!(f[14], 0);
    }
}

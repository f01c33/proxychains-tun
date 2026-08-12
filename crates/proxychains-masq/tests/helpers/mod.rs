// Shared in-process protocol servers for integration tests.  Each test binary
// uses only a subset, so dead_code fires per-binary; the helpers are genuinely
// shared across `proxy_protocols`, `chain_engine`, and `tunnel_integration`.
#![allow(dead_code)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use tokio_rustls::TlsAcceptor;

// Used by the TUIC and Hysteria2 test helpers below.
#[allow(unused_imports)]
use hmac::{Hmac, Mac};
#[allow(unused_imports)]
use sha2::Sha256;

use proxychains_masq::proxy::quic_stream;

/// Bind to a random local port, accept connections, and echo bytes back.
/// Returns the bound port and a hit counter.
pub async fn echo_server() -> (u16, Arc<AtomicU32>) {
    echo_server_on("127.0.0.1:0").await
}

/// Like [`echo_server`] but on an arbitrary bind address — `0.0.0.0:0`
/// reaches loopback IPs other than 127.0.0.1, which the v6 multi-target
/// tunnel test's numeric fake hostnames rely on.
pub async fn echo_server_on(bind: &str) -> (u16, Arc<AtomicU32>) {
    let listener = TcpListener::bind(bind).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            hits2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, hits)
}

/// A minimal SOCKS4/SOCKS4a server.
pub async fn socks4_server(hits: Arc<AtomicU32>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                assert_eq!(hdr[0], 4, "SOCKS version");
                assert_eq!(hdr[1], 1, "CONNECT command");
                let port = u16::from_be_bytes([hdr[2], hdr[3]]);
                let ip_bytes = &hdr[4..8];

                let mut username = Vec::new();
                loop {
                    let mut b = [0u8; 1];
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    if b[0] == 0 {
                        break;
                    }
                    username.push(b[0]);
                }

                let target_addr = if ip_bytes[0] == 0
                    && ip_bytes[1] == 0
                    && ip_bytes[2] == 0
                    && ip_bytes[3] != 0
                {
                    let mut hostname = Vec::new();
                    loop {
                        let mut b = [0u8; 1];
                        if client.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        if b[0] == 0 {
                            break;
                        }
                        hostname.push(b[0]);
                    }
                    let hostname = String::from_utf8(hostname).unwrap();
                    format!("{hostname}:{port}")
                } else {
                    let ip =
                        std::net::Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                    format!("{ip}:{port}")
                };

                if client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.is_err() {
                    return;
                }

                if let Ok(mut upstream) = TcpStream::connect(&target_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    port
}

/// A minimal SOCKS5 server. Supports no-auth and user/pass auth.
pub async fn socks5_server(
    require_user: Option<(&'static str, &'static str)>,
    hits: Arc<AtomicU32>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut ver = [0u8; 1];
                if client.read_exact(&mut ver).await.is_err() || ver[0] != 5 {
                    return;
                }
                let mut nmethods = [0u8; 1];
                if client.read_exact(&mut nmethods).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; nmethods[0] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }

                if let Some((exp_user, exp_pass)) = require_user {
                    if client.write_all(&[5, 2]).await.is_err() {
                        return;
                    }
                    let mut ver = [0u8; 1];
                    if client.read_exact(&mut ver).await.is_err() {
                        return;
                    }
                    let mut ulen = [0u8; 1];
                    if client.read_exact(&mut ulen).await.is_err() {
                        return;
                    }
                    let mut user = vec![0u8; ulen[0] as usize];
                    if client.read_exact(&mut user).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if client.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut pass = vec![0u8; plen[0] as usize];
                    if client.read_exact(&mut pass).await.is_err() {
                        return;
                    }
                    if user == exp_user.as_bytes() && pass == exp_pass.as_bytes() {
                        if client.write_all(&[1, 0]).await.is_err() {
                            return;
                        }
                    } else {
                        let _ = client.write_all(&[1, 1]).await;
                        return;
                    }
                } else {
                    if client.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                }

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                if req[0] != 5 || req[1] != 1 {
                    return;
                }
                let atype = req[3];

                let target = match atype {
                    1 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if client.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_bytes);
                        format!("{}:{}", std::net::Ipv4Addr::from(ip), port)
                    }
                    4 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if client.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_bytes);
                        format!("[{}]:{}", std::net::Ipv6Addr::from(ip), port)
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut host).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if client.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_bytes);
                        format!("{}:{}", String::from_utf8(host).unwrap(), port)
                    }
                    _ => return,
                };

                if client
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }

                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    port
}

/// A minimal HTTP CONNECT proxy. Optionally requires Proxy-Authorization Basic.
pub async fn http_connect_server(
    require_auth: Option<(&'static str, &'static str)>,
    hits: Arc<AtomicU32>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut lines: Vec<String> = Vec::new();
                let mut buf = Vec::new();
                loop {
                    let mut b = [0u8; 1];
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    if b[0] == b'\n' {
                        let line = String::from_utf8(buf.clone()).unwrap();
                        let line = line.trim_end_matches('\r').to_owned();
                        if line.is_empty() {
                            break;
                        }
                        lines.push(line);
                        buf.clear();
                    } else {
                        buf.push(b[0]);
                    }
                }

                let req_line = match lines.first() {
                    Some(l) => l,
                    None => return,
                };
                let mut parts = req_line.split_whitespace();
                if parts.next() != Some("CONNECT") {
                    return;
                }
                let target = match parts.next() {
                    Some(t) => t.to_owned(),
                    None => return,
                };

                if let Some((exp_user, exp_pass)) = require_auth {
                    let expected =
                        format!("Basic {}", base64_encode(&format!("{exp_user}:{exp_pass}")));
                    let auth_header = lines
                        .iter()
                        .find(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"));
                    let authed = auth_header
                        .map(|h| h.split_once(':').unwrap().1.trim() == expected)
                        .unwrap_or(false);
                    if !authed {
                        let _ = client
                            .write_all(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n")
                            .await;
                        return;
                    }
                }

                if client
                    .write_all(b"HTTP/1.0 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    port
}

/// A minimal TLS-wrapped HTTP CONNECT proxy for testing HTTPS proxy support.
pub async fn tls_connect_server(
    require_auth: Option<(&'static str, &'static str)>,
    hits: Arc<AtomicU32>,
) -> u16 {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use std::sync::Arc as StdArc;

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(StdArc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let mut lines: Vec<String> = Vec::new();
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    let mut b = [0u8; 1];
                    if stream.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    if b[0] == b'\n' {
                        let line = String::from_utf8(buf.clone())
                            .unwrap()
                            .trim_end_matches('\r')
                            .to_owned();
                        if line.is_empty() {
                            break;
                        }
                        lines.push(line);
                        buf.clear();
                    } else {
                        buf.push(b[0]);
                    }
                }

                let req_line = match lines.first() {
                    Some(l) => l,
                    None => return,
                };
                let mut parts = req_line.split_whitespace();
                if parts.next() != Some("CONNECT") {
                    return;
                }
                let target = match parts.next() {
                    Some(t) => t.to_owned(),
                    None => return,
                };

                if let Some((exp_user, exp_pass)) = require_auth {
                    let expected =
                        format!("Basic {}", base64_encode(&format!("{exp_user}:{exp_pass}")));
                    let authed = lines.iter().any(|l| {
                        l.to_ascii_lowercase().starts_with("proxy-authorization:")
                            && l.split_once(':')
                                .map(|(_, v)| v.trim() == expected)
                                .unwrap_or(false)
                    });
                    if !authed {
                        let _ = stream
                            .write_all(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n")
                            .await;
                        return;
                    }
                }

                if stream
                    .write_all(b"HTTP/1.0 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
            });
        }
    });

    port
}

fn base64_encode(s: &str) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = s.as_bytes();
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((n >> 18) & 0x3f) as usize] as char);
        out.push(CHARS[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            CHARS[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// A minimal Shadowsocks AEAD server for testing.
pub async fn shadowsocks_server(cipher: &str, password: &str, hits: Arc<AtomicU32>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (key_len, cipher_type) = match cipher {
        "aes-128-gcm" => (16, 0u8),
        "aes-256-gcm" => (32, 1u8),
        "chacha20-ietf-poly1305" => (32, 2u8),
        _ => panic!("unsupported cipher: {cipher}"),
    };

    let master_key = evp_bytes_to_key(password.as_bytes(), key_len);

    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let master_key = master_key.clone();
            tokio::spawn(async move {
                // ── Read client salt and derive client subkey ─────────────────
                let mut salt = vec![0u8; key_len];
                if client.read_exact(&mut salt).await.is_err() {
                    return;
                }
                let client_subkey = hkdf_derive(&master_key, &salt, key_len);

                // ── Decode the target address header ──────────────────────────
                let mut encrypted_len = [0u8; 18];
                if client.read_exact(&mut encrypted_len).await.is_err() {
                    return;
                }
                let len_bytes = ss_aead_decrypt(cipher_type, &client_subkey, 0, &encrypted_len);
                let Ok(len_bytes) = len_bytes else { return };
                let addr_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
                if addr_len > 512 {
                    return;
                }
                let mut encrypted_addr = vec![0u8; addr_len + 16];
                if client.read_exact(&mut encrypted_addr).await.is_err() {
                    return;
                }
                let addr_data = ss_aead_decrypt(cipher_type, &client_subkey, 1, &encrypted_addr);
                let Ok(addr_data) = addr_data else { return };
                let target = parse_shadowsocks_addr(&addr_data);

                let Ok(upstream) = TcpStream::connect(&target).await else {
                    return;
                };

                // ── Bidirectional AEAD relay ──────────────────────────────────
                // shadowsocks-rust (the dominant real-world server) replies with
                // its OWN salt + a subkey derived from it, nonces starting at 0.
                // The crate client negotiates this on the first read; this helper
                // deliberately mirrors the rust server so the interop is covered
                // by the integration suite.
                // client→upstream: AEAD-decrypt chunks from client (nonces start at 2)
                // upstream→client: send [salt][AEAD chunks under server subkey]
                let (mut c_rx, mut c_tx) = tokio::io::split(client);
                let (mut u_rx, mut u_tx) = upstream.into_split();
                let ct = cipher_type;
                let ck = client_subkey;
                let mk = master_key.clone();

                // ── Send the server salt + first AEAD chunk (or empty) ────────
                let mut server_salt = vec![0u8; key_len];
                use rand::RngCore;
                rand::thread_rng().fill_bytes(&mut server_salt);
                let server_subkey = hkdf_derive(&mk, &server_salt, key_len);
                if c_tx.write_all(&server_salt).await.is_err() {
                    return;
                }
                let sk = server_subkey;

                let up = tokio::spawn(async move {
                    let mut nonce: u16 = 2; // header used nonces 0,1
                    loop {
                        let mut len_ct = [0u8; 18];
                        if c_rx.read_exact(&mut len_ct).await.is_err() {
                            break;
                        }
                        let Ok(len_pt) = ss_aead_decrypt(ct, &ck, nonce, &len_ct) else {
                            break;
                        };
                        let data_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                        let mut data_ct = vec![0u8; data_len + 16];
                        if c_rx.read_exact(&mut data_ct).await.is_err() {
                            break;
                        }
                        let Ok(plain) = ss_aead_decrypt(ct, &ck, nonce.wrapping_add(1), &data_ct)
                        else {
                            break;
                        };
                        nonce = nonce.wrapping_add(2);
                        if u_tx.write_all(&plain).await.is_err() {
                            break;
                        }
                    }
                });

                let dn = tokio::spawn(async move {
                    let mut nonce: u16 = 0;
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = match u_rx.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let data = &buf[..n];
                        let len_bytes = (data.len() as u16).to_be_bytes();
                        let Ok(len_ct) = ss_aead_encrypt(ct, &sk, nonce, &len_bytes) else {
                            break;
                        };
                        let Ok(data_ct) = ss_aead_encrypt(ct, &sk, nonce.wrapping_add(1), data)
                        else {
                            break;
                        };
                        nonce = nonce.wrapping_add(2);
                        if c_tx.write_all(&len_ct).await.is_err() {
                            break;
                        }
                        if c_tx.write_all(&data_ct).await.is_err() {
                            break;
                        }
                    }
                });

                let _ = tokio::join!(up, dn);
            });
        }
    });

    port
}

/// AEAD-encrypt `plaintext` with nonce encoded from a `u16` counter.
///
/// Nonce encoding: counter is stored LE at bytes 0..2 (Shadowsocks AEAD spec).
fn ss_aead_encrypt(
    cipher_type: u8,
    key: &[u8],
    nonce_ctr: u16,
    plaintext: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&nonce_ctr.to_le_bytes());
    match cipher_type {
        0 => ss_aead_op_aes128gcm(key, &n, plaintext, true),
        1 => ss_aead_op_aes256gcm(key, &n, plaintext, true),
        2 => ss_aead_op_chacha20(key, &n, plaintext, true),
        _ => Err(()),
    }
}

/// AEAD-decrypt `ciphertext` with nonce encoded from a `u16` counter.
///
/// Nonce encoding: counter is stored LE at bytes 0..2 (Shadowsocks AEAD spec).
fn ss_aead_decrypt(
    cipher_type: u8,
    key: &[u8],
    nonce_ctr: u16,
    ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&nonce_ctr.to_le_bytes());
    match cipher_type {
        0 => ss_aead_op_aes128gcm(key, &n, ciphertext, false),
        1 => ss_aead_op_aes256gcm(key, &n, ciphertext, false),
        2 => ss_aead_op_chacha20(key, &n, ciphertext, false),
        _ => Err(()),
    }
}

fn ss_aead_op_aes128gcm(
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>, ()> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes128Gcm, Nonce,
    };
    let c = Aes128Gcm::new_from_slice(key).map_err(|_| ())?;
    let n = Nonce::from_slice(nonce);
    if encrypt {
        c.encrypt(n, data).map_err(|_| ())
    } else {
        c.decrypt(n, data).map_err(|_| ())
    }
}

fn ss_aead_op_aes256gcm(
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>, ()> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| ())?;
    let n = Nonce::from_slice(nonce);
    if encrypt {
        c.encrypt(n, data).map_err(|_| ())
    } else {
        c.decrypt(n, data).map_err(|_| ())
    }
}

fn ss_aead_op_chacha20(
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>, ()> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        ChaCha20Poly1305, Nonce,
    };
    let c = ChaCha20Poly1305::new_from_slice(key).map_err(|_| ())?;
    let n = Nonce::from_slice(nonce);
    if encrypt {
        c.encrypt(n, data).map_err(|_| ())
    } else {
        c.decrypt(n, data).map_err(|_| ())
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut key = Vec::with_capacity(key_len);
    let mut previous = Vec::new();

    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&previous);
        hasher.update(password);
        let result = hasher.finalize();
        key.extend_from_slice(&result);
        previous = result.to_vec();
    }

    key.truncate(key_len);
    key
}

fn hkdf_derive(master_key: &[u8], salt: &[u8], output_len: usize) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha1::Sha1;
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; output_len];
    // SIP004 subkey derivation: info string must be "ss-subkey" (see
    // shadowsocks-libev src/aead.c) — keep in sync with the crate's
    // src/proxy/shadowsocks.rs hkdf_derive.
    hk.expand(b"ss-subkey", &mut okm).expect("hkdf expand");
    okm
}

fn aead_decrypt_aes128gcm(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes128Gcm, Nonce,
    };
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| ())?;
    let nonce = Nonce::from_slice(nonce);
    cipher.decrypt(nonce, ciphertext).map_err(|_| ())
}

fn aead_decrypt_aes256gcm(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ())?;
    let nonce = Nonce::from_slice(nonce);
    cipher.decrypt(nonce, ciphertext).map_err(|_| ())
}

fn aead_decrypt_chacha20poly1305(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ()> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        ChaCha20Poly1305, Nonce,
    };
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| ())?;
    let nonce = Nonce::from_slice(nonce);
    cipher.decrypt(nonce, ciphertext).map_err(|_| ())
}

fn parse_shadowsocks_addr(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let atyp = data[0];
    match atyp {
        0x01 => {
            if data.len() < 7 {
                return String::new();
            }
            let ip = std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            format!("{ip}:{port}")
        }
        0x03 => {
            if data.len() < 2 {
                return String::new();
            }
            let len = data[1] as usize;
            if data.len() < 2 + len + 2 {
                return String::new();
            }
            let host = String::from_utf8_lossy(&data[2..2 + len]);
            let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
            format!("{host}:{port}")
        }
        0x04 => {
            if data.len() < 19 {
                return String::new();
            }
            let ip_bytes: [u8; 16] = data[1..17].try_into().unwrap();
            let ip = std::net::Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([data[17], data[18]]);
            format!("[{ip}]:{port}")
        }
        _ => String::new(),
    }
}

/// A minimal Trojan server over TLS.
pub async fn trojan_server(password: &str, hits: Arc<AtomicU32>) -> u16 {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use sha2::{Digest, Sha224};
    use std::sync::Arc as StdArc;

    let expected_hash = format!("{:x}", Sha224::digest(password.as_bytes()));

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(StdArc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let expected_hash = expected_hash.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let mut auth_buf = [0u8; 56];
                if stream.read_exact(&mut auth_buf).await.is_err() {
                    return;
                }
                let auth_hash = String::from_utf8_lossy(&auth_buf);
                if auth_hash != expected_hash {
                    return;
                }

                let mut crlf = [0u8; 2];
                if stream.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
                    return;
                }

                let mut cmd_atyp = [0u8; 2];
                if stream.read_exact(&mut cmd_atyp).await.is_err() {
                    return;
                }
                if cmd_atyp[0] != 0x01 {
                    return;
                }

                let target = match cmd_atyp[1] {
                    0x01 => {
                        let mut addr = [0u8; 4];
                        if stream.read_exact(&mut addr).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if stream.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_bytes);
                        format!("{}.{}.{}.{}:{}", addr[0], addr[1], addr[2], addr[3], port)
                    }
                    0x03 => {
                        let mut len_byte = [0u8; 1];
                        if stream.read_exact(&mut len_byte).await.is_err() {
                            return;
                        }
                        let len = len_byte[0] as usize;
                        let mut host = vec![0u8; len];
                        if stream.read_exact(&mut host).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if stream.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_bytes);
                        format!("{}:{}", String::from_utf8_lossy(&host), port)
                    }
                    0x04 => {
                        let mut addr = [0u8; 16];
                        if stream.read_exact(&mut addr).await.is_err() {
                            return;
                        }
                        let mut port_bytes = [0u8; 2];
                        if stream.read_exact(&mut port_bytes).await.is_err() {
                            return;
                        }
                        let ip = std::net::Ipv6Addr::from(addr);
                        let port = u16::from_be_bytes(port_bytes);
                        format!("[{ip}]:{port}")
                    }
                    _ => return,
                };

                let mut crlf = [0u8; 2];
                if stream.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
                    return;
                }

                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
            });
        }
    });

    port
}

/// A minimal VLESS server over TLS.
pub async fn vless_server(uuid: &str, hits: Arc<AtomicU32>) -> u16 {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use std::sync::Arc as StdArc;

    let expected_uuid: Vec<u8> = (0..32)
        .step_by(2)
        .map(|i| u8::from_str_radix(&uuid[i..i + 2], 16).unwrap())
        .collect();

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(StdArc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let expected_uuid = expected_uuid.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                // VLESS request format (xtls.github.io spec):
                //   [version 1B=0x00][UUID 16B][addon_len 1B][addon_data]
                //   [cmd 1B=0x01][port 2B BE][addr_type 1B][addr]
                // Address types: 0x01=IPv4(4B), 0x02=domain(1B len + N B), 0x03=IPv6(16B)
                let mut ver = [0u8; 1];
                if stream.read_exact(&mut ver).await.is_err() || ver[0] != 0x00 {
                    return;
                }

                let mut uuid_buf = [0u8; 16];
                if stream.read_exact(&mut uuid_buf).await.is_err() {
                    return;
                }
                if uuid_buf != expected_uuid.as_slice() {
                    return;
                }

                let mut addon_len = [0u8; 1];
                if stream.read_exact(&mut addon_len).await.is_err() {
                    return;
                }
                if addon_len[0] > 0 {
                    let mut addon = vec![0u8; addon_len[0] as usize];
                    if stream.read_exact(&mut addon).await.is_err() {
                        return;
                    }
                }

                let mut cmd = [0u8; 1];
                if stream.read_exact(&mut cmd).await.is_err() || cmd[0] != 0x01 {
                    return;
                }

                let mut port_bytes = [0u8; 2];
                if stream.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_bytes);

                let mut atyp = [0u8; 1];
                if stream.read_exact(&mut atyp).await.is_err() {
                    return;
                }

                let target = match atyp[0] {
                    0x01 => {
                        let mut addr = [0u8; 4];
                        if stream.read_exact(&mut addr).await.is_err() {
                            return;
                        }
                        format!("{}.{}.{}.{}:{}", addr[0], addr[1], addr[2], addr[3], port)
                    }
                    0x02 => {
                        let mut len_byte = [0u8; 1];
                        if stream.read_exact(&mut len_byte).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; len_byte[0] as usize];
                        if stream.read_exact(&mut host).await.is_err() {
                            return;
                        }
                        format!("{}:{}", String::from_utf8_lossy(&host), port)
                    }
                    0x03 => {
                        let mut addr = [0u8; 16];
                        if stream.read_exact(&mut addr).await.is_err() {
                            return;
                        }
                        let ip = std::net::Ipv6Addr::from(addr);
                        format!("[{ip}]:{port}")
                    }
                    _ => return,
                };

                // Send VLESS response header: [version=0x00][addon_len=0x00]
                if stream.write_all(&[0x00, 0x00]).await.is_err() {
                    return;
                }

                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
            });
        }
    });

    port
}

// ─── Shared VLESS / WebSocket / xhttp helpers ────────────────────────────────

/// Decode a 32-hex-char UUID string (no dashes required) into a 16-byte array.
fn uuid_hex_to_bytes(hex: &str) -> [u8; 16] {
    let no_dashes: String = hex.chars().filter(|c| *c != '-').collect();
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16).unwrap();
    }
    bytes
}

/// Parse the variable-length VLESS request header from a byte slice.
///
/// Returns `Some(target_str)` where `target_str` is e.g. `"1.2.3.4:443"` or
/// `"example.com:80"`, or `None` if the header is malformed or the UUID
/// doesn't match `expected_uuid`.
fn parse_vless_header_bytes(data: &[u8], expected_uuid: &[u8; 16]) -> Option<String> {
    if data.len() < 20 {
        return None;
    }
    if data[0] != 0x00 {
        return None;
    }
    if data[1..17] != *expected_uuid {
        return None;
    }
    let addon_len = data[17] as usize;
    let mut off = 18 + addon_len;
    if data.len() <= off + 3 {
        return None;
    }
    let cmd = data[off];
    off += 1;
    if cmd != 0x01 {
        return None;
    }
    let port_be = u16::from_be_bytes([data[off], data[off + 1]]);
    off += 2;
    let addr_type = data[off];
    off += 1;
    Some(match addr_type {
        0x01 => {
            if data.len() < off + 4 {
                return None;
            }
            format!(
                "{}.{}.{}.{}:{port_be}",
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3]
            )
        }
        0x02 => {
            if data.len() <= off {
                return None;
            }
            let len = data[off] as usize;
            off += 1;
            if data.len() < off + len {
                return None;
            }
            let host = std::str::from_utf8(&data[off..off + len]).ok()?;
            format!("{host}:{port_be}")
        }
        _ => return None,
    })
}

/// Read one masked WebSocket frame (client → server) and return the unmasked payload.
///
/// Returns `None` on any I/O error or unexpected EOF.
async fn ws_read_masked_frame<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await.ok()?;
    let masked = (hdr[1] & 0x80) != 0;
    let raw_len = (hdr[1] & 0x7F) as usize;
    let payload_len = match raw_len {
        126 => {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).await.ok()?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            s.read_exact(&mut ext).await.ok()?;
            u64::from_be_bytes(ext) as usize
        }
        n => n,
    };
    let mask = if masked {
        let mut m = [0u8; 4];
        s.read_exact(&mut m).await.ok()?;
        m
    } else {
        [0u8; 4]
    };
    let mut payload = vec![0u8; payload_len];
    s.read_exact(&mut payload).await.ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Some(payload)
}

/// Encode `payload` as an unmasked binary WebSocket frame (server → client).
fn ws_make_frame(payload: &[u8]) -> Vec<u8> {
    let plen = payload.len();
    let mut frame = Vec::with_capacity(10 + plen);
    frame.push(0x82); // FIN=1, opcode=binary(2)
    if plen <= 125 {
        frame.push(plen as u8);
    } else if plen <= 65535 {
        frame.push(126);
        frame.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(plen as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// Read one HTTP/1.1 chunked body segment.
///
/// Returns `Some(data)` for a non-terminal chunk and `Some(vec![])` for the
/// terminal `0\r\n\r\n` chunk.  Returns `None` on I/O error.
async fn read_http_chunk<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    // Read the chunk-size line: "{hex}\r\n"
    let mut size_line = String::new();
    loop {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.ok()?;
        size_line.push(b[0] as char);
        if size_line.ends_with("\r\n") {
            break;
        }
    }
    let hex = size_line.trim().split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(hex, 16).ok()?;
    if size == 0 {
        // Terminal chunk: consume trailing "\r\n".
        let mut crlf = [0u8; 2];
        let _ = s.read_exact(&mut crlf).await;
        return Some(vec![]);
    }
    let mut data = vec![0u8; size];
    s.read_exact(&mut data).await.ok()?;
    // Consume the trailing "\r\n" after chunk data.
    let mut crlf = [0u8; 2];
    s.read_exact(&mut crlf).await.ok()?;
    Some(data)
}

/// Read all HTTP/1.1 header lines (including the request/status line) until the
/// blank separator, discarding them.
async fn skip_http_headers<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<()> {
    let mut line = String::new();
    loop {
        line.clear();
        loop {
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await.ok()?;
            line.push(b[0] as char);
            if line.ends_with("\r\n") {
                break;
            }
        }
        if line == "\r\n" {
            return Some(());
        }
    }
}

/// Build a TLS acceptor from an ephemeral self-signed certificate for `"localhost"`.
fn make_tls_acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use std::sync::Arc as StdArc;
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(StdArc::new(cfg))
}

// ─── VLESS over WebSocket ────────────────────────────────────────────────────

/// A minimal VLESS-over-WebSocket proxy server for integration testing.
///
/// Accepts TLS connections, performs the WebSocket upgrade handshake, parses
/// the VLESS request header from the first incoming frame, and bidirectionally
/// relays data between the client (over WebSocket frames) and the upstream
/// TCP target.
pub async fn vless_ws_server(uuid: &str, hits: Arc<AtomicU32>) -> u16 {
    let expected_uuid = uuid_hex_to_bytes(uuid);
    let acceptor = make_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                // Consume the HTTP upgrade request (request line + all headers).
                if skip_http_headers(&mut stream).await.is_none() {
                    return;
                }
                // Send 101 Switching Protocols.
                let rsp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                if stream.write_all(rsp).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
                // Read the first WS frame which carries the entire VLESS header.
                let Some(vless_hdr) = ws_read_masked_frame(&mut stream).await else {
                    return;
                };
                let Some(target) = parse_vless_header_bytes(&vless_hdr, &expected_uuid) else {
                    return;
                };
                // Reply with VLESS response header [version=0x00][addon_len=0x00].
                let resp_frame = ws_make_frame(&[0x00, 0x00]);
                if stream.write_all(&resp_frame).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
                // Connect to the upstream target.
                let Ok(echo) = TcpStream::connect(&target).await else {
                    return;
                };
                // Relay bidirectionally: decode client WS frames → echo, echo → WS frames.
                let (mut rd, mut wr) = tokio::io::split(stream);
                let (mut echo_rd, mut echo_wr) = tokio::io::split(echo);
                // Client → echo (in a separate task).
                let t = tokio::spawn(async move {
                    loop {
                        let Some(payload) = ws_read_masked_frame(&mut rd).await else {
                            return;
                        };
                        if echo_wr.write_all(&payload).await.is_err() {
                            return;
                        }
                        let _ = echo_wr.flush().await;
                    }
                });
                // Echo → client (current task).
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = echo_rd.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let frame = ws_make_frame(&buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                    let _ = wr.flush().await;
                }
                t.abort();
            });
        }
    });
    port
}

// ─── VLESS over xhttp (SplitHTTP) ───────────────────────────────────────────

/// A minimal VLESS-over-xhttp proxy server for integration testing.
///
/// Accepts TLS connections.  Each logical session uses two separate TCP
/// connections — a GET (download) and a POST (upload) — correlated by the
/// session ID in the URL path.
///
/// The GET handler streams chunked download data from a per-session channel.
/// The POST handler reads the VLESS header from the first POST body chunk,
/// sends the VLESS response via the GET channel, then relays bidirectionally
/// between the POST body and the upstream TCP target.
pub async fn vless_xhttp_server(uuid: &str, hits: Arc<AtomicU32>) -> u16 {
    use tokio::sync::{mpsc, Mutex as TokioMutex};

    let expected_uuid = uuid_hex_to_bytes(uuid);
    let acceptor = make_tls_acceptor();
    // Map: session_id → sender used by the GET leg to deliver download data.
    let sessions: Arc<TokioMutex<HashMap<String, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(TokioMutex::new(HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let sessions = sessions.clone();
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                // Parse the HTTP request line: "METHOD /path HTTP/1.1\r\n".
                let mut req_line = String::new();
                loop {
                    let mut b = [0u8; 1];
                    if stream.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    req_line.push(b[0] as char);
                    if req_line.ends_with("\r\n") {
                        break;
                    }
                }
                let parts: Vec<&str> = req_line.trim().splitn(3, ' ').collect();
                if parts.len() < 2 {
                    return;
                }
                let method = parts[0].to_string();
                let raw_path = parts[1].to_string();
                // Skip remaining request headers.
                if skip_http_headers(&mut stream).await.is_none() {
                    return;
                }
                // Extract session ID = last path segment (strip query string first).
                let session_id = {
                    let p = raw_path.split('?').next().unwrap_or(&raw_path);
                    p.rsplit('/').next().unwrap_or("").to_string()
                };
                match method.as_str() {
                    "GET" => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                        sessions.lock().await.insert(session_id, tx);
                        // Respond with HTTP 200 + chunked transfer encoding.
                        let ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                        if stream.write_all(ok).await.is_err() {
                            return;
                        }
                        if stream.flush().await.is_err() {
                            return;
                        }
                        // Stream channel data as HTTP chunks.
                        while let Some(data) = rx.recv().await {
                            let hdr = format!("{:X}\r\n", data.len());
                            if stream.write_all(hdr.as_bytes()).await.is_err() {
                                return;
                            }
                            if stream.write_all(&data).await.is_err() {
                                return;
                            }
                            if stream.write_all(b"\r\n").await.is_err() {
                                return;
                            }
                            if stream.flush().await.is_err() {
                                return;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                    }
                    "POST" => {
                        // Wait for the GET handler to register its download channel.
                        let dl_tx = loop {
                            let guard = sessions.lock().await;
                            if let Some(tx) = guard.get(&session_id) {
                                break tx.clone();
                            }
                            drop(guard);
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        };
                        // Read the first POST body chunk = VLESS request header.
                        let Some(vless_hdr) = read_http_chunk(&mut stream).await else {
                            return;
                        };
                        let Some(target) = parse_vless_header_bytes(&vless_hdr, &expected_uuid)
                        else {
                            return;
                        };
                        // Send VLESS response [0x00, 0x00] as the first download chunk.
                        let _ = dl_tx.send(vec![0x00, 0x00]).await;
                        // Connect to the upstream target.
                        let Ok(echo) = TcpStream::connect(&target).await else {
                            return;
                        };
                        // Acknowledge the POST (client does not read this, but it
                        // keeps the TCP connection healthy on some TLS stacks).
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let (mut echo_rd, mut echo_wr) = tokio::io::split(echo);
                        // Echo → GET download channel (separate task).
                        let t = tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            loop {
                                let n = echo_rd.read(&mut buf).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                if dl_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        });
                        // POST body chunks → echo.
                        loop {
                            let Some(chunk) = read_http_chunk(&mut stream).await else {
                                break;
                            };
                            if chunk.is_empty() {
                                break; // terminal chunk
                            }
                            if echo_wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                            let _ = echo_wr.flush().await;
                        }
                        t.abort();
                    }
                    _ => {}
                }
            });
        }
    });
    port
}

/// A minimal VMess server using AEAD authentication (modern format).
///
/// VMess AEAD Authentication Protocol:
/// 1. Client sends 16-byte EAuID: AES-ECB encrypted (timestamp(8) + rand(4) + CRC32(4))
/// 2. Client sends 18-byte ALen: AES-GCM encrypted header length (2 bytes + 16 byte tag)
/// 3. Client sends 8-byte Nonce for AEAD
/// 4. Client sends AHeader: AES-GCM encrypted header (variable + 16 byte tag)
/// 5. Server decrypts EAuID, validates CRC and timestamp
/// 6. Server decrypts ALen to get header length
/// 7. Server decrypts AHeader to get target address
/// 8. Server connects to target and relays data
pub async fn vmess_server(uuid_str: &str, hits: Arc<AtomicU32>) -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let uuid_bytes: [u8; 16] = {
        let no_dashes: String = uuid_str.chars().filter(|c| *c != '-').collect();
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16).unwrap();
        }
        bytes
    };

    let cmd_key = {
        use md5::Digest;
        let mut hasher = md5::Md5::new();
        hasher.update(uuid_bytes);
        hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let mut key = [0u8; 16];
        key.copy_from_slice(&hasher.finalize());
        key
    };

    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let cmd_key = cmd_key;
            tokio::spawn(async move {
                let mut client = client;

                let mut eauid = [0u8; 16];
                if client.read_exact(&mut eauid).await.is_err() {
                    return;
                }

                let mut enc_len = [0u8; 18];
                if client.read_exact(&mut enc_len).await.is_err() {
                    return;
                }

                let mut nonce = [0u8; 8];
                if client.read_exact(&mut nonce).await.is_err() {
                    return;
                }

                let auth_key = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
                let auth_key: [u8; 16] = auth_key[..16].try_into().unwrap();

                let auth_id_plain = aes_ecb_decrypt_block(&eauid, &auth_key);

                if auth_id_plain.len() < 16 {
                    return;
                }

                let ts_bytes: [u8; 8] = auth_id_plain[..8].try_into().unwrap();
                let timestamp = u64::from_be_bytes(ts_bytes);

                let expected_crc = crc32fast::hash(&auth_id_plain[..12]);
                let got_crc = u32::from_be_bytes(auth_id_plain[12..16].try_into().unwrap());
                if expected_crc != got_crc {
                    return;
                }

                let base_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let ts_diff = (timestamp as i64 - base_ts as i64).abs();
                if ts_diff > 120 {
                    return;
                }

                let length_key = kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &eauid, &nonce]);
                let length_nonce = kdf(
                    &cmd_key,
                    &[b"VMess Header AEAD Nonce_Length", &eauid, &nonce],
                );

                let header_len =
                    match aes_gcm_decrypt(&enc_len, &eauid, &length_key[..16], &length_nonce[..12])
                    {
                        Ok(v) => u16::from_be_bytes([v[0], v[1]]) as usize,
                        Err(_) => return,
                    };

                let header_key = kdf(&cmd_key, &[b"VMess Header AEAD Key", &eauid, &nonce]);
                let header_nonce = kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &eauid, &nonce]);

                let mut enc_header = vec![0u8; header_len + 16];
                if client.read_exact(&mut enc_header).await.is_err() {
                    return;
                }

                let decrypted = match aes_gcm_decrypt(
                    &enc_header,
                    &eauid,
                    &header_key[..16],
                    &header_nonce[..12],
                ) {
                    Ok(v) => v,
                    Err(_) => return,
                };

                if decrypted.len() < 39 || decrypted[0] != 0x01 {
                    return;
                }

                let mut offset = 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1;
                if offset + 2 > decrypted.len() {
                    return;
                }

                let port = u16::from_be_bytes([decrypted[offset], decrypted[offset + 1]]);
                offset += 2;

                if offset >= decrypted.len() {
                    return;
                }

                let atyp = decrypted[offset];
                offset += 1;

                let target_addr = match atyp {
                    0x01 => {
                        if offset + 4 > decrypted.len() {
                            return;
                        }
                        let ip = &decrypted[offset..offset + 4];
                        format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
                    }
                    0x02 => {
                        if offset + 1 > decrypted.len() {
                            return;
                        }
                        let len = decrypted[offset] as usize;
                        offset += 1;
                        if offset + len > decrypted.len() {
                            return;
                        }
                        let host =
                            String::from_utf8_lossy(&decrypted[offset..offset + len]).to_string();
                        format!("{}:{}", host, port)
                    }
                    0x03 => {
                        if offset + 16 > decrypted.len() {
                            return;
                        }
                        let ip: [u8; 16] = decrypted[offset..offset + 16].try_into().unwrap();
                        let ipv6 = std::net::Ipv6Addr::from(ip);
                        format!("[{ipv6}]:{port}")
                    }
                    _ => return,
                };

                if let Ok(mut upstream) = TcpStream::connect(&target_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    port
}

fn kdf(key: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    // Mirrors Xray-core's nested HMAC KDF (proxy/vmess/aead/kdf.go): each path
    // step wraps the previous HMAC so G_i(m) = G_{i-1}(opad_i || G_{i-1}(ipad_i
    // || m)) with ipad/opad from the path element zero-padded to the block size.
    fn base_hmac(msg: &[u8]) -> [u8; 32] {
        let mut m = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
        m.update(msg);
        m.finalize().into_bytes().into()
    }
    fn pad_xor(v: &[u8], x: u8) -> [u8; 64] {
        let mut pad = [x; 64];
        for (i, b) in v.iter().take(64).enumerate() {
            pad[i] = b ^ x;
        }
        pad
    }
    fn g(i: usize, msg: &[u8], paths: &[&[u8]]) -> Vec<u8> {
        if i == 0 {
            return base_hmac(msg).to_vec();
        }
        let v = paths[i - 1];
        let ipad = pad_xor(v, 0x36);
        let opad = pad_xor(v, 0x5c);
        let mut buf = Vec::with_capacity(64 + msg.len());
        buf.extend_from_slice(&ipad);
        buf.extend_from_slice(msg);
        let inner = g(i - 1, &buf, paths);
        buf.clear();
        buf.extend_from_slice(&opad);
        buf.extend_from_slice(&inner);
        g(i - 1, &buf, paths)
    }
    g(paths.len(), key, paths)
}

fn aes_ecb_decrypt_block(ciphertext: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
    use aes::Aes128;

    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(ciphertext);
    cipher.decrypt_block(&mut block);
    let mut result = [0u8; 16];
    result.copy_from_slice(&block);
    result
}

fn aes_gcm_decrypt(
    ciphertext: &[u8],
    aad: &[u8],
    key: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::Aes128Gcm;

    let cipher = Aes128Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce_arr = aes_gcm::aead::generic_array::GenericArray::from_slice(nonce);
    cipher
        .decrypt(
            nonce_arr,
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| e.to_string())
}

/// A minimal QUIC echo server for testing Hysteria.
///
/// Accepts one QUIC connection, accepts bidirectional streams, and echoes data back.
pub async fn start_quic_echo_server() -> SocketAddr {
    let (server_config, _cert_der) = make_quic_server_config();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = conn.await.unwrap();
            tokio::spawn(async move {
                while let Ok(stream) = conn.accept_bi().await {
                    let (mut send, mut recv) = stream;
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        loop {
                            let n = match recv.read(&mut buf).await {
                                Ok(Some(n)) => n,
                                _ => break,
                            };
                            if send.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
    });

    addr
}

fn make_quic_server_config() -> (quinn::ServerConfig, Vec<u8>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    let cert = CertificateDer::from(cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    // Clients require the "hysteria" ALPN (v1.0.5 `DefaultALPN`).
    server_config.alpn_protocols = vec![b"hysteria".to_vec()];

    let server_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_config));
    let transport = Arc::get_mut(&mut server_config.transport).unwrap();
    transport.max_concurrent_uni_streams(0u8.into());

    (server_config, cert_der)
}

/// A minimal Hysteria v1 server for testing.
///
/// Implements the Hysteria v1.0.5 binary protocol (`pkg/core/protocol.go`):
/// 1. Accept QUIC connection
/// 2. First stream = control: `[version=3][sendBPS u64][recvBPS u64][authLen u16][auth]`,
///    reply `serverHello [ok u8][sendBPS u64][recvBPS u64][msgLen u16][msg]`
/// 3. Subsequent streams = TCP request: `[udp u8=0][hostLen u16][host][port u16]`,
///    reply `serverResponse [ok u8][session u32][msgLen u16][msg]` then relay
pub async fn start_hysteria_server(auth_str: &str) -> SocketAddr {
    let (server_config, _cert_der) = make_quic_server_config();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    spawn_hysteria_server(endpoint, auth_str);
    addr
}

/// A minimal Hysteria v1 server whose datagrams are xplus-obfuscated with
/// `obfs_key` (same wire format as `apernet/hysteria` v1.0.5). Used to prove
/// the client's obfs socket interoperates with a real QUIC peer.
pub async fn start_hysteria_obfs_server(auth_str: &str, obfs_key: &str) -> SocketAddr {
    let (server_config, _cert_der) = make_quic_server_config();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let inner = runtime.wrap_udp_socket(socket.into_std().unwrap()).unwrap();
    let obfs = Arc::new(proxychains_masq::proxy::hysteria::XplusUdpSocket::new(
        inner,
        obfs_key.as_bytes().to_vec(),
    ));
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        obfs,
        runtime,
    )
    .unwrap();

    spawn_hysteria_server(endpoint, auth_str);
    addr
}

fn spawn_hysteria_server(endpoint: quinn::Endpoint, auth_str: &str) {
    let auth_str = auth_str.to_owned();
    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let auth_str = auth_str.clone();
            tokio::spawn(async move {
                let mut control_stream: Option<(quinn::SendStream, quinn::RecvStream)> = None;

                loop {
                    let stream = match conn.accept_bi().await {
                        Ok(s) => s,
                        Err(_) => break,
                    };

                    if control_stream.is_none() {
                        let (mut send, mut recv) = stream;

                        // Protocol version byte (accept 2 or 3 like the real server).
                        let mut ver = [0u8; 1];
                        if recv.read_exact(&mut ver).await.is_err() || ver[0] < 2 || ver[0] > 3 {
                            break;
                        }
                        // clientHello: sendBPS u64, recvBPS u64, authLen u16, auth.
                        let mut rates = [0u8; 16];
                        if recv.read_exact(&mut rates).await.is_err() {
                            break;
                        }
                        let mut auth_len = [0u8; 2];
                        if recv.read_exact(&mut auth_len).await.is_err() {
                            break;
                        }
                        let auth_len = u16::from_be_bytes(auth_len) as usize;
                        let mut auth_buf = vec![0u8; auth_len];
                        if recv.read_exact(&mut auth_buf).await.is_err() {
                            break;
                        }
                        if auth_buf != auth_str.as_bytes() {
                            break;
                        }

                        // serverHello: ok=1, rates 0, empty message.
                        let mut hello = vec![0x01u8];
                        hello.extend_from_slice(&[0u8; 16]);
                        hello.extend_from_slice(&0u16.to_be_bytes());
                        send.write_all(&hello).await.ok();
                        control_stream = Some((send, recv));
                        continue;
                    }

                    let (mut send, mut recv) = stream;
                    tokio::spawn(async move {
                        // clientRequest: [udp u8][hostLen u16][host][port u16].
                        let mut req_type = [0u8; 1];
                        if recv.read_exact(&mut req_type).await.is_err() || req_type[0] != 0x00 {
                            return;
                        }

                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let host_len = u16::from_be_bytes(len_buf) as usize;
                        if host_len > 256 {
                            return;
                        }

                        let mut host_buf = vec![0u8; host_len];
                        if recv.read_exact(&mut host_buf).await.is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&host_buf);

                        let mut port_buf = [0u8; 2];
                        if recv.read_exact(&mut port_buf).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_buf);
                        let target = format!("{host}:{port}");

                        // serverResponse: ok=1, session 0, empty message.
                        let mut resp = vec![0x01u8];
                        resp.extend_from_slice(&[0u8; 4]);
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        if send.write_all(&resp).await.is_err() {
                            return;
                        }

                        if let Ok(mut upstream) = TcpStream::connect(&target).await {
                            let (mut up_read, mut up_write) = upstream.split();
                            let _ = tokio::join!(
                                tokio::io::copy(&mut recv, &mut up_write),
                                tokio::io::copy(&mut up_read, &mut send),
                            );
                        }
                    });
                }
            });
        }
    });
}

/// A Hysteria v1 server that accepts QUIC datagrams over a TCP stream
/// (framed `[u16 BE len][datagram]`), as used when the client reaches the
/// proxy as an inner chain hop through a relayed stream.  Returns the TCP
/// listen port.
pub async fn start_hysteria_server_framed(auth_str: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (server_config, _cert_der) = make_quic_server_config();
    let auth_str = auth_str.to_owned();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_config = server_config.clone();
            let auth_str = auth_str.clone();
            tokio::spawn(async move {
                let Ok((endpoint, _peer)) =
                    quic_stream::server_endpoint_over_stream(server_config, Box::new(stream)).await
                else {
                    return;
                };
                spawn_hysteria_server(endpoint, &auth_str);
            });
        }
    });
    port
}

/// A Hysteria v1 obfs (xplus) server that accepts QUIC datagrams over a TCP
/// stream (framed `[u16 BE len][datagram]`).  The xplus layer wraps the
/// per-connection loopback socket, so the bytes crossing the stream are
/// obfuscated exactly as on a real wire.  Returns the TCP listen port.
pub async fn start_hysteria_obfs_server_framed(auth_str: &str, obfs_key: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (server_config, _cert_der) = make_quic_server_config();
    let auth_str = auth_str.to_owned();
    let obfs_key = obfs_key.to_owned();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_config = server_config.clone();
            let auth_str = auth_str.clone();
            let obfs_key = obfs_key.clone();
            tokio::spawn(async move {
                let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let quic_addr = socket.local_addr().unwrap();
                let inner = runtime.wrap_udp_socket(socket).unwrap();
                let obfs = Arc::new(proxychains_masq::proxy::hysteria::XplusUdpSocket::new(
                    inner,
                    obfs_key.as_bytes().to_vec(),
                ));
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    Some(server_config),
                    obfs,
                    runtime,
                )
                .unwrap();
                let _peer = quic_stream::spawn_bridge(quic_addr, Box::new(stream))
                    .await
                    .unwrap();
                spawn_hysteria_server(endpoint, &auth_str);
            });
        }
    });
    port
}

/// A minimal Hysteria2 server for testing.
///
/// Listens on a QUIC endpoint, accepts connections, validates HTTP/3 CONNECT
/// A minimal Hysteria2 server for testing, mirroring the real protocol
/// (PROTOCOL.md): authenticate the connection via `POST /auth` with the
/// `hysteria-auth` header (respond `:status: 233`), then accept TCPRequest
/// streams (`[varint 0x401][addr][padding]`), reply with a raw TCPResponse
/// status byte, and relay to the target.
pub async fn start_hysteria2_server(password: &str) -> SocketAddr {
    let (server_config, _cert_der) = make_quic_server_config_h3();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    spawn_hysteria2_server(endpoint, password);
    addr
}

/// A Hysteria2 server that accepts QUIC datagrams over a TCP stream (framed
/// `[u16 BE len][datagram]`), as used when the client reaches the proxy as an
/// inner chain hop through a relayed stream.  Returns the TCP listen port.
pub async fn start_hysteria2_server_framed(password: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (server_config, _cert_der) = make_quic_server_config_h3();
    let password = password.to_owned();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_config = server_config.clone();
            let password = password.clone();
            tokio::spawn(async move {
                let Ok((endpoint, _peer)) =
                    quic_stream::server_endpoint_over_stream(server_config, Box::new(stream)).await
                else {
                    return;
                };
                spawn_hysteria2_server(endpoint, &password);
            });
        }
    });
    port
}

fn spawn_hysteria2_server(endpoint: quinn::Endpoint, password: &str) {
    let password = password.to_owned();
    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let password = password.clone();
            tokio::spawn(async move {
                // 1. Authenticate on the first bidirectional stream, inline, so
                // no later stream can race ahead of the auth.
                let (mut a_send, mut a_recv) = match conn.accept_bi().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let payload = match read_h3_headers(&mut a_recv).await {
                    Some(p) => p,
                    None => return,
                };
                let auth_val = extract_qpack_literal(&payload, b"hysteria-auth");
                if auth_val.as_deref() != Some(password.as_str()) {
                    return;
                }
                // Respond `:status: 233` (HyOK) as a literal field (233 is not
                // in the QPACK static table) plus the UDP flag.
                let mut qpack = vec![0x00u8, 0x00];
                qpack.extend(encode_literal_header(b":status", b"233"));
                qpack.extend(encode_literal_header(b"hysteria-udp", b"true"));
                if a_send.write_all(&h3_headers_frame(qpack)).await.is_err() {
                    return;
                }

                // 2. TCP request streams.
                loop {
                    let (mut send, mut recv) = match conn.accept_bi().await {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    tokio::spawn(async move {
                        // TCP request: `[varint 0x401][varint len][host:port][pad]`.
                        let req_id = match h3_read_varint(&mut recv).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        if req_id != 0x401 {
                            return;
                        }
                        let addr_len = match h3_read_varint(&mut recv).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        if addr_len > 512 {
                            return;
                        }
                        let mut addr = vec![0u8; addr_len as usize];
                        if recv.read_exact(&mut addr).await.is_err() {
                            return;
                        }
                        let target = String::from_utf8_lossy(&addr).to_string();
                        // Consume the trailing padding field so it never leaks
                        // into the relayed byte stream.
                        if h3_read_varint(&mut recv).await.is_err() {
                            return;
                        }

                        match TcpStream::connect(&target).await {
                            Ok(mut upstream) => {
                                // TCPResponse: status 0x00 (OK), empty message.
                                if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                                    return;
                                }
                                let (mut up_read, mut up_write) = upstream.split();
                                let _ = tokio::join!(
                                    tokio::io::copy(&mut recv, &mut up_write),
                                    tokio::io::copy(&mut up_read, &mut send),
                                );
                            }
                            Err(_) => {
                                // TCPResponse: status 0x01 (error).
                                let _ = send.write_all(&[0x01, 0x01, b'E']).await;
                            }
                        }
                    });
                }
            });
        }
    });
}

/// A minimal TUIC v5 server for testing.
///
/// Validates the Authenticate packet, then accepts bidirectional streams and
/// relays each TCP CONNECT request.
pub async fn start_tuic_server(uuid_str: &str, password: &str) -> SocketAddr {
    let (server_config, _cert_der) = make_quic_server_config_uni();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    spawn_tuic_server(endpoint, uuid_str, password);
    addr
}

/// A TUIC v5 server that accepts QUIC datagrams over a TCP stream (framed
/// `[u16 BE len][datagram]`), as used when the client reaches the proxy as an
/// inner chain hop through a relayed stream.  Returns the TCP listen port.
pub async fn start_tuic_server_framed(uuid_str: &str, password: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (server_config, _cert_der) = make_quic_server_config_uni();
    let uuid_str = uuid_str.to_owned();
    let password = password.to_owned();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_config = server_config.clone();
            let uuid_str = uuid_str.clone();
            let password = password.clone();
            tokio::spawn(async move {
                let Ok((endpoint, _peer)) =
                    quic_stream::server_endpoint_over_stream(server_config, Box::new(stream)).await
                else {
                    return;
                };
                spawn_tuic_server(endpoint, &uuid_str, &password);
            });
        }
    });
    port
}

fn spawn_tuic_server(endpoint: quinn::Endpoint, uuid_str: &str, password: &str) {
    let uuid_bytes: [u8; 16] = {
        let no_dashes: String = uuid_str.chars().filter(|c| *c != '-').collect();
        let mut b = [0u8; 16];
        for i in 0..16 {
            b[i] = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16).unwrap();
        }
        b
    };
    let password = password.to_owned();

    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let (uuid_bytes, password) = (uuid_bytes, password.clone());
            tokio::spawn(async move {
                // Expected auth token: RFC 5705 TLS exporter bound to the QUIC
                // session (label = uuid, context = password) — matches the
                // current TUIC spec; the legacy HMAC token is rejected.
                let mut expected_token = [0u8; 32];
                if conn
                    .export_keying_material(&mut expected_token, &uuid_bytes, password.as_bytes())
                    .is_err()
                {
                    return;
                }
                // Authenticate: read the unidirectional stream.
                let mut uni = match conn.accept_uni().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let mut auth_buf = [0u8; 50];
                if uni.read_exact(&mut auth_buf).await.is_err() {
                    return;
                }
                // [version=0x05][cmd=0x00][uuid (16)][token (32)]
                if auth_buf[0] != 0x05 || auth_buf[1] != 0x00 {
                    return;
                }
                let got_token: [u8; 32] = auth_buf[18..50].try_into().unwrap();
                if got_token != expected_token {
                    return;
                }

                // Accept bidirectional streams for TCP CONNECT requests.
                loop {
                    let (mut send, mut recv) = match conn.accept_bi().await {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    tokio::spawn(async move {
                        // [version=0x05][cmd=0x01][addr_type][addr][port BE]
                        let mut header = [0u8; 2];
                        if recv.read_exact(&mut header).await.is_err() {
                            return;
                        }
                        if header[0] != 0x05 || header[1] != 0x01 {
                            return;
                        }
                        let mut atype = [0u8; 1];
                        if recv.read_exact(&mut atype).await.is_err() {
                            return;
                        }
                        let target = match atype[0] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if recv.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                let mut port_b = [0u8; 2];
                                if recv.read_exact(&mut port_b).await.is_err() {
                                    return;
                                }
                                let port = u16::from_be_bytes(port_b);
                                format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
                            }
                            0x02 => {
                                let mut ip = [0u8; 16];
                                if recv.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                let mut port_b = [0u8; 2];
                                if recv.read_exact(&mut port_b).await.is_err() {
                                    return;
                                }
                                let port = u16::from_be_bytes(port_b);
                                let ipv6 = std::net::Ipv6Addr::from(ip);
                                format!("[{ipv6}]:{port}")
                            }
                            0x00 => {
                                let mut len_b = [0u8; 1];
                                if recv.read_exact(&mut len_b).await.is_err() {
                                    return;
                                }
                                let len = len_b[0] as usize;
                                let mut host = vec![0u8; len];
                                if recv.read_exact(&mut host).await.is_err() {
                                    return;
                                }
                                let mut port_b = [0u8; 2];
                                if recv.read_exact(&mut port_b).await.is_err() {
                                    return;
                                }
                                let port = u16::from_be_bytes(port_b);
                                format!("{}:{}", String::from_utf8_lossy(&host), port)
                            }
                            _ => return,
                        };

                        if let Ok(mut upstream) = TcpStream::connect(&target).await {
                            let (mut up_read, mut up_write) = upstream.split();
                            let _ = tokio::join!(
                                tokio::io::copy(&mut recv, &mut up_write),
                                tokio::io::copy(&mut up_read, &mut send),
                            );
                        }
                    });
                }
            });
        }
    });
}

/// Build an HTTP/3 HEADERS frame from a QPACK payload.
fn h3_headers_frame(qpack_payload: Vec<u8>) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend(h3_encode_varint(0x01));
    frame.extend(h3_encode_varint(qpack_payload.len() as u64));
    frame.extend(qpack_payload);
    frame
}

/// Read an HTTP/3 HEADERS frame (type 0x01) payload from a stream.
async fn read_h3_headers(recv: &mut quinn::RecvStream) -> Option<Vec<u8>> {
    let frame_type = h3_read_varint(recv).await.ok()?;
    if frame_type != 0x01 {
        return None;
    }
    let frame_len = h3_read_varint(recv).await.ok()?;
    if frame_len > 4096 {
        return None;
    }
    let mut payload = vec![0u8; frame_len as usize];
    recv.read_exact(&mut payload).await.ok()?;
    Some(payload)
}

/// Encode a QPACK literal field line with a literal name (RFC 9204 §4.5.6):
/// `0b001_N_H_nnn`, no Huffman, 3-bit name length prefix.  Mirrors the client's
/// encoder so the two interop byte-for-byte.
fn encode_literal_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let name_len_enc = qpack_encode_int(name.len(), 3);
    out.push(0b0010_0000 | (name_len_enc[0] & 0x07));
    out.extend_from_slice(&name_len_enc[1..]);
    out.extend_from_slice(name);
    out.extend(qpack_encode_string(value));
    out
}

/// QPACK integer with a `prefix_bits`-wide first-octet field (RFC 9204 §3.2.1).
fn qpack_encode_int(value: usize, prefix_bits: u8) -> Vec<u8> {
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

/// QPACK string literal (RFC 9204 §4.1.2): H=0 flag + 7-bit length prefix.
fn qpack_encode_string(s: &[u8]) -> Vec<u8> {
    let mut len_enc = qpack_encode_int(s.len(), 7);
    len_enc[0] &= 0x7f;
    len_enc.extend_from_slice(s);
    len_enc
}

/// Encode an HTTP/3 variable-length integer.
fn h3_encode_varint(n: u64) -> Vec<u8> {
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

/// Read an HTTP/3 varint from a QUIC receive stream.
async fn h3_read_varint(stream: &mut quinn::RecvStream) -> Result<u64, ()> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b).await.map_err(|_| ())?;
    let prefix = b[0] >> 6;
    let val = (b[0] & 0x3f) as u64;
    match prefix {
        0 => Ok(val),
        1 => {
            stream.read_exact(&mut b).await.map_err(|_| ())?;
            Ok((val << 8) | b[0] as u64)
        }
        2 => {
            let mut rest = [0u8; 3];
            stream.read_exact(&mut rest).await.map_err(|_| ())?;
            Ok((val << 24) | ((rest[0] as u64) << 16) | ((rest[1] as u64) << 8) | rest[2] as u64)
        }
        _ => {
            let mut rest = [0u8; 7];
            stream.read_exact(&mut rest).await.map_err(|_| ())?;
            let mut n = val;
            for byte in rest {
                n = (n << 8) | byte as u64;
            }
            Ok(n)
        }
    }
}

/// Decode a QPACK integer with the given prefix bit count.
///
/// Returns `(value, bytes_consumed)`.
fn qpack_decode_integer(data: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let max = (1usize << prefix_bits) - 1;
    let first = (data.first()? & (max as u8)) as usize;
    if first < max {
        return Some((first, 1));
    }
    // Multi-byte encoding.
    let mut n = max;
    let mut shift = 0usize;
    let mut pos = 1;
    loop {
        let b = *data.get(pos)? as usize;
        pos += 1;
        n += (b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    Some((n, pos))
}

/// Walk a QPACK literal field section produced by our client and return the
/// value for `target_name`, or `None` if not present.
///
/// Our client always emits "Literal Field Line with Literal Name" entries
/// (RFC 9204 §4.5.6). The format is:
/// - 1 prefix byte: `0b001 N=0 H=0 [4-bit name-length]`
///   (the lower 4 bits of the prefix byte hold the start of the name length integer)
/// - Possible continuation bytes for the name length (if > 14)
/// - Name bytes (uncompressed)
/// - 1+ value length bytes: H=0 flag + 7-bit length prefix
/// - Value bytes (uncompressed)
fn extract_qpack_literal(payload: &[u8], target_name: &[u8]) -> Option<String> {
    // Skip the 2-byte QPACK Required Insert Count + Base header.
    let mut pos = 2usize;

    while pos < payload.len() {
        let prefix_byte = payload[pos];
        // "Literal Field Line with Literal Name": top 3 bits == 0b001 (RFC 9204 §4.5.6).
        if prefix_byte >> 5 != 0b001 {
            // Skip single-byte indexed field lines (top bit set = static/dynamic reference).
            // All other field representations we emit are single-byte static references
            // (e.g. 0xCF = :method: CONNECT), so advancing by 1 is always safe here.
            pos += 1;
            continue;
        }
        // Name length uses a 3-bit prefix (bits [2:0] of the prefix byte).
        let (name_len, consumed) = qpack_decode_integer(&payload[pos..], 3)?;
        pos += consumed;

        if pos + name_len > payload.len() {
            return None;
        }
        let found_name = &payload[pos..pos + name_len];
        pos += name_len;

        // Value: H=0 flag (top bit) + 7-bit length prefix.
        let (val_len, consumed) = qpack_decode_integer(&payload[pos..], 7)?;
        pos += consumed;

        if pos + val_len > payload.len() {
            return None;
        }
        let val_bytes = &payload[pos..pos + val_len];
        pos += val_len;

        if found_name == target_name {
            return String::from_utf8(val_bytes.to_vec()).ok();
        }
    }
    None
}

/// Create a QUIC server config with ALPN "h3" for Hysteria2 tests.
fn make_quic_server_config_h3() -> (quinn::ServerConfig, Vec<u8>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    let cert = CertificateDer::from(cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let mut tls_server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    tls_server_config.alpn_protocols = vec![b"h3".to_vec()];

    let server_config =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_server_config).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(server_config));

    (server_config, cert_der)
}

/// Create a QUIC server config that allows both uni and bi-directional streams.
fn make_quic_server_config_uni() -> (quinn::ServerConfig, Vec<u8>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    let cert = CertificateDer::from(cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let tls_server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();

    let server_config =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_server_config).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(server_config));

    (server_config, cert_der)
}

// ─── WireGuard helpers ────────────────────────────────────────────────────────

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use rand::RngCore as _;
use smoltcp::{
    iface::{Config as SmolConfig, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self as stcp, Socket as SmolTcpSocket},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address},
};

/// Generate a random x25519 WireGuard keypair.
///
/// Returns `(private_key_bytes, public_key_bytes)`.
pub fn generate_wg_keypair() -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let secret = WgStaticSecret::from(seed);
    let public = WgPublicKey::from(&secret);
    (*secret.as_bytes(), *public.as_bytes())
}

/// Base64-encode a 32-byte WireGuard key.
pub fn encode_wg_key(bytes: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// A minimal smoltcp Device backed by in-process buffers (reused from wireguard.rs pattern).
struct WgServerDevice {
    rx: Option<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct SrvRxToken(Vec<u8>);
impl RxToken for SrvRxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

struct SrvTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl<'a> TxToken for SrvTxToken<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for WgServerDevice {
    type RxToken<'a> = SrvRxToken;
    type TxToken<'a> = SrvTxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(SrvRxToken, SrvTxToken<'_>)> {
        self.rx
            .take()
            .map(|p| (SrvRxToken(p), SrvTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<SrvTxToken<'_>> {
        Some(SrvTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// Extracted action from a TunnResult (avoids borrow-checker lifetime issues).
enum SrvAction {
    SendToNetwork(Vec<u8>),
    SendToTunnel(Vec<u8>),
    Done,
}

fn srv_extract(result: TunnResult<'_>) -> SrvAction {
    match result {
        TunnResult::WriteToNetwork(p) => SrvAction::SendToNetwork(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            SrvAction::SendToTunnel(p.to_vec())
        }
        _ => SrvAction::Done,
    }
}

/// Start a WireGuard echo peer that listens on a random UDP port.
///
/// The peer:
/// - Listens for UDP WireGuard datagrams on a random port
/// - Decapsulates packets using boringtun (server side)
/// - Runs smoltcp to accept TCP connections on `echo_port`
/// - Echoes all data received on those TCP connections
///
/// Returns the bound UDP `SocketAddr`.
pub async fn start_wg_echo_server(
    server_private: [u8; 32],
    client_public: [u8; 32],
    server_wg_ip_str: &'static str,
    echo_port: u16,
) -> SocketAddr {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let addr = udp.local_addr().unwrap();

    let tunn = {
        let secret = WgStaticSecret::from(server_private);
        let peer_pub = WgPublicKey::from(client_public);
        Tunn::new(secret, peer_pub, None, None, 0, None)
    };

    // Parse the server WireGuard IP (no prefix needed for server; use /30).
    let server_wg_ip: std::net::Ipv4Addr = server_wg_ip_str.parse().unwrap();

    thread::spawn(move || {
        wg_server_thread(udp, tunn, server_wg_ip, echo_port);
    });

    addr
}

fn wg_server_thread(
    udp: std::net::UdpSocket,
    mut tunn: Tunn,
    server_ip: std::net::Ipv4Addr,
    echo_port: u16,
) {
    let mut device = WgServerDevice {
        rx: None,
        tx: Vec::new(),
    };

    let mut iface_cfg = SmolConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x1234_5678_9abc_def0;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(server_ip)), 30);
        let _ = addrs.push(cidr);
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::from(server_ip))
        .unwrap();

    let mut sockets = SocketSet::new(vec![]);

    // The echo listen socket — listens on echo_port for any source IP.
    let mut listen_sock = SmolTcpSocket::new(
        stcp::SocketBuffer::new(vec![0u8; 65536]),
        stcp::SocketBuffer::new(vec![0u8; 65536]),
    );
    listen_sock
        .listen(IpListenEndpoint {
            addr: None,
            port: echo_port,
        })
        .unwrap();
    let listen_handle = sockets.add(listen_sock);

    let mut udp_buf = vec![0u8; 4096];
    let mut last_peer: Option<SocketAddr> = None;

    loop {
        // Receive and decapsulate incoming UDP datagrams.
        loop {
            match udp.recv_from(&mut udp_buf) {
                Ok((n, src)) => {
                    last_peer = Some(src);
                    let data = udp_buf[..n].to_vec();
                    // First decapsulate call.
                    let action = {
                        let mut buf = vec![0u8; 2048];
                        let result = tunn.decapsulate(None, &data, &mut buf);
                        srv_extract(result)
                    };
                    if let SrvAction::SendToTunnel(pkt) = action {
                        device.rx = Some(pkt);
                    } else if let SrvAction::SendToNetwork(pkt) = action {
                        if let Some(peer) = last_peer {
                            let _ = udp.send_to(&pkt, peer);
                        }
                    }
                    // Drain queued packets.
                    loop {
                        let action = {
                            let mut buf = vec![0u8; 2048];
                            let result = tunn.decapsulate(None, &[], &mut buf);
                            srv_extract(result)
                        };
                        let done = matches!(action, SrvAction::Done);
                        match action {
                            SrvAction::SendToNetwork(p) => {
                                if let Some(peer) = last_peer {
                                    let _ = udp.send_to(&p, peer);
                                }
                            }
                            SrvAction::SendToTunnel(p) => {
                                // Only buffer the last IP packet for this poll cycle.
                                device.rx = Some(p);
                            }
                            SrvAction::Done => {}
                        }
                        if done {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // Poll smoltcp.
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // Send any smoltcp-generated IP packets back through WireGuard.
        for ip_pkt in device.tx.drain(..) {
            let action = {
                let mut buf = vec![0u8; 2048];
                let result = tunn.encapsulate(&ip_pkt, &mut buf);
                srv_extract(result)
            };
            if let SrvAction::SendToNetwork(p) = action {
                if let Some(peer) = last_peer {
                    let _ = udp.send_to(&p, peer);
                }
            }
        }

        // Service the echo socket.
        let sock = sockets.get_mut::<SmolTcpSocket>(listen_handle);
        if sock.may_send() && sock.can_recv() {
            if let Ok(data) = sock.recv(|b| (b.len(), b.to_vec())) {
                if !data.is_empty() {
                    let _ = sock.send_slice(&data);
                }
            }
        }
        // If the socket was closed and a new connection might come in, re-listen.
        if matches!(
            sock.state(),
            stcp::State::Closed | stcp::State::CloseWait | stcp::State::TimeWait
        ) {
            sock.abort();
            let _ = sock.listen(IpListenEndpoint {
                addr: None,
                port: echo_port,
            });
        }

        // Drive WireGuard timers.
        let action = {
            let mut buf = vec![0u8; 2048];
            let result = tunn.update_timers(&mut buf);
            srv_extract(result)
        };
        if let SrvAction::SendToNetwork(p) = action {
            if let Some(peer) = last_peer {
                let _ = udp.send_to(&p, peer);
            }
        }

        std::thread::sleep(Duration::from_millis(5));
    }
}

// ─── VLESS over gRPC ─────────────────────────────────────────────────────────

/// Minimal Hunk protobuf message for the test gRPC server.
///
/// Mirrors the generated type in `vless_grpc.rs` without depending on the
/// build-script output directory, which is not available in test helpers.
#[derive(prost::Message)]
struct GrpcTestHunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: bytes::Bytes,
}

/// Encode `data` as a gRPC DATA frame containing a `GrpcTestHunk`.
fn encode_grpc_test_frame(data: &[u8]) -> bytes::Bytes {
    use bytes::BufMut as _;
    use prost::Message as _;
    let hunk = GrpcTestHunk {
        data: bytes::Bytes::copy_from_slice(data),
    };
    let msg = hunk.encode_to_vec();
    let mut frame = bytes::BytesMut::with_capacity(5 + msg.len());
    frame.put_u8(0x00);
    frame.put_u32(msg.len() as u32);
    frame.put_slice(&msg);
    frame.freeze()
}

/// Build a TLS acceptor that negotiates HTTP/2 via ALPN.
///
/// Identical to `make_tls_acceptor` except `alpn_protocols` is set to
/// `["h2"]` so that the h2 handshake succeeds.
fn make_tls_acceptor_h2() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use std::sync::Arc as StdArc;
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsAcceptor::from(StdArc::new(cfg))
}

/// A minimal VLESS-over-gRPC proxy server for integration testing.
///
/// Accepts TLS connections, performs the h2 handshake, reads a
/// `GunService.Tun` bidirectional RPC, parses the VLESS request header from
/// the first gRPC `Hunk`, verifies the UUID, then bidirectionally relays
/// between the gRPC stream and the upstream TCP target.
///
/// Returns the bound port and a hit counter (incremented per accepted
/// connection).
pub async fn vless_grpc_server(uuid: &str, hits: Arc<AtomicU32>) -> u16 {
    use prost::Message as _;

    let expected_uuid = uuid_hex_to_bytes(uuid);
    let acceptor = make_tls_acceptor_h2();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let expected_uuid = expected_uuid;
            tokio::spawn(async move {
                // TLS handshake (ALPN h2).
                let tls_stream = match acceptor.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                // h2 server handshake.
                let mut conn = match h2::server::handshake(tls_stream).await {
                    Ok(c) => c,
                    Err(_) => return,
                };

                // Accept the single RPC request.
                let (request, mut respond) = match conn.accept().await {
                    Some(Ok(r)) => r,
                    _ => return,
                };

                // Drive the h2 connection in the background so that flow-control
                // WINDOW_UPDATEs and PING frames continue to be processed.
                // Without this, the client's `poll_capacity` stalls after the
                // initial window is consumed.
                tokio::spawn(async move {
                    // Drain any further requests (there should be none) and
                    // keep the connection alive until it closes naturally.
                    while let Some(Ok(_)) = conn.accept().await {}
                });

                // Verify the path contains "Tun".
                if !request.uri().path().contains("Tun") {
                    return;
                }

                // `send_response` returns a `SendStream` for sending DATA frames.
                let mut dl = match respond.send_response(http::Response::new(()), false) {
                    Ok(s) => s,
                    Err(_) => return,
                };

                // Read h2 DATA frames and accumulate until we have a complete
                // gRPC frame containing the VLESS request header.
                let mut body = request.into_body();
                let mut raw: Vec<u8> = Vec::new();
                let mut vless_hdr: Option<Vec<u8>> = None;

                'recv: while vless_hdr.is_none() {
                    match body.data().await {
                        None => break 'recv,
                        Some(Err(_)) => return,
                        Some(Ok(chunk)) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            raw.extend_from_slice(&chunk);
                        }
                    }
                    if raw.len() >= 5 {
                        let msg_len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
                        let full = 5 + msg_len;
                        if raw.len() >= full {
                            let hunk = match GrpcTestHunk::decode(&raw[5..full]) {
                                Ok(h) => h,
                                Err(_) => return,
                            };
                            raw.drain(..full);
                            vless_hdr = Some(hunk.data.to_vec());
                        }
                    }
                }

                let Some(hdr) = vless_hdr else { return };
                let Some(target) = parse_vless_header_bytes(&hdr, &expected_uuid) else {
                    return;
                };

                // Send VLESS response [0x00, 0x00] wrapped in a gRPC frame.
                if dl
                    .send_data(encode_grpc_test_frame(&[0x00, 0x00]), false)
                    .is_err()
                {
                    return;
                }

                // Connect to the upstream echo target.
                let Ok(echo) = TcpStream::connect(&target).await else {
                    return;
                };
                let (mut echo_rd, mut echo_wr) = tokio::io::split(echo);

                // Echo → gRPC downstream (separate task).
                let t = tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let n = echo_rd.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if dl
                            .send_data(encode_grpc_test_frame(&buf[..n]), false)
                            .is_err()
                        {
                            break;
                        }
                    }
                });

                // gRPC upstream → echo; drain any bytes read during header parse first.
                let mut leftover = raw;
                loop {
                    while leftover.len() >= 5 {
                        let msg_len =
                            u32::from_be_bytes(leftover[1..5].try_into().unwrap()) as usize;
                        let full = 5 + msg_len;
                        if leftover.len() < full {
                            break;
                        }
                        let hunk = match GrpcTestHunk::decode(&leftover[5..full]) {
                            Ok(h) => h,
                            Err(_) => {
                                t.abort();
                                return;
                            }
                        };
                        leftover.drain(..full);
                        if echo_wr.write_all(&hunk.data).await.is_err() {
                            t.abort();
                            return;
                        }
                        let _ = echo_wr.flush().await;
                    }

                    match body.data().await {
                        None => break,
                        Some(Err(_)) => break,
                        Some(Ok(chunk)) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            leftover.extend_from_slice(&chunk);
                        }
                    }
                }
                t.abort();
            });
        }
    });

    port
}

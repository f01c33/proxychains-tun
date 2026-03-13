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

/// Bind to a random local port, accept connections, and echo bytes back.
/// Returns the bound port and a hit counter.
pub async fn echo_server() -> (u16, Arc<AtomicU32>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                let mut salt = vec![0u8; key_len];
                if client.read_exact(&mut salt).await.is_err() {
                    return;
                }

                let subkey = hkdf_derive(&master_key, &salt, key_len);

                let mut encrypted_len = [0u8; 18];
                if client.read_exact(&mut encrypted_len).await.is_err() {
                    return;
                }

                let len_bytes = match cipher_type {
                    0 => aead_decrypt_aes128gcm(&subkey, &[0u8; 12], &encrypted_len),
                    1 => aead_decrypt_aes256gcm(&subkey, &[0u8; 12], &encrypted_len),
                    2 => aead_decrypt_chacha20poly1305(&subkey, &[0u8; 12], &encrypted_len),
                    _ => return,
                };

                let Ok(len_bytes) = len_bytes else { return };
                let addr_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
                if addr_len > 512 {
                    return;
                }

                let mut encrypted_addr = vec![0u8; addr_len + 16];
                if client.read_exact(&mut encrypted_addr).await.is_err() {
                    return;
                }

                let mut nonce = [0u8; 12];
                nonce[11] = 1;
                let addr_data = match cipher_type {
                    0 => aead_decrypt_aes128gcm(&subkey, &nonce, &encrypted_addr),
                    1 => aead_decrypt_aes256gcm(&subkey, &nonce, &encrypted_addr),
                    2 => aead_decrypt_chacha20poly1305(&subkey, &nonce, &encrypted_addr),
                    _ => return,
                };

                let Ok(addr_data) = addr_data else { return };
                let target = parse_shadowsocks_addr(&addr_data);

                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    port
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
    hk.expand(b"shadowsocks", &mut okm).expect("hkdf expand");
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

                let mut uuid_buf = [0u8; 16];
                if stream.read_exact(&mut uuid_buf).await.is_err() {
                    return;
                }
                if uuid_buf != expected_uuid.as_slice() {
                    return;
                }

                let mut ver = [0u8; 1];
                if stream.read_exact(&mut ver).await.is_err() || ver[0] != 0x01 {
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

                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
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

    let mut hmac_creator = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
    for path in paths {
        let prev_result = hmac_creator.clone().finalize();
        let mut inner_hmac =
            <HmacSha256 as Mac>::new_from_slice(&prev_result.into_bytes()).unwrap();
        inner_hmac.update(path);
        hmac_creator = inner_hmac;
    }
    let final_result = hmac_creator.finalize();
    let mut key_hmac = <HmacSha256 as Mac>::new_from_slice(&final_result.into_bytes()).unwrap();
    key_hmac.update(key);
    key_hmac.finalize().into_bytes().to_vec()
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

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();

    let server_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_config));
    let transport = Arc::get_mut(&mut server_config.transport).unwrap();
    transport.max_concurrent_uni_streams(0u8.into());

    (server_config, cert_der)
}

/// A minimal Hysteria v1 server for testing.
///
/// Implements the Hysteria v1 protocol:
/// 1. Accept QUIC connection
/// 2. On first stream, receive JSON auth and respond with `{"ok": true}`
/// 3. On subsequent streams, parse TCP request frame and relay to target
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

                        let mut auth_buf = vec![0u8; 4096];
                        let n = match recv.read(&mut auth_buf).await {
                            Ok(Some(n)) => n,
                            _ => break,
                        };
                        let auth_msg: serde_json::Value =
                            serde_json::from_slice(&auth_buf[..n]).unwrap();
                        if auth_msg.get("auth_str").and_then(|v| v.as_str()) != Some(&auth_str) {
                            break;
                        }

                        let response = r#"{"ok":true,"msg":"welcome"}"#;
                        send.write_all(response.as_bytes()).await.ok();
                        control_stream = Some((send, recv));
                        continue;
                    }

                    let (mut send, mut recv) = stream;
                    tokio::spawn(async move {
                        let mut frame_buf = [0u8; 1];
                        if recv.read_exact(&mut frame_buf).await.is_err() {
                            return;
                        }
                        if frame_buf[0] != 0x01 {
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

    addr
}

/// A minimal Hysteria2 server for testing.
///
/// Listens on a QUIC endpoint, accepts connections, validates HTTP/3 CONNECT
/// with `proxy-authorization: Basic :<password>`, and relays to the target.
pub async fn start_hysteria2_server(password: &str) -> SocketAddr {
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

    let password = password.to_owned();
    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let password = password.clone();
            tokio::spawn(async move {
                loop {
                    let (mut send, mut recv) = match conn.accept_bi().await {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    let password = password.clone();
                    tokio::spawn(async move {
                        // Read HTTP/3 HEADERS frame: type varint + length varint + payload.
                        let frame_type = match h3_read_varint(&mut recv).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        if frame_type != 0x01 {
                            return;
                        }
                        let frame_len = match h3_read_varint(&mut recv).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        if frame_len > 4096 {
                            return;
                        }
                        let mut payload = vec![0u8; frame_len as usize];
                        if recv.read_exact(&mut payload).await.is_err() {
                            return;
                        }

                        // Skip the 2-byte QPACK Required Insert Count + Base.
                        // Scan for ':authority' literal to extract the target.
                        let authority = extract_qpack_literal(&payload, b":authority");
                        let target = match authority {
                            Some(a) => a,
                            None => return,
                        };

                        // Validate proxy-authorization if password is set.
                        if !password.is_empty() {
                            let expected_creds =
                                format!("Basic {}", base64_encode(&format!(":{password}")));
                            let auth_val = extract_qpack_literal(&payload, b"proxy-authorization");
                            if auth_val.as_deref() != Some(&expected_creds) {
                                return;
                            }
                        }

                        // Respond: HTTP/3 HEADERS frame with :status: 200.
                        // QPACK payload: [0x00, 0x00, 0xd8]
                        // 0xd8 = indexed static entry 24 (:status: 200).
                        let resp_qpack = vec![0x00u8, 0x00, 0xd8];
                        let resp_frame = h3_headers_frame(resp_qpack);
                        if send.write_all(&resp_frame).await.is_err() {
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

    addr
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

    let uuid_bytes: [u8; 16] = {
        let no_dashes: String = uuid_str.chars().filter(|c| *c != '-').collect();
        let mut b = [0u8; 16];
        for i in 0..16 {
            b[i] = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16).unwrap();
        }
        b
    };
    let expected_token = tuic_compute_token(&uuid_bytes, password);

    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let expected_token = expected_token;
            tokio::spawn(async move {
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
                        // [version=0x05][cmd=0x08][addr_type][addr][port BE]
                        let mut header = [0u8; 2];
                        if recv.read_exact(&mut header).await.is_err() {
                            return;
                        }
                        if header[0] != 0x05 || header[1] != 0x08 {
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
                            0x03 => {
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

    addr
}

/// Compute TUIC v5 auth token: HMAC-SHA256(key=password, data=uuid_bytes).
fn tuic_compute_token(uuid_bytes: &[u8; 16], password: &str) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(password.as_bytes()).expect("HMAC accepts any key length");
    mac.update(uuid_bytes);
    mac.finalize().into_bytes().into()
}

/// Build an HTTP/3 HEADERS frame from a QPACK payload.
fn h3_headers_frame(qpack_payload: Vec<u8>) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend(h3_encode_varint(0x01));
    frame.extend(h3_encode_varint(qpack_payload.len() as u64));
    frame.extend(qpack_payload);
    frame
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
        // "Literal Field Line with Literal Name": top 3 bits == 0b001.
        if prefix_byte >> 5 != 0b001 {
            break;
        }
        // The name length is encoded starting at the lower 4 bits of the prefix byte.
        // Decode as a 4-bit prefix integer (the full prefix byte is passed; the
        // lower 4 bits are used as the first value).
        let (name_len, consumed) = qpack_decode_integer(&payload[pos..], 4)?;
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

/// Create a QUIC server config that allows both uni and bi-directional streams.
fn make_quic_server_config_uni() -> (quinn::ServerConfig, Vec<u8>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    let cert = CertificateDer::from(cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();

    let server_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config).unwrap();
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

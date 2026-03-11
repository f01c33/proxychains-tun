use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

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

/// A minimal VMess server using MD5 authentication (deprecated but matches client implementation).
///
/// VMess MD5 Authentication Protocol:
/// 1. Client sends 16-byte auth token: HMAC-MD5(UUID, timestamp_8bytes_be)
/// 2. Client sends AES-128-CFB encrypted header (no length prefix)
/// 3. Server validates auth token within ±30 seconds of timestamp
/// 4. Server decrypts header and extracts target address
/// 5. Server connects to target and relays data
///
/// Encrypted Header Structure (before encryption):
/// | 1 | 16 | 16 | 1 | 1 | 4 bits | 4 bits | 1 | 1 | 2 | 1 | N | P | 4 |
/// |Ver| IV | Key| V |Opt|  P     |  Sec   |Rsv|Cmd|Port| T | A |Pad| F |
///
/// - Ver: Version (0x01)
/// - IV: Data encryption IV (16 bytes, random)
/// - Key: Data encryption Key (16 bytes, random)
/// - V: Response auth (1 byte, random)
/// - Opt: Options (1 byte, 0x01 = standard format)
/// - P: Padding length (4 bits, 0-15)
/// - Sec: Security type (4 bits, 0x01 = AES-128-CFB legacy)
/// - Rsv: Reserved (1 byte, 0x00)
/// - Cmd: Command (1 byte, 0x01 = TCP)
/// - Port: Target port (2 bytes, big-endian)
/// - T: Address type (1 byte: 0x01=IPv4, 0x02=Domain, 0x03=IPv6)
/// - A: Address (4/1+len/16 bytes)
/// - Pad: Padding (P bytes, random)
/// - F: FNV1a hash (4 bytes, big-endian, hash of all preceding bytes)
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

    let key = {
        use md5::Digest;
        let mut hasher = md5::Md5::new();
        hasher.update(&uuid_bytes);
        hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let mut key = [0u8; 16];
        key.copy_from_slice(&hasher.finalize());
        key
    };

    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            let uuid_bytes = uuid_bytes;
            let key = key;
            tokio::spawn(async move {
                let mut client = client;

                let mut token_buf = [0u8; 16];
                if client.read_exact(&mut token_buf).await.is_err() {
                    return;
                }

                let base_timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();

                let mut found_timestamp: Option<u64> = None;
                for ts_offset in -30i64..=30i64 {
                    let ts = (base_timestamp as i64 + ts_offset) as u64;
                    let ts_be = ts.to_be_bytes();
                    let mut expected_token = [0u8; 16];
                    {
                        use hmac::{Hmac, Mac};
                        type HmacMd5 = Hmac<md5::Md5>;
                        let mut mac = HmacMd5::new_from_slice(&uuid_bytes).unwrap();
                        mac.update(&ts_be);
                        expected_token.copy_from_slice(&mac.finalize().into_bytes());
                    }
                    if token_buf == expected_token {
                        found_timestamp = Some(ts);
                        break;
                    }
                }

                let timestamp = match found_timestamp {
                    Some(ts) => ts,
                    None => return,
                };
                let ts_be = timestamp.to_be_bytes();

                let iv = {
                    use md5::Digest;
                    let mut hasher = md5::Md5::new();
                    hasher.update(ts_be);
                    hasher.update(ts_be);
                    hasher.update(ts_be);
                    hasher.update(ts_be);
                    let mut iv = [0u8; 16];
                    iv.copy_from_slice(&hasher.finalize());
                    iv
                };

                let min_header_size = 49;
                let mut encrypted_header = vec![0u8; 128];
                let mut total_read = 0;

                while total_read < min_header_size {
                    match client.read(&mut encrypted_header[total_read..]).await {
                        Ok(0) => {
                            eprintln!("[vmess server] connection closed while reading header, got {} bytes", total_read);
                            return;
                        }
                        Ok(n) => total_read += n,
                        Err(e) => {
                            eprintln!("[vmess server] error reading header: {}", e);
                            return;
                        }
                    }
                }

                let decrypted = aes_cfb_decrypt(&encrypted_header[..total_read], &key, &iv);

                if decrypted.len() < 49 || decrypted[0] != 0x01 {
                    eprintln!(
                        "[vmess server] invalid header: len={}, version={:#x}",
                        decrypted.len(),
                        decrypted.get(0).copied().unwrap_or(0)
                    );
                    return;
                }

                let padding_len = (decrypted[50] >> 4) as usize;
                let header_end = 49 + padding_len + 4;

                if total_read < header_end {
                    while total_read < header_end {
                        match client.read(&mut encrypted_header[total_read..]).await {
                            Ok(0) => return,
                            Ok(n) => total_read += n,
                            Err(_) => return,
                        }
                    }
                }

                let decrypted = aes_cfb_decrypt(&encrypted_header[..total_read], &key, &iv);

                if decrypted.len() < 38 || decrypted[0] != 0x01 {
                    return;
                }

                let mut offset = 1 + 16 + 16 + 1 + 1 + 1 + 1;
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
                        let ip = &decrypted[offset..offset + 16];
                        let a = u16::from_be_bytes([ip[0], ip[1]]);
                        let b = u16::from_be_bytes([ip[2], ip[3]]);
                        let c = u16::from_be_bytes([ip[4], ip[5]]);
                        let d = u16::from_be_bytes([ip[6], ip[7]]);
                        let e = u16::from_be_bytes([ip[8], ip[9]]);
                        let f = u16::from_be_bytes([ip[10], ip[11]]);
                        let g = u16::from_be_bytes([ip[12], ip[13]]);
                        let h = u16::from_be_bytes([ip[14], ip[15]]);
                        format!("[{a:x}:{b:x}:{c:x}:{d:x}:{e:x}:{f:x}:{g:x}:{h:x}]:{port}")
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

fn aes_cfb_decrypt(ciphertext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use aes::Aes128;

    let cipher = Aes128::new(GenericArray::from_slice(key));

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut feedback = *iv;

    for chunk in ciphertext.chunks(16) {
        let mut keystream = GenericArray::clone_from_slice(&feedback);
        cipher.encrypt_block(&mut keystream);

        let chunk_start = plaintext.len();
        for (i, &byte) in chunk.iter().enumerate() {
            plaintext.push(byte ^ keystream[i]);
        }

        if chunk.len() == 16 {
            feedback.copy_from_slice(&ciphertext[chunk_start..chunk_start + 16]);
        }
    }

    plaintext
}

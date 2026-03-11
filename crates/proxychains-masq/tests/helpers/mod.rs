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
        hasher.update(&uuid_bytes);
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

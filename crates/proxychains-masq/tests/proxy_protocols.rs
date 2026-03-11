mod helpers;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use helpers::{
    echo_server, http_connect_server, shadowsocks_server, socks4_server, socks5_server,
    tls_connect_server, trojan_server, vless_server, vmess_server,
};
use proxychains_masq::proxy::{
    http, https, raw, shadowsocks, socks4, socks5, trojan, vless, vmess, BoxStream, Target,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ─── SOCKS4 / SOCKS4a ─────────────────────────────────────────────────────────

// T-08
#[tokio::test]
async fn test_socks4_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks4_server(hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks4::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_socks4_connect_with_username() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks4_server(hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks4::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        Some("testuser"),
    )
    .await
    .unwrap();

    stream.write_all(b"user").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"user");
}

// T-09
#[tokio::test]
async fn test_socks4a_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks4_server(hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks4::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"socks4a").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"socks4a");
}

// ─── SOCKS5 ──────────────────────────────────────────────────────────────────

// T-10
#[tokio::test]
async fn test_socks5_connect_no_auth() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks5_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks5::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        None,
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"hello5").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello5");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// T-11
#[tokio::test]
async fn test_socks5_connect_user_pass() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks5_server(Some(("user", "pass")), hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks5::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        Some("user"),
        Some("pass"),
    )
    .await
    .unwrap();

    stream.write_all(b"auth").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"auth");
}

#[tokio::test]
async fn test_socks5_wrong_password_errors() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks5_server(Some(("user", "correct")), hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let result = socks5::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        Some("user"),
        Some("wrong"),
    )
    .await;

    assert!(result.is_err(), "expected error for wrong password");
}

// T-12
#[tokio::test]
async fn test_socks5_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks5_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks5::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        None,
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"hostname").await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hostname");
}

// T-13
#[tokio::test]
async fn test_socks5_connect_ipv6() {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let echo_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks5_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = socks5::connect(
        stream,
        &Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), echo_port),
        None,
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"ipv6").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ipv6");
}

// ─── HTTP CONNECT ─────────────────────────────────────────────────────────────

// T-14
#[tokio::test]
async fn test_http_connect_no_auth() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = http_connect_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = http::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        None,
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"http").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"http");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// T-15
#[tokio::test]
async fn test_http_connect_basic_auth() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = http_connect_server(Some(("u", "p")), hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = http::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        Some("u"),
        Some("p"),
    )
    .await
    .unwrap();

    stream.write_all(b"auth").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"auth");
}

#[tokio::test]
async fn test_http_connect_407_errors() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = http_connect_server(Some(("u", "p")), hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let result = http::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        None,
        None,
    )
    .await;

    assert!(result.is_err(), "expected 407 error");
}

// ─── RAW ──────────────────────────────────────────────────────────────────────

// ─── HTTPS CONNECT ────────────────────────────────────────────────────────────

// T-08b: HTTPS proxy with insecure (skip-verify) TLS and no auth
#[tokio::test]
async fn test_https_connect_no_auth() {
    let (echo_port, hits) = echo_server().await;
    let proxy_port = tls_connect_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = https::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        None,
        None,
        "127.0.0.1".parse().unwrap(),
        true, // test proxy uses a self-signed certificate
    )
    .await
    .unwrap();

    stream.write_all(b"https").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"https");
}

// T-08c: HTTPS proxy with basic auth
#[tokio::test]
async fn test_https_connect_basic_auth() {
    let (echo_port, hits) = echo_server().await;
    let proxy_port = tls_connect_server(Some(("user", "pass")), hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = https::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        Some("user"),
        Some("pass"),
        "127.0.0.1".parse().unwrap(),
        true, // test proxy uses a self-signed certificate
    )
    .await
    .unwrap();

    stream.write_all(b"tlsauth").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tlsauth");
}

// ─── RAW ──────────────────────────────────────────────────────────────────────

// T-16
#[tokio::test]
async fn test_raw_passthrough() {
    let (echo_port, _) = echo_server().await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap());
    let mut stream = raw::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
    )
    .await
    .unwrap();

    stream.write_all(b"raw").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"raw");
}

// ─── ShadowSocks AEAD ─────────────────────────────────────────────────────────

// T-B02: ShadowSocks connect with IPv4
#[tokio::test]
async fn test_shadowsocks_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port =
        shadowsocks_server("chacha20-ietf-poly1305", "testpassword", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = shadowsocks::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "chacha20-ietf-poly1305",
        "testpassword",
    )
    .await
    .unwrap();

    stream.write_all(b"ssipv4").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ssipv4");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// T-B03: ShadowSocks connect with hostname
#[tokio::test]
async fn test_shadowsocks_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = shadowsocks_server("aes-256-gcm", "password123", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = shadowsocks::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        "aes-256-gcm",
        "password123",
    )
    .await
    .unwrap();

    stream.write_all(b"aeshost").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"aeshost");
}

// T-B04: ShadowSocks with AES-128-GCM
#[tokio::test]
async fn test_shadowsocks_connect_aes128() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = shadowsocks_server("aes-128-gcm", "testkey", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = shadowsocks::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "aes-128-gcm",
        "testkey",
    )
    .await
    .unwrap();

    stream.write_all(b"aes128").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"aes128");
}

// ─── Trojan ───────────────────────────────────────────────────────────────────────

// T-C01: Trojan connect with IPv4
#[tokio::test]
async fn test_trojan_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = trojan_server("testpassword", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = trojan::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "testpassword",
        "localhost",
        true,
    )
    .await
    .unwrap();

    stream.write_all(b"trojan").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"trojan");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// T-C02: Trojan connect with hostname
#[tokio::test]
async fn test_trojan_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = trojan_server("mypassword", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = trojan::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        "mypassword",
        "localhost",
        true,
    )
    .await
    .unwrap();

    stream.write_all(b"trojanhost").await.unwrap();
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"trojanhost");
}

// ─── VLESS ───────────────────────────────────────────────────────────────────────

// T-D01: VLESS connect with IPv4
#[tokio::test]
async fn test_vless_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_server("00112233445566778899aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "00112233445566778899aabbccddeeff",
        "localhost",
        true,
    )
    .await
    .unwrap();

    stream.write_all(b"vless").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vless");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// T-D02: VLESS connect with hostname
#[tokio::test]
async fn test_vless_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_server("aabbccddeeff00112233445566778899", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vless::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        "aabbccddeeff00112233445566778899",
        "localhost",
        true,
    )
    .await
    .unwrap();

    stream.write_all(b"vlesshost").await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vlesshost");
}

// ─── VMess ───────────────────────────────────────────────────────────────────────

// TODO: VMess integration tests require a proper VMess server implementation
// The current test server implementation needs work to properly handle the protocol.
#[ignore]
#[tokio::test]
async fn test_vmess_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vmess::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "b831381d-6324-4d53-ad4f-8cda48b30811",
    )
    .await
    .unwrap();

    stream.write_all(b"vmess").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vmess");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// ─── VMess ───────────────────────────────────────────────────────────────────────

// TODO: VMess integration tests require a proper VMess server implementation
// The current test server implementation needs work to properly handle the protocol.
#[ignore]
#[tokio::test]
async fn test_vmess_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vmess::connect(
        stream,
        &Target::Host("localhost".to_owned(), echo_port),
        "b831381d-6324-4d53-ad4f-8cda48b30811",
    )
    .await
    .unwrap();

    stream.write_all(b"vmesshost").await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vmesshost");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

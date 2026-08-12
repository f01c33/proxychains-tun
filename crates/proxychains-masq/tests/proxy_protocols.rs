mod helpers;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use helpers::{
    echo_server, encode_wg_key, generate_wg_keypair, http_connect_server, shadowsocks_server,
    socks4_server, socks5_server, start_hysteria2_server, start_hysteria_obfs_server,
    start_hysteria_server, start_quic_echo_server, start_tuic_server, start_wg_echo_server,
    tls_connect_server, trojan_server, vless_grpc_server, vless_server, vless_ws_server,
    vless_xhttp_server, vmess_server,
};
use indexmap::IndexMap;
use proxychains_masq::chain::{ProxyEntry, ProxyType};
use proxychains_masq::proxy::{
    http, https, hysteria, hysteria2, raw, shadowsocks, socks4, socks5, trojan, tuic, vless, vmess,
    wireguard, BoxStream, Target,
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
        &IndexMap::new(),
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
        &IndexMap::new(),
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
    let cfg = vless::VlessConfig {
        uuid: "00112233445566778899aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &Default::default(),
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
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
    let cfg = vless::VlessConfig {
        uuid: "aabbccddeeff00112233445566778899",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &Default::default(),
    };
    let mut stream = vless::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"vlesshost").await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vlesshost");
}

// ─── VMess ───────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_vmess_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vmess::connect_aead(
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

#[tokio::test]
async fn test_vmess_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vmess::connect_aead(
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

// ─── Hysteria (QUIC) ────────────────────────────────────────────────────────────

// T-F01: QUIC endpoint setup
#[tokio::test]
async fn test_hysteria_quic_endpoint_connects() {
    let server_addr = start_quic_echo_server().await;
    let endpoint = hysteria::build_quic_client_endpoint(true, server_addr).unwrap();
    let conn = endpoint
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"quic").await.unwrap();
    send.finish().unwrap();
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"quic");
}

// T-F02: Hysteria v1 connect and echo
#[tokio::test]
async fn test_hysteria_connect() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr = start_hysteria_server("myuuid").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria,
        username: Some("myuuid".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        password: None,
        extra: indexmap::indexmap! { "skip-verify".into() => "true".into() },
    };
    let target = Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port);
    let mut stream = hysteria::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"hy1").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hy1");
}

// T-F03: Hysteria v1 with xplus obfs — full QUIC round trip through the
// obfs socket (both sides obfuscate, so handshake and payload datagrams are
// XOR-transformed on the wire and restored in flight).
#[tokio::test]
async fn test_hysteria_connect_obfs_xplus() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr = start_hysteria_obfs_server("myuuid", "obfs-secret").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria,
        username: Some("myuuid".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        password: None,
        extra: indexmap::indexmap! {
            "skip-verify".into() => "true".into(),
            "obfs".into() => "xplus".into(),
            "obfs-password".into() => "obfs-secret".into(),
        },
    };
    let target = Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port);
    let mut stream = hysteria::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"hy1-obfs").await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hy1-obfs");
}

// ─── Hysteria2 (QUIC + HTTP/3) ────────────────────────────────────────────────

// T-G01: Hysteria2 connect with IPv4 target
#[tokio::test]
async fn test_hysteria2_connect() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr = start_hysteria2_server("hy2password").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        username: Some("hy2password".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        password: None,
        extra: indexmap::indexmap! { "skip-verify".into() => "true".into() },
    };
    let target = Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port);
    let mut stream = hysteria2::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"hy2-test").await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hy2-test");
}

// T-G02: Hysteria2 connect with hostname target and SNI override
#[tokio::test]
async fn test_hysteria2_connect_sni() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr = start_hysteria2_server("pw2").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        username: Some("pw2".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        password: None,
        extra: indexmap::indexmap! {
            "sni".into() => "localhost".into(),
            "skip-verify".into() => "true".into(),
        },
    };
    let target = Target::Host("localhost".into(), echo_port);
    let mut stream = hysteria2::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"sni2").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"sni2");
}

// ─── TUIC v5 ─────────────────────────────────────────────────────────────────

// T-H01: TUIC v5 connect and echo
#[tokio::test]
async fn test_tuic_connect() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr =
        start_tuic_server("550e8400-e29b-41d4-a716-446655440000", "tuicpassword").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Tuic,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        password: Some("tuicpassword".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        extra: indexmap::indexmap! { "skip-verify".into() => "true".into() },
    };
    let target = Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port);
    let mut stream = tuic::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"tuic-v5").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tuic-v5");
}

// T-H02: TUIC v5 with BBR congestion controller
#[tokio::test]
async fn test_tuic_connect_bbr() {
    let (echo_port, _) = echo_server().await;
    let proxy_addr = start_tuic_server("550e8400-e29b-41d4-a716-446655440000", "pw").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Tuic,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        password: Some("pw".into()),
        addr: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        extra: indexmap::indexmap! {
            "congestion-controller".into() => "bbr".into(),
            "skip-verify".into() => "true".into(),
        },
    };
    let target = Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port);
    let mut stream = tuic::connect(proxy_addr, &target, &entry, true)
        .await
        .unwrap();
    stream.write_all(b"bbr").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"bbr");
}

// ─── WireGuard ────────────────────────────────────────────────────────────────

// T-I01: boringtun handshake initiation packet is produced
#[tokio::test]
async fn test_wireguard_boringtun_handshake() {
    use boringtun::noise::TunnResult;

    let (client_priv, _client_pub) = generate_wg_keypair();
    let (_server_priv, server_pub) = generate_wg_keypair();

    let mut tunn = wireguard::build_boringtun_tunnel(&client_priv, &server_pub, None).unwrap();
    let mut buf = vec![0u8; 2048];
    // Encapsulating an empty payload with no session triggers a handshake initiation.
    let result = tunn.encapsulate(&[], &mut buf);
    assert!(
        matches!(result, TunnResult::WriteToNetwork(_)),
        "expected WriteToNetwork for handshake initiation"
    );
}

// T-I02 / T-I03: full WireGuard connect + echo over the tunnel
#[tokio::test]
async fn test_wireguard_connect_e2e() {
    let (client_priv, client_pub) = generate_wg_keypair();
    let (server_priv, server_pub) = generate_wg_keypair();

    // Start the WireGuard echo server:
    //   server WireGuard IP = 10.200.0.2, echo TCP port = 7777 inside the tunnel.
    let server_addr = start_wg_echo_server(server_priv, client_pub, "10.200.0.2", 7777).await;

    let entry = ProxyEntry {
        proxy_type: ProxyType::WireGuard,
        username: Some(encode_wg_key(&client_priv)),
        addr: server_addr.ip().to_string(),
        port: server_addr.port(),
        password: None,
        extra: indexmap::indexmap! {
            "public-key".into() => encode_wg_key(&server_pub),
            "address".into()    => "10.200.0.1/30".into(),
        },
    };
    let target = Target::Ip(IpAddr::V4("10.200.0.2".parse::<Ipv4Addr>().unwrap()), 7777);

    let mut stream = wireguard::connect(server_addr, &target, &entry)
        .await
        .unwrap();

    stream.write_all(b"wg-e2e").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"wg-e2e");
}

// ─── SOCKS4 IPv6 rejection ────────────────────────────────────────────────────

// SOCKS4 does not support IPv6; connecting with an IPv6 target must return an error immediately.
#[tokio::test]
async fn test_socks4_connect_ipv6_errors() {
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = socks4_server(hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let result = socks4::connect(
        stream,
        &Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 80),
        None,
    )
    .await;

    let err = result.err().expect("SOCKS4 must reject IPv6 targets");
    assert!(
        err.to_string().contains("IPv6"),
        "error message should mention IPv6, got: {err}"
    );
}

// ─── VLESS dashed UUID format ─────────────────────────────────────────────────

// Dashed UUID (standard RFC 4122 format) must produce the same 16-byte auth value
// as the hex-only format used to configure the test server.
#[tokio::test]
async fn test_vless_connect_dashed_uuid() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    // Server configured with hex UUID (no dashes).
    let proxy_port = vless_server("00112233445566778899aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    // Client sends dashed UUID — parse_uuid strips the dashes before encoding.
    let cfg = vless::VlessConfig {
        uuid: "00112233-4455-6677-8899-aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &Default::default(),
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"dashed").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"dashed");
}

// ─── VLESS over WebSocket ─────────────────────────────────────────────────────

// VLESS protocol handshake (UUID + CONNECT header) over a WebSocket transport.
#[tokio::test]
async fn test_vless_ws_connect() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_ws_server("00112233445566778899aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "ws".to_string());
    extra.insert("security".to_string(), "tls".to_string());
    let cfg = vless::VlessConfig {
        uuid: "00112233445566778899aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"ws-echo").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ws-echo");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// Hostname target over WebSocket transport.
#[tokio::test]
async fn test_vless_ws_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_ws_server("aabbccddeeff00112233445566778899", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "websocket".to_string());
    extra.insert("security".to_string(), "tls".to_string());
    let cfg = vless::VlessConfig {
        uuid: "aabbccddeeff00112233445566778899",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"ws-host").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ws-host");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// ─── VLESS over xhttp (SplitHTTP) ───────────────────────────────────────────

// VLESS protocol handshake (UUID + CONNECT header) over the SplitHTTP transport.
// Two separate TLS connections carry the upload (POST) and download (GET) legs.
#[tokio::test]
async fn test_vless_xhttp_connect() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_xhttp_server("11223344556677889900aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "xhttp".to_string());
    let cfg = vless::VlessConfig {
        uuid: "11223344556677889900aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"xhttp-data").await.unwrap();
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"xhttp-data");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// ─── Trojan wrong password ────────────────────────────────────────────────────

// Trojan server closes the connection when the password hash does not match;
// the caller should observe an EOF or broken-pipe error on the first read.
#[tokio::test]
async fn test_trojan_wrong_password_errors() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = trojan_server("correctpassword", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    // connect() only writes; it does not read a reply, so it succeeds even with a wrong password.
    let mut stream = trojan::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "wrongpassword",
        "localhost",
        &IndexMap::new(),
        true,
    )
    .await
    .unwrap();

    let _ = stream.write_all(b"probe").await;
    let mut buf = [0u8; 5];
    let result = stream.read_exact(&mut buf).await;
    assert!(
        result.is_err(),
        "expected EOF after server rejected wrong password"
    );
}

// ─── ShadowSocks IPv6 target ──────────────────────────────────────────────────

// Verifies that encode_target_address correctly encodes IPv6 (0x04 ATYP) and the
// server helper successfully connects to an IPv6 echo server inside the tunnel.
#[tokio::test]
async fn test_shadowsocks_connect_ipv6_target() {
    // Bind an IPv6 echo server.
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
    let proxy_port = shadowsocks_server("chacha20-ietf-poly1305", "password", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = shadowsocks::connect(
        stream,
        &Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), echo_port),
        "chacha20-ietf-poly1305",
        "password",
    )
    .await
    .unwrap();

    stream.write_all(b"ipv6ss").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ipv6ss");
}

// ─── VMess large payload ──────────────────────────────────────────────────────

// Sends 64 KiB of data through VMess to verify the stream handles multi-chunk I/O
// without corruption.
#[tokio::test]
async fn test_vmess_large_payload() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = vmess::connect_aead(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        "b831381d-6324-4d53-ad4f-8cda48b30811",
    )
    .await
    .unwrap();

    let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut received = vec![0u8; 65536];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

// ─── HTTP CONNECT with IPv4 target ────────────────────────────────────────────

// Validates that http::connect works when the CONNECT target is an IP address
// rather than a hostname (the proxy server receives `1.2.3.4:port`).
#[tokio::test]
async fn test_http_connect_ipv4_target() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = http_connect_server(None, hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut stream = http::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        None,
        None,
    )
    .await
    .unwrap();

    stream.write_all(b"iphttp").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"iphttp");
}

// ─── SOCKS5 large payload ─────────────────────────────────────────────────────

// Sends 128 KiB through SOCKS5 to exercise the relay path under load.
#[tokio::test]
async fn test_socks5_large_payload() {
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

    let payload: Vec<u8> = (0..131072).map(|i| (i % 199) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut received = vec![0u8; 131072];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

// ─── VLESS over gRPC ─────────────────────────────────────────────────────────

// VLESS handshake over gRPC (GunService.Tun) with an IPv4 target.
#[tokio::test]
async fn test_vless_grpc_connect_ipv4() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_grpc_server("00112233445566778899aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "grpc".to_string());
    let cfg = vless::VlessConfig {
        uuid: "00112233445566778899aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"grpc-v4").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"grpc-v4");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// VLESS handshake over gRPC with a hostname target.
#[tokio::test]
async fn test_vless_grpc_connect_hostname() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_grpc_server("aabbccddeeff00112233445566778899", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "grpc".to_string());
    let cfg = vless::VlessConfig {
        uuid: "aabbccddeeff00112233445566778899",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Host("127.0.0.1".to_owned(), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"grpc-host").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"grpc-host");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// Custom serviceName is reflected in the RPC path ("/myservice/Tun").
#[tokio::test]
async fn test_vless_grpc_service_name() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let proxy_port = vless_grpc_server("11223344556677889900aabbccddeeff", hits.clone()).await;

    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_string(), "grpc".to_string());
    extra.insert("serviceName".to_string(), "myservice".to_string());
    let cfg = vless::VlessConfig {
        uuid: "11223344556677889900aabbccddeeff",
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port,
        extra: &extra,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .unwrap();

    stream.write_all(b"grpc-svc").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"grpc-svc");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

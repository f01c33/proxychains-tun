//! Interop tests against the local Xray-core servers in `external/xray/`.
//!
//! Unlike the in-repo mock servers in `tests/helpers`, these connect the
//! proxychains-masq client (the exact `vmess::connect` / `vless::connect` data
//! paths) to the *real* reference implementation — Xray-core (XTLS), the
//! de-facto standard VMess/VLESS server — running locally per
//! `external/xray/config.json`.
//!
//! These are deliberately **skipped when Xray is not reachable** so `cargo test`
//! stays green on a machine without the local lab.  Start it with:
//!   external/xray/run.sh
//! or:
//!   xray run -c external/xray/config.json
//!
//! The UUID here matches `config.json`; keep the two in sync.

mod helpers;

use std::net::{IpAddr, Ipv4Addr};

use indexmap::IndexMap;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use proxychains_masq::{
    chain::{ProxyEntry, ProxyType},
    proxy::{hysteria, hysteria2, shadowsocks, trojan, tuic, vless, vmess, BoxStream, Target},
};

/// The UUID shared by every inbound in `external/xray/config.json`.
const UUID: &str = "6873ada6-be81-4e69-818a-699552ab63e2";

/// Probe whether the local Xray lab is up on `port`.  Callers skip when false.
async fn xray_up(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).await.is_ok()
}

fn vmess_entry(port: u16, extra: &[(&str, &str)]) -> ProxyEntry {
    let mut e = IndexMap::new();
    for (k, v) in extra {
        e.insert(k.to_string(), v.to_string());
    }
    ProxyEntry {
        proxy_type: ProxyType::Vmess,
        addr: "127.0.0.1".to_owned(),
        port,
        username: Some(UUID.to_owned()),
        password: None,
        extra: e,
    }
}

// ─── VMess over raw TCP (real Xray) ──────────────────────────────────────────

#[tokio::test]
async fn test_xray_vmess_tcp_data_path() {
    let port = 24_001;
    if !xray_up(port).await {
        eprintln!("skip: local Xray vmess-tcp not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let entry = vmess_entry(port, &[("net", "tcp")]);
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        vmess::connect(
            stream,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            &entry,
            true,
        ),
    )
    .await
    .expect("vmess::connect timed out")
    .expect("vmess::connect against real Xray");

    // Exercise the AEAD data chunk path (encrypt on write, decrypt on read).
    let payload = b"real-xray-vmess-tcp: the quick brown fox jumps over the lazy dog";
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.write_all(payload),
    )
    .await
    .expect("write timed out")
    .expect("write_all failed");
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut buf),
    )
    .await
    .expect("read timed out")
    .expect("read_exact failed");
    assert_eq!(&buf, payload);
}

#[tokio::test]
async fn test_xray_vmess_ws_data_path() {
    let port = 24_011;
    if !xray_up(port).await {
        eprintln!("skip: local Xray vmess-ws not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let entry = vmess_entry(
        port,
        &[("net", "ws"), ("host", "127.0.0.1"), ("path", "/vmws")],
    );
    let mut stream = vmess::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &entry,
        true,
    )
    .await
    .expect("vmess::connect (ws) against real Xray");

    let payload = b"real-xray-vmess-ws";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── VLESS over raw TCP (real Xray) ──────────────────────────────────────────

#[tokio::test]
async fn test_xray_vless_tcp_data_path() {
    let port = 24_002;
    if !xray_up(port).await {
        eprintln!("skip: local Xray vless-tcp not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut e = IndexMap::new();
    e.insert("type".to_owned(), "tcp".to_owned());
    e.insert("security".to_owned(), "none".to_owned());
    let cfg = vless::VlessConfig {
        uuid: UUID,
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port: port,
        extra: &e,
    };
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        vless::connect(
            stream,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            &cfg,
        ),
    )
    .await
    .expect("vless::connect timed out")
    .expect("vless::connect against real Xray");

    let payload = b"real-xray-vless-tcp";
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.write_all(payload),
    )
    .await
    .expect("write timed out")
    .expect("write_all failed");
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut buf),
    )
    .await
    .expect("read timed out")
    .expect("read_exact failed");
    assert_eq!(&buf, payload);
}

#[tokio::test]
async fn test_xray_vless_ws_data_path() {
    let port = 24_012;
    if !xray_up(port).await {
        eprintln!("skip: local Xray vless-ws not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut e = IndexMap::new();
    e.insert("type".to_owned(), "ws".to_owned());
    e.insert("path".to_owned(), "/vlws".to_owned());
    e.insert("host".to_owned(), "127.0.0.1".to_owned());
    e.insert("security".to_owned(), "none".to_owned());
    let cfg = vless::VlessConfig {
        uuid: UUID,
        sni: "localhost",
        skip_verify: true,
        proxy_host: "127.0.0.1",
        proxy_port: port,
        extra: &e,
    };
    let mut stream = vless::connect(
        stream,
        &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
        &cfg,
    )
    .await
    .expect("vless::connect (ws) against real Xray");

    let payload = b"real-xray-vless-ws";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── Trojan over raw TCP (real Xray) ─────────────────────────────────────────

#[tokio::test]
async fn test_xray_trojan_tcp_data_path() {
    let port = 24_003;
    if !xray_up(port).await {
        eprintln!("skip: local Xray trojan-tcp not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut extra = IndexMap::new();
    extra.insert("type".to_owned(), "tcp".to_owned());
    extra.insert("security".to_owned(), "none".to_owned());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        trojan::connect(
            stream,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            "test-password-1",
            "localhost",
            &extra,
            true,
        ),
    )
    .await
    .expect("trojan::connect timed out")
    .expect("trojan::connect against real Xray");

    let payload = b"real-xray-trojan-tcp";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── Shadowsocks AEAD (real Xray) ────────────────────────────────────────────

#[tokio::test]
async fn test_xray_shadowsocks_aes128gcm_data_path() {
    let port = 24_004;
    if !xray_up(port).await {
        eprintln!("skip: local Xray ss-aes128gcm not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        shadowsocks::connect(
            stream,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            "aes-128-gcm",
            "test-password-2",
        ),
    )
    .await
    .expect("shadowsocks::connect timed out")
    .expect("shadowsocks::connect against real Xray");

    let payload = b"real-xray-ss-aes128gcm";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

#[tokio::test]
async fn test_xray_shadowsocks_chacha20_data_path() {
    let port = 24_005;
    if !xray_up(port).await {
        eprintln!("skip: local Xray ss-chacha20 not reachable on 127.0.0.1:{port}");
        return;
    }
    let (echo_port, _) = helpers::echo_server().await;
    let stream: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        shadowsocks::connect(
            stream,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            "chacha20-poly1305",
            "test-password-3",
        ),
    )
    .await
    .expect("shadowsocks::connect timed out")
    .expect("shadowsocks::connect against real Xray");

    let payload = b"real-xray-ss-chacha20";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── Hysteria2 (QUIC) via local sing-box ─────────────────────────────────────

fn quic_entry(
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    extra: &[(&str, &str)],
) -> ProxyEntry {
    let mut e = IndexMap::new();
    e.insert("sni".to_owned(), "localhost".to_owned());
    e.insert("skip-verify".to_owned(), "true".to_owned());
    for (k, v) in extra {
        e.insert(k.to_string(), v.to_string());
    }
    ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        addr: "127.0.0.1".to_owned(),
        port,
        username: username.map(|s| s.to_owned()),
        password: password.map(|s| s.to_owned()),
        extra: e,
    }
}

#[tokio::test]
async fn test_xray_hysteria2_data_path() {
    let port = 24_401;
    let (echo_port, _) = helpers::echo_server().await;
    let entry = quic_entry(port, Some("hy2-pass-1"), None, &[]);
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        hysteria2::connect(
            addr,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            &entry,
            true,
        ),
    )
    .await
    .expect("hysteria2::connect timed out")
    .expect("hysteria2::connect against sing-box");

    let payload = b"real-hysteria2-quic";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── TUIC v5 (QUIC) via local sing-box ───────────────────────────────────────

#[tokio::test]
async fn test_xray_tuic_data_path() {
    let port = 24_402;
    let (echo_port, _) = helpers::echo_server().await;
    let entry = quic_entry(
        port,
        Some(UUID),
        Some("tuic-pass-1"),
        &[("congestion-controller", "bbr")],
    );
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tuic::connect(
            addr,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            &entry,
            true,
        ),
    )
    .await
    .expect("tuic::connect timed out")
    .expect("tuic::connect against sing-box");

    let payload = b"real-tuic-quic";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

// ─── Hysteria v1 (QUIC + xplus obfs) via local sing-box ─────────────────────

#[tokio::test]
async fn test_xray_hysteria1_data_path() {
    let port = 24_403;
    let (echo_port, _) = helpers::echo_server().await;
    let mut entry = quic_entry(port, Some("hysteria-auth-1"), None, &[]);
    entry.proxy_type = ProxyType::Hysteria;
    entry.extra.insert("obfs".to_owned(), "xplus".to_owned());
    entry
        .extra
        .insert("obfs-password".to_owned(), "xplus".to_owned());
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        hysteria::connect(
            addr,
            &Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port),
            &entry,
            true,
        ),
    )
    .await
    .expect("hysteria::connect timed out")
    .expect("hysteria::connect against sing-box");

    let payload = b"real-hysteria1-quic";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

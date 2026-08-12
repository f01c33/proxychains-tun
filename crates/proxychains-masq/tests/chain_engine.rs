mod helpers;

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use helpers::{echo_server, socks5_server};
use indexmap::IndexMap;
use proxychains_masq::{
    chain::{ChainConfig, ChainEngine, ChainType, DnatRule, LocalNet, ProxyEntry, ProxyType},
    proxy::Target,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn socks5_proxy(addr: Ipv4Addr, port: u16) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Socks5,
        addr: addr.to_string(),
        port,
        username: None,
        password: None,
        extra: IndexMap::new(),
    }
}

async fn make_proxy(hits: Arc<AtomicU32>) -> (u16, ProxyEntry) {
    let port = socks5_server(None, hits).await;
    let entry = socks5_proxy(Ipv4Addr::LOCALHOST, port);
    (port, entry)
}

// T-17
#[tokio::test]
async fn test_strict_chain_two_hops() {
    let (echo_port, echo_hits) = echo_server().await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let b_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;
    let (_, proxy_b) = make_proxy(b_hits.clone()).await;

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy_a, proxy_b],
        chain_type: ChainType::Strict,
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .unwrap();

    stream.write_all(b"strict").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"strict");
    assert_eq!(a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(b_hits.load(Ordering::SeqCst), 1);
    let _ = echo_hits;
}

// T-18
#[tokio::test]
async fn test_strict_chain_dead_proxy_fails() {
    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![socks5_proxy(Ipv4Addr::LOCALHOST, 19999)],
        chain_type: ChainType::Strict,
        ..Default::default()
    });
    let result = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 80))
        .await;
    assert!(result.is_err());
}

// T-19
#[tokio::test]
async fn test_dynamic_chain_skips_dead() {
    let (echo_port, _) = echo_server().await;
    let b_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_b) = make_proxy(b_hits.clone()).await;

    let dead_proxy = socks5_proxy(Ipv4Addr::LOCALHOST, 19998);

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![dead_proxy, proxy_b],
        chain_type: ChainType::Dynamic,
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .unwrap();

    stream.write_all(b"dyn").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"dyn");
    assert_eq!(b_hits.load(Ordering::SeqCst), 1);
}

// T-19b: dead first-hop causes anchor to advance; remaining proxies form the chain.
//
// Layout: [dead_x, proxy_a(alive), proxy_c(alive)]
//
// Anchor 0: [dead_x, proxy_a, proxy_c] — TCP connect to dead_x fails → advance anchor.
// Anchor 1: [proxy_a, proxy_c] — proxy_a reachable, proxy_a CONNECTs to proxy_c,
// proxy_c CONNECTs to echo → success.  Both proxy_a and proxy_c are used.
#[tokio::test]
async fn test_dynamic_chain_slides_past_dead_anchor() {
    let (echo_port, _) = echo_server().await;

    let a_hits = Arc::new(AtomicU32::new(0));
    let c_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;
    let (_, proxy_c) = make_proxy(c_hits.clone()).await;

    let dead_x = socks5_proxy(Ipv4Addr::LOCALHOST, 19995);

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![dead_x, proxy_a, proxy_c],
        chain_type: ChainType::Dynamic,
        chain_len: 2,
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .unwrap();

    stream.write_all(b"mid").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"mid");
    // Window [dead, proxy_a] failed at TCP → slid to [proxy_a, proxy_c]
    assert_eq!(
        a_hits.load(Ordering::SeqCst),
        1,
        "proxy_a used as first hop of winning window"
    );
    assert_eq!(
        c_hits.load(Ordering::SeqCst),
        1,
        "proxy_c used as second hop of winning window"
    );
}

// T-20
#[tokio::test]
async fn test_dynamic_chain_all_dead_fails() {
    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![
            socks5_proxy(Ipv4Addr::LOCALHOST, 19997),
            socks5_proxy(Ipv4Addr::LOCALHOST, 19996),
        ],
        chain_type: ChainType::Dynamic,
        ..Default::default()
    });
    let result = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 80))
        .await;
    assert!(result.is_err());
}

// T-21
#[tokio::test]
async fn test_random_chain_len() {
    let (echo_port, _) = echo_server().await;
    let hits: Vec<Arc<AtomicU32>> = (0..4).map(|_| Arc::new(AtomicU32::new(0))).collect();
    let mut proxies = Vec::new();
    for h in &hits {
        let (_, p) = make_proxy(h.clone()).await;
        proxies.push(p);
    }

    let engine = ChainEngine::new(ChainConfig {
        proxies,
        chain_type: ChainType::Random,
        chain_len: 2,
        ..Default::default()
    });

    // Run 5 connections — each should use exactly 2 proxies
    for _ in 0..5 {
        let mut stream = engine
            .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
            .await
            .unwrap();
        stream.write_all(b"r").await.unwrap();
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await.unwrap();
    }

    let total_hits: u32 = hits.iter().map(|h| h.load(Ordering::SeqCst)).sum();
    // 5 connections × 2 hops = 10 proxy hits total
    assert_eq!(total_hits, 10);
}

// T-22
#[tokio::test]
async fn test_round_robin_advances() {
    let (echo_port, _) = echo_server().await;
    let hits: Vec<Arc<AtomicU32>> = (0..3).map(|_| Arc::new(AtomicU32::new(0))).collect();
    let mut proxies = Vec::new();
    for h in &hits {
        let (_, p) = make_proxy(h.clone()).await;
        proxies.push(p);
    }

    let engine = ChainEngine::new(ChainConfig {
        proxies,
        chain_type: ChainType::RoundRobin,
        chain_len: 1,
        ..Default::default()
    });

    // 3 connections should each use a different proxy
    for _ in 0..3 {
        let mut stream = engine
            .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
            .await
            .unwrap();
        stream.write_all(b"rr").await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
    }

    for h in &hits {
        assert_eq!(
            h.load(Ordering::SeqCst),
            1,
            "each proxy should be used exactly once"
        );
    }
}

// T-23
#[tokio::test]
async fn test_localnet_bypass_goes_direct() {
    let (echo_port, _) = echo_server().await;
    let proxy_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy) = make_proxy(proxy_hits.clone()).await;

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy],
        chain_type: ChainType::Strict,
        localnets: vec![LocalNet {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            mask_v4: Some(Ipv4Addr::new(255, 0, 0, 0)),
            prefix_v6: None,
            port: None,
        }],
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .unwrap();

    stream.write_all(b"local").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"local");
    // Proxy must NOT have been used
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}

// T-24
#[tokio::test]
async fn test_dnat_rewrites_destination() {
    let (echo_port, _) = echo_server().await;
    let proxy_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy) = make_proxy(proxy_hits.clone()).await;

    // dnat 1.2.3.4:80 -> 127.0.0.1:echo_port
    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy],
        chain_type: ChainType::Strict,
        dnats: vec![DnatRule {
            orig_addr: Ipv4Addr::new(1, 2, 3, 4),
            orig_port: Some(80),
            new_addr: Ipv4Addr::LOCALHOST,
            new_port: Some(echo_port),
        }],
        ..Default::default()
    });

    // Connect to the "fake" destination — should be rewritten to echo server
    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80))
        .await
        .unwrap();

    stream.write_all(b"dnat").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"dnat");
}

// T-25: strict chain with three hops — all three proxies must be traversed.
#[tokio::test]
async fn test_strict_chain_three_hops() {
    let (echo_port, _) = echo_server().await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let b_hits = Arc::new(AtomicU32::new(0));
    let c_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;
    let (_, proxy_b) = make_proxy(b_hits.clone()).await;
    let (_, proxy_c) = make_proxy(c_hits.clone()).await;

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy_a, proxy_b, proxy_c],
        chain_type: ChainType::Strict,
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .unwrap();

    stream.write_all(b"3hop").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"3hop");
    assert_eq!(a_hits.load(Ordering::SeqCst), 1, "proxy A used");
    assert_eq!(b_hits.load(Ordering::SeqCst), 1, "proxy B used");
    assert_eq!(c_hits.load(Ordering::SeqCst), 1, "proxy C used");
}

// T-26: round-robin wraps around — 6 connections over 3 proxies, each used exactly twice.
#[tokio::test]
async fn test_round_robin_wraps_around() {
    let (echo_port, _) = echo_server().await;
    let hits: Vec<Arc<AtomicU32>> = (0..3).map(|_| Arc::new(AtomicU32::new(0))).collect();
    let mut proxies = Vec::new();
    for h in &hits {
        let (_, p) = make_proxy(h.clone()).await;
        proxies.push(p);
    }

    let engine = ChainEngine::new(ChainConfig {
        proxies,
        chain_type: ChainType::RoundRobin,
        chain_len: 1,
        ..Default::default()
    });

    for _ in 0..6 {
        let mut stream = engine
            .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
            .await
            .unwrap();
        stream.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await.unwrap();
    }

    for (i, h) in hits.iter().enumerate() {
        assert_eq!(
            h.load(Ordering::SeqCst),
            2,
            "proxy {i} should be used exactly twice in 6-connection round-robin over 3 proxies"
        );
    }
}

// T-27: DNAT without a port constraint rewrites connections to any port.
#[tokio::test]
async fn test_dnat_wildcard_port() {
    let (echo_port, _) = echo_server().await;
    let proxy_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy) = make_proxy(proxy_hits.clone()).await;

    // orig_port: None matches every port on 2.3.4.5.
    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy],
        chain_type: ChainType::Strict,
        dnats: vec![DnatRule {
            orig_addr: Ipv4Addr::new(2, 3, 4, 5),
            orig_port: None,
            new_addr: Ipv4Addr::LOCALHOST,
            new_port: Some(echo_port),
        }],
        ..Default::default()
    });

    // Use an arbitrary port on the fake destination.
    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::new(2, 3, 4, 5)), 12345))
        .await
        .unwrap();

    stream.write_all(b"wild").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"wild");
}

// T-28: strict chain with a hostname target — the target hostname is forwarded
// through the proxy chain unresolved.
#[tokio::test]
async fn test_chain_hostname_target() {
    let (echo_port, _) = echo_server().await;
    let hits = Arc::new(AtomicU32::new(0));
    let (_, proxy) = make_proxy(hits.clone()).await;

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy],
        chain_type: ChainType::Strict,
        ..Default::default()
    });

    let mut stream = engine
        .connect(Target::Host("127.0.0.1".to_owned(), echo_port))
        .await
        .unwrap();

    stream.write_all(b"host").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"host");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

// ─── QUIC hops at any position ───────────────────────────────────────────────
// The no-bypass contract: an inner QUIC hop must ride the stream the previous
// hop relayed to the QUIC server's address (loopback UDP bridge, framed
// datagrams).  It must NEVER open a fresh local UDP socket — that would
// bypass every preceding hop.  These tests assert both the working path (a
// framing-capable server behind a relayed stream) and the loud failure
// against a UDP-only server (the old code silently bypassed).

fn hy2_proxy(port: u16, password: &str) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        addr: Ipv4Addr::LOCALHOST.to_string(),
        port,
        username: Some(password.into()),
        password: None,
        extra: indexmap::indexmap! {
            "skip-verify".into() => "true".into(),
            // Inner-hop QUIC rides the preceding hop's relayed stream (the
            // stream-framing bridge); the framed test servers accept it.
            "framing".into() => "stream".into(),
        },
    }
}

fn hy1_proxy(port: u16, auth: &str) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Hysteria,
        addr: Ipv4Addr::LOCALHOST.to_string(),
        port,
        username: Some(auth.into()),
        password: None,
        extra: indexmap::indexmap! {
            "skip-verify".into() => "true".into(),
            "framing".into() => "stream".into(),
        },
    }
}

fn tuic_proxy(port: u16, uuid: &str, password: &str) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Tuic,
        addr: Ipv4Addr::LOCALHOST.to_string(),
        port,
        username: Some(uuid.into()),
        password: Some(password.into()),
        extra: indexmap::indexmap! {
            "skip-verify".into() => "true".into(),
            "framing".into() => "stream".into(),
        },
    }
}

fn wg_proxy(port: u16) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::WireGuard,
        addr: Ipv4Addr::LOCALHOST.to_string(),
        port,
        username: Some("dummy-private-key".into()),
        password: None,
        extra: indexmap::indexmap! { "public-key".into() => "dummy-public-key".into() },
    }
}

async fn strict_engine(proxies: Vec<ProxyEntry>) -> ChainEngine {
    ChainEngine::new(ChainConfig {
        proxies,
        chain_type: ChainType::Strict,
        ..Default::default()
    })
}

async fn echo_roundtrip(engine: &ChainEngine, echo_port: u16, tag: &[u8]) {
    let mut stream = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
        .expect("chain connect");
    stream.write_all(tag).await.unwrap();
    let mut buf = vec![0u8; tag.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, tag, "echo roundtrip through chain");
}

// Inner Hysteria2 hop: socks5 relay -> framed hy2 server -> echo target.
// Success through a TCP-only framed server is itself the no-bypass proof:
// the old code dialed the server's UDP port (nothing there) and failed.
#[tokio::test]
async fn test_inner_hysteria2_hop_connects_through_previous_hop() {
    let (echo_port, _) = echo_server().await;
    let hy2_port = helpers::start_hysteria2_server_framed("hy2pw").await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;

    let engine = strict_engine(vec![proxy_a, hy2_proxy(hy2_port, "hy2pw")]).await;
    echo_roundtrip(&engine, echo_port, b"hy2-inner").await;
    assert_eq!(
        a_hits.load(Ordering::SeqCst),
        1,
        "socks5 first hop must be used"
    );
}

// Regression: an inner QUIC hop against a UDP-only server must FAIL loudly,
// never silently dial it from the local machine (the bypass leak).
#[tokio::test]
async fn test_inner_hysteria2_hop_fails_against_udp_only_server() {
    let (echo_port, _) = echo_server().await;
    let hy2_addr = helpers::start_hysteria2_server("hy2pw").await; // UDP only
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;

    let engine = strict_engine(vec![proxy_a, hy2_proxy(hy2_addr.port(), "hy2pw")]).await;
    let result = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await;
    assert!(
        result.is_err(),
        "inner QUIC hop against a UDP-only server must fail (no bypass)"
    );
}

// Inner Hysteria v1 hop (plain and xplus-obfuscated), both over the framed
// stream transport.
#[tokio::test]
async fn test_inner_hysteria1_hop_over_framing() {
    let (echo_port, _) = echo_server().await;
    let hy1_port = helpers::start_hysteria_server_framed("myuuid").await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;
    let engine = strict_engine(vec![proxy_a, hy1_proxy(hy1_port, "myuuid")]).await;
    echo_roundtrip(&engine, echo_port, b"hy1-inner").await;
    assert_eq!(a_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_inner_hysteria1_obfs_hop_over_framing() {
    let (echo_port, _) = echo_server().await;
    let hy1_port = helpers::start_hysteria_obfs_server_framed("myuuid", "obfs-secret").await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;

    let mut entry = hy1_proxy(hy1_port, "myuuid");
    entry.extra.insert("obfs".into(), "xplus".into());
    entry
        .extra
        .insert("obfs-password".into(), "obfs-secret".into());
    let engine = strict_engine(vec![proxy_a, entry]).await;
    echo_roundtrip(&engine, echo_port, b"hy1-obfs").await;
    assert_eq!(a_hits.load(Ordering::SeqCst), 1);
}

// Inner TUIC hop over the framed stream transport.
#[tokio::test]
async fn test_inner_tuic_hop_over_framing() {
    let (echo_port, _) = echo_server().await;
    let tuic_port =
        helpers::start_tuic_server_framed("550e8400-e29b-41d4-a716-446655440000", "tuicpw").await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await;

    let engine = strict_engine(vec![
        proxy_a,
        tuic_proxy(tuic_port, "550e8400-e29b-41d4-a716-446655440000", "tuicpw"),
    ])
    .await;
    echo_roundtrip(&engine, echo_port, b"tuic-inner").await;
    assert_eq!(a_hits.load(Ordering::SeqCst), 1);
}

// Three hops with the QUIC hop in the MIDDLE: ss -> hy2(framed) -> socks5.
#[tokio::test]
async fn test_quic_middle_hop_three_hop_chain() {
    let (echo_port, _) = echo_server().await;
    let hy2_port = helpers::start_hysteria2_server_framed("midpw").await;
    let ss_port =
        helpers::shadowsocks_server("aes-128-gcm", "sspass", Arc::new(AtomicU32::new(0))).await;
    let ss_entry = ProxyEntry {
        proxy_type: ProxyType::ShadowSocks,
        addr: Ipv4Addr::LOCALHOST.to_string(),
        port: ss_port,
        username: Some("aes-128-gcm".into()),
        password: Some("sspass".into()),
        extra: IndexMap::new(),
    };
    let c_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_c) = make_proxy(c_hits.clone()).await;

    let engine = strict_engine(vec![ss_entry, hy2_proxy(hy2_port, "midpw"), proxy_c]).await;
    echo_roundtrip(&engine, echo_port, b"mid-hy2").await;
    assert_eq!(c_hits.load(Ordering::SeqCst), 1, "last hop must be used");
}

// QUIC as hop 0 keeps its direct UDP path (self-routed): hy2 -> socks5.
#[tokio::test]
async fn test_quic_first_hop_keeps_direct_udp_path() {
    let (echo_port, _) = echo_server().await;
    let hy2_addr = helpers::start_hysteria2_server("firstpw").await; // UDP
    let b_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_b) = make_proxy(b_hits.clone()).await;

    let engine = strict_engine(vec![hy2_proxy(hy2_addr.port(), "firstpw"), proxy_b]).await;
    echo_roundtrip(&engine, echo_port, b"hy2-first").await;
    assert_eq!(b_hits.load(Ordering::SeqCst), 1);
}

// WireGuard is an IP tunnel over raw UDP, not QUIC: as an inner hop it is
// rejected up front instead of silently bypassing the chain.
#[tokio::test]
async fn test_inner_wireguard_hop_rejected() {
    let (echo_port, _) = echo_server().await;
    let a_hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_a) = make_proxy(a_hits.clone()).await; // reachable TCP target

    let engine = strict_engine(vec![proxy_a, wg_proxy(19997)]).await;
    let err = match engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port))
        .await
    {
        Ok(_) => panic!("inner wireguard must be rejected"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("first hop"),
        "expected first-hop-only error, got: {msg}"
    );
}

// ─── QUIC/self-routed hops can only be FIRST ─────────────────────────────────

// T-25: A strict chain that places a QUIC proxy (hysteria2) after a TCP hop
// must fail LOUDLY before any connection is attempted — not die mid-handshake.
#[tokio::test]
async fn test_strict_chain_quic_not_first_fails_loudly() {
    let hits = Arc::new(AtomicU32::new(0));
    let (_, proxy_tcp) = make_proxy(hits.clone()).await;
    let proxy_quic = ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        addr: "127.0.0.1".to_owned(),
        port: 24401, // UDP-only listener — a TCP connect would fail anyway
        username: Some("hy2-pass-1".to_owned()),
        password: None,
        extra: IndexMap::new(),
    };

    let engine = ChainEngine::new(ChainConfig {
        proxies: vec![proxy_tcp, proxy_quic],
        chain_type: ChainType::Strict,
        ..Default::default()
    });
    let result = engine
        .connect(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 1))
        .await;
    let err = match result {
        Ok(_) => panic!("strict chain with QUIC not first must fail"),
        Err(e) => e,
    };
    let err_str = format!("{err:#}");
    assert!(
        err_str.contains("can only be the first hop"),
        "expected a loud config error, got: {err_str}"
    );
    // No connection was attempted at all: the first (TCP) hop was never hit.
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no hop may be contacted");
}

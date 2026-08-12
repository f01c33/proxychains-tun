//! Integration tests for the TUN tunnel loop.
//!
//! These tests require a Linux kernel with:
//!   - `/dev/net/tun` available
//!   - Unprivileged user namespaces (`kernel.unprivileged_userns_clone=1`)
//!   - `ip` (iproute2) in PATH
//!
//! Run with: `cargo test -p proxychains-masq tunnel -- --test-threads=1`
//!
//! Tagged `[needs-net]` in the TASKS.md plan.

#![cfg(target_os = "linux")]

mod helpers;

use std::{
    os::unix::{io::AsRawFd, io::FromRawFd, net::UnixDatagram},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};

use indexmap::IndexMap;
use nix::{
    sched::CloneFlags,
    sys::wait::{waitpid, WaitStatus},
    unistd::{Gid, Uid},
};
use proxychains_masq::{
    chain::{ChainConfig, ChainType, ProxyEntry, ProxyType},
    dns::DnsMap,
    tunnel::{ProxyChainTunnel, TunnelConfig},
};
use sendfd::{RecvWithFd, SendWithFd};
use smoltcp::phy::{Medium, TunTapInterface};

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Build a plain SOCKS5 [`ProxyEntry`] pointing at `127.0.0.1:<port>`.
fn socks_entry(port: u16) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Socks5,
        addr: "127.0.0.1".parse().unwrap(),
        port,
        username: None,
        password: None,
        extra: IndexMap::new(),
    }
}

/// Build a Hysteria2 [`ProxyEntry`] (QUIC) pointing at `127.0.0.1:<port>`.
/// `password` is the auth secret; the framed test server accepts QUIC
/// datagrams over a relayed TCP stream (an inner chain hop).
fn hy2_proxy(port: u16, password: &str) -> ProxyEntry {
    ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        addr: "127.0.0.1".to_string(),
        port,
        username: Some(password.into()),
        password: None,
        extra: indexmap::indexmap! { "skip-verify".into() => "true".into() },
    }
}

/// Return a loopback port that nothing is listening on (a just-freed port
/// that refuses connections), for simulating a dead middle hop.
fn closed_port() -> u16 {
    for _ in 0..10 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = probe.local_addr().unwrap().port();
        drop(probe);
        if std::net::TcpStream::connect(("127.0.0.1", p)).is_err() {
            return p;
        }
    }
    panic!("could not find a closed loopback port");
}

/// Run `ip <args>` as a subprocess, returning true on success.
fn ip(args: &[&str]) -> bool {
    std::process::Command::new("ip")
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// ─── Child namespace entry point ──────────────────────────────────────────────

/// Runs inside the cloned user+net namespace.
///
/// 1. Writes uid/gid maps so the child has a proper identity inside the namespace.
/// 2. Creates a TUN interface (`tun0`) and sends its fd to the parent.
/// 3. Configures loopback and `tun0` with default route via `ip`.
/// 4. Waits for the parent to signal "tunnel ready".
/// 5. Connects to each `targets[i]:<echo_port>` in turn — fake IPs the
///    parent's `DnsMap` resolves to the real echo server hostname.
/// 6. Performs an echo round-trip per target, returns 0 on success.
///
/// When `setup_v6` is set, tun0 additionally gets `fd00::1/64` and a default
/// IPv6 route, so `fd00::/64` targets exercise the v6 tunnel path.
fn child_run(
    sock: UnixDatagram,
    uid: Uid,
    gid: Gid,
    echo_port: u16,
    targets: Vec<String>,
    setup_v6: bool,
) -> isize {
    // ── 1. User namespace mappings ─────────────────────────────────────────
    // "deny" must precede gid_map for unprivileged processes.
    if std::fs::write("/proc/self/setgroups", "deny\n").is_err()
        || std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).is_err()
        || std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).is_err()
    {
        eprintln!("child: failed to write user namespace maps");
        return 1;
    }

    // ── 2. Create TUN interface ────────────────────────────────────────────
    let tun = match TunTapInterface::new("tun0", Medium::Ip) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("child: TunTapInterface::new failed: {e}");
            return 1;
        }
    };

    // ── 3. Send TUN fd to parent before configuring the interface ──────────
    // The parent receives a dup of the fd and takes over reading/writing it.
    if sock.send_with_fd(&[0u8], &[tun.as_raw_fd()]).is_err() {
        eprintln!("child: send_with_fd failed");
        return 1;
    }

    // ── 4. Configure interfaces via `ip` ───────────────────────────────────
    // Loopback: needed so the child's own TCP stack is functional.
    if !ip(&["addr", "add", "127.0.0.1/8", "dev", "lo"]) || !ip(&["link", "set", "lo", "up"]) {
        eprintln!("child: lo setup failed");
        return 1;
    }
    // tun0: give it an IP and set as the default gateway so all TCP traffic
    // originating in this namespace flows through it to smoltcp.
    if !ip(&["addr", "add", "10.99.0.1/30", "dev", "tun0"])
        || !ip(&["link", "set", "tun0", "up"])
        || !ip(&["route", "add", "default", "dev", "tun0"])
    {
        eprintln!("child: tun0 setup failed");
        return 1;
    }
    if setup_v6 {
        // Mirror the parent side (tunnel.rs owns fd00::2/64): tun0 gets
        // fd00::1/64 plus a default v6 route through the TUN.  TUN devices
        // are IFF_NOARP, so the kernel skips NDP and emits plain IPv6
        // packets into the tunnel.
        if !ip(&["-6", "addr", "add", "fd00::1/64", "dev", "tun0"])
            || !ip(&["-6", "route", "add", "default", "dev", "tun0"])
        {
            eprintln!("child: tun0 ipv6 setup failed");
            return 1;
        }
    }

    // ── 5. Wait for parent's "tunnel ready" signal ─────────────────────────
    let mut buf = [0u8; 1];
    if sock.recv(&mut buf).is_err() {
        eprintln!("child: recv ready signal failed");
        return 1;
    }

    // ── 6. Connect through the TUN to each target in turn ──────────────────
    // 100.0.0.1 (v4) or fd00::3+ (v6) were pre-allocated by the parent for the
    // echo server's hostname(s).  Each packet is routed through tun0 → smoltcp
    // → SOCKS5 → echo server.  The multi-target v6 test pauses briefly between
    // targets so the previous flow's teardown (and its smoltcp ip_addrs
    // registration) completes — this is what proves the tunnel does not leak
    // v6 address-list slots.
    use std::io::{Read, Write};
    for (i, target) in targets.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let addr = if target.contains(':') {
            // IPv6 literal: needs brackets for ToSocketAddrs.
            format!("[{target}]:{echo_port}")
        } else {
            format!("{target}:{echo_port}")
        };
        let stream = match std::net::TcpStream::connect(&addr) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("child: connect #{i} {addr} failed: {e}");
                return 1;
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .ok();

        let mut s = stream;
        if s.write_all(b"hello-tun").is_err() {
            eprintln!("child: write #{i} failed");
            return 1;
        }
        let mut resp = [0u8; 9];
        if let Err(e) = s.read_exact(&mut resp) {
            eprintln!("child: read_exact #{i} failed: {e}");
            return 1;
        }
        if &resp != b"hello-tun" {
            eprintln!("child: wrong echo #{i}: {resp:?}");
            return 1;
        }
    }

    drop(tun);
    0
}

// ─── Shared test setup ────────────────────────────────────────────────────────

/// Spawn a clone child in a new user+net namespace, run the tunnel in the
/// parent, and wait for the child to finish.
///
/// `fake_hostname` is the hostname mapped to `100.0.0.1` in the DnsMap.
/// When the child connects to `100.0.0.1:<echo_port>`, smoltcp resolves the
/// fake IP to `fake_hostname` and passes it to the SOCKS5 proxy as a domain
/// CONNECT.  The SOCKS5 proxy resolves `fake_hostname` to the echo server.
fn run_tunnel_test(fake_hostname: &str) -> WaitStatus {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (echo_port, _echo_hits) = rt.block_on(helpers::echo_server());
    let socks_hits = Arc::new(AtomicU32::new(0));
    let socks_port = rt.block_on(helpers::socks5_server(None, socks_hits.clone()));
    run_tunnel_with_chain(fake_hostname, echo_port, vec![socks_entry(socks_port)])
}

/// Shared tunnel-test driver: run the parent-side tunnel over the given
/// proxy chain and wait for the clone child (which echoes through the TUN to
/// `echo_port`) to exit.  `fake_hostname` is mapped to `100.0.0.1` in the
/// DnsMap; the relay resolves the fake IP back to it and CONNECTs through
/// the chain.
fn run_tunnel_with_chain(
    fake_hostname: &str,
    echo_port: u16,
    proxies: Vec<ProxyEntry>,
) -> WaitStatus {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let (parent_sock, child_sock) = UnixDatagram::pair().unwrap();
    let uid = Uid::current();
    let gid = Gid::current();

    // Clone child into new user+net namespace.
    // `clone(2)` takes an `FnMut`, so we wrap the non-Copy socket in an Option
    // and take it on first (and only) invocation.
    let mut stack = vec![0u8; 4 * 1024 * 1024];
    let mut child_sock_opt = Some(child_sock);
    let mut targets_opt = Some(vec!["100.0.0.1".to_string()]);
    let child_pid = unsafe {
        nix::sched::clone(
            Box::new(move || {
                let sock = child_sock_opt
                    .take()
                    .expect("clone callback called more than once");
                let targets = targets_opt
                    .take()
                    .expect("clone callback called more than once");
                child_run(sock, uid, gid, echo_port, targets, false)
            }),
            &mut stack,
            CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWUSER,
            Some(nix::libc::SIGCHLD),
        )
        .expect("clone(2) failed — is kernel.unprivileged_userns_clone=1?")
    };

    // Receive the TUN fd from the child.
    let mut dummy = [0u8; 1];
    let mut raw_fds = [-1i32; 1];
    parent_sock
        .recv_with_fd(&mut dummy, &mut raw_fds)
        .expect("recv_with_fd");
    assert!(raw_fds[0] >= 0, "received valid TUN fd from child");

    // Set O_NONBLOCK so the smoltcp poll loop doesn't block.
    {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        let current = OFlag::from_bits_truncate(fcntl(raw_fds[0], FcntlArg::F_GETFL).unwrap());
        fcntl(raw_fds[0], FcntlArg::F_SETFL(current | OFlag::O_NONBLOCK)).unwrap();
    }
    // SAFETY: `raw_fds[0]` is a fresh fd received via sendfd; we have exclusive ownership.
    let tun_file = unsafe { std::fs::File::from_raw_fd(raw_fds[0]) };

    // DnsMap: 100.0.0.1 → fake_hostname
    // 100.x.x.x is unicast (not multicast like 100.x.x.x) so the kernel will
    // route it through the TUN default gateway.  The relay task translates the
    // fake IP back to `fake_hostname` and sends a domain-type CONNECT to SOCKS5.
    let dns_map = DnsMap::new(100);
    dns_map.get_or_alloc(fake_hostname).unwrap(); // 100.0.0.1

    let chain_len = proxies.len();
    let config = TunnelConfig {
        chain: ChainConfig {
            chain_type: ChainType::Strict,
            chain_len,
            proxies,
            chain_retries: 3,
            connect_timeout: Duration::from_secs(8),
            localnets: vec![],
            dnats: vec![],
            tls_skip_verify: false,
            proxy_dead_threshold: 0,
        },
        dns_map,
        tun_ip: "10.99.0.2".parse().unwrap(), // smoltcp side of the /30
        prefix_len: 30,
        dns_ip: None,
    };

    let tunnel = ProxyChainTunnel::new(config);
    let _thread = tunnel.spawn(tun_file, rt.handle().clone());

    // Signal the child: tunnel is ready, go ahead and connect.
    parent_sock.send(&[1u8]).unwrap();

    waitpid(child_pid, None).unwrap()
}

// ─── T-29: Tunnel relays TCP data end-to-end ─────────────────────────────────

#[test]
fn test_tunnel_relays_tcp() {
    // Use "127.0.0.1" as the hostname so the SOCKS5 proxy can reach the echo
    // server via a direct numeric-IP connection.
    match run_tunnel_test("127.0.0.1") {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
}

// ─── T-29b: Tunnel relays through a multi-hop chain ─────────────────────────

#[test]
fn test_tunnel_relays_tcp_two_hop() {
    // The tunnel's ChainEngine wiring with MORE than one hop: child → TUN →
    // smoltcp → SOCKS5-A → SOCKS5-B → echo.  Both servers must each receive
    // exactly one CONNECT; a single contact would prove a bypass (the relayed
    // stream never traversing the full chain).
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (echo_port, _echo_hits) = rt.block_on(helpers::echo_server());
    let hits_a = Arc::new(AtomicU32::new(0));
    let hits_b = Arc::new(AtomicU32::new(0));
    let port_a = rt.block_on(helpers::socks5_server(None, hits_a.clone()));
    let port_b = rt.block_on(helpers::socks5_server(None, hits_b.clone()));
    let status = run_tunnel_with_chain(
        "127.0.0.1",
        echo_port,
        vec![socks_entry(port_a), socks_entry(port_b)],
    );
    match status {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        1,
        "hop 1 must be contacted exactly once"
    );
    assert_eq!(
        hits_b.load(Ordering::SeqCst),
        1,
        "hop 2 must be contacted exactly once"
    );
}

// ─── T-29c: A dead middle hop surfaces as a fast error, not a hang ──────────

#[test]
fn test_tunnel_chain_failure_surfaces() {
    // Chain [A, dead] where "dead" is a closed loopback port.  smoltcp
    // completes the TCP handshake immediately (the relay only spawns once
    // the socket is ESTABLISHED), so the child's connect() SUCCEEDS — the
    // dead hop must surface at the READ stage as a fast RST (relay error →
    // sock.abort → ECONNRESET), never as the 10 s read timeout, and never as
    // a silent success.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (echo_port, _echo_hits) = rt.block_on(helpers::echo_server());
    let hits_a = Arc::new(AtomicU32::new(0));
    let port_a = rt.block_on(helpers::socks5_server(None, hits_a.clone()));
    let dead = closed_port();

    let start = std::time::Instant::now();
    let status = run_tunnel_with_chain(
        "127.0.0.1",
        echo_port,
        vec![socks_entry(port_a), socks_entry(dead)],
    );
    let elapsed = start.elapsed();
    match status {
        WaitStatus::Exited(_, 0) => panic!("child must NOT succeed through a dead chain"),
        WaitStatus::Exited(_, 1) => {}
        other => panic!("child failed unexpectedly: {other:?}"),
    }
    assert!(
        elapsed < Duration::from_secs(5),
        "dead hop must fail fast, took {elapsed:?} — a 10 s read timeout would mask the RST"
    );
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        1,
        "hop 1 must still be contacted exactly once"
    );
}

// ─── T-29d: QUIC inner hop through the real TUN datapath ────────────────────

#[test]
fn test_tunnel_relays_tcp_quic_inner_hop() {
    // The headline ask end-to-end: an inner QUIC (Hysteria2) hop riding the
    // stream the preceding SOCKS5 hop relayed, driven through the real
    // smoltcp → relay → ChainEngine datapath — not just the chain engine in
    // isolation.  Child → TUN → smoltcp → SOCKS5-A → framed-Hy2 → echo.
    // `hits_a == 1` re-asserts the no-bypass contract at the tunnel level: a
    // fresh local UDP socket for the QUIC hop would bypass A entirely.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (echo_port, _echo_hits) = rt.block_on(helpers::echo_server());
    let hits_a = Arc::new(AtomicU32::new(0));
    let port_a = rt.block_on(helpers::socks5_server(None, hits_a.clone()));
    let hy2_port = rt.block_on(helpers::start_hysteria2_server_framed("tunpw"));
    let status = run_tunnel_with_chain(
        "127.0.0.1",
        echo_port,
        vec![socks_entry(port_a), hy2_proxy(hy2_port, "tunpw")],
    );
    match status {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        1,
        "inner QUIC hop must not bypass hop 1"
    );
}

// ─── T-31: Tunnel relays IPv6 end-to-end through the TUN ────────────────────

#[test]
fn test_tunnel_relays_tcp_v6() {
    // IPv6 mirror of T-29/T-30: the child gets fd00::1/64 + a default v6 route
    // through tun0 and connects to the fake v6 fd00::3, which the parent maps
    // back to "localhost" (domain CONNECT to SOCKS5).  Proves the full v6
    // fake-IP path: child netns → TUN → smoltcp v6 → DnsMap v6 → SOCKS5.
    match run_tunnel_test_v6(&["localhost"], "127.0.0.1:0") {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
}

// ─── T-32: v6 address-list slots are reclaimed (no leak) ────────────────────

#[test]
fn test_tunnel_v6_no_slot_leak() {
    // 9 sequential connections to distinct fake v6 dsts (fd00::3..fd00::9,
    // then fd00::a and fd00::b — hex!), each flow fully closed before the next (the child sleeps 100 ms between
    // targets so teardown — and the unregistration of the previous dst —
    // completes).  smoltcp's ip_addrs list is small and fixed: with the
    // iface-max-addr-count-8 feature it holds 2 static + 6 dynamic /128
    // slots, so any leaked registration (abandoned handshake, or a flow whose
    // teardown never unregisters its dst) would exhaust the pool by the 7th
    // target and fail that connection.  Fake hostnames are numeric loopback
    // IPs so the test SOCKS5 server reaches the echo server (bound on
    // 0.0.0.0) without any DNS dependency.
    let hosts: Vec<String> = (1..=9).map(|i| format!("127.0.0.{i}")).collect();
    let hosts: Vec<&str> = hosts.iter().map(|s| s.as_str()).collect();
    match run_tunnel_test_v6(&hosts, "0.0.0.0:0") {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
}

// ─── Shared v6 test setup ────────────────────────────────────────────────────

/// v6 flavour of [`run_tunnel_test`]: the child additionally configures
/// `fd00::1/64` and a default v6 route on tun0, then connects to the fake v6
/// `fd00::3 + i` for each `fake_hostnames[i]` instead of `100.0.0.1`.
fn run_tunnel_test_v6(fake_hostnames: &[&str], echo_bind: &str) -> WaitStatus {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (echo_port, _echo_hits) = rt.block_on(helpers::echo_server_on(echo_bind));
    let socks_hits = Arc::new(AtomicU32::new(0));
    let socks_port = rt.block_on(helpers::socks5_server(None, socks_hits.clone()));

    let (parent_sock, child_sock) = UnixDatagram::pair().unwrap();
    let uid = Uid::current();
    let gid = Gid::current();

    let mut stack = vec![0u8; 4 * 1024 * 1024];
    let mut child_sock_opt = Some(child_sock);
    let mut targets_opt = Some(
        (0..fake_hostnames.len())
            // NOTE: hex formatting — "fd00::10" would parse as 0x10 (16),
            // not index 10; DnsMap allocates fd00::<index in hex>.
            .map(|i| format!("fd00::{:x}", i + 3))
            .collect::<Vec<_>>(),
    );
    let child_pid = unsafe {
        nix::sched::clone(
            Box::new(move || {
                let sock = child_sock_opt
                    .take()
                    .expect("clone callback called more than once");
                let targets = targets_opt
                    .take()
                    .expect("clone callback called more than once");
                child_run(sock, uid, gid, echo_port, targets, true)
            }),
            &mut stack,
            CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWUSER,
            Some(nix::libc::SIGCHLD),
        )
        .expect("clone(2) failed — is kernel.unprivileged_userns_clone=1?")
    };

    // Receive the TUN fd from the child.
    let mut dummy = [0u8; 1];
    let mut raw_fds = [-1i32; 1];
    parent_sock
        .recv_with_fd(&mut dummy, &mut raw_fds)
        .expect("recv_with_fd");
    assert!(raw_fds[0] >= 0, "received valid TUN fd from child");

    // Set O_NONBLOCK so the smoltcp poll loop doesn't block.
    {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        let current = OFlag::from_bits_truncate(fcntl(raw_fds[0], FcntlArg::F_GETFL).unwrap());
        fcntl(raw_fds[0], FcntlArg::F_SETFL(current | OFlag::O_NONBLOCK)).unwrap();
    }
    // SAFETY: `raw_fds[0]` is a fresh fd received via sendfd; we have exclusive ownership.
    let tun_file = unsafe { std::fs::File::from_raw_fd(raw_fds[0]) };

    // DnsMap: fd00::3+i → fake_hostnames[i].  v6 fake IPs are
    // `fd00::0:0:0:<n>`; indices 0-2 are consumed first so the first real
    // hostname lands on fd00::3 — clear of fd00:: (network address),
    // fd00::1 (child tun0) and fd00::2 (smoltcp's own address).
    let dns_map = DnsMap::new(100);
    for i in 0..3 {
        dns_map.get_or_alloc_v6(&format!("dummy-{i}")).unwrap();
    }
    let fake_v6s: Vec<std::net::Ipv6Addr> = fake_hostnames
        .iter()
        .map(|h| dns_map.get_or_alloc_v6(h).unwrap())
        .collect();
    assert_eq!(
        fake_v6s[0],
        "fd00::3".parse::<std::net::Ipv6Addr>().unwrap(),
        "fake v6 must be fd00::3"
    );

    let config = TunnelConfig {
        chain: ChainConfig {
            chain_type: ChainType::Strict,
            proxies: vec![ProxyEntry {
                proxy_type: ProxyType::Socks5,
                addr: "127.0.0.1".parse().unwrap(),
                port: socks_port,
                username: None,
                password: None,
                extra: IndexMap::new(),
            }],
            chain_len: 1,
            chain_retries: 3,
            connect_timeout: Duration::from_secs(8),
            localnets: vec![],
            dnats: vec![],
            tls_skip_verify: false,
            proxy_dead_threshold: 0,
        },
        dns_map,
        tun_ip: "10.99.0.2".parse().unwrap(), // smoltcp side of the /30
        prefix_len: 30,
        dns_ip: None,
    };

    let tunnel = ProxyChainTunnel::new(config);
    let _thread = tunnel.spawn(tun_file, rt.handle().clone());

    // Signal the child: tunnel is ready, go ahead and connect.
    parent_sock.send(&[1u8]).unwrap();

    waitpid(child_pid, None).unwrap()
}

// ─── T-30: Fake-IP → hostname forwarding ─────────────────────────────────────

#[test]
fn test_flow_resolves_fake_ip_to_hostname() {
    // Use "localhost" so the SOCKS5 server receives a domain-type CONNECT
    // (not a numeric IP), proving that the DnsMap lookup triggered hostname
    // forwarding rather than raw IP forwarding.
    match run_tunnel_test("localhost") {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("child failed: {other:?}"),
    }
}

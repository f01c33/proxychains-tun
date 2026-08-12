//! End-to-end smoke test of the real `proxychains-tun` binary.
//!
//! This exercises the one layer no other test covers: `src/main.rs` glue.  The
//! harness tunnel tests run the tunnel crate in-process with `ip`-based child
//! setup, and the netlink tests assert `child_setup`'s syscall-level building
//! blocks — but nothing drives the actual binary through a real config:
//!
//!  1. config → `ChainConfig` → `DnsMap` wiring (`to_chain_config`),
//!  2. the real `child_setup` sequence (TUN fd handoff over a Unix socket,
//!     netlink address/route config, resolv.conf bind-mount),
//!  3. `fork`/`clone` + `execvp` of the child command.
//!
//! The test is skipped at runtime unless `RUN_BINARY_E2E=1` is set, because it
//! requires `CLONE_NEWUSER|CLONE_NEWNET` and access to `/dev/net/tun`.  Run with:
//!
//! ```sh
//! RUN_BINARY_E2E=1 cargo test -p proxychains-tun --test binary_e2e -- --nocapture
//! ```
//! Flow: a local SOCKS5 proxy + TCP echo server run in the test process; the
//! child command (`python3`) resolves `e2e.test` through the binary's fake DNS
//! (169.254.42.53, injected via the resolv.conf bind-mount), gets a fake IP,
//! connects through the TUN; the tunnel maps the fake IP back to `e2e.test`
//! and the SOCKS5 proxy CONNECTs to it — the test double resolves `e2e.test`
//! to 127.0.0.1 like the harness's numeric fake hostnames (the child's own
//! resolver never sees that mapping; it goes through the intercept server).

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FAKE_HOST: &str = "e2e.test";

/// A minimal SOCKS5 proxy (no-auth) with a hit counter; CONNECTs to the target.
async fn socks5_proxy(hits: Arc<AtomicU32>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut v = [0u8; 2];
                if client.read_exact(&mut v).await.is_err() || v[0] != 5 {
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
                if client.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                if req[0] != 5 || req[1] != 1 {
                    return;
                }
                let target: String = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut ip).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!("{}:{}", Ipv4Addr::from(ip), u16::from_be_bytes(port))
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut host).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        // The test double resolves the fake target hostname to
                        // loopback — the same role a real upstream proxy's DNS
                        // would play for a real hostname.
                        let host = String::from_utf8(host).unwrap();
                        let host = if host == FAKE_HOST {
                            "127.0.0.1".to_string()
                        } else {
                            host
                        };
                        format!("{}:{}", host, u16::from_be_bytes(port))
                    }
                    4 => {
                        let mut ip = [0u8; 16];
                        let mut port = [0u8; 2];
                        if client.read_exact(&mut ip).await.is_err()
                            || client.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "[{}]:{}",
                            std::net::Ipv6Addr::from(ip),
                            u16::from_be_bytes(port)
                        )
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

/// A TCP echo server that increments a hit counter and echoes a single line.
async fn echo_server() -> (u16, Arc<AtomicU32>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let h2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            h2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, hits)
}

/// Verify the chain engine / tunnel wiring chooses exactly one hop and that a
/// bypass would leave the counter at zero.
#[tokio::test]
async fn binary_e2e_socks5_echo_through_tun() {
    if std::env::var("RUN_BINARY_E2E").as_deref() != Ok("1") {
        eprintln!("skipping: RUN_BINARY_E2E not set");
        return;
    }

    let _tempdir = tempfile::tempdir().expect("tempdir");
    let conf_path = _tempdir.path().join("proxychains.conf");

    let socks_hits = Arc::new(AtomicU32::new(0));
    let (echo_port, echo_hits) = echo_server().await;
    let socks_port = socks5_proxy(socks_hits.clone()).await;

    std::fs::write(
        &conf_path,
        format!("strict_chain\n[ProxyList]\nsocks5 127.0.0.1 {socks_port}\n"),
    )
    .expect("write config");

    // The child (inside the private netns) resolves e2e.test through the
    // binary's intercept DNS (169.254.42.53), connects to the fake IP, sends
    // "ping", and expects the echo server's "ping" back — then exits 0.  A
    // leak (connect bypassing the chain, or a DNS bypass) breaks this.
    let child_code = format!(
        r#"import socket, sys
s = socket.create_connection(("{FAKE_HOST}", {echo_port}), timeout=10)
s.sendall(b"ping")
d = s.recv(16)
sys.exit(0 if d == b"ping" else 1)
"#
    );

    let bin = env!("CARGO_BIN_EXE_proxychains-tun");
    let out = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new(bin)
            .args(["-f"])
            .arg(&conf_path)
            .args(["-l", "error", "--", "/usr/sbin/python3", "-c", &child_code])
            .output(),
    )
    .await
    .expect("binary timed out after 90s")
    .expect("spawn binary");

    assert!(
        out.status.success(),
        "binary exited with {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The chain MUST have been traversed exactly once (no bypass).
    assert_eq!(
        socks_hits.load(Ordering::SeqCst),
        1,
        "socks5 proxy hit count"
    );
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1, "echo server hit count");
}

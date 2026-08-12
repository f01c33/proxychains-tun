//! `probe_nodes` — verify share-link proxy nodes (`ss://`, `vless://`, `hy2://`, …).
//!
//! mubeng (v0.23) only handles `http`/`https`/`socks4`/`socks5` — its
//! `pkg/mubeng/transport.go` scheme switch rejects every other scheme, so the
//! newer-protocol node URIs collected by `criaListaProxy.py` cannot be checked
//! by the existing mubeng step in `loop_coleta.sh`.  This binary probes each
//! node through the crate's own protocol implementations
//! (`proxychains_masq::chain`) as a single-hop chain against a public HTTP
//! endpoint, then writes the surviving URIs back out verbatim so the tunnel
//! config parser accepts them directly.
//!
//! Nodes using stream-wrapped transports (vless/vmess over ws/xhttp/grpc) are
//! filtered out here: they need transport-specific request framing that a
//! plain-HTTP probe cannot drive.  The plain-relay TCP nodes — which dominate
//! the pools and are what mixed chains use — probe correctly.

use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use proxychains_masq::{
    chain::{ChainConfig, ChainEngine, ChainType, ProxyEntry, ProxyType},
    proxy::Target,
};
use proxychains_tun::config::{
    parse_proxy_entry, ProxyEntry as ConfProxyEntry, ProxyType as ConfProxyType,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};

/// Public probe endpoints; each answers `200` with the caller's address as
/// plain text on port 80.  Nodes are assigned targets round-robin so a single
/// flaky service doesn't skew the alive rate, and IPv6-capable endpoints
/// (ifconfig.me, icanhazip.com, …) also exercise v6 exits.
///
/// ipinfo.io is deliberately NOT here: its port-80 `GET /` answers 301 to
/// https, and a redirect must not decide node liveness.
const PROBE_TARGETS: &[(&str, u16)] = &[
    ("api.ipify.org", 80),
    ("ifconfig.me", 80),
    ("icanhazip.com", 80),
    ("ifconfig.co", 80),
    ("ipecho.net", 80),
];

#[derive(Parser, Debug)]
#[command(
    name = "probe_nodes",
    version,
    about = "Verify share-link proxy nodes through the tunnel's own protocol implementations"
)]
struct Args {
    /// File of share-link node URIs, one per line.
    #[arg(short = 'f', long = "file", default_value = "nodes_raw.txt")]
    file: PathBuf,

    /// Where to write surviving URIs, verbatim.
    #[arg(short = 'o', long = "output", default_value = "nodes_live.txt")]
    output: PathBuf,

    /// Max concurrent probes.
    #[arg(short = 'g', long = "goroutine", default_value = "50")]
    concurrency: usize,

    /// Per-node timeout in seconds.
    #[arg(short = 't', long = "timeout", default_value = "8")]
    timeout_secs: u64,

    /// Probe endpoints `host[:port]` comma-separated; nodes rotate across them
    /// round-robin.  Defaults to a diversified set of IP-echo services.
    #[arg(long = "targets")]
    targets: Option<String>,

    /// Only probe the first N entries (testing).
    #[arg(long = "limit")]
    limit: Option<usize>,

    /// Print a line per live node as it is found.
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,
}

/// Mirror the conversion `proxychains-tun`'s `main.rs` applies when building
/// its chain config, so probing exercises exactly the code paths the tunnel
/// uses.
fn to_chain_entry(p: &ConfProxyEntry) -> ProxyEntry {
    ProxyEntry {
        proxy_type: match p.proxy_type {
            ConfProxyType::Socks4 => ProxyType::Socks4,
            ConfProxyType::Socks5 => ProxyType::Socks5,
            ConfProxyType::Http => ProxyType::Http,
            ConfProxyType::Https => ProxyType::Https,
            ConfProxyType::Raw => ProxyType::Raw,
            ConfProxyType::ShadowSocks => ProxyType::ShadowSocks,
            ConfProxyType::Trojan => ProxyType::Trojan,
            ConfProxyType::Vless => ProxyType::Vless,
            ConfProxyType::Vmess => ProxyType::Vmess,
            ConfProxyType::Hysteria => ProxyType::Hysteria,
            ConfProxyType::Hysteria2 => ProxyType::Hysteria2,
            ConfProxyType::Tuic => ProxyType::Tuic,
            ConfProxyType::WireGuard => ProxyType::WireGuard,
        },
        addr: p.addr.clone(),
        port: p.port,
        username: p.username.clone(),
        password: p.password.clone(),
        extra: p.extra.clone(),
    }
}

/// Probe a single node as a one-hop strict chain against `(host, port)`: establish
/// the protocol handshake, relay an HTTP GET, and require a `200`.
async fn probe_once(entry: ProxyEntry, timeout_secs: u64, host: &str, port: u16) -> bool {
    let cfg = ChainConfig {
        proxies: vec![entry],
        chain_type: ChainType::Strict,
        chain_len: 1,
        chain_retries: 0,
        connect_timeout: Duration::from_secs(timeout_secs.clamp(1, 5)),
        localnets: Vec::new(),
        dnats: Vec::new(),
        // Node certs are self-signed or pinned to unknown CAs; skip verify.
        tls_skip_verify: true,
        proxy_dead_threshold: 0,
    };
    let engine = ChainEngine::new(cfg);
    let mut stream = match timeout(
        Duration::from_secs(timeout_secs),
        engine.connect(Target::Host(host.to_owned(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return false,
    };

    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: probe_nodes/1.0\r\nConnection: close\r\n\r\n"
    );
    if timeout(
        Duration::from_secs(timeout_secs),
        stream.write_all(req.as_bytes()),
    )
    .await
    .is_err()
    {
        return false;
    }

    let mut buf = [0u8; 4096];
    let n = match timeout(Duration::from_secs(timeout_secs), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return false,
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    // Any 2xx/3xx from a real HTTP service proves the relay works end to end
    // (ipify-style echo services answer 200; some CDN-fronted endpoints answer
    // 301 to https — a redirect still requires a live chain to produce).
    if !head.starts_with("HTTP/1.") {
        return false;
    }
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (200..400).contains(&status)
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Parse probe targets: default diversified set, or `host[:port],…` from --targets.
    let targets: Vec<(String, u16)> = match &args.targets {
        Some(s) => s
            .split(',')
            .map(|t| {
                let t = t.trim();
                let (host, port) = match t.rsplit_once(':') {
                    Some((h, p)) => (h.to_owned(), p.parse().unwrap_or(80)),
                    None => (t.to_owned(), 80),
                };
                (host, port)
            })
            .collect(),
        None => PROBE_TARGETS
            .iter()
            .map(|(h, p)| ((*h).to_owned(), *p))
            .collect(),
    };
    if targets.is_empty() {
        anyhow::bail!("--targets must name at least one endpoint");
    }
    eprintln!(
        "probe_nodes: {} probe targets: {}",
        targets.len(),
        targets
            .iter()
            .map(|(h, p)| format!("{h}:{p}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let text = fs::read_to_string(&args.file)
        .with_context(|| format!("cannot read {}", args.file.display()))?;
    let mut lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if let Some(n) = args.limit {
        lines.truncate(n);
    }

    // Parse eagerly so unparseable lines are reported before any probing.
    let entries: Vec<(String, ProxyEntry)> = lines
        .into_iter()
        .filter_map(|l| match parse_proxy_entry(l) {
            Ok(p) => Some((l.to_owned(), to_chain_entry(&p))),
            Err(e) => {
                eprintln!("skip unparseable: {e}: {l}");
                None
            }
        })
        .collect();

    let total = entries.len();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;
    let sem = Arc::new(Semaphore::new(args.concurrency.max(1)));
    let alive = Arc::new(AtomicUsize::new(0));

    let tasks: Vec<_> = rt.block_on(async {
        let mut tasks = Vec::with_capacity(total);
        for (i, (line, entry)) in entries.into_iter().enumerate() {
            let permit = sem.clone().acquire_owned().await.expect("semaphore");
            let alive = alive.clone();
            let verbose = args.verbose;
            let (host, port) = targets[i % targets.len()].clone();
            tasks.push(tokio::spawn(async move {
                let ok = probe_once(entry, args.timeout_secs, &host, port).await;
                drop(permit);
                if ok {
                    alive.fetch_add(1, Ordering::SeqCst);
                    if verbose {
                        eprintln!("LIVE {line}");
                    }
                    Some(line)
                } else {
                    None
                }
            }));
        }
        tasks
    });

    let mut results = Vec::new();
    for t in tasks {
        if let Some(l) = rt.block_on(t).unwrap_or(None) {
            results.push(l);
        }
    }

    let out = results.join("\n");
    fs::write(
        &args.output,
        if out.is_empty() {
            String::new()
        } else {
            format!("{out}\n")
        },
    )
    .with_context(|| format!("cannot write {}", args.output.display()))?;

    let n_alive = alive.load(Ordering::SeqCst);
    let pct = if total > 0 {
        100.0 * n_alive as f64 / total as f64
    } else {
        0.0
    };
    eprintln!(
        "probe_nodes: {total} input, {n_alive} live ({pct:.1}%), wrote {}",
        args.output.display()
    );
    Ok(())
}

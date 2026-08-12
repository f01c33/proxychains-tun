use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use futures::StreamExt as _;
use indexmap::IndexMap;
use rand::{rngs::OsRng, seq::SliceRandom};
use tokio::{net::TcpStream, time::timeout};

use crate::proxy::{
    http, https, hysteria, hysteria2, raw, shadowsocks, socks4, socks5, trojan, tuic, vless, vmess,
    wireguard, BoxStream, Target,
};

// ─── Public types re-exported from config ─────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainType {
    Strict,
    Dynamic,
    Random,
    RoundRobin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyType {
    Socks4,
    Socks5,
    Http,
    /// HTTP CONNECT over TLS.  Whether to verify the proxy certificate is
    /// controlled by [`ChainConfig::tls_skip_verify`].
    Https,
    Raw,
    ShadowSocks,
    Trojan,
    Vless,
    Vmess,
    Hysteria,
    Hysteria2,
    Tuic,
    WireGuard,
}

/// A single proxy in the chain.
#[derive(Debug, Clone)]
pub struct ProxyEntry {
    pub proxy_type: ProxyType,
    /// Hostname or IP address string.  Resolved to an IP lazily at connect time.
    pub addr: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub extra: IndexMap<String, String>,
}

/// A localnet exclusion rule.
#[derive(Debug, Clone)]
pub struct LocalNet {
    pub addr: IpAddr,
    pub mask_v4: Option<Ipv4Addr>,
    pub prefix_v6: Option<u8>,
    pub port: Option<u16>,
}

/// A DNAT rewrite rule.
#[derive(Debug, Clone)]
pub struct DnatRule {
    pub orig_addr: Ipv4Addr,
    pub orig_port: Option<u16>,
    pub new_addr: Ipv4Addr,
    pub new_port: Option<u16>,
}

/// Configuration for [`ChainEngine`].
#[derive(Debug, Clone)]
pub struct ChainConfig {
    pub proxies: Vec<ProxyEntry>,
    pub chain_type: ChainType,
    /// Number of proxies to use per connection (for Random / RoundRobin).
    pub chain_len: usize,
    /// How many times to retry with a new chain selection after total failure.
    ///
    /// Only applies to `Random` and `RoundRobin` chains, which select a subset
    /// of proxies each attempt.  `Strict` and `Dynamic` already try every proxy
    /// in the list, so retrying would repeat the same sequence.
    pub chain_retries: usize,
    pub connect_timeout: Duration,
    pub localnets: Vec<LocalNet>,
    pub dnats: Vec<DnatRule>,
    /// When `true`, TLS certificate validation is skipped for all HTTPS proxies.
    ///
    /// Controlled by the `--tls-skip-verify` CLI flag.  Defaults to `false`.
    pub tls_skip_verify: bool,
    /// Number of failures before a proxy is excluded from chain selection.
    ///
    /// A proxy that fails (TCP connect or protocol handshake) this many times
    /// across all connections is marked dead and skipped.  Set to `0` to
    /// disable the dead-proxy filter entirely.  Default: 3.
    pub proxy_dead_threshold: usize,
}

impl Default for ChainConfig {
    fn default() -> Self {
        ChainConfig {
            proxies: Vec::new(),
            chain_type: ChainType::Dynamic,
            chain_len: 1,
            chain_retries: 10,
            connect_timeout: Duration::from_secs(5),
            localnets: Vec::new(),
            dnats: Vec::new(),
            tls_skip_verify: false,
            proxy_dead_threshold: 3,
        }
    }
}

/// How many proxies are raced in parallel per outer-loop attempt for
/// single-hop `random` / `round-robin` chains.
///
/// With 8-second timeouts per dead server, `RACE_WIDTH = 8` lets one
/// outer-loop iteration scan 8 candidates simultaneously in ≈8 s instead
/// of the ≈64 s a sequential pass would take.
const RACE_WIDTH: usize = 8;

// ─── ChainEngine ─────────────────────────────────────────────────────────────

/// Routes outbound TCP connections through a configurable chain of proxies.
pub struct ChainEngine {
    config: ChainConfig,
    /// Shared offset for round-robin mode.
    rr_offset: AtomicUsize,
    /// Stable index mapping `(addr, port)` → position in `config.proxies`.
    /// Built once at construction; never mutated after that.
    proxy_index: HashMap<(String, u16), usize>,
    /// Per-proxy failure counters, indexed by position in `config.proxies`.
    ///
    /// Using atomics instead of a `RwLock<HashMap>` means `live_proxy_refs`
    /// can read all counters with plain `Relaxed` loads — no lock acquisition,
    /// no hash computation per proxy.  Eventual consistency is sufficient:
    /// a proxy may receive one extra connection before being excluded, which
    /// is an acceptable trade-off for the throughput gain.
    failure_counts: Vec<AtomicUsize>,
}

impl ChainEngine {
    /// Create a new engine from `config`.
    pub fn new(config: ChainConfig) -> Self {
        let proxy_index: HashMap<(String, u16), usize> = config
            .proxies
            .iter()
            .enumerate()
            .map(|(i, p)| ((p.addr.clone(), p.port), i))
            .collect();
        let failure_counts = (0..config.proxies.len())
            .map(|_| AtomicUsize::new(0))
            .collect();
        ChainEngine {
            config,
            rr_offset: AtomicUsize::new(0),
            proxy_index,
            failure_counts,
        }
    }

    /// Return the current round-robin offset without advancing it.
    ///
    /// Useful for inspection and benchmarking; the value may change
    /// concurrently and is only a snapshot.
    pub fn rr_peek_offset(&self) -> usize {
        self.rr_offset.load(Ordering::Relaxed)
    }

    /// Open a connection to `target` through the proxy chain.
    ///
    /// If the target matches a `localnet` rule, a direct connection is made.
    /// DNAT rewrites are applied before localnet and proxy selection.
    ///
    /// For `Random` and `RoundRobin` chains, the selection is retried up to
    /// `chain_retries` additional times (with a fresh random/rotating slice
    /// each attempt) before giving up.
    ///
    /// Returns a [`BoxStream`] so that TLS-wrapped hops (HTTPS proxies) and
    /// plain TCP hops share the same return type.
    pub async fn connect(&self, target: Target) -> Result<BoxStream> {
        let target = self.apply_dnat(target);

        if self.is_localnet(&target) {
            return self.direct_connect(&target).await;
        }

        // Strict / Dynamic iterate all proxies internally, so a second attempt
        // would repeat the same sequence — no benefit.
        let max_attempts = match self.config.chain_type {
            ChainType::Strict | ChainType::Dynamic => 1,
            ChainType::Random | ChainType::RoundRobin => 1 + self.config.chain_retries,
        };

        let mut last_err = anyhow::anyhow!("no proxies configured");
        for attempt in 0..max_attempts {
            let result = match self.config.chain_type {
                ChainType::Strict => self.connect_strict(target.clone()).await,
                ChainType::Dynamic => self.connect_dynamic(target.clone()).await,
                ChainType::Random => self.connect_random(target.clone()).await,
                ChainType::RoundRobin => self.connect_round_robin(target.clone()).await,
            };
            match result {
                Ok(s) => return Ok(s),
                Err(e) => {
                    if attempt + 1 < max_attempts {
                        tracing::debug!(
                            "chain attempt {} failed ({e:#}), retrying with new selection",
                            attempt + 1
                        );
                    }
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    // ── Chain modes ───────────────────────────────────────────────────────────

    async fn connect_strict(&self, target: Target) -> Result<BoxStream> {
        // All proxies must be online — bypass the dead-proxy pre-filter so that
        // a historically-marked proxy is still attempted (and causes failure if
        // it truly is down).
        let refs: Vec<&ProxyEntry> = self.config.proxies.iter().collect();
        if refs.is_empty() {
            bail!("strict_chain: no proxies configured");
        }
        // Single fixed attempt through every proxy in order — no fallback.
        self.try_proxy_chain(&refs, target, "strict")
            .await
            .context("strict_chain")
    }

    async fn connect_dynamic(&self, target: Target) -> Result<BoxStream> {
        let refs = self.live_proxy_refs();
        if refs.is_empty() {
            bail!("dynamic_chain: no proxies configured");
        }
        // All live proxies are chained in order.  When the first-hop TCP connect
        // fails the anchor advances by one, skipping that dead proxy while keeping
        // every remaining proxy in the chain.  At least one proxy must be reachable.
        let mut last_err = anyhow::anyhow!("all proxies unreachable");
        for anchor in 0..refs.len() {
            let window = &refs[anchor..];
            match self
                .try_proxy_chain(window, target.clone(), "dynamic")
                .await
            {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e,
            }
        }
        Err(last_err).context("dynamic_chain")
    }

    async fn connect_random(&self, target: Target) -> Result<BoxStream> {
        let chain_len = self.config.chain_len.max(1);
        let pool = self.live_proxy_refs();
        if pool.len() < chain_len {
            bail!(
                "random_chain: need {chain_len} proxies, only {} available (live)",
                pool.len()
            );
        }

        if chain_len > 1 {
            // Multi-hop: self-routed protocols (QUIC, WireGuard) can only be
            // the FIRST hop — hops 2.. are drawn from the non-self-routed
            // pool automatically (the user has no control over a randomized
            // order, so a QUIC hop must never be picked for a later position).
            let selected = select_random_chain(&pool, chain_len)?;
            return self
                .try_proxy_chain(&selected, target, "random")
                .await
                .context("random_chain");
        }

        // Single-hop: race up to RACE_WIDTH candidates simultaneously and
        // return the first success.  This amortises the per-dead-server timeout
        // cost across RACE_WIDTH parallel probes per outer-loop iteration.
        let mut selected = pool;
        selected.shuffle(&mut OsRng);
        selected.truncate(RACE_WIDTH);
        let mut futs: futures::stream::FuturesUnordered<_> = selected
            .iter()
            .map(|p| self.try_proxy_chain(std::slice::from_ref(p), target.clone(), "random"))
            .collect();
        let mut last_err = anyhow::anyhow!("random_chain: all candidates failed");
        while let Some(result) = futs.next().await {
            match result {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e,
            }
        }
        Err(last_err).context("random_chain")
    }

    async fn connect_round_robin(&self, target: Target) -> Result<BoxStream> {
        let chain_len = self.config.chain_len.max(1);
        let pool = self.live_proxy_refs();
        if pool.is_empty() {
            bail!("round_robin_chain: no proxies");
        }
        let n = pool.len();
        let offset = self.rr_offset.fetch_add(chain_len, Ordering::SeqCst) % n;
        // Position 0 may be any type (QUIC/WireGuard first is valid); hops 2..
        // must be non-self-routed (they dial their own UDP transport), so walk
        // forward from the offset picking only those.
        let mut selected: Vec<&ProxyEntry> = vec![pool[offset]];
        let mut i = (offset + 1) % n;
        while selected.len() < chain_len && i != offset {
            let p = pool[i];
            if !is_self_routed(&p.proxy_type) {
                selected.push(p);
            }
            i = (i + 1) % n;
        }
        if selected.len() < chain_len {
            bail!(
                "round_robin_chain: need {} non-self-routed proxies for hops 2.., only {} available",
                chain_len - 1,
                selected.len() - 1
            );
        }
        self.try_proxy_chain(&selected, target, "round-robin")
            .await
            .context("round_robin_chain")
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Apply DNAT rewrite rules to `target`.
    ///
    /// Returns the rewritten target, or `target` unchanged if no rule matches.
    pub fn apply_dnat(&self, target: Target) -> Target {
        if let Target::Ip(IpAddr::V4(ip), port) = &target {
            for rule in &self.config.dnats {
                if rule.orig_addr == *ip {
                    if let Some(orig_port) = rule.orig_port {
                        if orig_port != *port {
                            continue;
                        }
                    }
                    let new_port = rule.new_port.unwrap_or(*port);
                    return Target::Ip(IpAddr::V4(rule.new_addr), new_port);
                }
            }
        }
        target
    }

    /// Check whether `target` matches any localnet exclusion rule.
    ///
    /// Returns `true` when the connection should bypass the proxy chain and
    /// connect directly.
    pub fn is_localnet(&self, target: &Target) -> bool {
        let (ip, port) = match target {
            Target::Ip(ip, p) => (Some(*ip), *p),
            Target::Host(_, p) => (None, *p),
        };
        let Some(ip) = ip else { return false };

        for ln in &self.config.localnets {
            if let Some(p) = ln.port {
                if p != port {
                    continue;
                }
            }
            match (ip, ln.addr) {
                (IpAddr::V4(tip), IpAddr::V4(laddr)) => {
                    if let Some(mask) = ln.mask_v4 {
                        let t = u32::from(tip);
                        let l = u32::from(laddr);
                        let m = u32::from(mask);
                        if (t & m) == (l & m) {
                            return true;
                        }
                    }
                }
                (IpAddr::V6(tip), IpAddr::V6(laddr)) => {
                    if let Some(prefix) = ln.prefix_v6 {
                        if ipv6_match(tip, laddr, prefix) {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Return references to all proxies that have not been marked dead.
    ///
    /// No locks are acquired: failure counters are read with `Relaxed` atomic
    /// loads.  Falls back to the full proxy list if every proxy is dead, so
    /// callers always have at least one candidate to try.
    pub fn live_proxy_refs(&self) -> Vec<&ProxyEntry> {
        let threshold = self.config.proxy_dead_threshold;
        if threshold == 0 {
            let mut live = Vec::with_capacity(self.config.proxies.len());
            live.extend(self.config.proxies.iter().filter(|p| proxy_config_valid(p)));
            return live;
        }
        // Pre-allocate the full capacity so no realloc occurs when most/all
        // proxies are live (the common case).  The Vec may be slightly over-
        // allocated when some are dead, which is negligible.
        let mut live = Vec::with_capacity(self.config.proxies.len());
        for (i, p) in self.config.proxies.iter().enumerate() {
            if proxy_config_valid(p) && self.failure_counts[i].load(Ordering::Relaxed) < threshold {
                live.push(p);
            }
        }
        if live.is_empty() {
            // All proxies exceeded the threshold; reset failure counts and return
            // valid proxies so the engine can keep working rather than failing forever.
            tracing::debug!("all proxies marked dead — resetting failure counts");
            for count in &self.failure_counts {
                count.store(0, Ordering::Relaxed);
            }
            self.config
                .proxies
                .iter()
                .filter(|p| proxy_config_valid(p))
                .collect()
        } else {
            live
        }
    }

    /// Increment the failure counter for `proxy`.  No-op when `proxy_dead_threshold == 0`.
    ///
    /// Callers may use this to pre-populate the dead-proxy state (e.g. from
    /// persistent storage between process restarts) or to manually evict a
    /// known-bad proxy.
    pub fn record_failure(&self, proxy: &ProxyEntry) {
        if self.config.proxy_dead_threshold == 0 {
            return;
        }
        let Some(&idx) = self.proxy_index.get(&(proxy.addr.clone(), proxy.port)) else {
            return;
        };
        let new_count = self.failure_counts[idx].fetch_add(1, Ordering::Relaxed) + 1;
        if new_count >= self.config.proxy_dead_threshold {
            tracing::debug!(
                "proxy {}:{} marked dead after {new_count} failures",
                proxy.addr,
                proxy.port
            );
        }
    }

    /// Attempt a single proxy chain through a pre-selected `window` of proxies.
    ///
    /// The full progress line is buffered and printed as one atomic `eprintln!`
    /// at the end, so concurrent parallel attempts do not interleave on stderr.
    async fn try_proxy_chain(
        &self,
        window: &[&ProxyEntry],
        target: Target,
        label: &str,
    ) -> Result<BoxStream> {
        debug_assert!(!window.is_empty());

        let mut line = format!(
            "[proxychains-tun] {label} - {}:{}",
            window[0].addr, window[0].port
        );

        // Self-routed protocols (Hysteria, Hysteria2, TUIC, WireGuard) open
        // their own UDP transport; a hop after the first would require the
        // preceding hop to TCP-connect to a UDP-only server, which fails (or
        // silently bypasses the chain).  A strict/dynamic chain that places
        // one later is a configuration error — fail loudly BEFORE any
        // connection is attempted, rather than dying mid-handshake.
        //
        // Exception: a QUIC hop may explicitly opt into riding the preceding
        // hop's relayed stream (`extra["framing"]="stream"`) — the masq-to-masq
        // stream-framing bridge (see `quic_stream`).  WireGuard cannot be
        // framed and is always rejected after the first hop.
        for (i, p) in window.iter().enumerate().skip(1) {
            if is_self_routed(&p.proxy_type) {
                let framed =
                    is_quic(&p.proxy_type) && p.extra.get("framing").is_some_and(|v| v == "stream");
                if !framed {
                    let kind = if is_quic(&p.proxy_type) {
                        "QUIC-based"
                    } else {
                        "self-routed (WireGuard)"
                    };
                    bail!(
                        "{label}: proxy #{} ({}) is {kind} and can only be the first hop of a chain \
                         (move it to the first position, or restrict the chain to one hop)",
                        i + 1,
                        p.addr
                    );
                }
            }
        }

        let stream: BoxStream = if is_self_routed(&window[0].proxy_type) {
            let (dummy, _) = tokio::io::duplex(1);
            Box::new(dummy)
        } else {
            match self.tcp_connect(&window[0].addr, window[0].port).await {
                Ok(s) => s,
                Err(e) => {
                    line.push_str(" <--socket error or timeout!");
                    eprintln!("{line}");
                    tracing::debug!(
                        "{label} tcp connect to {}:{} failed: {e:#}",
                        window[0].addr,
                        window[0].port
                    );
                    self.record_failure(window[0]);
                    return Err(e);
                }
            }
        };

        match chain_from(
            &mut line,
            stream,
            window,
            target,
            self.config.tls_skip_verify,
            self.config.connect_timeout,
        )
        .await
        {
            Ok(s) => {
                eprintln!("{line}");
                Ok(s)
            }
            Err(e) => {
                eprintln!("{line}");
                tracing::debug!("{label} handshake error: {e:#}");
                self.record_failure(window[0]);
                Err(e)
            }
        }
    }

    async fn tcp_connect(&self, addr: &str, port: u16) -> Result<BoxStream> {
        let stream = timeout(
            self.config.connect_timeout,
            TcpStream::connect((addr, port)),
        )
        .await
        .context("tcp connect timed out")?
        .context("tcp connect failed")?;
        Ok(Box::new(stream))
    }

    async fn direct_connect(&self, target: &Target) -> Result<BoxStream> {
        let stream = match target {
            Target::Ip(ip, port) => timeout(
                self.config.connect_timeout,
                TcpStream::connect((*ip, *port)),
            )
            .await
            .context("direct connect timed out")?
            .context("direct connect failed")?,
            Target::Host(h, p) => timeout(
                self.config.connect_timeout,
                TcpStream::connect(format!("{h}:{p}").as_str()),
            )
            .await
            .context("direct connect timed out")?
            .context("direct connect failed")?,
        };
        Ok(Box::new(stream))
    }
}

fn ipv6_match(a: Ipv6Addr, b: Ipv6Addr, prefix: u8) -> bool {
    let a = a.octets();
    let b = b.octets();
    let full = (prefix / 8) as usize;
    let rem = prefix % 8;
    if a[..full] != b[..full] {
        return false;
    }
    if rem > 0 {
        let mask = 0xFFu8 << (8 - rem);
        if (a[full] & mask) != (b[full] & mask) {
            return false;
        }
    }
    true
}

/// Build a [`Target`] pointing to `proxy`'s address (used as intermediate hop).
/// Returns `false` for proxy entries that are missing required protocol fields
/// and will therefore always fail at handshake time.  Such entries are filtered
/// out of the live pool so they never consume a retry slot.
fn proxy_config_valid(p: &ProxyEntry) -> bool {
    match p.proxy_type {
        // UUID is baked into the protocol framing — cannot connect without it.
        ProxyType::Vless | ProxyType::Vmess => p.username.is_some(),
        // Password is the sole authentication credential.
        ProxyType::Trojan => p.username.is_some(),
        // Cipher name (username) + pre-shared key (password) are both required.
        ProxyType::ShadowSocks => p.username.is_some() && p.password.is_some(),
        // UUID (username) + password are both required by the TUIC spec.
        ProxyType::Tuic => p.username.is_some() && p.password.is_some(),
        // Private key (username) + peer public key are both required.
        ProxyType::WireGuard => p.username.is_some() && p.extra.contains_key("public-key"),
        // All other types have no mandatory credential fields.
        _ => true,
    }
}

/// Returns `true` for protocols that open their own transport (QUIC / WireGuard)
/// and therefore must not be preceded by a TCP connect.
fn is_self_routed(t: &ProxyType) -> bool {
    matches!(
        t,
        ProxyType::Hysteria | ProxyType::Hysteria2 | ProxyType::Tuic | ProxyType::WireGuard
    )
}

/// True for QUIC-based protocols (as opposed to WireGuard, which is also
/// self-routed but a plain IP tunnel).  Used for error messages.
fn is_quic(t: &ProxyType) -> bool {
    matches!(
        t,
        ProxyType::Hysteria | ProxyType::Hysteria2 | ProxyType::Tuic
    )
}

/// Randomly select `chain_len` proxies where hops 2.. are never self-routed
/// (QUIC / WireGuard dial their own UDP transport and can only be the first
/// hop).  The first hop may be any type.  Distinct picks only; fails loudly
/// when the pool cannot supply enough non-self-routed proxies for hops 2..
fn select_random_chain<'a>(
    pool: &[&'a ProxyEntry],
    chain_len: usize,
) -> Result<Vec<&'a ProxyEntry>> {
    let mut tail: Vec<&'a ProxyEntry> = pool
        .iter()
        .copied()
        .filter(|p| !is_self_routed(&p.proxy_type))
        .collect();
    if tail.len() < chain_len - 1 {
        bail!(
            "need {} non-self-routed proxies for hops 2.., only {} available (live)",
            chain_len - 1,
            tail.len()
        );
    }
    tail.shuffle(&mut OsRng);
    let tail = &tail[..chain_len - 1];

    // First hop: any type, excluding the ones already picked for the tail
    // (pointer identity — the refs all come from the same pool Vec).
    let mut first_pool: Vec<&'a ProxyEntry> = pool
        .iter()
        .copied()
        .filter(|p| !tail.iter().any(|t| std::ptr::eq(*t, *p)))
        .collect();
    first_pool.shuffle(&mut OsRng);

    let mut selected = Vec::with_capacity(chain_len);
    selected.push(first_pool[0]);
    selected.extend_from_slice(tail);
    Ok(selected)
}

fn hop_target(proxy: &ProxyEntry) -> Target {
    match IpAddr::from_str(&proxy.addr) {
        Ok(ip) => Target::Ip(ip, proxy.port),
        Err(_) => Target::Host(proxy.addr.clone(), proxy.port),
    }
}

/// Resolve a hostname or IP string to a [`SocketAddr`] for self-routed
/// protocols (QUIC, WireGuard) that need a concrete address at connect time.
async fn resolve_to_socket_addr(addr: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = IpAddr::from_str(addr) {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((addr, port))
        .await
        .with_context(|| format!("failed to resolve host: {addr:?}"))?
        .next()
        .with_context(|| format!("no addresses for host: {addr:?}"))
}

/// Resolve the TLS SNI for a proxy entry.
///
/// Priority: `sni` param → `host` param → proxy address (hostname).
/// A value is accepted only if it is non-empty, pure ASCII, and contains no
/// `/` (which would indicate a URL watermark injected by proxy aggregators).
fn resolve_sni<'a>(extra: &'a indexmap::IndexMap<String, String>, addr: &'a str) -> &'a str {
    for key in ["sni", "host"] {
        if let Some(v) = extra.get(key) {
            let v = v.as_str();
            if !v.is_empty() && v.is_ascii() && !v.contains('/') {
                return v;
            }
        }
    }
    addr
}

/// Perform the appropriate protocol handshake for `prev_proxy` to connect to `next_target`.
async fn handshake(
    stream: BoxStream,
    prev_proxy: &ProxyEntry,
    next_target: Target,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let user = prev_proxy.username.as_deref();
    let pass = prev_proxy.password.as_deref();
    match prev_proxy.proxy_type {
        ProxyType::Socks4 => socks4::connect(stream, &next_target, user).await,
        ProxyType::Socks5 => socks5::connect(stream, &next_target, user, pass).await,
        ProxyType::Http => http::connect(stream, &next_target, user, pass).await,
        ProxyType::Https => {
            let proxy_ip = IpAddr::from_str(&prev_proxy.addr).with_context(|| {
                format!("https proxy addr must be an IP: {:?}", prev_proxy.addr)
            })?;
            https::connect(stream, &next_target, user, pass, proxy_ip, tls_skip_verify).await
        }
        ProxyType::Raw => raw::connect(stream, &next_target).await,
        ProxyType::ShadowSocks => {
            let cipher = user.ok_or_else(|| anyhow::anyhow!("shadowsocks: missing cipher"))?;
            let password = pass.ok_or_else(|| anyhow::anyhow!("shadowsocks: missing password"))?;
            shadowsocks::connect(stream, &next_target, cipher, password).await
        }
        ProxyType::Trojan => {
            // Trojan URI: trojan://password@host:port — password is in the username field.
            let password = user.ok_or_else(|| anyhow::anyhow!("trojan: missing password"))?;
            let sni = resolve_sni(&prev_proxy.extra, &prev_proxy.addr);
            trojan::connect(
                stream,
                &next_target,
                password,
                sni,
                &prev_proxy.extra,
                tls_skip_verify,
            )
            .await
        }
        ProxyType::Vless => {
            // VLESS URI: vless://uuid@host:port — UUID is in the username field.
            let uuid = user.ok_or_else(|| anyhow::anyhow!("vless: missing uuid"))?;
            let sni = resolve_sni(&prev_proxy.extra, &prev_proxy.addr);
            let cfg = vless::VlessConfig {
                uuid,
                sni,
                skip_verify: tls_skip_verify,
                proxy_host: &prev_proxy.addr,
                proxy_port: prev_proxy.port,
                extra: &prev_proxy.extra,
            };
            vless::connect(stream, &next_target, &cfg).await
        }
        ProxyType::Vmess => vmess::connect(stream, &next_target, prev_proxy, tls_skip_verify).await,
        // QUIC-based protocols reached as INNER hops run their datagrams over
        // the stream the preceding hop already relayed to the QUIC server's
        // address (see `quic_stream`).  They must NEVER drop the stream and
        // open a fresh local UDP socket: that would bypass every preceding
        // hop and leak the connection's origin.  Against a UDP-only server
        // (no stream framing) the preceding hop's TCP connect fails loudly,
        // which is the correct no-bypass behaviour.
        ProxyType::Hysteria => {
            hysteria::connect_over_stream(stream, &next_target, prev_proxy, tls_skip_verify).await
        }
        ProxyType::Hysteria2 => {
            hysteria2::connect_over_stream(stream, &next_target, prev_proxy, tls_skip_verify).await
        }
        ProxyType::Tuic => {
            tuic::connect_over_stream(stream, &next_target, prev_proxy, tls_skip_verify).await
        }
        // WireGuard is a full IP tunnel (boringtun) over raw UDP, not QUIC:
        // it cannot be carried inside a relayed stream, so as an inner hop it
        // is rejected up front rather than silently bypassing the chain.
        ProxyType::WireGuard => {
            anyhow::bail!("wireguard is only supported as the first hop (self-routed IP tunnel)")
        }
    }
}

/// Drive a pre-selected proxy window to `target`.
///
/// All progress is appended to `line`; the caller is responsible for printing
/// it atomically (via `eprintln!`) once this function returns.  Buffering
/// avoids interleaved output when multiple chains are raced in parallel.
///
/// A self-routed FIRST hop (QUIC / WireGuard) opens its own transport and is
/// handed a dummy stream by the caller; it must dial directly rather than
/// carry its datagrams over that dummy.  Inner QUIC hops instead ride the
/// stream the previous hop relayed (see `quic_stream`) — never a fresh local
/// socket.
async fn chain_from(
    line: &mut String,
    mut stream: BoxStream,
    window: &[&ProxyEntry],
    target: Target,
    tls_skip_verify: bool,
    handshake_timeout: Duration,
) -> Result<BoxStream> {
    for i in 0..window.len() - 1 {
        line.push_str(&format!(" - {}:{}", window[i + 1].addr, window[i + 1].port));
        let next_target = hop_target(window[i + 1]);
        let outcome = if i == 0 && is_self_routed(&window[0].proxy_type) {
            timeout(
                handshake_timeout,
                self_routed_connect(window[0], next_target, tls_skip_verify),
            )
            .await
        } else {
            timeout(
                handshake_timeout,
                handshake(stream, window[i], next_target, tls_skip_verify),
            )
            .await
        };
        match outcome {
            Err(_elapsed) => {
                line.push_str(" <--timed out");
                anyhow::bail!("handshake timed out");
            }
            Ok(Ok(s)) => stream = s,
            Ok(Err(e)) => {
                line.push_str(&format!(" <--{e:#}"));
                return Err(e);
            }
        }
    }

    // Final handshake: the last proxy connects us to the actual target.
    line.push_str(&format!(" - {target}"));
    let outcome = if window.len() == 1 && is_self_routed(&window[0].proxy_type) {
        timeout(
            handshake_timeout,
            self_routed_connect(window[0], target, tls_skip_verify),
        )
        .await
    } else {
        timeout(
            handshake_timeout,
            handshake(stream, window[window.len() - 1], target, tls_skip_verify),
        )
        .await
    };
    match outcome {
        Err(_elapsed) => {
            line.push_str(" <--timed out");
            anyhow::bail!("handshake timed out");
        }
        Ok(Ok(s)) => {
            line.push_str(" OK");
            Ok(s)
        }
        Ok(Err(e)) => {
            line.push_str(&format!(" <--{e:#}"));
            Err(e)
        }
    }
}

/// Open a self-routed (QUIC / WireGuard) FIRST hop's own transport and
/// connect it to `target`.  The dummy stream the caller passed for this hop
/// is intentionally unused.
async fn self_routed_connect(
    proxy: &ProxyEntry,
    target: Target,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let proxy_addr = resolve_to_socket_addr(&proxy.addr, proxy.port).await?;
    match proxy.proxy_type {
        ProxyType::Hysteria => hysteria::connect(proxy_addr, &target, proxy, tls_skip_verify).await,
        ProxyType::Hysteria2 => {
            hysteria2::connect(proxy_addr, &target, proxy, tls_skip_verify).await
        }
        ProxyType::Tuic => tuic::connect(proxy_addr, &target, proxy, tls_skip_verify).await,
        ProxyType::WireGuard => wireguard::connect(proxy_addr, &target, proxy).await,
        _ => unreachable!("non-self-routed type reached self_routed_connect"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(proxy_type: ProxyType) -> ProxyEntry {
        ProxyEntry {
            proxy_type,
            addr: "127.0.0.1".to_owned(),
            port: 1,
            username: None,
            password: None,
            extra: IndexMap::new(),
        }
    }

    #[test]
    fn select_random_chain_never_puts_self_routed_after_first() {
        let pool = [
            entry(ProxyType::Socks5),
            entry(ProxyType::Vmess),
            entry(ProxyType::Hysteria2),
            entry(ProxyType::Tuic),
            entry(ProxyType::Trojan),
        ];
        let refs: Vec<&ProxyEntry> = pool.iter().collect();
        for _ in 0..500 {
            let sel = select_random_chain(&refs, 3).unwrap();
            assert_eq!(sel.len(), 3);
            for p in &sel[1..] {
                assert!(
                    !is_self_routed(&p.proxy_type),
                    "hops 2.. must never be self-routed, got {:?}",
                    p.proxy_type
                );
            }
            // Distinct picks only.
            let mut ids: Vec<usize> = sel.iter().map(|p| p as *const _ as usize).collect();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), 3);
        }
    }

    #[test]
    fn select_random_chain_first_may_be_quic() {
        // A QUIC proxy is allowed as hop 1; with enough non-self-routed for
        // the tail, both orderings are reachable across draws.
        let pool = [
            entry(ProxyType::Hysteria2),
            entry(ProxyType::Socks5),
            entry(ProxyType::Vless),
        ];
        let refs: Vec<&ProxyEntry> = pool.iter().collect();
        let mut quic_first = false;
        let mut tcp_first = false;
        for _ in 0..200 {
            let sel = select_random_chain(&refs, 2).unwrap();
            if is_self_routed(&sel[0].proxy_type) {
                quic_first = true;
            } else {
                tcp_first = true;
            }
        }
        assert!(quic_first, "QUIC as hop 1 must be selectable");
        assert!(tcp_first, "TCP as hop 1 must be selectable");
    }

    #[test]
    fn select_random_chain_bails_when_tail_too_small() {
        // Only one non-self-routed proxy in the pool: a 3-hop chain cannot be
        // built (hops 2.. need two), so selection must fail loudly.
        let pool = [
            entry(ProxyType::Hysteria2),
            entry(ProxyType::Tuic),
            entry(ProxyType::Socks5),
        ];
        let refs: Vec<&ProxyEntry> = pool.iter().collect();
        let err = select_random_chain(&refs, 3).unwrap_err();
        assert!(err.to_string().contains("non-self-routed"), "{err}");
    }
}

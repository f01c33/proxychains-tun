use criterion::{black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use indexmap::IndexMap;
use proxychains_masq::{
    chain::{ChainConfig, ChainEngine, ChainType, DnatRule, LocalNet, ProxyEntry, ProxyType},
    proxy::Target,
};
use std::net::{IpAddr, Ipv4Addr};

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn make_proxies(n: usize) -> Vec<ProxyEntry> {
    (0..n)
        .map(|i| ProxyEntry {
            proxy_type: ProxyType::Socks5,
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8)),
            port: 1080,
            username: None,
            password: None,
            extra: IndexMap::new(),
        })
        .collect()
}

fn make_localnets() -> Vec<LocalNet> {
    vec![
        LocalNet {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            mask_v4: Some(Ipv4Addr::new(255, 0, 0, 0)),
            prefix_v6: None,
            port: None,
        },
        LocalNet {
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            mask_v4: Some(Ipv4Addr::new(255, 0, 0, 0)),
            prefix_v6: None,
            port: None,
        },
        LocalNet {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
            mask_v4: Some(Ipv4Addr::new(255, 255, 0, 0)),
            prefix_v6: None,
            port: None,
        },
    ]
}

// ─── live_proxy_refs ─────────────────────────────────────────────────────────
//
// Called once per `ChainEngine::connect()` to filter out dead proxies before
// chain selection.  Measured with 1, 10, and 100 proxies to expose the O(n)
// scan cost and the RwLock acquisition overhead.

fn bench_live_proxy_refs(c: &mut Criterion) {
    let mut group = c.benchmark_group("live_proxy_refs");

    for n in [1usize, 10, 100] {
        // threshold = 0: skip the RwLock entirely, return iter().collect().
        group.bench_with_input(BenchmarkId::new("threshold_disabled", n), &n, |b, &n| {
            let engine = ChainEngine::new(ChainConfig {
                proxies: make_proxies(n),
                proxy_dead_threshold: 0,
                ..ChainConfig::default()
            });
            b.iter(|| black_box(engine.live_proxy_refs()))
        });

        // threshold = 3, no failures: acquires read lock, filters (all pass).
        group.bench_with_input(BenchmarkId::new("all_live", n), &n, |b, &n| {
            let engine = ChainEngine::new(ChainConfig {
                proxies: make_proxies(n),
                proxy_dead_threshold: 3,
                ..ChainConfig::default()
            });
            b.iter(|| black_box(engine.live_proxy_refs()))
        });

        // threshold = 3, half dead: read lock + filter removes half the list.
        group.bench_with_input(BenchmarkId::new("half_dead", n), &n, |b, &n| {
            let engine = ChainEngine::new(ChainConfig {
                proxies: make_proxies(n),
                proxy_dead_threshold: 3,
                ..ChainConfig::default()
            });
            // Mark every other proxy as dead by exhausting its failure budget.
            let proxies = make_proxies(n);
            for p in proxies.iter().step_by(2) {
                for _ in 0..3 {
                    engine.record_failure(p);
                }
            }
            b.iter(|| black_box(engine.live_proxy_refs()))
        });
    }

    group.finish();
}

// ─── apply_dnat ───────────────────────────────────────────────────────────────
//
// Linear scan over DNAT rules.  Called unconditionally on every connect().

fn bench_apply_dnat(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_dnat");

    let rules_no_match: Vec<DnatRule> = (1..=10)
        .map(|i| DnatRule {
            orig_addr: Ipv4Addr::new(10, 0, 0, i),
            orig_port: None,
            new_addr: Ipv4Addr::new(10, 1, 0, i),
            new_port: None,
        })
        .collect();

    let mut rules_with_match = rules_no_match.clone();
    rules_with_match.push(DnatRule {
        orig_addr: Ipv4Addr::new(1, 2, 3, 4),
        orig_port: None,
        new_addr: Ipv4Addr::new(1, 2, 3, 5),
        new_port: None,
    });

    let target_match = Target::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80);
    let target_no_match = Target::Ip(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 80);

    // No rules configured: skips the loop body entirely.
    group.bench_function("no_rules", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            ..ChainConfig::default()
        });
        b.iter_batched(
            || target_no_match.clone(),
            |t| black_box(engine.apply_dnat(t)),
            BatchSize::SmallInput,
        )
    });

    // 10 rules, no match: full scan with no early exit.
    group.bench_function("10_rules_no_match", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            dnats: rules_no_match.clone(),
            ..ChainConfig::default()
        });
        b.iter_batched(
            || target_no_match.clone(),
            |t| black_box(engine.apply_dnat(t)),
            BatchSize::SmallInput,
        )
    });

    // 10 rules + 1 matching rule at the end: full scan then rewrite.
    group.bench_function("11_rules_last_matches", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            dnats: rules_with_match.clone(),
            ..ChainConfig::default()
        });
        b.iter_batched(
            || target_match.clone(),
            |t| black_box(engine.apply_dnat(t)),
            BatchSize::SmallInput,
        )
    });

    group.finish();
}

// ─── is_localnet ─────────────────────────────────────────────────────────────
//
// Linear scan over localnet exclusion rules.  Called on every connect() after
// apply_dnat().  IPv6 prefix matching follows a different code path.

fn bench_is_localnet(c: &mut Criterion) {
    let mut group = c.benchmark_group("is_localnet");

    // Typical LAN exclusions: loopback + RFC-1918 /8, /12, /16.
    let localnets = make_localnets();

    let local_target = Target::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 80);
    let remote_target = Target::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    let host_target = Target::Host("example.com".to_owned(), 80);

    // No localnet rules at all.
    group.bench_function("no_rules", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&remote_target))))
    });

    // 3 rules, IP matches the last one.
    group.bench_function("hit", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            localnets: localnets.clone(),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&local_target))))
    });

    // 3 rules, IP does not match any.
    group.bench_function("miss", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            localnets: localnets.clone(),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&remote_target))))
    });

    // Hostname target: bails out immediately (no IP to match).
    group.bench_function("hostname_target", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            localnets: localnets.clone(),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&host_target))))
    });

    // IPv6 prefix matching path.
    let ipv6_localnets = vec![LocalNet {
        addr: IpAddr::V6("fc00::".parse().unwrap()),
        mask_v4: None,
        prefix_v6: Some(7),
        port: None,
    }];
    let ipv6_hit = Target::Ip(IpAddr::V6("fd00::1".parse().unwrap()), 80);
    let ipv6_miss = Target::Ip(IpAddr::V6("2001:db8::1".parse().unwrap()), 80);

    group.bench_function("ipv6_hit", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            localnets: ipv6_localnets.clone(),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&ipv6_hit))))
    });

    group.bench_function("ipv6_miss", |b| {
        let engine = ChainEngine::new(ChainConfig {
            proxies: make_proxies(1),
            localnets: ipv6_localnets.clone(),
            ..ChainConfig::default()
        });
        b.iter(|| black_box(engine.is_localnet(black_box(&ipv6_miss))))
    });

    group.finish();
}

// ─── round-robin selection ────────────────────────────────────────────────────
//
// The sync portion of connect_round_robin: atomic offset increment, modulo
// wrap, and index collection into a Vec.  Measured across pool sizes.

fn bench_round_robin_selection(c: &mut Criterion) {
    let mut group = c.benchmark_group("round_robin_selection");

    for n in [1usize, 10, 100] {
        group.bench_with_input(BenchmarkId::new("pool_size", n), &n, |b, &n| {
            // chain_len = n/2 (at least 1) exercises the modulo wrap.
            let chain_len = (n / 2).max(1);
            let engine = ChainEngine::new(ChainConfig {
                proxies: make_proxies(n),
                chain_type: ChainType::RoundRobin,
                chain_len,
                proxy_dead_threshold: 0,
                ..ChainConfig::default()
            });
            b.iter(|| {
                // live_proxy_refs + offset peek + Vec collect — everything
                // up to the async TCP connect.
                let pool = engine.live_proxy_refs();
                let offset = engine.rr_peek_offset() % pool.len();
                let selected: Vec<&ProxyEntry> = (0..chain_len)
                    .map(|i| pool[(offset + i) % pool.len()])
                    .collect();
                black_box(selected)
            })
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_live_proxy_refs,
    bench_apply_dnat,
    bench_is_localnet,
    bench_round_robin_selection,
);
criterion_main!(benches);

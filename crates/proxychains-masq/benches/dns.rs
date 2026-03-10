use criterion::{black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use proxychains_masq::dns::DnsMap;
use std::net::Ipv4Addr;

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Build a minimal DNS wire-format A query for `name`.
fn make_a_query(name: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xAB, 0xCD]); // txid
    pkt.extend_from_slice(&[0x01, 0x00]); // QR=0 RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN+NS+AR=0
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE A, QCLASS IN
    pkt
}

// ─── handle_dns_query ─────────────────────────────────────────────────────────

fn bench_handle_dns_query(c: &mut Criterion) {
    let mut group = c.benchmark_group("handle_dns_query");

    // Write-lock path: first time a hostname is seen.
    group.bench_function("new_hostname", |b| {
        let pkt = make_a_query("example.com");
        b.iter_batched(
            || DnsMap::new(224),
            |map| black_box(map.handle_dns_query(black_box(&pkt))),
            BatchSize::SmallInput,
        )
    });

    // Read-lock path: hostname already in the map.
    group.bench_function("cached_hostname", |b| {
        let map = DnsMap::new(224);
        let pkt = make_a_query("example.com");
        map.handle_dns_query(&pkt); // warm cache
        b.iter(|| black_box(map.handle_dns_query(black_box(&pkt))))
    });

    // Varying label depth: measures QNAME parsing cost.
    for label_count in [1usize, 3, 5] {
        let name: String = (0..label_count)
            .map(|i| format!("label{i}"))
            .collect::<Vec<_>>()
            .join(".");
        let pkt = make_a_query(&name);
        let map = DnsMap::new(224);
        map.handle_dns_query(&pkt); // warm cache

        group.bench_with_input(
            BenchmarkId::new("cached_labels", label_count),
            &pkt,
            |b, pkt| b.iter(|| black_box(map.handle_dns_query(black_box(pkt)))),
        );
    }

    group.finish();
}

// ─── get_or_alloc ─────────────────────────────────────────────────────────────

fn bench_get_or_alloc(c: &mut Criterion) {
    let mut group = c.benchmark_group("get_or_alloc");

    // Slow path: unique hostname every iteration → write lock.
    group.bench_function("fresh", |b| {
        let map = DnsMap::new(224);
        let mut i = 0u64;
        b.iter(|| {
            i += 1;
            black_box(map.get_or_alloc(black_box(&format!("host{i}.example.com"))))
        })
    });

    // Fast path: same hostname every iteration → read lock only.
    group.bench_function("hit", |b| {
        let map = DnsMap::new(224);
        map.get_or_alloc("example.com").unwrap();
        b.iter(|| black_box(map.get_or_alloc(black_box("example.com"))))
    });

    group.finish();
}

// ─── lookup_hostname ──────────────────────────────────────────────────────────

/// Reverse lookup is on the critical path for every TCP flow that arrives at
/// the TUN interface: the fake IP must be resolved back to a hostname before
/// the SOCKS/HTTP CONNECT is issued.
fn bench_lookup_hostname(c: &mut Criterion) {
    let map = DnsMap::new(224);
    let ip: Ipv4Addr = map.get_or_alloc("example.com").unwrap();
    c.bench_function("lookup_hostname", |b| {
        b.iter(|| black_box(map.lookup_hostname(black_box(ip))))
    });
}

// ─── is_fake_ip ───────────────────────────────────────────────────────────────

fn bench_is_fake_ip(c: &mut Criterion) {
    use std::net::IpAddr;
    let map = DnsMap::new(224);
    let fake: IpAddr = IpAddr::V4(map.get_or_alloc("example.com").unwrap());
    let real: IpAddr = "8.8.8.8".parse().unwrap();

    let mut group = c.benchmark_group("is_fake_ip");
    group.bench_function("fake", |b| {
        b.iter(|| black_box(map.is_fake_ip(black_box(fake))))
    });
    group.bench_function("real", |b| {
        b.iter(|| black_box(map.is_fake_ip(black_box(real))))
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_handle_dns_query,
    bench_get_or_alloc,
    bench_lookup_hostname,
    bench_is_fake_ip,
);
criterion_main!(benches);

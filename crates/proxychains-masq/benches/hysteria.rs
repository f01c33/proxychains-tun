use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use proxychains_masq::proxy::hysteria::{
    xplus_deobfuscate_datagram, xplus_obfuscate, xplus_obfuscate_into, XPLUS_SALT_LEN,
};

/// Hysteria v1 "xplus" datagram obfuscation (UDP data path).
///
/// Send: `[random 16B salt][payload XOR SHA256(key || salt)]`.
/// Recv: strip salt, XOR in place.
///
/// The `_fresh` variant allocates a new Vec per datagram; `_into` appends into
/// a caller-reused buffer (the relay's `try_send` path after the first batch),
/// and deobfuscation is inherently in place.
fn bench_hysteria_xplus(c: &mut Criterion) {
    let key = b"obfs-secret";
    let salt = [0x5au8; XPLUS_SALT_LEN];
    let mut group = c.benchmark_group("xplus_obfuscate");

    for payload_len in [512usize, 1400] {
        let payload = vec![0xabu8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        group.bench_with_input(
            BenchmarkId::new("obfuscate_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(xplus_obfuscate(
                        black_box(key),
                        black_box(&salt),
                        black_box(p),
                    ))
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("obfuscate_into", payload_len),
            &payload,
            |b, p| {
                let mut out = Vec::with_capacity(payload_len + XPLUS_SALT_LEN + 16);
                b.iter(|| {
                    out.clear();
                    xplus_obfuscate_into(black_box(key), black_box(&salt), black_box(p), &mut out);
                    black_box(&out);
                })
            },
        );
    }
    group.finish();

    let mut group = c.benchmark_group("xplus_deobfuscate");
    for payload_len in [512usize, 1400] {
        let payload = vec![0xabu8; payload_len];
        // Pre-obfuscated datagram to deobfuscate.
        let obf = xplus_obfuscate(key, &salt, &payload);
        group.throughput(Throughput::Bytes(payload_len as u64));
        group.bench_with_input(
            BenchmarkId::new("deobfuscate_in_place", payload_len),
            &obf,
            |b, o| {
                let mut buf = o.clone();
                b.iter(|| {
                    buf.copy_from_slice(o);
                    let n = xplus_deobfuscate_datagram(black_box(key), &mut buf).unwrap();
                    black_box(n);
                })
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_hysteria_xplus);
criterion_main!(benches);

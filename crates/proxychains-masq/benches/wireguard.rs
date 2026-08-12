use boringtun::noise::{Tunn, TunnResult};
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use proxychains_masq::proxy::wireguard::{build_boringtun_tunnel, generate_wg_keypair};

/// One inner IPv4 packet (SYN-like, 20-byte IPv4 header + 10 payload bytes).
fn inner_ipv4_packet() -> Vec<u8> {
    vec![
        0x45, 0x00, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 200, 0, 1, 10,
        200, 0, 2, 0x30, 0x39, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
}

/// Establish an in-memory WireGuard session between two tunnels (init →
/// response → keepalive), leaving both ready for data. Mirrors the crate's
/// `boringtun_peer_data_round_trip` unit test.
fn establish_session() -> (Tunn, Tunn, Vec<u8>) {
    let (priv_a, pub_a) = generate_wg_keypair();
    let (priv_b, pub_b) = generate_wg_keypair();
    let mut ta = build_boringtun_tunnel(&priv_a, &pub_b, None).unwrap();
    let mut tb = build_boringtun_tunnel(&priv_b, &pub_a, None).unwrap();
    let mut buf = vec![0u8; 2048];

    let TunnResult::WriteToNetwork(init) = ta.encapsulate(&[], &mut buf) else {
        panic!("expected handshake init");
    };
    let init = init.to_vec();

    let TunnResult::WriteToNetwork(resp) = tb.decapsulate(None, &init, &mut buf) else {
        panic!("expected handshake response");
    };
    let resp = resp.to_vec();

    let TunnResult::WriteToNetwork(keepalive) = ta.decapsulate(None, &resp, &mut buf) else {
        panic!("expected keepalive");
    };
    let keepalive = keepalive.to_vec();
    tb.decapsulate(None, &keepalive, &mut buf);

    (ta, tb, buf)
}

/// WireGuard data plane: per-packet `encapsulate` / `decapsulate` into a
/// reused buffer — the boringtun API is allocation-light by design, and the
/// relay's shared-tunnel wrapper adds none. A handshake is performed once up
/// front (per-connection cost, not part of the steady-state data path).
fn bench_wireguard(c: &mut Criterion) {
    let (mut ta, mut tb, mut buf) = establish_session();
    let inner = inner_ipv4_packet();
    let inner_len = inner.len() as u64;

    let mut group = c.benchmark_group("wireguard_data");
    group.throughput(Throughput::Bytes(inner_len));

    // Each iteration encapsulates a fresh packet (boringtun advances its
    // sending nonce); no replay risk.
    group.bench_function("encapsulate", |b| {
        b.iter(|| match ta.encapsulate(black_box(&inner), &mut buf) {
            TunnResult::WriteToNetwork(_) => black_box(()),
            other => panic!("unexpected result: {other:?}"),
        })
    });

    // Full data-plane round trip: encrypt one packet, then decrypt it on the
    // peer tunnel. The relay copies each packet into its own buffer before
    // handing it to the socket, so the copy is part of the real path.
    group.bench_function("encapsulate_and_decapsulate", |b| {
        b.iter(|| {
            let TunnResult::WriteToNetwork(pkt) = ta.encapsulate(black_box(&inner), &mut buf)
            else {
                panic!("expected encrypted data packet");
            };
            let pkt = pkt.to_vec();
            match tb.decapsulate(None, &pkt, &mut buf) {
                TunnResult::WriteToTunnelV4(_, _) => black_box(()),
                other => panic!("unexpected result: {other:?}"),
            }
        })
    });

    group.finish();
}

criterion_group!(benches, bench_wireguard);
criterion_main!(benches);

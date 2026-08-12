use criterion::{black_box, criterion_group, criterion_main, Criterion};
use proxychains_masq::proxy::{
    hysteria2::{build_auth_frame, build_tcp_request_frame, encode_h3_varint},
    tuic::{compute_token, parse_uuid as tuic_parse_uuid},
};

// ─── Hysteria2 connection setup (once per connection) ────────────────────────
//
// AUTH frame, TCP open-request frame, and QUIC varint encoding are all
// per-connection work; they run once, so their cost is informational.

fn bench_hysteria2_frames(c: &mut Criterion) {
    let mut group = c.benchmark_group("hysteria2_frames");
    group.bench_function("encode_h3_varint_small", |b| {
        b.iter(|| black_box(encode_h3_varint(black_box(63))))
    });
    group.bench_function("encode_h3_varint_large", |b| {
        b.iter(|| black_box(encode_h3_varint(black_box(1 << 20))))
    });
    group.bench_function("build_auth_frame", |b| {
        b.iter(|| black_box(build_auth_frame(black_box("s3cret-password"))))
    });
    group.bench_function("build_tcp_request_frame_host", |b| {
        b.iter(|| black_box(build_tcp_request_frame(black_box("example.com:443"))))
    });
    group.bench_function("build_tcp_request_frame_ipv4", |b| {
        b.iter(|| black_box(build_tcp_request_frame(black_box("93.184.216.34:443"))))
    });
    group.finish();
}

// ─── tuic connection setup (once per connection) ─────────────────────────────

fn bench_tuic_auth(c: &mut Criterion) {
    let uuid_bytes: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    let uuid_str = "11223344-5566-7788-99aa-bbccddeeff00";

    let mut group = c.benchmark_group("tuic_auth");
    group.bench_function("compute_token", |b| {
        b.iter(|| black_box(compute_token(black_box(&uuid_bytes), black_box("s3cret"))))
    });
    group.bench_function("parse_uuid", |b| {
        b.iter(|| black_box(tuic_parse_uuid(black_box(uuid_str)).unwrap()))
    });
    group.finish();
}

criterion_group!(benches, bench_hysteria2_frames, bench_tuic_auth);
criterion_main!(benches);

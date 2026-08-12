use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use prost::Message as _;
use proxychains_masq::proxy::{
    trojan::build_request_header as trojan_build_request_header,
    vless::{build_request_header as vless_build_request_header, parse_uuid as vless_parse_uuid},
    vless_grpc::{encode_grpc_frame, encode_grpc_frame_to, Hunk},
    vless_ws::{encode_frame, encode_frame_to},
    Target,
};
use std::net::{IpAddr, Ipv4Addr};

// ─── VLESS connection setup (once per connection) ────────────────────────────

fn bench_vless_setup(c: &mut Criterion) {
    let mut group = c.benchmark_group("vless_header");
    let uuid_bytes: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    let ipv4 = Target::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let host = Target::Host("example.com".to_owned(), 443);

    group.bench_function("build_request_header_ipv4", |b| {
        b.iter(|| {
            black_box(vless_build_request_header(
                black_box(&uuid_bytes),
                black_box(&ipv4),
            ))
        })
    });
    group.bench_function("build_request_header_hostname", |b| {
        b.iter(|| {
            black_box(vless_build_request_header(
                black_box(&uuid_bytes),
                black_box(&host),
            ))
        })
    });

    let uuid_str = "11223344-5566-7788-99aa-bbccddeeff00";
    group.bench_function("parse_uuid", |b| {
        b.iter(|| black_box(vless_parse_uuid(black_box(uuid_str)).unwrap()))
    });
    group.finish();
}

// ─── WebSocket frame encode (vless-ws data path) ─────────────────────────────

fn bench_ws_frame(c: &mut Criterion) {
    let mut group = c.benchmark_group("ws_frame");
    for payload_len in [256usize, 1400] {
        let payload = vec![0x77u8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        // Pre-optimization: allocate a fresh frame Vec per write.
        group.bench_with_input(
            BenchmarkId::new("encode_fresh", payload_len),
            &payload,
            |b, p| b.iter(|| black_box(encode_frame(black_box(p)))),
        );

        // Optimized: append the frame into the stream's reused pending buffer.
        group.bench_with_input(
            BenchmarkId::new("encode_cached", payload_len),
            &payload,
            |b, p| {
                let mut pending = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    pending.clear();
                    encode_frame_to(&mut pending, black_box(p));
                    black_box(&pending);
                })
            },
        );
    }
    group.finish();
}

// ─── gRPC frame encode / decode (vless-grpc data path) ───────────────────────

fn bench_grpc_frame(c: &mut Criterion) {
    let mut group = c.benchmark_group("grpc_frame");
    for payload_len in [256usize, 1400, 16 * 1024] {
        let payload = vec![0x88u8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        // Fresh Vec per write (allocation-heavy pre-optimization shape).
        group.bench_with_input(
            BenchmarkId::new("encode_fresh", payload_len),
            &payload,
            |b, p| b.iter(|| black_box(encode_grpc_frame(black_box(p)))),
        );

        // Optimized: hand-encode into the stream's reused scratch buffer.
        group.bench_with_input(
            BenchmarkId::new("encode_cached", payload_len),
            &payload,
            |b, p| {
                let mut scratch = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    encode_grpc_frame_to(&mut scratch, black_box(p));
                    black_box(&scratch);
                })
            },
        );

        // Read side: prost-decode the Hunk out of a received frame.
        let frame = encode_grpc_frame(&payload);
        group.bench_with_input(
            BenchmarkId::new("decode_hunk", payload_len),
            &frame,
            |b, f| {
                b.iter(|| {
                    let hunk = Hunk::decode(black_box(&f[5..])).unwrap();
                    black_box(hunk.data.len());
                })
            },
        );
    }
    group.finish();
}

// ─── xhttp HTTP/1.1 chunked-encoding write path ──────────────────────────────

fn bench_xhttp_chunk(c: &mut Criterion) {
    let mut group = c.benchmark_group("xhttp_chunk");
    for payload_len in [256usize, 1400] {
        let payload = vec![0x99u8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));
        group.bench_with_input(
            BenchmarkId::new("encode_chunk", payload_len),
            &payload,
            |b, p| {
                // Mirrors XhttpStream::poll_write: reuse `pending`.
                let mut pending = Vec::with_capacity(payload_len + 24);
                b.iter(|| {
                    pending.clear();
                    pending.extend_from_slice(format!("{:X}\r\n", p.len()).as_bytes());
                    pending.extend_from_slice(p);
                    pending.extend_from_slice(b"\r\n");
                    black_box(&pending);
                })
            },
        );
    }
    group.finish();
}

// ─── Trojan request header (once per connection) ─────────────────────────────

fn bench_trojan_header(c: &mut Criterion) {
    let mut group = c.benchmark_group("trojan_header");
    let ipv4 = Target::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let host = Target::Host("example.com".to_owned(), 443);

    group.bench_function("build_request_header_ipv4", |b| {
        b.iter(|| {
            black_box(trojan_build_request_header(
                black_box("s3cret-pass"),
                black_box(&ipv4),
            ))
        })
    });
    group.bench_function("build_request_header_hostname", |b| {
        b.iter(|| {
            black_box(trojan_build_request_header(
                black_box("s3cret-pass"),
                black_box(&host),
            ))
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_vless_setup,
    bench_ws_frame,
    bench_grpc_frame,
    bench_xhttp_chunk,
    bench_trojan_header,
);
criterion_main!(benches);

use aes::cipher::KeyInit;
use aes_gcm::{aead::Aead, Aes128Gcm, Nonce as GcmNonce};
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use proxychains_masq::proxy::{
    vmess::{build_request_header, LengthMasker, VmessDataStream},
    Target,
};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr};

/// Key/IV for a *server-uplink* stream (what the relay's client-downlink
/// decrypts): SHA-256 of the connection key/IV, truncated per VMess.
fn server_up_key_iv(data_key: &[u8; 16], data_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let dk = Sha256::digest(data_key);
    let dv = Sha256::digest(data_iv);
    (dk[..16].try_into().unwrap(), dv[..16].try_into().unwrap())
}

/// Fresh-schedule VMess chunk encrypt — replicates the pre-optimization relay
/// path: derive the key schedule, allocate a fresh output buffer, and encrypt
/// on every chunk.
/// Build the 12-byte nonce for chunk `count` like Xray `GenerateChunkNonce`:
/// `[2-byte big-endian counter][base[0..10]]`.  `base` is the 12-byte slice
/// whose first two bytes the counter replaces.
fn advance_nonce(base: &[u8; 12], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&count.to_be_bytes());
    n[2..].copy_from_slice(&base[2..12]);
    n
}

/// Fresh-schedule VMess chunk encrypt — replicates the pre-optimization relay
/// path: derive the key schedule, allocate a fresh output buffer, and encrypt
/// on every chunk.  `seed` seeds the per-call SHAKE length masker.
fn fresh_encrypt_chunk(
    key: &[u8; 16],
    nonce_base: &[u8; 12],
    count: u16,
    seed: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let cipher = Aes128Gcm::new_from_slice(key).expect("16-byte key");
    let nonce = advance_nonce(nonce_base, count);
    let mut masker = LengthMasker::new(seed);
    let masked_len = ((plaintext.len() + 16) as u16) ^ masker.mask();
    let ct = cipher
        .encrypt(GcmNonce::from_slice(&nonce), plaintext)
        .expect("encrypt");
    let mut frame = Vec::with_capacity(2 + ct.len());
    frame.extend_from_slice(&masked_len.to_be_bytes());
    frame.extend_from_slice(&ct);
    frame
}

/// Fresh-schedule VMess chunk decrypt — the pre-optimization read path:
/// key schedule + fresh Vec per chunk.  Walks `chunk[2..]` (the masked length
/// is parsed by the relay's RdState::Len; decrypt ignores it).
fn fresh_decrypt_chunk(key: &[u8; 16], nonce_base: &[u8; 12], count: u16, chunk: &[u8]) -> Vec<u8> {
    let cipher = Aes128Gcm::new_from_slice(key).expect("16-byte key");
    let nonce = advance_nonce(nonce_base, count);
    cipher
        .decrypt(GcmNonce::from_slice(&nonce), &chunk[2..])
        .expect("decrypt")
}

fn bench_vmess(c: &mut Criterion) {
    let data_key = [0x42u8; 16];
    let data_iv = [0x17u8; 16];
    let nonce_base: [u8; 12] = data_iv[..12].try_into().unwrap();

    // ── Length masker (per chunk: 1 SHAKE-128 XOF read of 2 bytes) ──────────
    let mut group = c.benchmark_group("vmess_length_masker");
    group.bench_function("mask", |b| {
        let mut m = LengthMasker::new(&data_iv);
        b.iter(|| black_box(m.mask()))
    });
    group.finish();

    // ── Data chunk encrypt / decrypt at MTU-sized payloads ──────────────────
    let mut group = c.benchmark_group("vmess_chunk");
    for payload_len in [256usize, 1400, 8192] {
        let payload = vec![0x5au8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        // Pre-optimization path: key schedule + fresh Vec per chunk.
        group.bench_with_input(
            BenchmarkId::new("encrypt_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(fresh_encrypt_chunk(
                        &data_key,
                        &nonce_base,
                        0,
                        &data_iv,
                        black_box(p),
                    ))
                })
            },
        );

        // Optimized path: cached cipher + reused out buffer.
        group.bench_with_input(
            BenchmarkId::new("encrypt_cached", payload_len),
            &payload,
            |b, p| {
                let mut stream =
                    VmessDataStream::new(Box::new(tokio::io::duplex(16_384).0), data_key, data_iv);
                let mut out = Vec::with_capacity(payload_len + 32);
                b.iter(|| {
                    out.clear();
                    stream.encrypt_chunk(black_box(p), &mut out).unwrap();
                    black_box(&out);
                })
            },
        );

        // Pre-built ciphertext for the decrypt benches. The relay decrypts
        // chunks the *server* uplink produced (SHA-256-derived key/IV), so the
        // ring is encrypted with that config and decoded by a client-downlink
        // stream. Both paths advance nonce/masker per chunk, so the ring is
        // decrypted in order — mirrors steady-state relay.
        const RING: usize = 64;
        let (srv_key, srv_iv) = server_up_key_iv(&data_key, &data_iv);
        let mut enc = VmessDataStream::new(Box::new(tokio::io::duplex(16_384).0), srv_key, srv_iv);
        let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(RING);
        for _ in 0..RING {
            let mut c = Vec::with_capacity(payload_len + 32);
            enc.encrypt_chunk(&payload, &mut c).unwrap();
            chunks.push(c);
        }
        let first = &chunks[0];

        // Fresh-schedule reference: key schedule + fresh Vec per chunk.
        // Walks the SAME ring as decrypt_cached so both pay the same memory
        // footprint (the ring exceeds L1 at 1400/8192 payloads).
        let dk: [u8; 16] = Sha256::digest(data_key)[..16].try_into().unwrap();
        let db: [u8; 12] = Sha256::digest(data_iv)[..12].try_into().unwrap();
        group.bench_with_input(
            BenchmarkId::new("decrypt_fresh", payload_len),
            first,
            |b, _| {
                let mut i = 0usize;
                b.iter(|| {
                    let ch = &chunks[i % RING];
                    black_box(fresh_decrypt_chunk(
                        &dk,
                        &db,
                        (i % RING) as u16,
                        black_box(ch),
                    ));
                    i += 1;
                })
            },
        );

        // Optimized path: cached cipher, in-place decrypt into a reused buffer.
        // `decrypt_chunk` takes ct+tag only (poll_read consumes the 2-byte
        // masked length separately); the length parse is a tiny SHAKE read.
        group.bench_with_input(
            BenchmarkId::new("decrypt_cached", payload_len),
            first,
            |b, _| {
                let mut stream =
                    VmessDataStream::new(Box::new(tokio::io::duplex(16_384).0), data_key, data_iv);
                let mut buf = Vec::with_capacity(first.len());
                let mut i = 0usize;
                b.iter(|| {
                    if i.is_multiple_of(RING) {
                        // Nonce/masker counters wrap: rebuild the stream so the
                        // ring of chunks stays aligned (amortized 1/RING of a
                        // key schedule + SHA-256 — negligible). Without this the
                        // ring decodes out of order and GCM auth fails.
                        stream = VmessDataStream::new(
                            Box::new(tokio::io::duplex(16_384).0),
                            data_key,
                            data_iv,
                        );
                    }
                    buf.clear();
                    buf.extend_from_slice(&chunks[i % RING][2..]);
                    stream.decrypt_chunk(&mut buf).unwrap();
                    i += 1;
                    black_box(&buf);
                })
            },
        );
    }
    group.finish();

    // ── Connection header build (once per connection) ───────────────────────
    let mut group = c.benchmark_group("vmess_build_request_header");
    let ipv4 = Target::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let host = Target::Host("example.com".to_owned(), 443);
    group.bench_function("ipv4", |b| {
        b.iter(|| black_box(build_request_header(black_box(&ipv4)).unwrap().0))
    });
    group.bench_function("hostname", |b| {
        b.iter(|| black_box(build_request_header(black_box(&host)).unwrap().0))
    });
    group.finish();
}

criterion_group!(benches, bench_vmess);
criterion_main!(benches);

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use proxychains_masq::proxy::{
    shadowsocks::{
        aead_decrypt, aead_encrypt, create_aead_chunk, decrypt_aead_chunk, encode_target_address,
        evp_bytes_to_key, hkdf_derive, AeadCipher, CfbState, Cipher,
    },
    Target,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ─── evp_bytes_to_key ─────────────────────────────────────────────────────────
//
// Called once per outbound Shadowsocks connection to derive the master key from
// the password.  The output length equals the cipher's key length (16 or 32).

fn bench_evp_bytes_to_key(c: &mut Criterion) {
    let mut group = c.benchmark_group("evp_bytes_to_key");
    let password = b"benchmark-password";

    for key_len in [16usize, 32] {
        group.bench_with_input(BenchmarkId::new("key_len", key_len), &key_len, |b, &kl| {
            b.iter(|| black_box(evp_bytes_to_key(black_box(password), kl)))
        });
    }

    group.finish();
}

// ─── hkdf_derive ─────────────────────────────────────────────────────────────
//
// Called once per connection to derive the per-session subkey from master key + salt.

fn bench_hkdf_derive(c: &mut Criterion) {
    let mut group = c.benchmark_group("hkdf_derive");
    let master_key_32 = [0u8; 32];
    let master_key_16 = [0u8; 16];
    let salt_32 = [1u8; 32];
    let salt_16 = [1u8; 16];

    group.bench_function("chacha20_key_32", |b| {
        b.iter(|| {
            black_box(hkdf_derive(
                black_box(&master_key_32),
                black_box(&salt_32),
                32,
            ))
        })
    });
    group.bench_function("aes128_key_16", |b| {
        b.iter(|| {
            black_box(hkdf_derive(
                black_box(&master_key_16),
                black_box(&salt_16),
                16,
            ))
        })
    });

    group.finish();
}

// ─── aead_encrypt ─────────────────────────────────────────────────────────────
//
// The cipher is instantiated fresh on every call (key schedule + encrypt).
// Measured across payload sizes to show the fixed key-schedule overhead vs the
// per-byte encryption cost.

fn bench_aead_encrypt(c: &mut Criterion) {
    let mut group = c.benchmark_group("aead_encrypt");
    let key_32 = [0u8; 32];
    let key_16 = [0u8; 16];
    let nonce = [0u8; 12];

    for payload_len in [16usize, 256, 1400, 65536] {
        let payload = vec![0xABu8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        group.bench_with_input(
            BenchmarkId::new("chacha20poly1305", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(aead_encrypt(
                        Cipher::Chacha20Poly1305,
                        black_box(&key_32),
                        black_box(&nonce),
                        black_box(p),
                    ))
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("aes128gcm", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(aead_encrypt(
                        Cipher::Aes128Gcm,
                        black_box(&key_16),
                        black_box(&nonce),
                        black_box(p),
                    ))
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("aes256gcm", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(aead_encrypt(
                        Cipher::Aes256Gcm,
                        black_box(&key_32),
                        black_box(&nonce),
                        black_box(p),
                    ))
                })
            },
        );
    }

    group.finish();
}

// ─── aead_decrypt ─────────────────────────────────────────────────────────────
//
// Mirrors aead_encrypt: key-schedule + authenticated decryption.
// The ciphertexts are pre-computed so only the decrypt path is measured.

fn bench_aead_decrypt(c: &mut Criterion) {
    let mut group = c.benchmark_group("aead_decrypt");
    let key_32 = [0u8; 32];
    let key_16 = [0u8; 16];
    let nonce = [0u8; 12];

    for payload_len in [16usize, 256, 1400, 65536] {
        let payload = vec![0xABu8; payload_len];

        let ct_chacha = aead_encrypt(Cipher::Chacha20Poly1305, &key_32, &nonce, &payload).unwrap();
        let ct_aes128 = aead_encrypt(Cipher::Aes128Gcm, &key_16, &nonce, &payload).unwrap();
        let ct_aes256 = aead_encrypt(Cipher::Aes256Gcm, &key_32, &nonce, &payload).unwrap();

        group.throughput(Throughput::Bytes(payload_len as u64));

        group.bench_with_input(
            BenchmarkId::new("chacha20poly1305", payload_len),
            &ct_chacha,
            |b, ct| {
                b.iter(|| {
                    black_box(aead_decrypt(
                        Cipher::Chacha20Poly1305,
                        black_box(&key_32),
                        black_box(&nonce),
                        black_box(ct),
                    ))
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("aes128gcm", payload_len),
            &ct_aes128,
            |b, ct| {
                b.iter(|| {
                    black_box(aead_decrypt(
                        Cipher::Aes128Gcm,
                        black_box(&key_16),
                        black_box(&nonce),
                        black_box(ct),
                    ))
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("aes256gcm", payload_len),
            &ct_aes256,
            |b, ct| {
                b.iter(|| {
                    black_box(aead_decrypt(
                        Cipher::Aes256Gcm,
                        black_box(&key_32),
                        black_box(&nonce),
                        black_box(ct),
                    ))
                })
            },
        );
    }

    group.finish();
}

// ─── create / decrypt aead chunk ─────────────────────────────────────────────
//
// The framed chunk path (length-prefixed AEAD used for Shadowsocks data relay).
// Measured at typical MTU-sized payloads.

fn bench_aead_chunk_roundtrip(c: &mut Criterion) {
    let mut group = c.benchmark_group("aead_chunk");
    let key = [0u8; 32];

    for payload_len in [16usize, 256, 1400] {
        let payload = vec![0u8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        group.bench_with_input(
            BenchmarkId::new("create_chacha20", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(create_aead_chunk(
                        Cipher::Chacha20Poly1305,
                        black_box(&key),
                        0,
                        black_box(p),
                    ))
                })
            },
        );

        let chunk = create_aead_chunk(Cipher::Chacha20Poly1305, &key, 0, &payload).unwrap();
        group.bench_with_input(
            BenchmarkId::new("decrypt_chacha20", payload_len),
            &chunk,
            |b, ch| {
                b.iter(|| {
                    black_box(decrypt_aead_chunk(
                        Cipher::Chacha20Poly1305,
                        black_box(&key),
                        0,
                        black_box(ch),
                    ))
                })
            },
        );

        // Production relay pattern: the key schedule is built once per
        // connection and the frame buffers are reused across chunks.
        // `encrypt_chunk_to` / `decrypt_chunk_to` mirror the framing the
        // stream wrapper uses in its poll_write / poll_read paths.
        let cipher_obj = AeadCipher::new(Cipher::Chacha20Poly1305, &key).unwrap();
        let mut out = Vec::new();
        group.bench_with_input(
            BenchmarkId::new("create_chacha20_cached", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    out.clear();
                    cipher_obj
                        .encrypt_chunk_to(0, black_box(p), &mut out)
                        .unwrap();
                    black_box(&out);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("decrypt_chacha20_cached", payload_len),
            &chunk,
            |b, ch| {
                b.iter(|| {
                    out.clear();
                    cipher_obj
                        .decrypt_chunk_to(0, black_box(ch), &mut out)
                        .unwrap();
                    black_box(&out);
                })
            },
        );
    }

    group.finish();
}

// ─── encode_target_address ───────────────────────────────────────────────────
//
// Called once per connection to build the Shadowsocks address header.
// All three ATYP variants are benchmarked.

fn bench_encode_target_address(c: &mut Criterion) {
    let mut group = c.benchmark_group("encode_target_address");

    let ipv4_target = Target::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let ipv6_target = Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
    let host_target = Target::Host("example.com".to_owned(), 443);
    let long_host = Target::Host("very.long.subdomain.hostname.example.com".to_owned(), 443);

    group.bench_function("ipv4", |b| {
        b.iter(|| black_box(encode_target_address(black_box(&ipv4_target))))
    });
    group.bench_function("ipv6", |b| {
        b.iter(|| black_box(encode_target_address(black_box(&ipv6_target))))
    });
    group.bench_function("hostname_short", |b| {
        b.iter(|| black_box(encode_target_address(black_box(&host_target))))
    });
    group.bench_function("hostname_long", |b| {
        b.iter(|| black_box(encode_target_address(black_box(&long_host))))
    });

    group.finish();
}

// ─── AES-CFB legacy stream cipher ────────────────────────────────────────────
//
// Legacy `aes-128-cfb` / `aes-256-cfb` ciphers (shadowsocks-libev compatible).
// The relay mutates a reused buffer in place:
//   poll_write: write_pending.clear() + extend + apply_encrypt
//   poll_read:  plain.clear() + extend + apply_decrypt
// The `_fresh` variants include the key-schedule + buffer alloc per call; the
// `_cached` variants mirror the optimized in-place data path.

fn bench_cfb(c: &mut Criterion) {
    let mut group = c.benchmark_group("cfb");
    let key_128 = [0x11u8; 16];
    let key_256 = [0x22u8; 32];
    let iv = [0x33u8; 16];

    for payload_len in [16usize, 256, 1400] {
        let payload = vec![0x44u8; payload_len];
        group.throughput(Throughput::Bytes(payload_len as u64));

        group.bench_with_input(
            BenchmarkId::new("encrypt_128_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    let mut st = CfbState::new_128(black_box(&key_128), &iv);
                    let mut buf = p.to_vec();
                    st.apply_encrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("encrypt_128_cached", payload_len),
            &payload,
            |b, p| {
                let mut st = CfbState::new_128(&key_128, &iv);
                let mut buf = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    buf.clear();
                    buf.extend_from_slice(p);
                    st.apply_encrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("encrypt_256_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    let mut st = CfbState::new_256(black_box(&key_256), &iv);
                    let mut buf = p.to_vec();
                    st.apply_encrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("encrypt_256_cached", payload_len),
            &payload,
            |b, p| {
                let mut st = CfbState::new_256(&key_256, &iv);
                let mut buf = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    buf.clear();
                    buf.extend_from_slice(p);
                    st.apply_encrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("decrypt_128_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    let mut st = CfbState::new_128(black_box(&key_128), &iv);
                    let mut buf = p.to_vec();
                    st.apply_decrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("decrypt_128_cached", payload_len),
            &payload,
            |b, p| {
                let mut st = CfbState::new_128(&key_128, &iv);
                let mut buf = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    buf.clear();
                    buf.extend_from_slice(p);
                    st.apply_decrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("decrypt_256_fresh", payload_len),
            &payload,
            |b, p| {
                b.iter(|| {
                    let mut st = CfbState::new_256(black_box(&key_256), &iv);
                    let mut buf = p.to_vec();
                    st.apply_decrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("decrypt_256_cached", payload_len),
            &payload,
            |b, p| {
                let mut st = CfbState::new_256(&key_256, &iv);
                let mut buf = Vec::with_capacity(payload_len + 16);
                b.iter(|| {
                    buf.clear();
                    buf.extend_from_slice(p);
                    st.apply_decrypt(&mut buf);
                    black_box(&buf);
                })
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_evp_bytes_to_key,
    bench_hkdf_derive,
    bench_aead_encrypt,
    bench_aead_decrypt,
    bench_aead_chunk_roundtrip,
    bench_cfb,
    bench_encode_target_address,
);
criterion_main!(benches);

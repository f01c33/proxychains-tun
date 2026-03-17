# Implementation Plan: New Proxy Types

TDD methodology: RED (write a failing test) → GREEN (write minimum code to pass) → REFACTOR.
No mocks. All tests use real I/O, real sockets, real processes.

Tests that open QUIC listeners or WireGuard tunnels are marked `[needs-net]` and must be run as:
`cargo test -- --test-threads=1` (serialize to avoid port collisions).

New proxy types to implement:

| Type        | URI scheme(s)                                             |
|-------------|-----------------------------------------------------------|
| ShadowSocks | `ss://`, `ssr://`                                         |
| Trojan      | `trojan://`                                               |
| VLESS       | `vless://`                                                |
| VMess       | `vmess://`                                                |
| Hysteria    | `hy://` (aliases: `hysteria://`, `hhysteria://`)          |
| Hysteria2   | `hy2://` (aliases: `hysteria2://`, `hhy2://`, `hhysteria2://`) |
| TUIC        | `tuic://`                                                 |
| WireGuard   | `wireguard://`                                            |

---

## Phase A: Config Extensions (`src/config.rs`)

All tests under `#[cfg(test)]` in `src/config.rs`, calling the existing `parse_str()`.

The existing `ProxyEntry` must gain an `extra: IndexMap<String, String>` field (add
`indexmap = "2"` to the root `Cargo.toml`) to carry protocol-specific query parameters
(`?flow=...`, `?obfs=...`, etc.).

`parse_proxy_uri` must be extended to strip and parse `?key=value` pairs from URIs into
`extra` after the normal `user:pass@host:port` parsing.

URI slots per protocol:

| Protocol    | `username` slot       | `password` slot | notable `extra` keys                            |
|-------------|-----------------------|-----------------|-------------------------------------------------|
| `ss`        | cipher method         | password        | —                                               |
| `trojan`    | password              | —               | `sni`, `skip-verify`                            |
| `vless`     | UUID string           | —               | `flow`, `sni`, `skip-verify`                    |
| `vmess`     | base64 JSON blob      | —               | (parsed from JSON blob itself)                  |
| `hy`        | UUID                  | —               | `obfs`, `obfs-password`, `sni`                  |
| `hy2`       | password              | —               | `obfs`, `sni`, `skip-verify`                    |
| `tuic`      | UUID                  | password        | `congestion-controller`, `sni`                  |
| `wireguard` | private key (base64)  | —               | `public-key`, `preshared-key`, `allowed-ips`    |

---

### T-A01 — Parse `ss://` and `ssr://` URIs

**RED**:
```rust
#[test]
fn test_parse_ss_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nss://chacha20-ietf-poly1305:mypassword@1.2.3.4:8388"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::ShadowSocks);
    assert_eq!(p.addr, "1.2.3.4".parse::<IpAddr>().unwrap());
    assert_eq!(p.port, 8388);
    assert_eq!(p.username.as_deref(), Some("chacha20-ietf-poly1305"));
    assert_eq!(p.password.as_deref(), Some("mypassword"));
}

#[test]
fn test_parse_ssr_uri_aliases_to_ss() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nssr://aes-128-gcm:pass@1.2.3.4:8388"
    ).unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::ShadowSocks);
}
```

**GREEN**: Add `ProxyType::ShadowSocks` variant. Register `ss` and `ssr` scheme aliases in
`parse_proxy_type`. Add `extra: IndexMap<String, String>` to `ProxyEntry` (derive `Default`).

---

### T-A02 — Parse `trojan://` URIs

**RED**:
```rust
#[test]
fn test_parse_trojan_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\ntrojan://mysecret@1.2.3.4:443?sni=example.com&skip-verify=true"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Trojan);
    assert_eq!(p.username.as_deref(), Some("mysecret"));
    assert_eq!(p.extra.get("sni").map(|s| s.as_str()), Some("example.com"));
    assert_eq!(p.extra.get("skip-verify").map(|s| s.as_str()), Some("true"));
}
```

**GREEN**: Add `ProxyType::Trojan`. Parse `?key=value` query params into `extra`.

---

### T-A03 — Parse `vless://` URIs

**RED**:
```rust
#[test]
fn test_parse_vless_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nvless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443?flow=xtls-rprx-vision&sni=example.com"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Vless);
    assert_eq!(p.username.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));
    assert_eq!(p.extra.get("flow").map(|s| s.as_str()), Some("xtls-rprx-vision"));
}
```

**GREEN**: Add `ProxyType::Vless`. Reuse query-param parsing from T-A02.

---

### T-A04 — Parse `vmess://` URIs

**RED**:
```rust
#[test]
fn test_parse_vmess_uri() {
    // vmess:// carries a base64-encoded JSON blob as the entire "userinfo" portion
    let blob = base64::encode(r#"{"add":"1.2.3.4","port":"443","id":"550e8400-e29b-41d4-a716-446655440000","aid":"0","net":"tcp","type":"none","tls":"tls"}"#);
    let line = format!("strict_chain\n[ProxyList]\nvmess://{blob}");
    let cfg = parse_str(&line).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Vmess);
    // addr and port are decoded from the JSON blob
    assert_eq!(p.addr, "1.2.3.4".parse::<IpAddr>().unwrap());
    assert_eq!(p.port, 443);
    // username holds the UUID
    assert_eq!(p.username.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));
}
```

**GREEN**: Add `ProxyType::Vmess`. In `parse_proxy_uri`, detect `vmess://` scheme, base64-decode
the opaque body, parse as JSON, extract `add`, `port`, `id`, and remaining fields into `extra`.

---

### T-A05 — Parse `hy://` URIs and scheme aliases

**RED**:
```rust
#[test]
fn test_parse_hy_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nhy://myuuid@1.2.3.4:36712?obfs=xplus&obfs-password=secret&sni=example.com"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Hysteria);
    assert_eq!(p.username.as_deref(), Some("myuuid"));
    assert_eq!(p.extra.get("obfs").map(|s| s.as_str()), Some("xplus"));
}

#[test]
fn test_parse_hysteria_alias() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nhysteria://myuuid@1.2.3.4:36712"
    ).unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria);
}

#[test]
fn test_parse_hhysteria_alias() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nhhysteria://myuuid@1.2.3.4:36712"
    ).unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria);
}
```

**GREEN**: Add `ProxyType::Hysteria`. Map `hy`, `hysteria`, `hhysteria` to the same variant.

---

### T-A06 — Parse `hy2://` URIs and scheme aliases

**RED**:
```rust
#[test]
fn test_parse_hy2_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nhy2://mypassword@1.2.3.4:443?sni=example.com&skip-verify=true"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Hysteria2);
    assert_eq!(p.username.as_deref(), Some("mypassword"));
    assert_eq!(p.extra.get("sni").map(|s| s.as_str()), Some("example.com"));
}

#[test]
fn test_parse_hysteria2_aliases() {
    for scheme in &["hysteria2", "hhy2", "hhysteria2"] {
        let cfg = parse_str(&format!(
            "strict_chain\n[ProxyList]\n{scheme}://pw@1.2.3.4:443"
        )).unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria2);
    }
}
```

**GREEN**: Add `ProxyType::Hysteria2`. Map `hy2`, `hysteria2`, `hhy2`, `hhysteria2` to it.

---

### T-A07 — Parse `tuic://` and `wireguard://` URIs

**RED**:
```rust
#[test]
fn test_parse_tuic_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\ntuic://myuuid:mypassword@1.2.3.4:443?congestion-controller=bbr&sni=example.com"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Tuic);
    assert_eq!(p.username.as_deref(), Some("myuuid"));
    assert_eq!(p.password.as_deref(), Some("mypassword"));
    assert_eq!(p.extra.get("congestion-controller").map(|s| s.as_str()), Some("bbr"));
}

#[test]
fn test_parse_wireguard_uri() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nwireguard://privkey@1.2.3.4:51820?public-key=pubkey&allowed-ips=0.0.0.0/0"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::WireGuard);
    assert_eq!(p.username.as_deref(), Some("privkey"));
    assert_eq!(p.extra.get("public-key").map(|s| s.as_str()), Some("pubkey"));
    assert_eq!(p.extra.get("allowed-ips").map(|s| s.as_str()), Some("0.0.0.0/0"));
}
```

**GREEN**: Add `ProxyType::Tuic` and `ProxyType::WireGuard`. Wire into `parse_proxy_type`.

---

## Phase B: ShadowSocks (`crates/proxychains-masq/src/proxy/shadowsocks.rs`)

New Cargo dependencies:
```toml
chacha20poly1305 = "0.10"
aes-gcm          = "0.10"
sha2             = "0.10"
hkdf             = "0.12"
md-5             = "0.10"
base64           = "0.22"
```

ShadowSocks AEAD framing: salt (random, cipher-key-length bytes) is sent first; each chunk
is encrypted as `[2-byte len tag | 2-byte len] [data tag | data]` using a subkey derived
from the master key via HKDF-SHA1 and a per-chunk nonce (little-endian counter).

Supported ciphers: `chacha20-ietf-poly1305` (key=32 B, nonce=12 B),
`aes-128-gcm` (key=16 B, nonce=12 B), `aes-256-gcm` (key=32 B, nonce=12 B).
Master key is derived from the password string using `EVP_BytesToKey` (MD5 chain).

---

### T-B01 — AEAD cipher wrapper (encrypt/decrypt round-trip)

**RED**:
```rust
// crates/proxychains-masq/src/proxy/shadowsocks.rs  (unit test section)
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_poly1305_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"hello shadowsocks";
        let ciphertext = aead_encrypt(Cipher::Chacha20Poly1305, &key, &nonce, plaintext).unwrap();
        let recovered = aead_decrypt(Cipher::Chacha20Poly1305, &key, &nonce, &ciphertext).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_aes_128_gcm_roundtrip() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let plaintext = b"hello aes-gcm";
        let ct = aead_encrypt(Cipher::Aes128Gcm, &key, &nonce, plaintext).unwrap();
        assert_eq!(aead_decrypt(Cipher::Aes128Gcm, &key, &nonce, &ct).unwrap(), plaintext);
    }

    #[test]
    fn test_evp_bytes_to_key_known_vector() {
        // EVP_BytesToKey("password", MD5, keylen=32) known output from OpenSSL
        let key = evp_bytes_to_key(b"password", 32);
        assert_eq!(key.len(), 32);
        // Verify first 16 bytes match MD5("password")
        let md5_pw = md5::compute(b"password");
        assert_eq!(&key[..16], md5_pw.as_slice());
    }

    #[test]
    fn test_hkdf_subkey_derivation() {
        let master = [0u8; 32];
        let salt = [1u8; 32];
        let subkey = hkdf_derive(&master, &salt, 32);
        assert_eq!(subkey.len(), 32);
        // Deterministic: same inputs → same output
        assert_eq!(subkey, hkdf_derive(&master, &salt, 32));
    }
}
```

**GREEN**: Implement `Cipher` enum, `aead_encrypt`, `aead_decrypt`, `evp_bytes_to_key`,
`hkdf_derive` in `shadowsocks.rs`. Use `chacha20poly1305` and `aes-gcm` crates.
Use `md-5` for `evp_bytes_to_key` and `hkdf` crate for subkey derivation.

---

### T-B02 — `shadowsocks::connect()` full handshake

**RED**:
```rust
// tests/proxy_protocols.rs
#[tokio::test]
async fn test_shadowsocks_connect_chacha20() {
    // Spin up a minimal in-process ShadowSocks AEAD server (chacha20-ietf-poly1305)
    // The server: reads salt, derives subkey, decrypts AEAD target address header,
    //   connects to the real echo server, then relays encrypted data.
    let echo = start_echo_server().await;
    let proxy = start_ss_server("chacha20-ietf-poly1305", "testpassword").await;

    let stream = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::ShadowSocks,
        username: Some("chacha20-ietf-poly1305".into()),
        password: Some("testpassword".into()),
        ..Default::default()
    };
    let mut stream = shadowsocks::connect(stream, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();

    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}
```

**GREEN**: Implement `shadowsocks::connect(stream, target, entry) -> Result<BoxStream>`:
1. Derive master key from `entry.password` via `evp_bytes_to_key`.
2. Generate random salt; send salt to server.
3. Derive subkey from master key + salt via HKDF.
4. Encode target address as SOCKS5-style address (type byte + addr + port).
5. Encrypt and send the address chunk using AEAD framing.
6. Return a `BoxStream` wrapping the AEAD-encrypted `AsyncRead + AsyncWrite`.

---

### T-B03 — ShadowSocks AES-256-GCM variant

**RED**:
```rust
#[tokio::test]
async fn test_shadowsocks_connect_aes256_gcm() {
    let echo = start_echo_server().await;
    let proxy = start_ss_server("aes-256-gcm", "anotherpassword").await;
    let stream = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::ShadowSocks,
        username: Some("aes-256-gcm".into()),
        password: Some("anotherpassword".into()),
        ..Default::default()
    };
    let mut stream = shadowsocks::connect(stream, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"aes256").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"aes256");
}
```

**GREEN**: Ensure the `Cipher` dispatch and key-length logic handles `aes-256-gcm` (key=32 B).

---

## Phase C: Trojan (`crates/proxychains-masq/src/proxy/trojan.rs`)

Trojan protocol: establish a TLS connection (reuse `tls_client_config` and `SkipCertVerify`
from `https.rs`), then send: `SHA224(password hex) \r\n 0x01 \r\n SOCKS5-addr \r\n`.
`sha2` crate already pulled in by Phase B.

---

### T-C01 — `trojan::connect()` handshake

**RED**:
```rust
#[tokio::test]
async fn test_trojan_connect() {
    // In-process Trojan test server:
    //   - accepts TLS (self-signed cert)
    //   - reads and validates the 56-hex SHA224 + CRLF + cmd + CRLF + addr
    //   - connects to the echo server and relays
    let echo = start_echo_server().await;
    let proxy = start_trojan_server("mypassword").await;

    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::Trojan,
        username: Some("mypassword".into()),
        extra: indexmap! { "skip-verify".into() => "true".into() },
        ..Default::default()
    };
    let mut stream = trojan::connect(tcp, &Target::Host("localhost", echo.port()), &entry)
        .await
        .unwrap();

    stream.write_all(b"trojan-test").await.unwrap();
    let mut buf = [0u8; 11];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"trojan-test");
}
```

**GREEN**: Implement `trojan::connect(stream, target, entry) -> Result<BoxStream>`:
1. Build TLS config using `tls_client_config` from `https.rs` (reuse); apply `skip-verify`
   and `sni` from `entry.extra`.
2. TLS-handshake the stream.
3. Compute `SHA224(password)`, encode as 56 lowercase hex digits.
4. Write `hex_password\r\n\x01\r\n` + SOCKS5-encoded target address + `\r\n`.
5. Return the TLS stream as `BoxStream`.

---

### T-C02 — Trojan with explicit SNI

**RED**:
```rust
#[tokio::test]
async fn test_trojan_connect_with_sni() {
    let echo = start_echo_server().await;
    let proxy = start_trojan_server("snipassword").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Trojan,
        username: Some("snipassword".into()),
        extra: indexmap! {
            "sni".into() => "custom.example.com".into(),
            "skip-verify".into() => "true".into(),
        },
        ..Default::default()
    };
    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    // Must succeed even though the cert does not match the SNI (skip-verify=true)
    let mut stream = trojan::connect(tcp, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"sni").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"sni");
}
```

**GREEN**: Pass `entry.extra["sni"]` as the TLS `ServerName`; fall back to the proxy hostname
when `sni` is absent.

---

## Phase D: VLESS (`crates/proxychains-masq/src/proxy/vless.rs`)

VLESS v0 wire format (no encryption, transport encryption delegated to TLS layer):
- 1 byte version (`0x00`)
- 16 bytes UUID (raw bytes)
- 1 byte addon length (`0x00` for no addons)
- 1 byte command (`0x01` = TCP)
- 2 bytes target port (big-endian)
- 1 byte address type (`0x01`=IPv4, `0x02`=hostname, `0x03`=IPv6)
- address bytes
- data stream follows immediately

`uuid` crate (add `features = ["v4"]`) for UUID parsing.

---

### T-D01 — `vless::connect()` handshake

**RED**:
```rust
#[tokio::test]
async fn test_vless_connect() {
    let echo = start_echo_server().await;
    let proxy = start_vless_server("550e8400-e29b-41d4-a716-446655440000").await;

    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::Vless,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        extra: indexmap! { "skip-verify".into() => "true".into() },
        ..Default::default()
    };
    let mut stream = vless::connect(tcp, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"vless").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vless");
}
```

**GREEN**: Implement `vless::connect(stream, target, entry) -> Result<BoxStream>`:
1. Optionally wrap in TLS if `entry.extra` contains `security=tls`.
2. Build and send the 18+ byte VLESS header.
3. Read 2-byte response header (`version`, `addon_len`); skip addon bytes.
4. Return the stream as `BoxStream`.

---

### T-D02 — VLESS with hostname target

**RED**:
```rust
#[tokio::test]
async fn test_vless_hostname_target() {
    let echo = start_echo_server().await;
    let proxy = start_vless_server("550e8400-e29b-41d4-a716-446655440000").await;
    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::Vless,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        ..Default::default()
    };
    let mut stream = vless::connect(tcp, &Target::Host("localhost", echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"host").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"host");
}
```

**GREEN**: Address type `0x02` branch in header builder: 1-byte length prefix + hostname bytes.

---

## Phase E: VMess (`crates/proxychains-masq/src/proxy/vmess.rs`)

New dependencies: `hmac = "0.12"`, `aes` (already transitive via `aes-gcm`).

VMess v1 client handshake constructs a 36+ byte auth header:
- 16 bytes: `HMAC-MD5(UUID_bytes, timestamp_seconds_be)`
- 1 byte version (`0x01`)
- 16 bytes IV (random)
- 16 bytes key (random)
- 1 byte response auth (random)
- 1 byte options (`0x05` = chunk stream + global padding)
- 1 byte: `(padding_len << 4) | security` (security: `0x03`=AES-128-CFB, `0x04`=none, `0x05`=chacha20)
- 1 byte reserved (`0x00`)
- 1 byte command (`0x01` = TCP)
- 2 bytes port (big-endian)
- 1 byte address type
- address bytes
- 4 bytes: FNV1a checksum of preceding header bytes

The header is encrypted with AES-128-CFB using a key derived from the UUID via MD5 chain:
`key = MD5(UUID + "c48619fe-8f02-49e0-b9e9-edf763e17e21")`,
`iv = MD5(timestamp * 2 bytes written 4 times)`.

---

### T-E01 — VMess auth header construction

**RED**:
```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vmess_auth_hmac_md5() {
        // Known UUID and timestamp → known HMAC-MD5 prefix
        let uuid = uuid::Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let ts: u64 = 1_700_000_000;
        let token = build_auth_token(uuid.as_bytes(), ts);
        assert_eq!(token.len(), 16);
        // Deterministic for fixed inputs
        assert_eq!(token, build_auth_token(uuid.as_bytes(), ts));
    }

    #[test]
    fn test_vmess_header_encrypt_decrypt() {
        let uuid = uuid::Uuid::new_v4();
        let ts: u64 = 1_700_000_000;
        let target = Target::Ip("1.2.3.4".parse().unwrap(), 80);
        let (header, iv, key) = build_request_header(&uuid, ts, &target, Security::Aes128Cfb).unwrap();
        // header must decrypt back to original plaintext using the derived key/iv
        let plain = decrypt_aes128_cfb(&header, &key, &iv).unwrap();
        assert_eq!(plain[0], 0x01); // version
        assert_eq!(plain[36], 0x01); // cmd TCP (offset may vary with address)
    }
}
```

**GREEN**: Implement `build_auth_token`, `build_request_header`, `Security` enum,
`decrypt_aes128_cfb` (for test verification). Use `hmac` + `md-5` + `aes` crates.

---

### T-E02 — `vmess::connect()` full encrypted stream

**RED**:
```rust
#[tokio::test]
async fn test_vmess_connect() {
    let echo = start_echo_server().await;
    let proxy = start_vmess_server("b831381d-6324-4d53-ad4f-8cda48b30811").await;

    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::Vmess,
        username: Some("b831381d-6324-4d53-ad4f-8cda48b30811".into()),
        ..Default::default()
    };
    let mut stream = vmess::connect(tcp, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"vmess-data").await.unwrap();
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"vmess-data");
}
```

**GREEN**: Implement `vmess::connect(stream, target, entry) -> Result<BoxStream>`:
1. Parse UUID from `entry.username`.
2. Send 16-byte HMAC-MD5 auth token (current timestamp).
3. Build, encrypt, and send the request header.
4. Wrap the stream in a chunked AES-128-CFB read/write adapter.
5. Read and validate the 4-byte response header.
6. Return the adapted stream as `BoxStream`.

---

### T-E03 — VMess with chacha20 security option

**RED**:
```rust
#[tokio::test]
async fn test_vmess_connect_chacha20() {
    let echo = start_echo_server().await;
    let proxy = start_vmess_server_with_security(
        "b831381d-6324-4d53-ad4f-8cda48b30811",
        Security::Chacha20Poly1305,
    ).await;
    let tcp = TcpStream::connect(proxy.addr()).await.unwrap();
    let entry = ProxyEntry {
        proxy_type: ProxyType::Vmess,
        username: Some("b831381d-6324-4d53-ad4f-8cda48b30811".into()),
        extra: indexmap! { "security".into() => "chacha20-poly1305".into() },
        ..Default::default()
    };
    let mut stream = vmess::connect(tcp, &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"cha").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"cha");
}
```

**GREEN**: Dispatch `Security::Chacha20Poly1305` in the chunked stream adapter using the
`chacha20poly1305` crate already added in Phase B.

---

## Phase F: Hysteria (`crates/proxychains-masq/src/proxy/hysteria.rs`)

New dependencies:
```toml
quinn  = "0.11"
rustls = { version = "0.23", default-features = false, features = ["ring","std","tls12"] }
```

Hysteria v1 protocol: QUIC connection; on the first stream the client sends a JSON auth
message `{"auth": "<uuid>", "recv_window": 15728640, "recv_window_conn": 9437184, "auth_str": "<uuid>"}`,
reads the server response `{"ok": true, ...}`, then for each TCP connection opens a new
QUIC stream and writes a Hysteria TCP-request frame (QUIC stream ID + target host:port).

OBFS: if `entry.extra["obfs"] == "xplus"`, apply XOR-based obfuscation over UDP packets
using HKDF-derived bytes from `obfs-password`. This is handled by `quinn`'s custom UDP
socket layer.

QUIC-based protocols open their own UDP socket; they are **first-hop only** and cannot be
chained over an existing TCP stream. The `connect` signature is:

```rust
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
) -> Result<BoxStream>
```

---

### T-F01 — QUIC endpoint setup `[needs-net]`

**RED**:
```rust
// tests/proxy_protocols.rs
#[tokio::test]
async fn test_hysteria_quic_endpoint_connects() {
    // Start a minimal QUIC echo server (accepts one stream, echoes data)
    let server = start_quic_echo_server(/*skip_client_cert=*/true).await;
    // Build a quinn endpoint with skip-verify TLS
    let endpoint = build_quic_client_endpoint(/*skip_verify=*/true).unwrap();
    let conn = endpoint.connect(server.addr(), "localhost").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"quic").await.unwrap();
    send.finish().unwrap();
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"quic");
}
```

**GREEN**: Implement `build_quic_client_endpoint(skip_verify: bool) -> Result<quinn::Endpoint>`.
Reuse `SkipCertVerify` from `https.rs`. Apply `rustls::ClientConfig` to a `quinn::ClientConfig`.

---

### T-F02 — `hysteria::connect()` handshake `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_hysteria_connect() {
    let echo = start_echo_server().await;
    let proxy = start_hysteria_server("myuuid").await;

    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria,
        username: Some("myuuid".into()),
        addr: proxy.ip(),
        port: proxy.port(),
        extra: indexmap! { "skip-verify".into() => "true".into() },
        ..Default::default()
    };
    let mut stream = hysteria::connect(proxy.addr(), &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"hy1").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hy1");
}
```

**GREEN**: Implement `hysteria::connect`:
1. Call `build_quic_client_endpoint`.
2. Establish QUIC connection; open control stream; send/receive JSON auth.
3. Open a new QUIC bidirectional stream per `connect` call.
4. Write Hysteria TCP-request frame: 1-byte `0x01` (TCP) + 2-byte host-len + host + 2-byte port.
5. Wrap `(quinn::SendStream, quinn::RecvStream)` as `BoxStream` via a small adapter struct.

---

### T-F03 — Hysteria echo round-trip with OBFS `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_hysteria_obfs_xplus() {
    let echo = start_echo_server().await;
    let proxy = start_hysteria_server_with_obfs("myuuid", "xplus", "obfs-secret").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria,
        username: Some("myuuid".into()),
        extra: indexmap! {
            "obfs".into() => "xplus".into(),
            "obfs-password".into() => "obfs-secret".into(),
            "skip-verify".into() => "true".into(),
        },
        ..Default::default()
    };
    let mut stream = hysteria::connect(proxy.addr(), &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"obfs-data").await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"obfs-data");
}
```

**GREEN**: Implement the XOR-OBFS UDP socket wrapper for `quinn`. Derive the XOR keystream
from `obfs-password` via HKDF-SHA256 (reuse `hkdf` from Phase B). Apply XOR to each UDP
datagram payload on send/receive.

---

## Phase G: Hysteria2 (`crates/proxychains-masq/src/proxy/hysteria2.rs`)

Hysteria2 uses QUIC + HTTP/3 CONNECT (MASQUE). Client sends an HTTP/3 CONNECT request
on a QUIC stream targeting the proxy destination; the server responds `200` and then relays
bidirectionally.

Auth is provided via the HTTP `Proxy-Authorization: Basic <base64(password:)>` header on
the CONNECT request. The `password` comes from `entry.username` (no separate password slot).

Use manual QUIC stream framing rather than a full `h3` crate dependency to keep the
dependency tree small: send a minimal HEADERS frame with the CONNECT method, read the
response HEADERS frame status, then treat the stream as raw bytes.

---

### T-G01 — `hysteria2::connect()` QUIC + HTTP/3 CONNECT `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_hysteria2_connect() {
    let echo = start_echo_server().await;
    let proxy = start_hysteria2_server("hy2password").await;

    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        username: Some("hy2password".into()),
        extra: indexmap! { "skip-verify".into() => "true".into() },
        ..Default::default()
    };
    let mut stream = hysteria2::connect(proxy.addr(), &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"hy2-test").await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hy2-test");
}
```

**GREEN**: Implement `hysteria2::connect`:
1. Reuse `build_quic_client_endpoint` from `hysteria.rs`.
2. Open a bidirectional QUIC stream.
3. Write a minimal HTTP/3 CONNECT HEADERS frame encoding `:method: CONNECT`,
   `:authority: host:port`, and `Proxy-Authorization: Basic <base64(password:)>`.
4. Read the response HEADERS frame; assert `:status: 200`.
5. Return stream adapter as `BoxStream`.

---

### T-G02 — Hysteria2 with SNI `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_hysteria2_connect_sni() {
    let echo = start_echo_server().await;
    let proxy = start_hysteria2_server("pw2").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Hysteria2,
        username: Some("pw2".into()),
        extra: indexmap! {
            "sni".into() => "custom.sni.example".into(),
            "skip-verify".into() => "true".into(),
        },
        ..Default::default()
    };
    let mut stream = hysteria2::connect(proxy.addr(), &Target::Host("localhost", echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"sni2").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"sni2");
}
```

**GREEN**: Pass `entry.extra["sni"]` as the TLS server name to `quinn::Endpoint::connect`.

---

## Phase H: TUIC (`crates/proxychains-masq/src/proxy/tuic.rs`)

TUIC v5 protocol over QUIC. Connection lifecycle:
1. Open QUIC connection; immediately send a `Authenticate` packet on a unidirectional stream:
   `[version=0x05][cmd=0x00][uuid_bytes (16)][token (32-byte HMAC-SHA256(password, uuid_bytes))]`.
2. For each TCP proxy request open a new bidirectional stream and send a `Connect` packet:
   `[version=0x05][cmd=0x08][addr_type][addr_bytes][port_be]`.
3. Relay data on that stream.

---

### T-H01 — `tuic::connect()` handshake `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_tuic_connect() {
    let echo = start_echo_server().await;
    let proxy = start_tuic_server(
        "550e8400-e29b-41d4-a716-446655440000",
        "tuicpassword",
    ).await;

    let entry = ProxyEntry {
        proxy_type: ProxyType::Tuic,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        password: Some("tuicpassword".into()),
        extra: indexmap! { "skip-verify".into() => "true".into() },
        ..Default::default()
    };
    let mut stream = tuic::connect(proxy.addr(), &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"tuic-v5").await.unwrap();
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tuic-v5");
}
```

**GREEN**: Implement `tuic::connect`:
1. Build QUIC endpoint (reuse `build_quic_client_endpoint`).
2. Send `Authenticate` packet on a unidirectional stream (HMAC-SHA256 token).
3. Open bidirectional stream; send `Connect` packet with target address.
4. Return bidirectional stream adapter as `BoxStream`.

---

### T-H02 — TUIC with BBR congestion controller `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_tuic_connect_bbr() {
    let echo = start_echo_server().await;
    let proxy = start_tuic_server("550e8400-e29b-41d4-a716-446655440000", "pw").await;
    let entry = ProxyEntry {
        proxy_type: ProxyType::Tuic,
        username: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        password: Some("pw".into()),
        extra: indexmap! {
            "congestion-controller".into() => "bbr".into(),
            "skip-verify".into() => "true".into(),
        },
        ..Default::default()
    };
    let mut stream = tuic::connect(proxy.addr(), &Target::Ip(echo.ip(), echo.port()), &entry)
        .await
        .unwrap();
    stream.write_all(b"bbr").await.unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"bbr");
}
```

**GREEN**: Apply `quinn::TransportConfig` with BBR congestion control when
`entry.extra["congestion-controller"] == "bbr"`.

---

## Phase I: WireGuard (`crates/proxychains-masq/src/proxy/wireguard.rs`)

New dependency:
```toml
boringtun = "0.6"
```

WireGuard creates a userspace tunnel using `boringtun`. The implementation:
1. Creates a `boringtun::Tunn` from the private key and peer public key.
2. Opens a UDP socket to the WireGuard peer endpoint.
3. Runs a background task that encrypts outgoing IP packets via `boringtun` and sends them
   over UDP, and decrypts incoming UDP datagrams back to IP packets.
4. Exposes a virtual TCP socket via `smoltcp` running over the WireGuard IP layer.
5. `wireguard::connect` returns a `BoxStream` over the virtual TCP connection.

`wireguard://` is **first-hop only** (same QUIC restriction). Signature:
```rust
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
) -> Result<BoxStream>
```

---

### T-I01 — boringtun handshake `[needs-net]`

**RED**:
```rust
// tests/proxy_protocols.rs
#[tokio::test]
async fn test_wireguard_boringtun_handshake() {
    // Start a minimal WireGuard peer using the system `wg` command or a second boringtun
    // instance in a separate task.
    let (priv_key_client, pub_key_client) = generate_wg_keypair();
    let (priv_key_server, pub_key_server) = generate_wg_keypair();
    let server = start_wg_peer(priv_key_server, pub_key_client, "127.0.0.1:0").await;

    let tun = build_boringtun_tunnel(
        &priv_key_client,
        &pub_key_server,
        /*preshared_key=*/None,
    ).unwrap();
    // Attempt handshake: produce initiation packet, send over UDP, receive response
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = vec![0u8; 148];
    let (action, _len) = tun.encapsulate(&[], &mut buf);
    // action should be SendPacket (the initiation message)
    assert!(matches!(action, boringtun::TunnAction::SendPacket(_)));
}
```

**GREEN**: Implement `build_boringtun_tunnel(private_key, public_key, psk) -> Result<boringtun::Tunn>`.
Parse base64-encoded keys from `entry.username` (private) and `entry.extra["public-key"]`.

---

### T-I02 — Virtual TCP socket over WireGuard `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_wireguard_virtual_tcp() {
    // Full WireGuard tunnel between two boringtun instances over loopback UDP.
    // The "server" side terminates TCP connections and echoes data.
    // The client side opens a virtual TCP connection via smoltcp over WireGuard.
    let (client_tun, server_tun) = setup_wg_pair().await;
    let mut stream = open_virtual_tcp_stream(client_tun, "10.0.0.2".parse().unwrap(), 9000)
        .await
        .unwrap();
    stream.write_all(b"wg-virtual").await.unwrap();
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"wg-virtual");
}
```

**GREEN**: Implement the smoltcp-over-boringtun IP layer. Run a background task that:
- Calls `tun.encapsulate` on each outgoing IP packet and sends the result over UDP.
- Receives UDP datagrams, calls `tun.decapsulate`, and feeds the resulting IP packet
  into smoltcp.
Reuse the smoltcp `Interface` + poll loop pattern from `tunnel.rs`.

---

### T-I03 — `wireguard::connect()` end-to-end `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_wireguard_connect_e2e() {
    let echo = start_echo_server_on("10.0.0.2", 9000).await;
    let (priv_key, pub_key) = generate_wg_keypair();
    let peer_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let wg_server = start_wg_server(priv_key.clone(), pub_key.clone(), peer_addr).await;

    let entry = ProxyEntry {
        proxy_type: ProxyType::WireGuard,
        username: Some(base64_encode(&priv_key)),
        addr: "127.0.0.1".parse().unwrap(),
        port: wg_server.port(),
        extra: indexmap! {
            "public-key".into() => base64_encode(&pub_key),
            "allowed-ips".into() => "10.0.0.0/24".into(),
        },
        ..Default::default()
    };
    let mut stream = wireguard::connect(peer_addr, &Target::Ip("10.0.0.2".parse().unwrap(), 9000), &entry)
        .await
        .unwrap();
    stream.write_all(b"wg-e2e").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"wg-e2e");
}
```

**GREEN**: Combine T-I01 and T-I02: `wireguard::connect` builds the boringtun tunnel,
starts the UDP + smoltcp background task, then opens a virtual TCP connection to `target`
and returns it as `BoxStream`.

---

## Phase J: Chain Engine Integration (`crates/proxychains-masq/src/chain.rs`)

### T-J01 — Dispatch all new proxy types; enforce QUIC/WireGuard first-hop constraint

**RED**:
```rust
// tests/proxy_protocols.rs
#[test]
fn test_quic_proxy_not_chainable() {
    // ChainEngine rejects a config where a QUIC-based proxy appears after another proxy
    let cfg = TunnelConfig {
        proxies: vec![
            socks5_entry("127.0.0.1", 1080),
            hysteria_entry("127.0.0.1", 36712),
        ],
        chain_type: ChainType::Strict,
        ..Default::default()
    };
    let result = ChainEngine::new(cfg);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("first-hop"));
}

#[test]
fn test_wireguard_proxy_not_chainable() {
    let cfg = TunnelConfig {
        proxies: vec![
            socks5_entry("127.0.0.1", 1080),
            wireguard_entry("127.0.0.1", 51820),
        ],
        chain_type: ChainType::Strict,
        ..Default::default()
    };
    assert!(ChainEngine::new(cfg).is_err());
}
```

**GREEN**: In `ChainEngine::new`, validate that `Hysteria`, `Hysteria2`, `Tuic`, and
`WireGuard` variants only appear at index 0 of the proxy list; return an error with a
descriptive message otherwise.

Extend `open_next_hop` / `handshake` match arms to dispatch all new TCP-based types:
`ShadowSocks`, `Trojan`, `Vless`, `Vmess`.

Extend `ChainEngine::connect` with a separate QUIC/WireGuard fast path for when the first
(and only permitted) hop is `Hysteria`, `Hysteria2`, `Tuic`, or `WireGuard`:
call the respective `connect(proxy_addr, target, entry)` directly.

---

### T-J02 — Integration test: each TCP-based new type in a full strict chain

**RED**:
```rust
#[tokio::test]
async fn test_chain_shadowsocks_then_echo() {
    let echo = start_echo_server().await;
    let ss_proxy = start_ss_server("chacha20-ietf-poly1305", "pw").await;
    let cfg = TunnelConfig {
        proxies: vec![ss_entry(ss_proxy.addr(), "chacha20-ietf-poly1305", "pw")],
        chain_type: ChainType::Strict,
        ..Default::default()
    };
    let mut stream = ChainEngine::new(cfg).unwrap().connect(Target::Ip(echo.ip(), echo.port())).await.unwrap();
    stream.write_all(b"chain-ss").await.unwrap();
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"chain-ss");
}

// Mirror tests for Trojan, VLESS, VMess follow the same pattern.
```

**GREEN**: All TCP-based new protocol `connect` functions are wired into `handshake()`.
The QUIC fast path handles Hysteria, Hysteria2, and TUIC; WireGuard has its own path.

---

## Phase K: Quality Gates

### T-K01 — Zero clippy warnings

```
cargo clippy --all-targets --all-features -- -D warnings
```

### T-K02 — Formatted code

```
cargo fmt --all --check
```

### T-K03 — All tests pass

```
cargo test --all -- --test-threads=1
```

### T-K04 — Documentation

Every new public item has a doc comment:
```
RUSTDOCFLAGS="-D missing_docs" cargo doc --no-deps
```

---

## New Cargo Dependencies

Add to `crates/proxychains-masq/Cargo.toml`:

```toml
chacha20poly1305 = "0.10"
aes-gcm          = "0.10"
md-5             = "0.10"
sha2             = "0.10"
hmac             = "0.12"
hkdf             = "0.12"
base64           = "0.22"
uuid             = { version = "1", features = ["v4"] }
quinn            = "0.11"
boringtun        = "0.6"
```

Add to root `Cargo.toml`:

```toml
indexmap = "2"
```

---

## Critical Files to Modify

| File | Change |
|---|---|
| `src/config.rs` | `ProxyType` enum (8 new variants), `ProxyEntry.extra`, `parse_proxy_type`, `parse_proxy_uri` |
| `crates/proxychains-masq/Cargo.toml` | New dependencies listed above |
| `crates/proxychains-masq/src/proxy/mod.rs` | Re-export 8 new modules |
| `crates/proxychains-masq/src/proxy/shadowsocks.rs` | New file |
| `crates/proxychains-masq/src/proxy/trojan.rs` | New file |
| `crates/proxychains-masq/src/proxy/vless.rs` | New file |
| `crates/proxychains-masq/src/proxy/vmess.rs` | New file |
| `crates/proxychains-masq/src/proxy/hysteria.rs` | New file |
| `crates/proxychains-masq/src/proxy/hysteria2.rs` | New file |
| `crates/proxychains-masq/src/proxy/tuic.rs` | New file |
| `crates/proxychains-masq/src/proxy/wireguard.rs` | New file |
| `crates/proxychains-masq/src/chain.rs` | New dispatch arms + first-hop validation |
| `crates/proxychains-masq/tests/proxy_protocols.rs` | New test cases for all types |

## Utilities to Reuse

- `https.rs`: `tls_client_config()`, `SkipCertVerify`, `ServerName` construction — reuse in Trojan, VLESS, Hysteria, Hysteria2, TUIC
- `proxy/mod.rs`: `BoxStream`, `AsyncStream`, `Target` — unchanged
- `chain.rs`: `open_next_hop()`, `handshake()` patterns
- `tunnel.rs`: smoltcp `Interface` + poll loop — reuse in WireGuard virtual-TCP layer

---

## Implementation Order

```
T-A01 → T-A07   (config parser extensions, fully unit-testable)
T-B01 → T-B03   (ShadowSocks)
T-C01 → T-C02   (Trojan)
T-D01 → T-D02   (VLESS)
T-E01 → T-E03   (VMess)
T-F01 → T-F03   (Hysteria, needs-net)
T-G01 → T-G02   (Hysteria2, needs-net)
T-H01 → T-H02   (TUIC, needs-net)
T-I01 → T-I03   (WireGuard, needs-net)
T-J01 → T-J02   (chain engine integration)
T-K01 → T-K04   (quality gates)
```

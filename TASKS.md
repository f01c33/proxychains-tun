# Implementation Tasks — proxychains-tun

TDD methodology: RED (write a failing test) → GREEN (write minimum code to pass) → REFACTOR.
No mocks. All tests use real I/O, real sockets, real file descriptors, real processes.

Tests that require network interfaces or namespaces are marked `[needs-net]` and must be run
as: `cargo test -- --test-threads=1` (serialize to avoid interface name collisions).

Tests that open QUIC listeners or WireGuard tunnels are marked `[needs-net]` and must be run as:
`cargo test -- --test-threads=1` (serialize to avoid port collisions).

---

## Phase 0: Workspace Bootstrap ✅

### T-00 — Initialize Cargo workspace ✅

**GREEN**: `cargo build --release` exits 0.

---

## Phase 1: Config Parser (`src/config.rs`) ✅

### T-01 — Parse chain type ✅

**GREEN**: Implement `parse_str()` parsing `strict_chain`, `dynamic_chain`, `random_chain`,
`round_robin_chain`, `chain_len = N`.

---

### T-02 — Parse proxy list (space/tab syntax) ✅

**GREEN**: Parse `[ProxyList]` section; each line: `type ip port [user pass]`.

---

### T-03 — Parse proxy list (URI syntax) ✅

**GREEN**: Parse `socks4://`, `socks5://`, `http://` URI forms (with and without `user:pass@`).

---

### T-04 — Parse DNS and timeout directives ✅

**GREEN**: Parse `proxy_dns`, `remote_dns_subnet`, `tcp_connect_time_out`, `tcp_read_time_out`.

---

### T-05 — Parse localnet and dnat ✅

**GREEN**: Parse `localnet` (IPv4 CIDR / dotted-mask, optional port) and `dnat`.

---

### T-06 — Config file search order ✅

**GREEN**: Implement `Config::load(explicit: Option<&Path>) -> Result<Config>` with the
4-location search fallback.

---

### T-07 — Error on empty proxy list ✅

**GREEN**: Validate proxy list is non-empty; reject unknown proxy types.

---

## Phase 2: Proxy Protocol Implementations (`crates/proxychains-masq/src/proxy/`) ✅

### T-08 — SOCKS4 handshake (IPv4, no auth) ✅

**GREEN**: Implement `socks4::connect(stream, target, username) -> Result<TcpStream>`.

---

### T-09 — SOCKS4a handshake (hostname) ✅

**GREEN**: Extend `socks4::connect` to handle `Target::Host` using the SOCKS4a extension
(fake IP `0.0.0.1`, append null-terminated hostname after username).

---

### T-10 — SOCKS5 handshake (no auth, IPv4) ✅

**GREEN**: Implement `socks5::connect` — method negotiation (offer no-auth), CONNECT request
with IPv4 address type, verify `0x05 0x00` response.

---

### T-11 — SOCKS5 handshake (user/pass auth) ✅

**GREEN**: Extend `socks5::connect` to send RFC 1929 sub-negotiation when server selects
method `0x02`; handle auth failure (status != 0) as error.

---

### T-12 — SOCKS5 handshake (hostname) ✅

**GREEN**: Add `Target::Host` branch in SOCKS5 CONNECT request (atype `0x03`).

---

### T-13 — SOCKS5 handshake (IPv6) ✅

**GREEN**: Add IPv6 address type (`0x04`, 16 bytes) to SOCKS5 CONNECT.

---

### T-14 — HTTP CONNECT handshake (no auth) ✅

**GREEN**: Implement `http::connect` — send `CONNECT host:port HTTP/1.0\r\n\r\n`, drain
headers, check `200`.

---

### T-15 — HTTP CONNECT handshake (Basic auth) ✅

**GREEN**: Add `Proxy-Authorization: Basic <base64(u:p)>` header when credentials provided;
return error on non-200 responses.

---

### T-16 — RAW passthrough ✅

**GREEN**: `raw::connect` returns the stream unchanged.

---

## Phase 3: Chain Engine (`crates/proxychains-masq/src/chain.rs`) ✅

### T-17 — Strict chain: all proxies used in order ✅

**GREEN**: Implement `ChainEngine::connect` for `Strict` mode — open connection to first proxy,
then `handshake` through each subsequent proxy in order, then connect to target.

---

### T-18 — Strict chain: failure on dead proxy ✅

**GREEN**: Propagate connection errors in Strict mode.

---

### T-19 — Dynamic chain: skips dead proxy ✅

**GREEN**: Dynamic mode: iterate proxies, skip on connection error, use first reachable.

---

### T-20 — Dynamic chain: fails when all proxies dead ✅

---

### T-21 — Random chain: uses `chain_len` proxies ✅

**GREEN**: Random mode: shuffle alive proxies, take `chain_len`, chain them.

---

### T-22 — Round-robin chain: advances offset across calls ✅

**GREEN**: Round-robin: use `AtomicUsize` offset shared across calls.

---

### T-23 — localnet bypass ✅

**GREEN**: Before proxy chain selection, check if target matches any `localnet` entry;
if so, open a direct `TcpStream::connect`.

---

### T-24 — DNAT rewrite ✅

**GREEN**: Apply DNAT table before localnet check and proxy connection.

---

## Phase 4: DNS Server (`crates/proxychains-masq/src/dns.rs`) ✅

### T-25 — A query returns a fake IP ✅

**GREEN**: Parse incoming DNS UDP packet, allocate next fake IP from `224.x.x.x` range,
store `fake_ip -> "example.com"` in `DnsMap`, send DNS A response with the fake IP.

---

### T-26 — Same hostname returns same fake IP ✅

**GREEN**: On allocation, check if hostname already has an entry; if so, return existing IP.

---

### T-27 — DnsMap reverse lookup ✅

**GREEN**: `DnsMap` holds `BiMap<Ipv4Addr, String>` behind `Arc<RwLock<_>>`.

---

### T-28 — Fake IP exhaustion returns error ✅

**GREEN**: Return `Err` when counter exceeds `0xFFFFFF`.

---

## Phase 5: TUN Tunnel Loop (`crates/proxychains-masq/src/tunnel.rs`) ✅

### T-29 — Tunnel relays TCP data end-to-end `[needs-net]` ✅

**GREEN**: Implement `ProxyChainTunnel::create(tun_fd, config)` — initialize smoltcp
`Interface` over the TUN fd, run the poll loop in a Tokio task, accept new sockets, spawn
flow tasks.

---

### T-30 — Flow task: DNS fake-IP triggers hostname forwarding `[needs-net]` ✅

**GREEN**: In flow task, look up destination IP in `DnsMap`; if found, use
`Target::Host(hostname, port)` for the proxy handshake.

---

### T-30b — Tunnel relays IPv6 end-to-end `[needs-net]` ✅

**GREEN**: Child netns and `child_setup` assign `fd00::1/64` + a default v6 route to
tun0.  smoltcp's `any_ip` is IPv4-only and `process_ipv6` requires the dst to be
exactly assigned (`has_ip_addr` is an exact match), so each fresh v6 destination is
registered as a dynamic `/128` on the interface while a pending/active flow targets it
(6 dynamic slots; smoltcp feature `iface-max-addr-count-8`, env
`SMOLTCP_IFACE_MAX_ADDR_COUNT` as escape hatch).  Reconciliation unregisters dead dsts
and retries failed registrations each poll pass and on new SYNs — a full `ip_addrs`
list self-heals once a slot frees.

---

### T-30c — v6 address-list slots are reclaimed (no leak) `[needs-net]` ✅

**GREEN**: 9 sequential connections to distinct fake v6 destinations
(`fd00::3`…`fd00::9`, then `fd00::a`, `fd00::b`), each flow fully closed before the
next — with a 6-slot dynamic pool, any leaked registration exhausts the list by the
8th target and fails the connection.  A 30 s `SYN_RECEIVED` reaper also drops
abandoned handshakes (also fixing the pre-existing v4 socket-slot leak).

---

### T-29b — Tunnel relays through a multi-hop chain `[needs-net]` ✅

**GREEN**: Child → TUN → smoltcp → relay → SOCKS5-A → SOCKS5-B → echo; both hops are
contacted exactly once (a bypass would leave hop 1 untouched).

---

### T-29c — Dead middle hop surfaces as a fast error `[needs-net]` ✅

**GREEN**: Chain `[SOCKS5, closed-port]`: smoltcp completes the TCP handshake
immediately, so the child's connect() succeeds; the relay failure → `sock.abort()`
(RST) must surface at the read stage in < 5 s — never the 10 s read timeout, never a
silent success.

---

### T-29d — QUIC inner hop through the real TUN datapath `[needs-net]` ✅

**GREEN**: Chain `[SOCKS5-A, Hysteria2]` through the TUN: child → smoltcp → relay →
SOCKS5-A → framed-Hy2 (QUIC over the stream hop 1 relayed) → echo.  `hits_A == 1`
re-asserts the no-bypass contract — an inner QUIC hop must never open a fresh local
UDP socket.

---

## Phase 6: Namespace Orchestration (`src/`) ✅

### T-31 — mount::init_namespace does not propagate mounts `[needs-namespaces]` ✅

**GREEN**: Port `mount::init_namespace()` from oniux verbatim.

---

### T-32 — netlink::get_index returns index for loopback ✅

**GREEN**: Port `netlink::get_index()` from oniux.

---

### T-33 — netlink::add_address and set_up `[needs-namespaces]` ✅

**GREEN**: Port `netlink::add_address()` and `netlink::set_up()` from oniux.

**Extended (this session)**: the test now also exercises the binary's v6
`child_setup` path — `add_address(tun0, fd00::1/64)` + `set_default_gateway(tun0,
Inet6)` — asserting the address assignment via `ip -6 addr show`, the connected
`/64` route, and the all-zero-dest default-route line in `/proc/net/ipv6_route`
(hex derived from octets, no literals). Found and fixed a real bug: pushing
`IFA_ADDRESS` before `IFA_LOCAL` silently drops the kernel's local `/128` route;
`add_address` now pushes `Local` first, byte-matching `ip -6 addr add` (verified
via strace), with a comment warning future cleanups not to reorder.

---

### T-34 — user::uid_map and gid_map `[needs-namespaces]` ✅

**GREEN**: Port `user::uid_map()`, `user::gid_map()`, `user::setgroups()` from oniux.

---

### T-35 — FD passing over Unix socket pair ✅

**GREEN**: Thin wrapper or direct use of `sendfd` crate, verified.

---

## Phase 7: Integration — Full Stack `[needs-namespaces]` ✅

### T-36 — End-to-end: curl through strict SOCKS5 chain ✅

**GREEN**: Wire `main.rs` clone/namespace setup to `ProxyChainTunnel::create` and run.

**Superseded by the automated binary smoke test** — `tests/binary_e2e.rs`
(`binary_e2e_socks5_echo_through_tun`): spawns the real `proxychains-tun`
binary with a generated config, a local SOCKS5 + echo server, and a python3
child that resolves `e2e.test` through the binary's intercept DNS, connects
through the TUN, and asserts the echo round-trip plus exactly one hit on the
proxy and echo servers (no bypass).  Skips at runtime unless
`RUN_BINARY_E2E=1` (requires `CLONE_NEWUSER|CLONE_NEWNET` and `/dev/net/tun`);
verified green in this sandbox with the env var set.

---

### T-37 — End-to-end: DNS-proxied hostname resolution ✅

**GREEN**: DnsServer returns fake IP → flow task resolves via DnsMap → sends hostname to proxy.

---

### T-38 — End-to-end: dynamic chain skips dead proxy ✅

---

### T-39 — End-to-end: static binary works ✅

**GREEN**: The namespace model works regardless of binary linkage — this test should pass
automatically once the namespace setup is correct.

---

## Phase 8: Quality Gates ✅

### T-40 — Zero clippy warnings ✅

```
cargo clippy --all-targets --all-features -- -D warnings
```

### T-41 — Formatted code ✅

```
cargo fmt --all --check
```

### T-42 — All tests pass ✅

```
cargo test --all -- --test-threads=1
```

### T-43 — Documentation ✅

Every public item in `proxychains-masq` has a doc comment. Verified by:
```
RUSTDOCFLAGS="-D missing_docs" cargo doc --no-deps
```

---

## Phase 9: Config Extensions — New Proxy Types ✅

### T-A01 — Parse `ss://` and `ssr://` URIs ✅

**GREEN**: Add `ProxyType::ShadowSocks` variant. Register `ss` and `ssr` scheme aliases in
`parse_proxy_type`. Add `extra: IndexMap<String, String>` to `ProxyEntry` (derive `Default`).

---

### T-A02 — Parse `trojan://` URIs ✅

**GREEN**: Add `ProxyType::Trojan`. Parse `?key=value` query params into `extra`.

---

### T-A03 — Parse `vless://` URIs ✅

**GREEN**: Add `ProxyType::Vless`. Reuse query-param parsing from T-A02.

---

### T-A04 — Parse `vmess://` URIs ✅

**GREEN**: Add `ProxyType::Vmess`. In `parse_proxy_uri`, detect `vmess://` scheme, base64-decode
the opaque body, parse as JSON, extract `add`, `port`, `id`, and remaining fields into `extra`.

---

### T-A05 — Parse `hy://` URIs and scheme aliases ✅

**GREEN**: Add `ProxyType::Hysteria`. Map `hy`, `hysteria`, `hhysteria` to the same variant.

---

### T-A06 — Parse `hy2://` URIs and scheme aliases ✅

**GREEN**: Add `ProxyType::Hysteria2`. Map `hy2`, `hysteria2`, `hhy2`, `hhysteria2` to it.

---

### T-A07 — Parse `tuic://` and `wireguard://` URIs ✅

**GREEN**: Add `ProxyType::Tuic` and `ProxyType::WireGuard`. Wire into `parse_proxy_type`.

---

## Phase 10: ShadowSocks (`crates/proxychains-masq/src/proxy/shadowsocks.rs`) ✅

### T-B01 — AEAD cipher wrapper (encrypt/decrypt round-trip) ✅

**GREEN**: Implement `Cipher` enum, `aead_encrypt`, `aead_decrypt`, `evp_bytes_to_key`,
`hkdf_derive` in `shadowsocks.rs`. Use `chacha20poly1305` and `aes-gcm` crates.
Use `md-5` for `evp_bytes_to_key` and `hkdf` crate for subkey derivation.

---

### T-B02 — `shadowsocks::connect()` full handshake ✅

**GREEN**: Implement `shadowsocks::connect(stream, target, entry) -> Result<BoxStream>`:
1. Derive master key from `entry.password` via `evp_bytes_to_key`.
2. Generate random salt; send salt to server.
3. Derive subkey from master key + salt via HKDF.
4. Encode target address as SOCKS5-style address (type byte + addr + port).
5. Encrypt and send the address chunk using AEAD framing.
6. Return a `BoxStream` wrapping the AEAD-encrypted `AsyncRead + AsyncWrite`.

---

### T-B03 — ShadowSocks AES-256-GCM variant ✅

**GREEN**: Ensure the `Cipher` dispatch and key-length logic handles `aes-256-gcm` (key=32 B).

---

## Phase 11: Trojan (`crates/proxychains-masq/src/proxy/trojan.rs`) ✅

### T-C01 — `trojan::connect()` handshake ✅

**GREEN**: Implement `trojan::connect(stream, target, entry) -> Result<BoxStream>`:
1. Build TLS config using `tls_client_config` from `https.rs` (reuse); apply `skip-verify`
   and `sni` from `entry.extra`.
2. TLS-handshake the stream.
3. Compute `SHA224(password)`, encode as 56 lowercase hex digits.
4. Write `hex_password\r\n\x01\r\n` + SOCKS5-encoded target address + `\r\n`.
5. Return the TLS stream as `BoxStream`.

---

### T-C02 — Trojan with explicit SNI ✅

**GREEN**: Pass `entry.extra["sni"]` as the TLS `ServerName`; fall back to the proxy hostname
when `sni` is absent.

---

## Phase 12: VLESS (`crates/proxychains-masq/src/proxy/vless.rs`) ✅

### T-D01 — `vless::connect()` handshake ✅

**GREEN**: Implement `vless::connect(stream, target, entry) -> Result<BoxStream>`:
1. Optionally wrap in TLS if `entry.extra` contains `security=tls`.
2. Build and send the 18+ byte VLESS header.
3. Read 2-byte response header (`version`, `addon_len`); skip addon bytes.
4. Return the stream as `BoxStream`.

---

### T-D02 — VLESS with hostname target ✅

**GREEN**: Address type `0x02` branch in header builder: 1-byte length prefix + hostname bytes.

---

## Phase 13: VMess (`crates/proxychains-masq/src/proxy/vmess.rs`) ✅

### T-E01 — VMess auth header construction ✅

**GREEN**: Implement `build_auth_token`, `build_request_header`, `Security` enum,
`decrypt_aes128_cfb` (for test verification). Use `hmac` + `md-5` + `aes` crates.

---

### T-E02 — `vmess::connect()` full encrypted stream ✅

**GREEN**: Implement `vmess::connect(stream, target, entry) -> Result<BoxStream>`:
1. Parse UUID from `entry.username`.
2. Send 16-byte HMAC-MD5 auth token (current timestamp).
3. Build, encrypt, and send the request header.
4. Wrap the stream in a chunked AES-128-CFB read/write adapter.
5. Read and validate the 4-byte response header.
6. Return the adapted stream as `BoxStream`.

**UPDATE**: Now using AEAD authentication (modern format) with:
- AES-ECB encrypted auth ID (timestamp + rand + CRC32)
- AES-GCM encrypted header length and content
- Proper KDF using HMAC-SHA256

---

### T-E03 — VMess with chacha20 security option ✅

**GREEN**: Dispatch `Security::Chacha20Poly1305` in the chunked stream adapter using the
`chacha20poly1305` crate already added in Phase B.

---

## Phase 14: Hysteria (`crates/proxychains-masq/src/proxy/hysteria.rs`) ✅

New dependencies:
```toml
quinn  = "0.11"
rustls = { version = "0.23", default-features = false, features = ["ring","std","tls12"] }
```

Hysteria v1 protocol (verified against `apernet/hysteria` v1.0.5): QUIC connection
with ALPN `hysteria`; the first stream is the control stream — client sends
`[version=3][sendBPS u64 BE][recvBPS u64 BE][authLen u16 BE][auth]`, server replies
`[ok u8][sendBPS u64 BE][recvBPS u64 BE][msgLen u16 BE][msg]` (the `Rate` must be
non-zero or the server rejects the hello). Each TCP connection then opens a new QUIC
stream and writes a `clientRequest`: `[udp u8=0][hostLen u16 BE][host][port u16 BE]`,
reads the `serverResponse` `[ok u8][session u32 BE][msgLen u16 BE][msg]`, and relays.

OBFS: if `entry.extra["obfs"]` is set, wrap every QUIC datagram as
`[16B random salt][payload XOR SHA256(key ‖ salt)]` (v1.0.5 `pkg/obfs/xplus.go` — the
`obfs` config string IS the key; there is no mode/param split). Our client prefers
`extra["obfs-password"]` as the key and falls back to the raw `obfs` value, so both
`?obfs=xplus&obfs-password=…` and bare `?obfs=xplus` (key "xplus") interop. This is
handled by `quinn`'s custom UDP socket layer (`XplusUdpSocket`).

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

### T-F01 — QUIC endpoint setup `[needs-net]` ✅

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

### T-F02 — `hysteria::connect()` handshake `[needs-net]` ✅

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

### T-F03 — Hysteria echo round-trip with OBFS `[needs-net]` ✅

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

**GREEN (implemented)**: `XplusUdpSocket` in `hysteria.rs` wraps
`quinn::runtime::AsyncUdpSocket` and XOR-obfuscates every datagram as
`[16B random salt][payload XOR keystream]` with `keystream = SHA256(key ‖ salt)` — this
matches the `apernet/hysteria` v1.0.5 reference (`pkg/obfs/xplus.go`) exactly, which uses
SHA256(key‖salt) with a per-datagram salt rather than the HKDF sketch above. Plugged into
quinn via `Endpoint::new_with_abstract_socket`; GRO/GSO batches are handled per datagram
(each segment carries its own salt; `stride` shrinks by the salt length). Wired when
`extra["obfs"] == "xplus"` (+ `extra["obfs-password"]`). Verified by 4 unit tests
(keystream vector, round-trips, wire format, invalid datagrams) and
`test_hysteria_connect_obfs_xplus`: a full QUIC round trip where **both** peers run through
`XplusUdpSocket` (server helper `start_hysteria_obfs_server`).

---

## Phase 15: Hysteria2 (`crates/proxychains-masq/src/proxy/hysteria2.rs`) ✅

Hysteria2 protocol (verified against the real `hysteria` v2 server, `core/PROTOCOL.md`):
QUIC + HTTP/3 with ALPN `h3`. Every connection MUST first authenticate on a dedicated
bidirectional stream: `POST /auth` with `Host: hysteria`, `Hysteria-Auth: <password>` and
`Hysteria-CC-RX: <uint>` headers; the server answers `:status: 233` (`StatusAuthOK`) on
success and masquerades as a web server (404) on failure. TCP proxying then goes out on
fresh bidirectional streams as a `TCPRequest` message:
`[varint 0x401][varint addr_len]["host:port"][varint pad_len][padding]`; the server
replies `TCPResponse` `[u8 status][varint msg_len][msg][varint pad_len][padding]` — the
message+padding must be fully consumed even on success — and then relays raw bytes (no
HTTP/3 DATA framing on relay streams).

The password comes from `entry.username` (no separate password slot). QPACK field
sections are hand-rolled (RIC 0 / delta-base 0, static-table indexed lines + literal
lines) with a vendored RFC 7541 Huffman table (`HUFFMAN_ENCODE`, verbatim from the `h2`
crate) and a bit-trie decoder — quic-go's QPACK encoder always Huffman-encodes, so the
response parser must Huffman-decode. A hand-rolled implementation is used because the
sandbox registry mirror only resolves `h3 v0.0.8` (quinn 0.7 era, incompatible).

---

### T-G01 — `hysteria2::connect()` QUIC + HTTP/3 CONNECT `[needs-net]` ✅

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
1. Reuse `build_quic_client_endpoint` from `hysteria.rs`; ALPN `h3`.
2. Open a bidirectional stream; write the auth HEADERS frame (`POST /auth`,
   `Host: hysteria`, `Hysteria-Auth`, `Hysteria-CC-RX`) and half-close.
3. Decode the response QPACK field section; require `:status: 233`.
4. Open a second bidirectional stream; write the `TCPRequest` frame (varint 0x401 +
   addr + padding); read the full `TCPResponse` (status + message + padding).
5. Return the raw QUIC stream as `BoxStream` (shared `QuicStream` from `hysteria.rs`;
   the H3 control stream is kept alive via `_ctrl` to avoid RESET_STREAM).

---

### T-G02 — Hysteria2 with SNI `[needs-net]` ✅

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

## Phase 16: TUIC (`crates/proxychains-masq/src/proxy/tuic.rs`) ✅

TUIC v5 protocol over QUIC. Connection lifecycle:
1. Open QUIC connection; immediately send a `Authenticate` packet on a unidirectional stream:
   `[version=0x05][cmd=0x00][uuid_bytes (16)][token (32-byte HMAC-SHA256(password, uuid_bytes))]`.
2. For each TCP proxy request open a new bidirectional stream and send a `Connect` packet:
   `[version=0x05][cmd=0x08][addr_type][addr_bytes][port_be]`.
3. Relay data on that stream.

---

### T-H01 — `tuic::connect()` handshake `[needs-net]` ✅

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

### T-H02 — TUIC with BBR congestion controller `[needs-net]` ✅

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

## Phase 17: WireGuard (`crates/proxychains-masq/src/proxy/wireguard.rs`) ✅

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

### T-I01 — boringtun handshake `[needs-net]` ✅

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

### T-I02 — Virtual TCP socket over WireGuard `[needs-net]` ✅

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

### T-I03 — `wireguard::connect()` end-to-end `[needs-net]` ✅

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

## Phase 18: Chain Engine Integration (`crates/proxychains-masq/src/chain.rs`) ✅

### T-J01 — Dispatch all new proxy types; enforce QUIC/WireGuard first-hop constraint ✅

**GREEN**: In `ChainEngine::new`, validate that `Hysteria`, `Hysteria2`, `Tuic`, and
`WireGuard` variants only appear at index 0 of the proxy list; return an error with a
descriptive message otherwise.

Extend `open_next_hop` / `handshake` match arms to dispatch all new TCP-based types:
`ShadowSocks`, `Trojan`, `Vless`, `Vmess`.

Extend `ChainEngine::connect` with a separate QUIC/WireGuard fast path for when the first
(and only permitted) hop is `Hysteria`, `Hysteria2`, `Tuic`, or `WireGuard`:
call the respective `connect(proxy_addr, target, entry)` directly.

---

### T-J02 — Integration test: each TCP-based new type in a full strict chain ✅

**GREEN**: All TCP-based new protocol `connect` functions are wired into `handshake()`.
The QUIC fast path handles Hysteria, Hysteria2, and TUIC; WireGuard has its own path.

---

## Phase 19: Quality Gates ✅

### T-K01 — Zero clippy warnings ✅

```
cargo clippy --all-targets --all-features -- -D warnings
```

### T-K02 — Formatted code ✅

```
cargo fmt --all --check
```

### T-K03 — All tests pass ✅

```
cargo test --all -- --test-threads=1
```

### T-K04 — Documentation ✅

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

---

## Utilities to Reuse

- `https.rs`: `tls_client_config()`, `SkipCertVerify`, `ServerName` construction — reuse in Trojan, VLESS, Hysteria, Hysteria2, TUIC
- `proxy/mod.rs`: `BoxStream`, `AsyncStream`, `Target` — unchanged
- `chain.rs`: `open_next_hop()`, `handshake()` patterns
- `tunnel.rs`: smoltcp `Interface` + poll loop — reuse in WireGuard virtual-TCP layer

---

## Implementation Order

```
T-A01 → T-A07   (config parser extensions, fully unit-testable) ✅
T-B01 → T-B03   (ShadowSocks) ✅
T-C01 → T-C02   (Trojan) ✅
T-D01 → T-D02   (VLESS) ✅
T-E01 → T-E03   (VMess - AEAD auth complete) ✅
T-F01 → T-F02   (Hysteria) ✅  (T-F03 OBFS xplus ✅ — implemented 2026-08-11, see GREEN above)
T-G01 → T-G02   (Hysteria2) ✅
T-H01 → T-H02   (TUIC) ✅
T-I01 → T-I03   (WireGuard) ✅
T-J01 → T-J02   (chain engine integration) ✅
T-K01 → T-K04   (quality gates) ✅
```
T-A01 → T-A07   (config parser extensions, fully unit-testable)
T-B01 → T-B03   (ShadowSocks)
T-C01 → T-C02   (Trojan)
T-D01 → T-D02   (VLESS)
T-E01 → T-E03   (VMess)
T-F01 → T-F03   (Hysteria, needs-net) ✅
T-G01 → T-G02   (Hysteria2, needs-net)
T-H01 → T-H02   (TUIC, needs-net)
T-I01 → T-I03   (WireGuard, needs-net)
T-J01 → T-J02   (chain engine integration)
T-K01 → T-K04   (quality gates)
```

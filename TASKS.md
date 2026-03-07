# Implementation Tasks — proxychains-tun

TDD methodology: RED (write a failing test) → GREEN (write minimum code to pass) → REFACTOR.
No mocks. All tests use real I/O, real sockets, real file descriptors, real processes.

Tests that require network interfaces or namespaces are marked `[needs-net]` and must be run
as: `cargo test -- --test-threads=1` (serialize to avoid interface name collisions).

---

## Phase 0: Workspace Bootstrap

### T-00 — Initialize Cargo workspace

**RED**: Nothing compiles yet.

**Tasks**:
1. Create `Cargo.toml` (workspace) declaring members `[".","crates/proxychains-masq"]`.
2. `cargo new --lib crates/proxychains-masq`
3. Add all dependencies to each `Cargo.toml`.
4. `src/main.rs` with `fn main() {}`.
5. `cargo build` must succeed with zero warnings.

**GREEN**: `cargo build --release` exits 0.

---

## Phase 1: Config Parser (`src/config.rs`)

All tests in `src/config.rs` under `#[cfg(test)]`. No file I/O needed for unit tests — pass
config text as `&str` directly to an internal `parse_str()` function; the public `load()`
function finds and opens the file.

### T-01 — Parse chain type

**RED**:
```rust
#[test]
fn test_chain_type_strict() {
    let cfg = parse_str("strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
    assert_eq!(cfg.chain_type, ChainType::Strict);
}

#[test]
fn test_chain_type_dynamic() {
    let cfg = parse_str("dynamic_chain\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
    assert_eq!(cfg.chain_type, ChainType::Dynamic);
}

#[test]
fn test_chain_type_random() {
    let cfg = parse_str("random_chain\nchain_len = 3\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
    assert_eq!(cfg.chain_type, ChainType::Random);
    assert_eq!(cfg.chain_len, 3);
}

#[test]
fn test_chain_type_round_robin() {
    let cfg = parse_str("round_robin_chain\nchain_len = 2\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
    assert_eq!(cfg.chain_type, ChainType::RoundRobin);
}
```

**GREEN**: Implement `parse_str()` parsing `strict_chain`, `dynamic_chain`, `random_chain`,
`round_robin_chain`, `chain_len = N`.

---

### T-02 — Parse proxy list (space/tab syntax)

**RED**:
```rust
#[test]
fn test_proxy_list_socks5_with_auth() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nsocks5 192.168.1.1 1080 alice secret"
    ).unwrap();
    assert_eq!(cfg.proxies.len(), 1);
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Socks5);
    assert_eq!(p.addr, "192.168.1.1".parse::<IpAddr>().unwrap());
    assert_eq!(p.port, 1080);
    assert_eq!(p.username.as_deref(), Some("alice"));
    assert_eq!(p.password.as_deref(), Some("secret"));
}

#[test]
fn test_proxy_list_multiple_types() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\n\
         socks4 10.0.0.1 1080\n\
         http   10.0.0.2 8080 user pass\n\
         raw    10.0.0.3 9999"
    ).unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Socks4);
    assert_eq!(cfg.proxies[1].proxy_type, ProxyType::Http);
    assert_eq!(cfg.proxies[2].proxy_type, ProxyType::Raw);
}
```

**GREEN**: Parse `[ProxyList]` section; each line: `type ip port [user pass]`.

---

### T-03 — Parse proxy list (URI syntax)

**RED**:
```rust
#[test]
fn test_proxy_uri_socks5_with_auth() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nsocks5://alice:secret@192.168.1.1:1080"
    ).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, ProxyType::Socks5);
    assert_eq!(p.port, 1080);
    assert_eq!(p.username.as_deref(), Some("alice"));
}

#[test]
fn test_proxy_uri_http_no_auth() {
    let cfg = parse_str(
        "strict_chain\n[ProxyList]\nhttp://10.0.0.1:3128"
    ).unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Http);
    assert_eq!(cfg.proxies[0].username, None);
}
```

**GREEN**: Parse `socks4://`, `socks5://`, `http://` URI forms (with and without `user:pass@`).

---

### T-04 — Parse DNS and timeout directives

**RED**:
```rust
#[test]
fn test_dns_and_timeouts() {
    let cfg = parse_str(
        "strict_chain\nproxy_dns\nremote_dns_subnet 10\n\
         tcp_connect_time_out 5000\ntcp_read_time_out 3000\n\
         [ProxyList]\nsocks5 127.0.0.1 1080"
    ).unwrap();
    assert_eq!(cfg.dns_subnet, 10);
    assert_eq!(cfg.connect_timeout_ms, 5000);
    assert_eq!(cfg.read_timeout_ms, 3000);
}
```

**GREEN**: Parse `proxy_dns`, `remote_dns_subnet`, `tcp_connect_time_out`, `tcp_read_time_out`.

---

### T-05 — Parse localnet and dnat

**RED**:
```rust
#[test]
fn test_localnet_cidr() {
    let cfg = parse_str(
        "strict_chain\nlocalnet 192.168.0.0/255.255.0.0\n[ProxyList]\nsocks5 127.0.0.1 1080"
    ).unwrap();
    assert_eq!(cfg.localnets.len(), 1);
    assert_eq!(cfg.localnets[0].addr, "192.168.0.0".parse::<Ipv4Addr>().unwrap());
}

#[test]
fn test_dnat() {
    let cfg = parse_str(
        "strict_chain\ndnat 1.1.1.1:80 1.1.1.2:443\n[ProxyList]\nsocks5 127.0.0.1 1080"
    ).unwrap();
    assert_eq!(cfg.dnats.len(), 1);
    assert_eq!(cfg.dnats[0].new_port, Some(443));
}
```

**GREEN**: Parse `localnet` (IPv4 CIDR / dotted-mask, optional port) and `dnat`.

---

### T-06 — Config file search order

**RED**:
```rust
#[test]
fn test_load_from_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxychains.conf");
    std::fs::write(&path, "strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
    let cfg = Config::load(Some(&path)).unwrap();
    assert_eq!(cfg.chain_type, ChainType::Strict);
}

#[test]
fn test_load_missing_file_errors() {
    let result = Config::load(Some(std::path::Path::new("/nonexistent/proxychains.conf")));
    assert!(result.is_err());
}
```

**GREEN**: Implement `Config::load(explicit: Option<&Path>) -> Result<Config>` with the
4-location search fallback.

---

### T-07 — Error on empty proxy list

**RED**:
```rust
#[test]
fn test_empty_proxylist_errors() {
    let result = parse_str("strict_chain\n[ProxyList]\n");
    assert!(result.is_err());
}

#[test]
fn test_invalid_proxy_type_errors() {
    let result = parse_str("strict_chain\n[ProxyList]\nftp 127.0.0.1 21");
    assert!(result.is_err());
}
```

**GREEN**: Validate proxy list is non-empty; reject unknown proxy types.

---

## Phase 2: Proxy Protocol Implementations (`crates/proxychains-masq/src/proxy/`)

Each protocol is tested against a minimal real server spun up inside the test using Tokio.
The test server is a 30–80 line function in `tests/helpers/` — not a mock, it is a real
partial implementation of the protocol that accepts one connection and echoes/forwards it.

### T-08 — SOCKS4 handshake (IPv4, no auth)

**RED**:
```rust
// tests/proxy_socks4.rs
#[tokio::test]
async fn test_socks4_connect_ipv4() {
    // Spin up a real echo server on a random port
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(accept_one_echo(echo));

    // Spin up a minimal SOCKS4 server
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    tokio::spawn(serve_socks4(proxy));

    // Use our handshake implementation to connect through the proxy to the echo server
    let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut stream = socks4::connect(stream, Target::Ip("127.0.0.1".parse().unwrap(), echo_port), None).await.unwrap();

    stream.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
}
```

**GREEN**: Implement `socks4::connect(stream, target, username) -> Result<TcpStream>`.

---

### T-09 — SOCKS4a handshake (hostname)

**RED**:
```rust
#[tokio::test]
async fn test_socks4a_connect_hostname() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(accept_one_echo(echo));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    tokio::spawn(serve_socks4(proxy));

    let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut stream = socks4::connect(
        stream,
        Target::Host("localhost", echo_port),
        None
    ).await.unwrap();

    stream.write_all(b"socks4a").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"socks4a");
}
```

**GREEN**: Extend `socks4::connect` to handle `Target::Host` using the SOCKS4a extension
(fake IP `0.0.0.1`, append null-terminated hostname after username).

---

### T-10 — SOCKS5 handshake (no auth, IPv4)

**RED**:
```rust
#[tokio::test]
async fn test_socks5_connect_no_auth() {
    // real echo + real minimal SOCKS5 server
    let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut stream = socks5::connect(stream, Target::Ip(...), None, None).await.unwrap();
    // echo round-trip
}
```

**GREEN**: Implement `socks5::connect` — method negotiation (offer no-auth), CONNECT request
with IPv4 address type, verify `0x05 0x00` response.

---

### T-11 — SOCKS5 handshake (user/pass auth)

**RED**:
```rust
#[tokio::test]
async fn test_socks5_connect_user_pass() {
    // SOCKS5 server that requires user/pass auth
    let stream = socks5::connect(stream, target, Some("user"), Some("pass")).await.unwrap();
    // echo round-trip
}

#[tokio::test]
async fn test_socks5_wrong_password_errors() {
    let result = socks5::connect(stream, target, Some("user"), Some("wrong")).await;
    assert!(result.is_err());
}
```

**GREEN**: Extend `socks5::connect` to send RFC 1929 sub-negotiation when server selects
method `0x02`; handle auth failure (status != 0) as error.

---

### T-12 — SOCKS5 handshake (hostname)

**RED**:
```rust
#[tokio::test]
async fn test_socks5_connect_hostname() {
    let stream = socks5::connect(
        stream,
        Target::Host("localhost", echo_port),
        None, None
    ).await.unwrap();
    // echo round-trip
}
```

**GREEN**: Add `Target::Host` branch in SOCKS5 CONNECT request (atype `0x03`).

---

### T-13 — SOCKS5 handshake (IPv6)

**RED**:
```rust
#[tokio::test]
async fn test_socks5_connect_ipv6() {
    let echo = TcpListener::bind("[::1]:0").await.unwrap();
    // connect via socks5 to ::1:echo_port
}
```

**GREEN**: Add IPv6 address type (`0x04`, 16 bytes) to SOCKS5 CONNECT.

---

### T-14 — HTTP CONNECT handshake (no auth)

**RED**:
```rust
#[tokio::test]
async fn test_http_connect_no_auth() {
    // real minimal HTTP CONNECT proxy server
    let stream = http::connect(stream, Target::Host("localhost", echo_port), None, None).await.unwrap();
    // echo round-trip
}
```

**GREEN**: Implement `http::connect` — send `CONNECT host:port HTTP/1.0\r\n\r\n`, drain
headers, check `200`.

---

### T-15 — HTTP CONNECT handshake (Basic auth)

**RED**:
```rust
#[tokio::test]
async fn test_http_connect_basic_auth() {
    // proxy that requires Proxy-Authorization
    let stream = http::connect(stream, target, Some("u"), Some("p")).await.unwrap();
}

#[tokio::test]
async fn test_http_connect_407_errors() {
    let result = http::connect(stream, target, None, None).await;
    assert!(result.is_err());
}
```

**GREEN**: Add `Proxy-Authorization: Basic <base64(u:p)>` header when credentials provided;
return error on non-200 responses.

---

### T-16 — RAW passthrough

**RED**:
```rust
#[tokio::test]
async fn test_raw_passthrough() {
    // no CONNECT server — just a raw echo server
    let stream = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
    let mut stream = raw::connect(stream, target).await.unwrap();
    // echo round-trip
}
```

**GREEN**: `raw::connect` returns the stream unchanged.

---

## Phase 3: Chain Engine (`crates/proxychains-masq/src/chain.rs`)

Tests spin up N real SOCKS5 servers in sequence. Each test server authenticates/forwards
to the next, forming a real chain. The final server connects to a real echo server.

### T-17 — Strict chain: all proxies used in order

**RED**:
```rust
#[tokio::test]
async fn test_strict_chain_two_hops() {
    // proxy_a -> proxy_b -> echo
    // verify both proxies log a connection (use shared AtomicU32 counters)
    let cfg = TunnelConfig {
        proxies: vec![proxy_a_entry, proxy_b_entry],
        chain_type: ChainType::Strict,
        ..Default::default()
    };
    let engine = ChainEngine::new(cfg);
    let stream = engine.connect(Target::Ip(echo_addr, echo_port)).await.unwrap();
    // echo round-trip
    assert_eq!(proxy_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_b_hits.load(Ordering::SeqCst), 1);
}
```

**GREEN**: Implement `ChainEngine::connect` for `Strict` mode — open connection to first proxy,
then `handshake` through each subsequent proxy in order, then connect to target.

---

### T-18 — Strict chain: failure on dead proxy

**RED**:
```rust
#[tokio::test]
async fn test_strict_chain_dead_proxy_fails() {
    let cfg = TunnelConfig {
        proxies: vec![
            proxy_entry("127.0.0.1", 19999), // nothing listening
        ],
        chain_type: ChainType::Strict,
        ..Default::default()
    };
    let result = ChainEngine::new(cfg).connect(target).await;
    assert!(result.is_err());
}
```

**GREEN**: Propagate connection errors in Strict mode.

---

### T-19 — Dynamic chain: skips dead proxy

**RED**:
```rust
#[tokio::test]
async fn test_dynamic_chain_skips_dead() {
    // proxy_a is dead (port not listening), proxy_b is alive
    let cfg = TunnelConfig {
        proxies: vec![dead_proxy, proxy_b_entry],
        chain_type: ChainType::Dynamic,
        ..Default::default()
    };
    let stream = ChainEngine::new(cfg).connect(target).await.unwrap();
    // echo round-trip succeeds via proxy_b
    assert_eq!(proxy_b_hits.load(Ordering::SeqCst), 1);
}
```

**GREEN**: Dynamic mode: iterate proxies, skip on connection error, use first reachable.

---

### T-20 — Dynamic chain: fails when all proxies dead

**RED**:
```rust
#[tokio::test]
async fn test_dynamic_chain_all_dead_fails() {
    let result = ChainEngine::new(all_dead_cfg).connect(target).await;
    assert!(result.is_err());
}
```

---

### T-21 — Random chain: uses `chain_len` proxies

**RED**:
```rust
#[tokio::test]
async fn test_random_chain_len() {
    // 4 proxies available, chain_len = 2
    // run connect 20 times, count how many distinct proxy pairs are used
    // (with real proxies, we can tell by hit counters)
    // verify each run uses exactly 2 proxies
}
```

**GREEN**: Random mode: shuffle alive proxies, take `chain_len`, chain them.

---

### T-22 — Round-robin chain: advances offset across calls

**RED**:
```rust
#[tokio::test]
async fn test_round_robin_advances() {
    let engine = Arc::new(ChainEngine::new(rr_cfg)); // 3 proxies, chain_len=1
    // call connect 3 times
    // proxy A used first, proxy B second, proxy C third
    // verify via hit counters
}
```

**GREEN**: Round-robin: use `AtomicUsize` offset shared across calls.

---

### T-23 — localnet bypass

**RED**:
```rust
#[tokio::test]
async fn test_localnet_bypass_goes_direct() {
    // localnet 127.0.0.0/255.0.0.0
    // connect to 127.0.0.1:echo_port — must NOT go through any proxy
    let result = engine.connect(Target::Ip("127.0.0.1".parse().unwrap(), echo_port)).await.unwrap();
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}
```

**GREEN**: Before proxy chain selection, check if target matches any `localnet` entry;
if so, open a direct `TcpStream::connect`.

---

### T-24 — DNAT rewrite

**RED**:
```rust
#[tokio::test]
async fn test_dnat_rewrites_destination() {
    // dnat 1.1.1.1:80 -> 127.0.0.1:echo_port
    // connect to 1.1.1.1:80 should actually reach echo_port
}
```

**GREEN**: Apply DNAT table before localnet check and proxy connection.

---

## Phase 4: DNS Server (`crates/proxychains-masq/src/dns.rs`)

### T-25 — A query returns a fake IP

**RED**:
```rust
#[tokio::test]
async fn test_dns_a_query_returns_fake_ip() {
    let map = DnsMap::new(224);
    let server = DnsServer::bind("127.0.0.1:0".parse().unwrap(), map.clone()).await.unwrap();
    let port = server.local_addr().port();
    tokio::spawn(server.run());

    // send a real DNS A query for "example.com" via UDP
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = build_dns_query("example.com", QueryType::A);
    sock.send_to(&query, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = sock.recv(&mut buf).await.unwrap();
    let response = parse_dns_response(&buf[..n]);
    assert!(!response.answers.is_empty());
    let ip: Ipv4Addr = response.answers[0].parse().unwrap();
    assert_eq!(ip.octets()[0], 224); // in 224.x.x.x range
}
```

**GREEN**: Parse incoming DNS UDP packet, allocate next fake IP from `224.x.x.x` range,
store `fake_ip -> "example.com"` in `DnsMap`, send DNS A response with the fake IP.

---

### T-26 — Same hostname returns same fake IP

**RED**:
```rust
#[tokio::test]
async fn test_dns_same_hostname_same_ip() {
    // query "example.com" twice, get the same IP both times
    assert_eq!(ip1, ip2);
}
```

**GREEN**: On allocation, check if hostname already has an entry; if so, return existing IP.

---

### T-27 — DnsMap reverse lookup

**RED**:
```rust
#[test]
fn test_dns_map_reverse_lookup() {
    let map = DnsMap::new(224);
    let ip = map.get_or_alloc("example.com");
    assert_eq!(map.lookup_hostname(ip).as_deref(), Some("example.com"));
}
```

**GREEN**: `DnsMap` holds `BiMap<Ipv4Addr, String>` behind `Arc<RwLock<_>>`.

---

### T-28 — Fake IP exhaustion returns error

**RED**:
```rust
#[test]
fn test_dns_map_exhaustion() {
    let map = DnsMap::new(224); // 224.x.x.x = 16M addresses — test with a small range stub
    // allocate 0xFFFFFF entries, next one should error
}
```

**GREEN**: Return `Err` when counter exceeds `0xFFFFFF`.

---

## Phase 5: TUN Tunnel Loop (`crates/proxychains-masq/src/tunnel.rs`)

These tests require a real TUN device. They are integration tests in
`crates/proxychains-masq/tests/` and need `[needs-net]` + `CAP_NET_ADMIN` or unprivileged
user namespaces.

### T-29 — Tunnel relays TCP data end-to-end `[needs-net]`

**RED**:
```rust
// tests/tunnel_integration.rs
#[tokio::test]
async fn test_tunnel_relays_tcp() {
    // 1. Create a real TUN interface pair using nix/ioctl or unshare into a user+net namespace
    // 2. Start ProxyChainTunnel with a real SOCKS5 proxy (start one in the test)
    // 3. Write a TCP SYN packet into the TUN fd (via smoltcp or raw packet)
    // 4. The tunnel should complete the 3-way handshake via smoltcp and relay data
    // 5. Assert the echo server receives and returns data
}
```

**GREEN**: Implement `ProxyChainTunnel::create(tun_fd, config)` — initialize smoltcp
`Interface` over the TUN fd, run the poll loop in a Tokio task, accept new sockets, spawn
flow tasks.

---

### T-30 — Flow task: DNS fake-IP triggers hostname forwarding `[needs-net]`

**RED**:
```rust
#[tokio::test]
async fn test_flow_resolves_fake_ip_to_hostname() {
    // DnsMap has: 224.0.0.1 -> "target.example.com"
    // Flow connects to 224.0.0.1:80
    // The SOCKS5 server must receive CONNECT target.example.com:80 (domain type)
}
```

**GREEN**: In flow task, look up destination IP in `DnsMap`; if found, use
`Target::Host(hostname, port)` for the proxy handshake.

---

## Phase 6: Namespace Orchestration (`src/`)

These are adapted directly from oniux source. Tests require user namespaces
(`kernel.unprivileged_userns_clone=1`) and are marked `[needs-namespaces]`.

### T-31 — mount::init_namespace does not propagate mounts `[needs-namespaces]`

**RED**:
```rust
#[test]
fn test_mount_namespace_private() {
    // unshare into mount namespace
    // call init_namespace()
    // verify / is MS_PRIVATE (read /proc/self/mountinfo)
}
```

**GREEN**: Port `mount::init_namespace()` from oniux verbatim.

---

### T-32 — netlink::get_index returns index for loopback

**RED**:
```rust
#[test]
fn test_netlink_get_lo_index() {
    // lo always exists on any Linux system
    let idx = netlink::get_index("lo").unwrap();
    assert!(idx > 0);
}
```

**GREEN**: Port `netlink::get_index()` from oniux.

---

### T-33 — netlink::add_address and set_up `[needs-namespaces]`

**RED**:
```rust
#[test]
fn test_netlink_configure_tun() {
    // create tun interface inside a user+net namespace
    // add_address(index, 169.254.42.1/24)
    // set_up(index)
    // read /proc/net/if_inet6 or use netlink to verify
}
```

**GREEN**: Port `netlink::add_address()` and `netlink::set_up()` from oniux.

---

### T-34 — user::uid_map and gid_map `[needs-namespaces]`

**RED**:
```rust
#[test]
fn test_uid_gid_mapping() {
    // inside a user namespace
    // uid_map(Uid::current(), Uid::current())
    // gid_map(Gid::current(), Gid::current())
    // read /proc/self/uid_map and verify
}
```

**GREEN**: Port `user::uid_map()`, `user::gid_map()`, `user::setgroups()` from oniux.

---

### T-35 — FD passing over Unix socket pair

**RED**:
```rust
#[test]
fn test_fd_passing() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let file = File::open("/dev/null").unwrap();
    let fd = file.as_raw_fd();
    // send fd over 'a', receive on 'b', verify it's a valid fd
    a.send_with_fd(&[0u8], &[fd]).unwrap();
    let mut fds = [-1i32; 1];
    b.recv_with_fd(&mut [0u8; 1], &mut fds).unwrap();
    assert_ne!(fds[0], -1);
    assert_ne!(fds[0], fd); // different fd number, same underlying file
}
```

**GREEN**: Thin wrapper or direct use of `sendfd` crate, verified.

---

## Phase 7: Integration — Full Stack `[needs-namespaces]`

### T-36 — End-to-end: curl through strict SOCKS5 chain

**RED**:
```rust
// tests/integration.rs
#[test]
fn test_e2e_strict_socks5() {
    // 1. Start a real SOCKS5 server (no auth) on a random port
    // 2. Start a real HTTP echo server on a random port
    // 3. Write proxychains.conf with: strict_chain, proxy_dns, the SOCKS5 entry
    // 4. Run: proxychains-tun -f conf.conf curl http://127.0.0.1:<echo_port>/
    // 5. Assert curl stdout contains expected HTTP response
    // 6. Assert SOCKS5 server received exactly one connection
}
```

**GREEN**: Wire `main.rs` clone/namespace setup to `ProxyChainTunnel::create` and run.

---

### T-37 — End-to-end: DNS-proxied hostname resolution

**RED**:
```rust
#[test]
fn test_e2e_dns_proxy() {
    // SOCKS5 server that also handles SOCKS5 domain-name CONNECT requests
    // Run: proxychains-tun curl http://example.localhost/
    // The SOCKS5 server must receive CONNECT example.localhost:80 (not a numeric IP)
}
```

**GREEN**: DnsServer returns fake IP → flow task resolves via DnsMap → sends hostname to proxy.

---

### T-38 — End-to-end: dynamic chain skips dead proxy

**RED**:
```rust
#[test]
fn test_e2e_dynamic_skips_dead() {
    // proxychains.conf: dynamic_chain, dead_proxy, real_proxy
    // proxychains-tun curl ... succeeds
}
```

---

### T-39 — End-to-end: static binary works

**RED**:
```rust
#[test]
fn test_e2e_static_binary() {
    // Use a statically linked binary (e.g. build a tiny static Rust binary that just
    // does a TCP connect via std::net::TcpStream — no dynamic linking)
    // Run it through proxychains-tun
    // Verify traffic goes through the proxy
}
```

**GREEN**: The namespace model works regardless of binary linkage — this test should pass
automatically once the namespace setup is correct.

---

## Phase 8: Quality Gates

### T-40 — Zero clippy warnings

```
cargo clippy --all-targets --all-features -- -D warnings
```

### T-41 — Formatted code

```
cargo fmt --all --check
```

### T-42 — All tests pass

```
cargo test --all -- --test-threads=1
```

### T-43 — Documentation

Every public item in `proxychains-masq` has a doc comment. Verified by:
```
RUSTDOCFLAGS="-D missing_docs" cargo doc --no-deps
```

---

## Implementation Order

```
T-00  (bootstrap)
T-01 → T-07  (config parser, fully unit-testable)
T-08 → T-16  (protocol handshakes, each with real local servers)
T-17 → T-24  (chain engine, using real local proxy servers)
T-25 → T-28  (DNS server, real UDP)
T-29 → T-30  (tunnel loop, needs-net)
T-31 → T-35  (namespace helpers, needs-namespaces)
T-36 → T-39  (full integration)
T-40 → T-43  (quality gates)
```

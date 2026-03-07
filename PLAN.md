# proxychains-tun

A tool that combines oniux's kernel-level namespace isolation with proxychains-ng's proxy
chaining engine. Run any program — statically linked, scripts, raw-syscall users — through
a chain of SOCKS4/5 or HTTP proxies, with zero reliance on LD_PRELOAD.

---

## Problem

**proxychains-ng** is powerful but fundamentally fragile:
- Requires dynamically linked programs (LD_PRELOAD injection)
- Bypassed by programs using `dlopen()`, raw `syscall()`, or static linking
- Leaks traffic from threads that resolve DNS before the hook initialises
- Does not work on macOS system binaries (SIP)

**oniux** solves the bypass problem by using Linux namespaces + a TUN device, but is
hardwired to Tor via `onionmasq`. There is no way to use arbitrary SOCKS/HTTP proxies.

**proxychains-tun** merges both: oniux's isolation model + proxychains-ng's proxy engine.

---

## How It Works

```
proxychains-tun -f proxychains.conf <program> [args]
```

### Process model

```
Parent (host network namespace)
  |
  |-- reads proxychains.conf
  |-- clone(2): CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUSER
  |
  |   Child (isolated namespaces)
  |     - mounts /proc
  |     - maps UID/GID (unprivileged)
  |     - bind-mounts custom /etc/resolv.conf  -> 169.254.42.53
  |     - configures loopback (127.0.0.1/8, ::1/128)
  |     - creates TUN interface "tun0" (169.254.42.1/24, default gateway)
  |     - drops all Linux capabilities
  |     - sends TUN fd to parent via Unix socket
  |     - waits for parent's ready signal
  |     - exec()s the user's program
  |
  |-- receives TUN fd
  |-- starts ProxyChainTunnel (the "proxychains-masq" engine):
  |     - smoltcp userspace TCP/IP stack over the TUN fd
  |     - DnsServer on 169.254.42.53:53 (UDP):
  |         A/AAAA queries -> fake IP from 224.x.x.x, stored in DnsMap
  |     - per-connection flow tasks:
  |         dest IP -> DnsMap lookup -> hostname (or numeric)
  |         ChainEngine::connect(host, port) -> TcpStream through proxy chain
  |         tokio::io::copy_bidirectional(smoltcp_socket, upstream_stream)
  |-- signals child: ready
  |-- waitpid(child)
```

### Traffic flow

```
App  ->  TUN (kernel)  ->  smoltcp (userspace)  ->  flow task
                                                        |
                                                        v
                                              ChainEngine (strict/dynamic/random/rr)
                                                        |
                                              SOCKS4 / SOCKS5 / HTTP / RAW handshake
                                                        |
                                                   upstream proxy
                                                        |
                                                   internet
```

---

## The proxychains-masq Crate

This is the core engine — the Rust equivalent of `onionmasq` but for arbitrary proxy chains.

### Public API

```rust
pub struct TunnelConfig {
    pub proxies: Vec<ProxyEntry>,
    pub chain_type: ChainType,
    pub chain_len: usize,           // for random/round-robin
    pub dns_subnet: u8,             // default 224
    pub connect_timeout_ms: u64,    // default 10_000
    pub read_timeout_ms: u64,       // default 4_000
}

pub struct ProxyChainTunnel { ... }

impl ProxyChainTunnel {
    pub async fn create(tun_fd: OwnedFd, config: TunnelConfig) -> Result<Self>;
    pub async fn run(self) -> Result<()>;  // blocks until error or shutdown
}
```

### Internal components

| Component | File | Responsibility |
|-----------|------|----------------|
| `ProxyChainTunnel` | `tunnel.rs` | smoltcp poll loop; accepts TCP sockets; spawns flow tasks |
| `DnsServer` + `DnsMap` | `dns.rs` | UDP DNS on 169.254.42.53:53; fake-IP allocation & bidirectional map |
| `ChainEngine` | `chain.rs` | selects proxies per chain mode; calls protocol handshakes |
| SOCKS4/4a | `proxy/socks4.rs` | RFC 1928 SOCKS4 + SOCKS4a hostname extension |
| SOCKS5 | `proxy/socks5.rs` | RFC 1928/1929: method negotiation, user/pass auth, IPv4/IPv6/domain |
| HTTP CONNECT | `proxy/http.rs` | CONNECT tunnel + optional Proxy-Authorization: Basic |
| RAW | `proxy/raw.rs` | passthrough, no negotiation |

---

## Config File

Full compatibility with `proxychains.conf` format.

Search order (same as proxychains-ng):
1. `$PROXYCHAINS_CONF_FILE` env var or `-f <path>` flag
2. `./proxychains.conf`
3. `~/.proxychains/proxychains.conf`
4. `/etc/proxychains.conf`

Supported directives:
- `strict_chain` / `dynamic_chain` / `round_robin_chain` / `random_chain`
- `chain_len = N`
- `proxy_dns` (fake-IP method, default)
- `remote_dns_subnet N` (0–255, default 224)
- `tcp_read_time_out ms` / `tcp_connect_time_out ms`
- `quiet_mode`
- `localnet addr/mask[:port]` (bypass proxy for these ranges)
- `dnat orig:port new:port`
- `[ProxyList]` with entries: `type ip port [user pass]` or URI form

Proxy types: `socks4`, `socks5`, `http`, `raw`

---

## Workspace Layout

```
proxychains-tun/
  Cargo.toml                   (workspace: [".", "crates/proxychains-masq"])
  src/
    main.rs                    (CLI + clone(2) orchestration — adapted from oniux)
    mount.rs                   (namespace mount helpers — from oniux)
    netlink.rs                 (rtnetlink: get_index, add_address, set_up, set_default_gateway)
    user.rs                    (uid_map, gid_map, setgroups — from oniux)
    config.rs                  (proxychains.conf parser)
  crates/
    proxychains-masq/
      Cargo.toml
      src/
        lib.rs                 (pub API: ProxyChainTunnel, TunnelConfig)
        tunnel.rs              (smoltcp event loop + flow task dispatch)
        dns.rs                 (DnsServer, DnsMap, fake-IP allocator)
        chain.rs               (ChainEngine: strict/dynamic/random/rr)
        proxy/
          mod.rs               (ProxyEntry, ProxyType, handshake dispatch)
          socks4.rs
          socks5.rs
          http.rs
          raw.rs
```

---

## Key Dependencies

| Crate | Purpose |
|-------|---------|
| `smoltcp` | Userspace TCP/IP stack over TUN fd |
| `tokio` | Async runtime (tunnel loop, DNS server, flow tasks) |
| `nix` | `clone(2)`, `mount(2)`, `waitpid`, user namespace |
| `caps` | Drop Linux capabilities |
| `netlink-packet-core/route` + `netlink-sys` | Configure network interfaces via rtnetlink |
| `sendfd` | Pass TUN fd over Unix socket |
| `tempfile` | Temporary resolv.conf |
| `clap` | CLI parsing |
| `thiserror` + `anyhow` | Error types |
| `tracing` + `tracing-subscriber` | Structured logging |
| `bimap` | Bidirectional hostname<->fake-IP map |
| `rand` | Random/round-robin proxy selection |

---

## Requirements

- Linux only (namespaces, TUN)
- No root required (unprivileged user namespaces must be enabled: `sysctl kernel.unprivileged_userns_clone=1`)
- `tun` kernel module loaded (`modprobe tun`)
- Rust 1.82+ (MSRV follows smoltcp)

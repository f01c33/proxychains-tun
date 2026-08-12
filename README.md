# proxychains-tun

Routes all TCP traffic from an arbitrary program through a configurable chain of
SOCKS/HTTP/VPN proxies — without `LD_PRELOAD`. Isolation happens at the Linux
network-namespace level, so **every** TCP connection from the target program is forced
through the chain, including statically linked binaries and programs that issue raw
`connect(2)` syscalls.

## Background

proxychains-tun merges two existing tools:

- **[proxychains-ng](https://github.com/haad/proxychains)** — the de-facto standard for
  routing application traffic through SOCKS/HTTP proxy chains via `LD_PRELOAD`.
- **[oniux](https://gitlab.torproject.org/tpo/core/oniux)** — a Tor isolation tool that
  places the target program in a dedicated Linux network namespace containing only a TUN
  device.

proxychains-tun keeps proxychains-ng's configuration format and chain engine (strict,
dynamic, random, round-robin) and replaces the `LD_PRELOAD` transport layer with oniux's
namespace isolation approach.

## Supported proxy protocols

| Family      | Types                                                        |
|-------------|--------------------------------------------------------------|
| Plain       | SOCKS4 / SOCKS4a, SOCKS5, HTTP CONNECT, HTTPS CONNECT, raw   |
| Encrypted   | Shadowsocks, Trojan, VLESS, VMess                            |
| QUIC        | Hysteria, Hysteria2, TUIC (first hop only)                 |
| IP tunnel   | WireGuard (first hop only)                                   |

Mixed chains of any family are supported (`strict`, `dynamic`, `random`,
`round_robin`). Chain hops may be specified either in legacy proxychains-ng form
(`type host port [user pass]`) or as share-link URIs
(`ss://`, `trojan://`, `vless://`, `vmess://`, `hy2://`, `tuic://`, `socks5://`, …).

### Chain modes and self-healing

QUIC-based proxies (`hy://`, `hy2://`, `tuic://`) and WireGuard open their own
UDP transport, so they can only occupy the **first hop** of a chain.
`strict_chain` / `dynamic_chain` reject a QUIC/WireGuard proxy after the first
hop loudly, **before any connection is attempted**; `random_chain` and
`round_robin_chain` exclude them from hops after the first automatically. (A
QUIC hop may opt into riding the preceding hop's relayed stream with
`?framing=stream` — the masq-to-masq stream-framing bridge.)

Self-healing on broken proxies, per mode:

| Mode | Self-healing |
|---|---|
| `strict_chain` | None — the order is honoured exactly as written; a dead proxy aborts. |
| `dynamic_chain` | A dead proxy is skipped automatically (the chain anchor advances); a dead middle hop drops it and everything before it, and the remaining sub-chain is tried. |
| `random_chain` | Dead proxies are excluded from the pool (after `proxy_dead_threshold` failures); a failed selection is retried fresh (`chain_retries` times). |
| `round_robin_chain` | Dead proxies are excluded from the rotation (same threshold); remaining proxies rotate. |

`proxy_dead_threshold = 0` disables the dead-proxy filter entirely.

## How it works

1. **Namespace isolation** — the target program is cloned into a fresh Linux network
   namespace (`CLONE_NEWNET`), a new mount namespace (`CLONE_NEWNS`), and an
   unprivileged user namespace (`CLONE_NEWUSER`) via `clone(2)`. Inside that namespace the
   only network interfaces are loopback and a TUN device; there is no route to the host
   network.
2. **TUN device** — the parent process owns the TUN file descriptor (handed off from the
   child over a Unix socket) and runs a userspace TCP/IP stack
   ([smoltcp](https://github.com/smoltcp-rs/smoltcp)) against it, for both IPv4 and IPv6.
3. **Proxy chain engine** — for each incoming TCP flow the parent selects proxies
   according to the configured chain mode and dials the target through them.
4. **DNS interception** — the child's `/etc/resolv.conf` is bind-mounted to point at a
   synthetic nameserver IP (`169.254.42.53`). DNS queries are intercepted in the TUN poll
   loop; each hostname is assigned a fake IP from the configured `remote_dns_subnet`
   range, mapped back to the original hostname when the program connects to that IP.

## Comparison

| Feature                      | proxychains-ng             | oniux                                   | proxychains-tun                      |
|------------------------------|----------------------------|-----------------------------------------|--------------------------------------|
| Mechanism                    | `LD_PRELOAD` library       | Linux namespaces + TUN (Tor only)       | Linux network namespaces + TUN       |
| Statically linked binaries   | No                         | Yes                                     | Yes                                  |
| Raw syscall bypass           | Possible                   | Impossible                              | Impossible                           |
| macOS support                | Yes                        | No (Linux only)                         | No (Linux only)                      |
| Root required                | No                         | No (unprivileged user namespaces)       | No (unprivileged user namespaces)    |
| Config format                | proxychains.conf           | Tor config                              | proxychains.conf (same as -ng)       |
| DNS interception             | Library hook (fake-IP)     | Namespace resolv.conf via Tor           | Namespace resolv.conf + fake-IP      |
| Proxy protocols              | SOCKS4/5, HTTP, raw        | Tor (single SOCKS endpoint)             | See protocol table above             |

## Requirements

- Linux with unprivileged user namespaces enabled. On kernels that restrict them, set:
  ```sh
  sysctl -w kernel.unprivileged_userns_clone=1
  ```
- `/dev/net/tun` (for the TUN device).
- Rust toolchain (`cargo build`).

## Building

```sh
cargo build --release
# binary: target/release/proxychains-tun
# The build also produces probe_nodes (beneath src/bin/) used by the collector.
```

## Configuration

Generate a fully-commented starting config with the binary itself (chain modes,
self-healing behaviour, the QUIC-first rule, and the `[ProxyList]` format are
all documented inline):

```sh
proxychains-tun --gen-config > proxychains.conf
```

Or copy `proxychains.example.conf`, edit the `[ProxyList]` section, and place it
in one of the standard locations:

```sh
cp proxychains.example.conf ~/.proxychains/proxychains.conf
$EDITOR ~/.proxychains/proxychains.conf
```

Config file search order (same as proxychains-ng):

1. `-f <file>` flag or `$PROXYCHAINS_CONF_FILE` environment variable
2. `./proxychains.conf`
3. `~/.proxychains/proxychains.conf`
4. `/etc/proxychains.conf`

### Key options (see `proxychains.example.conf`)

- Chain mode: `strict_chain`, `dynamic_chain`, `random_chain`, `round_robin_chain`;
  `chain_len` for random/round-robin, `chain_retries` for random/round-robin.
- `proxy_dead_threshold <N>` — cumulative failures (TCP connect or handshake)
  after which a proxy is excluded from chain selections (self-healing; `0` disables).
- `remote_dns_subnet <N>` — class-A subnet for fake IPs (default `198`, i.e. `198.0.0.0/8`,
  which is unicast and routable to the TUN; multicast `224/4` is refused by the kernel).
- `tcp_connect_time_out <ms>` — per-hop connect timeout.
- `localnet <addr>/<mask>[:<port>]` — IP addresses that **bypass** the proxy chain.
- `dnat <orig-ip>[:port] <new-ip>[:port]` — destination rewrite before the chain.
- `[ProxyList]` — one `type host port [user pass]` line or one share-link URI per line.

## Usage

```
proxychains-tun [OPTIONS] <cmd> [args...]

Options:
  -f, --config <FILE>      Path to proxychains.conf
  -l, --log-level <LEVEL>  Log level: error, warn, info, debug, trace [default: warn]
  -k, --tls-skip-verify    Skip TLS certificate verification for HTTPS proxies
                           (use only for self-signed/internal-CA proxy certs)
  -h, --help               Print help
  -V, --version            Print version
```

### Examples

```sh
# Route curl through the configured proxy chain
proxychains-tun curl https://ifconfig.me

# Explicit config file
proxychains-tun -f /etc/myproxies.conf wget -qO- https://example.com

# Self-signed proxy nodes (also honored via insecure=1 / allowInsecure=1 URI params)
proxychains-tun -k -f pool.conf curl https://ifconfig.me

# Show which proxies are selected for each connection
proxychains-tun -l info curl https://ifconfig.me

# Run an entire shell session with all traffic proxied
proxychains-tun bash
```

### Proxy flow output

With `-l info`, one line is printed per connection showing the proxy path used:

```
INFO proxychains_masq::chain: |dynamic-chain| 1.2.3.4:1080 → example.com:443
INFO proxychains_masq::chain: |strict-chain| 5.6.7.8:9050 → 9.10.11.12:1080 → ifconfig.me:80
```

Setting `quiet_mode` in the config file or using `-l warn` suppresses this output.

## Testing

Verification is layered — a local no-mock Rust suite, an env-gated full-binary smoke test, and a live real-proxy end-to-end matrix. See [TESTING.md](TESTING.md) for how to run each layer and what it asserts.

## Repository layout

```
.
├── src/                        # proxychains-tun binary (CLI, netns, netlink, config)
├── crates/proxychains-masq/    # the chain engine, proxy protocols, DNS, TUN tunnel
├── tests/                      # binary-level integration tests (binary_e2e.rs)
├── scripts/                    # auxiliary tooling for this project
│   └── proxy/                  # real-proxy e2e matrix + config template
├── external/                   # local-only / experimental code (gitignored —
│   │                           #   go experiments, lab certs, ad-hoc configs)
│   ├── go/
│   ├── lab/
│   └── newprotocols.conf
├── TESTING.md                  # how to run the verification layers
├── proxychains.example.conf    # documented example config
├── CHANGELOG.md                # full changelog
└── TASKS.md, PLAN.md           # per-requirement task/plan logs
```

Tool runtime directories (`.cargo/`, `.bun/`, `.cache/`, `.claude/`, `.config/`,
`.local/`, `.omp/`, `target/`) are environment/build state and git-ignored.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full, detailed changelog. Highlights:

### Current (0.1.5+)

- **QUIC proxies work at any chain position**, not just the first hop. Inner QUIC hops
  (Hysteria / Hysteria2 / TUIC) ride the stream the preceding hop already relayed via a
  loopback UDP bridge with `[u16 BE len][datagram]` framing (`connect_over_stream`).
  They never open a fresh local UDP socket, so they cannot bypass earlier hops. Inner
  WireGuard is rejected with a hard error (self-routed IP tunnel, first hop only).
  Verified against **real external hysteria2 nodes** (some implement hysteria2-over-TCP
  transport and accept the streamed QUIC end to end).
- **IPv6 egress through the TUN**. The child and `child_setup` assign `fd00::1/64` plus a
  default IPv6 route to tun0; smoltcp registers each fresh v6 destination as a dynamic
  `/128` on the interface (smoltcp `iface-max-addr-count-8`), reconciliation reclaims
  dead destinations, and a 30 s `SYN_RECEIVED` reaper drops abandoned handshakes (also
  fixing a pre-existing v4 socket-slot leak).
- **No data leaks**: single UDP-only QUIC servers fail loudly instead of bypassing;
  per-hop hit counters in the tunnel suite prove the full chain is traversed; v6 address
  slots are reclaimed (`test_tunnel_v6_no_slot_leak`).
- **Full-binary smoke test** (`tests/binary_e2e.rs`): drives the real binary through a
  generated config, local SOCKS5 + echo server, and a child resolving through the binary's
  intercept DNS — asserting config → DnsMap → relay wiring, the fd-handoff/netlink/
  resolv-conf `child_setup` sequence, and `fork`/`execvp`. Env-gated (`RUN_BINARY_E2E=1`).
- **Real-proxy matrix** (`scripts/proxy/matrix_real.sh`): end-to-end verification against
  live external proxies — single-hop exits, mixed-family chains, QUIC-first chains, and a
  no-bypass probe. See [Real-proxy end-to-end matrix](TESTING.md#real-proxy-end-to-end-matrix).
- **`insecure=1` / `allowInsecure=1` share-link params now map to `skip-verify`**, so
  self-signed pool nodes work without also passing `-k`.
- `netlink::add_address` pushes `IFA_LOCAL` before `IFA_ADDRESS` (matching `ip -6 addr
  add`), so the kernel creates the address's local `/128` route — verified byte-for-byte
  against iproute2.

## License

GPLv3. See [LICENSE](LICENSE).

## Acknowledgements

- [proxychains-ng](https://github.com/haad/proxychains) by Rokas Kupstys et al. — proxy
  chain engine design, configuration format, and proxy protocol implementations.
- [oniux](https://gitlab.torproject.org/tpo/core/oniux) by the Tor Project — Linux
  namespace isolation approach, TUN device setup, and netlink interface configuration
  code.
- [Xray-core](https://github.com/XTLS/Xray-core) by Project X (XTLS) — the reference
  implementation for the VMess / VLESS / Trojan / Shadowsocks servers used to validate
  every client data path against a real, third-party server (`tests/xray_interop.rs`).
- [sing-box](https://github.com/SagerNet/sing-box) by nekohasekai — the reference
  implementation for the Hysteria / Hysteria2 / TUIC servers, exercised the same way.

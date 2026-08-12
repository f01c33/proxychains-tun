# Testing

This project's verification is layered: a local (no-mock) Rust suite, an env-gated full-binary smoke test, and a live real-proxy end-to-end matrix. Back to [proxychains-tun README](README.md).

## Local suite

All tests are real-I/O (no mocks); the suite runs single-threaded to avoid namespace races:

```sh
cargo test --all -- --test-threads=1        # 200+ unit + integration tests
cargo test --bin proxychains-tun -- --ignored   # namespace/netlink tests (need CLONE_NEWUSER)
cargo fmt --all -- --check
cargo clippy --all --all-targets -- -D warnings
```

### Local integration coverage

- **`crates/proxychains-masq/tests/`** — proxy protocol handshake tests, chain engine
  (single/multi-hop, failure surfacing), and the in-process TUN harness (`tunnel_*`):
  multi-hop chains, dead-middle-hop fast failure, QUIC inner hop through the real
  smoltcp → relay → chain datapath, IPv6 egress, and v6 address-slot reclamation (no
  leak).
- **`tests/binary_e2e.rs`** — spawns the real binary end to end (config → DnsMap → relay →
  child exec). Skipped unless `RUN_BINARY_E2E=1` (needs userns + `/dev/net/tun`):
  ```sh
  RUN_BINARY_E2E=1 cargo test -p proxychains-tun --test binary_e2e -- --nocapture
  ```

### Real-proxy end-to-end matrix

Beyond the local suite, `scripts/proxy/matrix_real.sh` validates the release binary
against **live external proxies** from the pool the collector builds. It asserts:

1. **Single-hop exit IPs** for Shadowsocks, Trojan, and Hysteria2 (stable across sites).
2. **Mixed TCP chains** (`ss→ss`, `ss→trojan`, `trojan→ss`) — the observed exit IP must
   equal the last hop's freshly-measured single-hop exit IP (**no leak**).
3. **QUIC-first mixed chains** (`hy2→ss`, `hy2→trojan`) — same invariant, proving QUIC
   proxies work with real nodes in mixed chains.
4. **QUIC inner-hop probe** (`ss→hy2real`) — must either fail loudly or complete with the
   exit IP being the hysteria2 node's own IP; a result equal to the sandbox's egress IP
   would be a bypass and is treated as a leak (FAIL).
5. **Plain-HTTP site** on one chain for protocol coverage beyond HTTPS.

**How to run it for a user:**

```sh
# 1. Build the binaries.
cargo build --release

# 2. Provide a fresh pool of live share-link nodes (ss://, vless://, trojan://, hy2://,
#    tuic:// … one per line) from your own sources — scripts/proxy/proxychains_pool.txt,
#    or any path via $PROXY_POOL. The matrix pre-qualifies each node with two identical
#    single-hop exits and SKIPs stale nodes, so a rougher pool simply yields more SKIPs.
printf 'ss://…\nvless://…\ntrojan://…\n' > scripts/proxy/proxychains_pool.txt

# 3. Run the matrix. It prefers HTTP exit-check sites (some nodes block HTTPS), picks
#    only nodes pre-qualified with two identical exits, and reports PASS/FAIL/SKIP.
bash scripts/proxy/matrix_real.sh
```

Expected output:

```
== real-proxy matrix @ 22:52:55, pool cycle 2026-08-11 22:47:13 ==
ss single-hop                      PASS   exit=185.213.23.63 stable ...
trojan single-hop                  PASS   exit=1.0.1.1 stable ...
hy2 single-hop                     PASS   exit=86.107.178.66 stable ...
ss -> ss                           PASS   chain exit=141.98.101.182 == last-hop=141.98.101.182
ss -> trojan                       PASS   chain exit=1.0.1.1 == last-hop=1.0.1.1
trojan -> ss                       PASS   chain exit=185.213.23.63 == last-hop=185.213.23.63
hy2 -> ss (QUIC first)             PASS   chain exit=185.213.23.63 == last-hop=185.213.23.63
hy2 -> trojan (QUIC first)         PASS   chain exit=1.0.1.1 == last-hop=1.0.1.1
ss -> hy2real negative             PASS   completed via node exit=86.107.178.66 (streamed QUIC, no bypass)
ss -> trojan HTTP site             PASS   http exit=... == last-hop=...
== matrix done: PASS=10 FAIL=0 SKIP=1 ==
```

Requirements: Linux root or unprivileged user namespaces, `/dev/net/tun`, working egress,
and a pool file of live share-link nodes (see step 2 above). SKIP cases are nodes that
flapped or sites that blocked exit-checking — they are **not** leaks. A FAIL means a
byte-mismatched exit IP (leak) or an unexpected result, and must be investigated.

Public nodes flap within minutes, so refresh the pool right before running the matrix;
stale nodes simply pre-qualify as SKIP.


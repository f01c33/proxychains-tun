# Changelog

## [Unreleased]

### Added

#### New proxy protocols
- **Hysteria v1** (`hy://`) — QUIC-based protocol over UDP with obfuscation support
- **Hysteria2** (`hy2://`) — QUIC + HTTP/3; two-step handshake (`POST /auth` → `:status: 233`, then `TCPRequest` frames) with hand-rolled QPACK/Huffman, **verified against the real `hysteria` v2 server**
- **TUIC v5** (`tuic://`) — QUIC multiplexed proxy with UUID/password auth
- **WireGuard** (`wireguard://`) — boringtun kernel-free WireGuard via smoltcp virtual TCP stack

#### New VLESS transports
- **WebSocket** (`type=ws`) — VLESS over WebSocket with TLS or plain HTTP
- **HTTP Upgrade** (`type=httpupgrade`) — raw TCP after HTTP 101, no WS framing; ALPN `http/1.1`
- **gRPC** (`type=grpc`) — VLESS over HTTP/2 gRPC streams; ALPN `h2`
- **xhttp / SplitHTTP** (`type=xhttp`, `type=splithttp`) — chunked GET download + POST upload

#### New VMess transports
- **WebSocket** (`net=ws`) — VMess over WebSocket
- **HTTP Upgrade** (`net=httpupgrade`) — VMess over HTTP Upgrade
- **gRPC** (`net=grpc`) — VMess over gRPC
- **xhttp** (`net=xhttp`) — VMess over SplitHTTP

#### New Trojan transports
- **WebSocket** (`type=ws`) — Trojan-over-WebSocket for CDN compatibility

#### TLS improvements (`proxy/tls.rs`)
- `insecure_connector_http11()` — TLS with ALPN `http/1.1`; required by CDN-backed
  WebSocket and HTTP Upgrade servers (e.g. Cloudflare) to avoid `HandshakeFailure`
- `insecure_connector_h2()` — TLS with ALPN `h2`; required by gRPC-over-TLS servers
- `verifying_connector()` — TLS with system native CA store for non-proxy HTTPS

#### VMess AEAD authentication
- Modern VMess format with AEAD header encryption (KDF + AES-128-GCM)
- Both legacy base64-JSON share-link format and UUID-style URI format (`vmess://uuid@host:port?...`)

#### Config parser robustness (`src/config.rs`)
- Invalid proxy lines are now **skipped with a warning** rather than aborting the entire load
- `sanitize_proxy_uri`: percent-encodes illegal characters in share-link URIs; handles
  `[`/`]` position-aware (valid in IPv6 host, must be encoded in query/password)
- VMess base64 decoder: multiple fallback strategies (standard, URL-safe, strip trailing
  padding, strip all `=` padding) to handle generators that produce non-standard padding
- VMess UUID-style detection: URIs with `@` in the authority fall through to the
  generic URI parser instead of the base64 path
- Fragment trimming: whitespace between URI body and `#label` is stripped
- Emoji/non-base64 suffix truncation: VMess payloads ending in emoji without `#` are
  truncated at the first non-base64 byte before decoding
- HTML entity unescaping: `&amp;` → `&` in share-link query strings
- Extra `@` in userinfo encoded as `%40` to prevent authority misparse
- Bare IPv6 host addresses wrapped in brackets (RFC 3986 requirement)

#### Chain engine improvements (`chain.rs`)
- Default `chain_retries` increased from 3 to 10 for better pool utilization
- Default `connect_timeout_ms` reduced from 10 s to 5 s for faster failure detection
- SNI validation: URL-shaped SNI values (e.g. `sni=t.me/channel`) fall back to the
  proxy hostname for Trojan, VLESS, and VMess; avoids `invalid SNI` errors at connect time

#### TUN tunnel (`crates/proxychains-masq/src/tunnel.rs`)
- **IPv6 egress through the TUN**: child netns and `child_setup` assign `fd00::1/64`
  plus a default IPv6 route to tun0.  smoltcp's `any_ip` is IPv4-only and
  `process_ipv6` drops any dst that is not exactly assigned, so each fresh v6
  destination is registered as a dynamic `/128` on the interface while a flow
  targets it (6 dynamic slots; smoltcp feature `iface-max-addr-count-8`, env
  `SMOLTCP_IFACE_MAX_ADDR_COUNT` as escape hatch).  Reconciliation unregisters dead
  dsts and retries failed registrations each poll pass and on new SYNs, so a full
  `ip_addrs` list self-heals
- **Abandoned-handshake reaper**: pending sockets stuck in `SYN_RECEIVED` past 30 s
  (or closed by an RST race) are dropped — reclaims smoltcp socket slots and v6
  registrations for handshakes that never complete (also fixes a pre-existing v4
  socket-slot leak)
- **QUIC proxy hops at any chain position**: inner QUIC hops (Hysteria/Hysteria2/
  TUIC) ride the stream the preceding hop relayed via a loopback UDP bridge with
  `[u16 BE len][datagram]` framing (`proxy/quic_stream.rs`, `connect_over_stream`)
  — they never open a fresh local UDP socket, so they cannot bypass earlier hops;
  inner WireGuard is rejected with a hard error (self-routed IP tunnel, first hop
  only)
- Tunnel E2E suite now covers multi-hop chains, dead-middle-hop failure surfacing
  (fast RST via `sock.abort()`), v6 multi-destination slot reclamation, and a QUIC
  inner hop through the real smoltcp → relay → chain datapath
- **Full-binary smoke test** (`tests/binary_e2e.rs`): spawns the real
  `proxychains-tun` binary with a generated config, a local SOCKS5 + echo server,
  and a child that resolves a hostname through the binary's intercept DNS and
  round-trips through the TUN — asserting config → `DnsMap` → relay wiring, the
  fd-handoff/netlink/resolv-conf `child_setup` sequence, and `fork`/`execvp`;
  env-gated (`RUN_BINARY_E2E=1`) and verified green in this sandbox
- **Real-proxy matrix** (`scripts/proxy/matrix_real.sh`): end-to-end verification
  against live external proxies — single-hop exits (ss/trojan/hy2), mixed-family
  chains, QUIC-first chains, and a no-bypass probe asserting the observed exit IP
  equals the last hop's single-hop exit. Verified PASS in this sandbox: 10 PASS /
  0 FAIL / 1 SKIP (no live vless nodes in the pool at run time). See TESTING.md

### Changed
- Shadowsocks AEAD relay (`proxy/shadowsocks.rs`): key schedules are computed
  once per connection (`AeadCipher` wrapper) and each frame is built/decoded
  into reused buffers (`encrypt_to`/`decrypt_to`), removing per-chunk key
  expansion and per-chunk Vec allocations from `poll_write`/`poll_read`
- `chain.rs` `live_proxy_refs`: the threshold-disabled path now pre-sizes its
  result Vec, matching the threshold path (allocation-free when all proxies
  pass the validity filter)
- `proxy/hysteria2.rs`: full protocol rewrite for real-server interop — mandatory
  auth stream (`POST /auth`, `Hysteria-Auth`, `Hysteria-CC-RX` → `:status: 233`), then
  `TCPRequest` (`[varint 0x401]` + addr + padding) on a fresh stream; `TCPResponse`
  (status + message + padding) consumed in full before relay; relay streams are raw
  QUIC (no HTTP/3 DATA framing); QPACK field sections + RFC 7541 Huffman decode
  hand-rolled (quic-go always Huffman-encodes; the sandbox registry lacks a usable
  `h3` crate). Auth/CC-RX static indices corrected to RFC 9204 (POST=20, https=23).
  `QuicStream` (raw relay + optional H3 control stream) shared with `hysteria.rs`
- `proxy/hysteria.rs`: protocol rewrite to the v1.0.5 binary wire format — control
  stream `[version=3][clientHello]`/`serverHello` and per-connection `clientRequest`/
  `serverResponse`, ALPN `hysteria` required; the old JSON auth flow is gone. xplus
  OBFS key semantics now match v1.0.5 exactly: the `obfs` config string IS the key
  (`obfs-password` preferred when present, raw `obfs` value as fallback)
- `proxy/vless.rs`: refactored around `VlessConfig` struct; transport dispatch now
  handles `tcp`, `ws`, `httpupgrade`, `grpc`, `xhttp`/`splithttp`
- `proxy/vmess.rs`: transport dispatch mirrors VLESS; separate `Security` enum for
  TLS vs. no-TLS; UUID parsing hardened
- `proxy/trojan.rs`: now accepts `type=ws` via shared `vless_ws::connect`
- `src/config.rs`: `ProxyEntry.addr` changed from `IpAddr` to `String` to support
  hostnames; DNS resolution deferred to connect time

### Fixed
- VLESS/VMess WS and HTTP Upgrade: TLS handshake on CDN servers no longer fails with
  `HandshakeFailure` — ALPN `http/1.1` is now advertised
- VMess parse errors for URIs containing UUID dashes (`-`) misread as base64
- VMess parse errors for URIs with emoji suffix not separated by `#`
- VMess parse errors for mid-string `=` padding characters
- Shadowsocks `clippy::large_enum_variant`: `CfbState` variants boxed
- Config loading: proxy lines with parse errors no longer abort load of subsequent proxies
- Default fake-IP DNS subnet changed from `224.0.0.0/4` to `198.0.0.0/8` — 224/4 is
  multicast, which Linux refuses to route to the TUN device, so TUN-based flows were
  unreachable; 198/8 is unicast and routable
- smoltcp v6 handling: packets to unassigned v6 destinations were silently dropped
  (`process_ipv6` requires an exact `has_ip_addr` match; the `any_ip` doc comment
  claiming v6 is unfiltered was outdated) — v6 flows now work by registering each
  destination as a dynamic `/128`
- `netlink::add_address` pushes `IFA_LOCAL` before `IFA_ADDRESS` (matching `ip -6 addr
  add`), so the kernel creates the address's local `/128` route — verified byte-for-byte
  against iproute2 via strace
- `insecure=1` / `allowInsecure=1` share-link URI params now map to
  `extra["skip-verify"]`, so self-signed pool nodes work without also passing `-k`
  (an explicit `skip-verify` wins; `insecure=0` adds nothing)

### Added
- Hysteria v1 **xplus OBFS** support (`hy://…?obfs=xplus&obfs-password=…`): every QUIC
  datagram is obfuscated as `[16B salt][payload XOR SHA256(key ‖ salt)]`, wire-identical to
  `apernet/hysteria` v1.0.5. Implemented as `XplusUdpSocket`, a custom
  `quinn::AsyncUdpSocket` (GSO/GRO-aware) plugged in via
  `Endpoint::new_with_abstract_socket`; unit-tested round trips plus a two-sided QUIC
  integration test (`test_hysteria_connect_obfs_xplus`)

### Changed
- **Real-server interop fixes** (verified against local Xray-core v26.3.27 and
  sing-box v1.13.18 via `tests/xray_interop.rs`, which exercises every
  protocol's full data path against the real implementations):
  - **VMess AEAD**: fixed the KDF to Xray's nested-HMAC construction
    (was a v2ray-style chain that real servers reject); fixed the data-chunk
    nonce to `[u16 BE counter][iv[2..14]]` (Xray `GenerateChunkNonce`, not an
    increment of `iv[..12]`); the masked length now includes the 16-byte GCM
    tag; the stream parses the AEAD response header before data chunks.
  - **VLESS**: the response header is no longer read eagerly in the handshake
    (real servers send it lazily, which deadlocked); a wrapper stream consumes
    `[version][addon]` on the first read instead, working with both eager
    (mock) and lazy (Xray) servers.
  - **TUIC v5**: auth token is now the RFC 5705 TLS exporter
    (`export_keying_material(uuid, password)`) instead of the legacy HMAC
    scheme; Connect command is `0x01` (was `0x08`); FQDN address type is
    `0x00` (was `0x03`).
  - **Shadowsocks**: accept the `chacha20-poly1305` share-link cipher alias.
- **Matrix scripts**: `matrix_real.sh` now tests ALL ordered protocol pairs
  (permutations) present in the pool — QUIC-as-later-hop pairs are negative
  (must fail fast with no bypass); new `matrix_local.sh` runs the same
  permutation matrix against the local Xray/sing-box lab.
- **Chain-type enforcement of the QUIC-first rule**: self-routed protocols
  (hysteria/hysteria2/tuic/wireguard) can only be the first hop.  Strict and
  dynamic chains that place one later now fail loudly with a clear error
  BEFORE any connection is attempted; random and round-robin selections draw
  hops after the first exclusively from non-QUIC proxies.  A QUIC hop may opt
  into the masq-to-masq stream-framing bridge with `?framing=stream`.
- **`--gen-config` CLI flag**: prints the fully-commented example config
  (chain modes, per-mode self-healing, the QUIC-first rule, `[ProxyList]`
  format) to stdout; embedded from `proxychains.example.conf` at build time.
- **Docs**: README documents per-chain-mode self-healing and the QUIC-first
  rule, and credits the real implementations tested against (Xray-core by
  Project X, sing-box by nekohasekai) in Acknowledgements.

## [0.1.5] — prior release

- Strict/dynamic/random/round-robin chain modes
- SOCKS4, SOCKS5, HTTP CONNECT, HTTPS CONNECT, raw TCP proxies
- Shadowsocks AEAD (ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM) and legacy CFB stream ciphers
- Trojan raw-TCP (TLS)
- VLESS raw-TCP (TLS or plain)
- VMess legacy base64-JSON format
- Fake-IP DNS interception via smoltcp
- TUN interface + user namespace isolation (`CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWNET`)
- Performance: allocation-free hot paths in chain/DNS/Shadowsocks/VMess

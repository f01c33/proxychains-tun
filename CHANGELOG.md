# Changelog

## [Unreleased]

### Added

#### New proxy protocols
- **Hysteria v1** (`hy://`) — QUIC-based protocol over UDP with obfuscation support
- **Hysteria2** (`hy2://`) — HTTP/3 CONNECT over QUIC; supports `obfs=salamander`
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

### Changed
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

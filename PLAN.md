# Plan: VLESS gRPC Transport

## Scope

Only `type=grpc` is worth implementing (~1,586 entries in `newprotocols.conf`).

- `kcp` — UDP-based mKCP; requires a separate async UDP framing stack; skip.
- `h2` — 1 entry total; skip.
- `quic`/`h3` (VLESS-specific) — 0 entries; skip.
- `reality` — a TLS security variant, not a transport. `security=reality` already works:
  `use_tls = security != "none"` covers it; `insecure_connector()` skips cert verification.
  The REALITY-specific params (`pbk`, `sid`, `fp`) for uTLS fingerprinting are ignored;
  servers that strictly require the REALITY handshake will fail TLS and be marked dead.

---

## Wire Format

```
TCP → TLS (ALPN "h2") → HTTP/2 → gRPC DATA frames → protobuf Hunk → VLESS bytes
```

### Service definition (`proto/gun.proto`)

```protobuf
syntax = "proto3";

package gun;

service GunService {
  rpc Tun (stream Hunk) returns (stream Hunk);
}

message Hunk {
  bytes data = 1;
}
```

This is the Xray/V2Ray gRPC tunnel service. The `.proto` file lives at
`crates/proxychains-masq/proto/gun.proto` and is compiled by `build.rs` using
`prost-build`. This gives us a properly typed `Hunk` struct with `prost::Message`
encode/decode — no hand-rolled varint arithmetic.

### gRPC DATA frame format (standard gRPC wire protocol)

```
[compressed-flag: 1B = 0x00]
[message-length: 4B big-endian]      ← length of the following protobuf bytes
[prost-encoded Hunk { data: bytes }]
```

The protobuf encoding of `Hunk { data: N bytes }` is:
`[0x0A][varint(N)][N bytes]` — generated correctly by `prost::Message::encode`.

---

## Dependencies

### `crates/proxychains-masq/Cargo.toml` `[dependencies]`

```toml
h2    = "0.4"
bytes = "1"
http  = "1"
prost = "0.13"
```

### `crates/proxychains-masq/Cargo.toml` `[build-dependencies]`

```toml
prost-build = "0.13"
```

---

## New Files

### `crates/proxychains-masq/proto/gun.proto`

The service definition above.

### `crates/proxychains-masq/build.rs`

```rust
fn main() {
    prost_build::compile_protos(&["proto/gun.proto"], &["proto/"]).unwrap();
}
```

The generated code is included in `vless_grpc.rs` via:
```rust
include!(concat!(env!("OUT_DIR"), "/gun.rs"));
```

---

## Step 1 — `tls.rs`: add `insecure_connector_h2()`

Same as `insecure_connector()` but with ALPN set to `["h2"]`. Without ALPN, TLS
negotiates HTTP/1.1 and the HTTP/2 handshake fails immediately.

```rust
pub fn insecure_connector_h2() -> TlsConnector {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    TlsConnector::from(Arc::new(config))
}
```

---

## Step 2 — `proxy/mod.rs`

Add:

```rust
pub mod vless_grpc;
```

---

## Step 3 — new `vless_grpc.rs`

### `GrpcStream` struct

```rust
pub struct GrpcStream {
    /// h2 send handle — writes gRPC-framed DATA frames to the server.
    send: h2::client::SendStream<bytes::Bytes>,
    /// h2 receive handle — reads gRPC-framed DATA frames from the server.
    recv: h2::RecvStream,
    /// Drives the h2 connection; aborted on Drop to avoid task leak.
    _conn: tokio::task::JoinHandle<()>,
    /// Unconsumed payload bytes from the current inbound Hunk (zero-copy Bytes slice).
    recv_buf: bytes::Bytes,
    /// Accumulates partial gRPC frame header + prost-encoded Hunk (max a few KiB).
    hdr_buf: Vec<u8>,
    /// Payload bytes remaining to surface to the caller from the current Hunk.
    data_remaining: usize,
    /// Encoded gRPC frame pending drain to the h2 send stream.
    pending: bytes::Bytes,
    /// Length of the original write buf encoded into `pending`.
    pending_data_len: usize,
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self._conn.abort();
    }
}
```

The h2 `SendStream<Bytes>` and `RecvStream` are `Unpin` in h2 0.4.

### `connect(stream, sni, service_name, host_header, use_tls) -> Result<GrpcStream>`

Five parameters — no config struct needed.

```
1. If use_tls: wrap stream in TLS via tls::insecure_connector_h2().
   Else: use stream as-is (plain HTTP/2 for security=none grpc).
2. h2::client::Builder::new()
       .initial_window_size(1 << 20)   // 1 MiB — avoids stalling on large flows
       .max_frame_size(16_384)
       .handshake(stream)
       .await  →  (mut send_request, connection)
3. tokio::spawn(async { let _ = connection.await; })  → _conn
4. Build http::Request with headers:
       :method    = POST
       :scheme    = https / http  (based on use_tls)
       :path      = "/Tun"  or  "/{service_name}/Tun"
       :authority = host_header
       content-type = application/grpc
       te = trailers
       user-agent = grpc-go/1.56.0
5. send_request.ready().await?  (wait for h2 flow-control capacity)
6. send_request.send_request(request, false)  →  (response_future, send_stream)
7. response_future.await?  →  verify :status == "200"; bail otherwise
8. recv_stream = response.into_body()
9. Return GrpcStream { send: send_stream, recv: recv_stream, _conn, ... }
```

**Path construction**: `if service_name.is_empty() { "/Tun".into() } else { format!("/{service_name}/Tun") }`

### `AsyncWrite for GrpcStream`

`poll_write(buf)`:
1. If `pending` is empty: create `Hunk { data: Bytes::copy_from_slice(buf) }`,
   encode with `prost::Message::encode_to_vec()`, prepend 5-byte gRPC header
   `[0x00, (len >> 24) as u8, ..., len as u8]`. Store as `Bytes`; record `pending_data_len = buf.len()`.
2. Loop while `!pending.is_empty()`:
   - `send.reserve_capacity(pending.len())`
   - `ready!(send.poll_capacity(cx))` → actual granted capacity
   - `n = min(granted, pending.len())`
   - `send.send_data(pending.split_to(n), false)?`
3. When `pending` is empty: return `Poll::Ready(Ok(pending_data_len))`.

`poll_flush`: `Poll::Ready(Ok(()))` — h2 transmits frames as they are submitted.

`poll_shutdown`: `send.send_data(Bytes::new(), true)?` (EOS DATA frame),
then `send.send_trailers(HeaderMap::new())?` for gRPC trailing metadata.

### `AsyncRead for GrpcStream`

State machine; loops until the caller's `buf` is filled or IO would block:

```
Phase A — surface data_remaining bytes from recv_buf to the caller:
  if data_remaining > 0:
    if recv_buf.is_empty():
      goto Fetch
    n = min(buf.remaining(), data_remaining, recv_buf.len())
    buf.put_slice(&recv_buf[..n])
    recv_buf.advance(n)
    data_remaining -= n
    return Ready(Ok(()))

Phase B — parse next gRPC frame from hdr_buf + recv_buf:
  Accumulate bytes from recv_buf into hdr_buf until we have:
    - 5 bytes: gRPC frame header (flag + 4-byte message length)
    - then the complete prost-encoded Hunk (message_length bytes)
  If recv_buf runs out before we have enough:
    goto Fetch
  Once hdr_buf has the full message:
    hunk = Hunk::decode(&hdr_buf[5..])?
    hdr_buf.clear()
    recv_buf = hunk.data  (already a Bytes — zero copy if prost keeps it)
    data_remaining = recv_buf.len()
    goto Phase A

Fetch:
  match ready!(Pin::new(&mut recv).poll_data(cx)):
    None          → return Ready(Ok(()))   // server closed stream (EOS)
    Some(Err(e))  → return Err(io::Error::other(e))
    Some(Ok(b))   → recv.flow_control().release_capacity(b.len())?
                     extend recv_buf with b (or concatenate into hdr_buf if needed)
  continue loop
```

For large Hunk payloads, prost decodes the full message before we surface bytes.
In practice Xray matches Hunk size to the proxy buffer (~4–64 KiB), so this is fine.

---

## Step 4 — `vless.rs`: add `"grpc"` match arm

```rust
use super::vless_grpc;

// In connect(), transport match:
"grpc" => {
    let service_name = cfg.extra.get("serviceName").map(|s| s.as_str()).unwrap_or("");
    let mut grpc =
        vless_grpc::connect(stream, cfg.sni, service_name, host_header, use_tls).await?;
    do_handshake(&mut grpc, &header).await?;
    Ok(Box::new(grpc))
}
```

`mode=gun` (default) and `mode=multi` both map to a single bidirectional h2 stream —
the distinction is irrelevant at this abstraction level.

---

## Step 5 — `tests/helpers/mod.rs`: mock gRPC server

### `make_tls_acceptor_h2() -> TlsAcceptor`

Like `make_tls_acceptor()` but sets `server_config.alpn_protocols = vec![b"h2".to_vec()]`.

### `vless_grpc_server(uuid: &str, hits: Arc<AtomicU32>) -> u16`

```
tokio::spawn loop:
  a. Accept TCP → TLS (make_tls_acceptor_h2())
  b. h2::server::Builder::new().handshake(tls_stream)  →  connection
  c. connection.accept()  →  (request, mut respond)
  d. Verify request :path contains "/Tun"; bail otherwise
  e. respond.send_response(Response::new(()), false)?
  f. Read DATA frames from request body (h2 recv stream):
       - accumulate until full gRPC frame (5-byte header + message_length bytes)
       - Hunk::decode(message_bytes) → extract data bytes
       - collect until we have a complete VLESS header
  g. parse_vless_header_bytes() → verify UUID and record target
  h. hits.fetch_add(1, Ordering::SeqCst)
  i. Encode + send gRPC VLESS response:
       hunk = Hunk { data: vec![0x00, 0x00].into() }
       frame = [0x00][be_u32(msg_len)][hunk.encode_to_vec()]
       respond.send_data(frame.into(), false)?
  j. Connect to echo target; bidirectional relay:
       - incoming DATA frames → decode Hunk → echo target write
       - echo target read → encode Hunk → DATA frame → respond.send_data()
```

---

## Step 6 — `tests/proxy_protocols.rs`: 3 integration tests

```rust
async fn test_vless_grpc_connect_ipv4()
    // serviceName="", IPv4 target, use_tls=true

async fn test_vless_grpc_connect_hostname()
    // serviceName="", hostname target, use_tls=true

async fn test_vless_grpc_service_name()
    // serviceName="myservice", IPv4 target
    // server asserts :path == "/myservice/Tun"
```

Unit tests inside `vless_grpc.rs`:

```rust
fn test_encode_grpc_frame()          // verify 5-byte header structure + Hunk round-trip
fn test_path_empty_service_name()    // "" → "/Tun" not "//Tun"
fn test_path_named_service()         // "x" → "/x/Tun"
```

---

## Implementation Order

1. Add deps to `Cargo.toml` + `[build-dependencies]`
2. Create `crates/proxychains-masq/proto/gun.proto`
3. Create `crates/proxychains-masq/build.rs`
4. Add `insecure_connector_h2()` to `tls.rs`
5. Create `vless_grpc.rs`:
   a. `include!` generated prost types
   b. `encode_grpc_frame(data: &[u8]) -> bytes::Bytes` helper
   c. `GrpcStream` struct + `Drop`
   d. `connect()`
   e. `AsyncWrite`
   f. `AsyncRead`
   g. Unit tests
6. Add `pub mod vless_grpc;` to `proxy/mod.rs`
7. Add `"grpc"` arm to `vless.rs`
8. Add `make_tls_acceptor_h2()` + `vless_grpc_server()` to `helpers/mod.rs`
9. Add 3 integration tests to `proxy_protocols.rs`
10. `cargo test --all -- --test-threads=1`
11. `cargo clippy --all-targets -- -D warnings` && `cargo fmt --all`

---

## Edge Cases

- **`serviceName=""`**: path must be `/Tun` not `//Tun`.
- **Flow control**: `send.reserve_capacity(n)` + `ready!(send.poll_capacity(cx))` before
  every `send_data`. Skipping it causes h2 to panic on capacity violation.
- **EOS**: `poll_shutdown` must send `end_of_stream=true` DATA + empty trailers, otherwise
  the server waits for more client data indefinitely.
- **Connection task leak**: `JoinHandle::abort()` in `Drop`.
- **Recv across h2 DATA frame boundaries**: `hdr_buf` accumulates partial gRPC frames
  until a complete gRPC message is available for prost decoding.
- **`mode=multi`**: ignored — one h2 stream per `connect()` call equals `mode=gun`.

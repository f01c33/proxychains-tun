# TODO

## xhttp (SplitHTTP) transport for VLESS

### Why

The most common VLESS proxies in shared lists use `type=xhttp` (xray SplitHTTP
transport). Without it, the VLESS handshake succeeds but then TLS fails because
the server expects HTTP-framed data, not raw TCP.

### Protocol

xhttp splits a bidirectional TCP tunnel over two HTTP/1.1 connections:

- **Download** (server → client): long-running `GET /{path}/{sessionId}`, server
  streams the response body with chunked transfer encoding.
- **Upload** (client → server): `POST /{path}/{sessionId}` with
  `Transfer-Encoding: chunked` body, client streams upload data as chunks.

The session ID is a random UUID v4.  Both connections are separate TLS sessions
to the same server.

### URL construction

```
base = path.trim_end_matches('/')
if base contains '?':
    url = "{base_path}/{sessionId}?{query}"
else if base is empty:
    url = "/{sessionId}"
else:
    url = "{base}/{sessionId}"
```

### HTTP headers

GET (download):
```
GET {url_path} HTTP/1.1
Host: {host_header}          # from extra["host"] or fallback to sni
User-Agent: Mozilla/5.0
Accept: */*
Connection: keep-alive
```

POST (upload, stream-up mode):
```
POST {url_path} HTTP/1.1
Host: {host_header}
Content-Type: application/octet-stream
Transfer-Encoding: chunked
User-Agent: Mozilla/5.0
Connection: keep-alive
```

### extra= params (from URI query string)

Parsed from `extra={"key":value,...}` after JSON unescaping:

| param                  | used? | description                          |
|------------------------|-------|--------------------------------------|
| `scMaxEachPostBytes`   | no    | max bytes per POST (packet-up only)  |
| `scMaxConcurrentPosts` | no    | POST pipeline depth (packet-up only) |
| `scMinPostsIntervalMs` | no    | min delay between POSTs              |
| `xPaddingBytes`        | no    | random padding range per request     |
| `noGRPCHeader`         | no    | disable grpc-style framing           |

### Modes

- `mode=stream-up` and `mode=auto`: **implemented** — single streaming POST
- `mode=packet-up`: **not implemented** — multiple fixed-size POSTs

### Not supported

- **Reality transport** (`security=reality`): requires private-key-based TLS
  fingerprinting; effectively a custom TLS layer. Out of scope.
- `mode=packet-up`: multiple POSTs with sequence numbers. Low priority.

### Implementation files

- `crates/proxychains-masq/src/proxy/tls.rs` — shared `InsecureVerifier` +
  `make_tls_connector()` (eliminates duplication across trojan/vless/xhttp)
- `crates/proxychains-masq/src/proxy/vless_xhttp.rs` — `ChunkedDecoder<R>`,
  `XhttpStream`, `connect()`
- `crates/proxychains-masq/src/proxy/vless.rs` — `VlessConfig` struct,
  transport dispatch
- `crates/proxychains-masq/src/proxy/mod.rs` — expose `tls` and `vless_xhttp`
- `crates/proxychains-masq/src/chain.rs` — pass `VlessConfig` with extra params

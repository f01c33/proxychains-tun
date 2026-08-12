use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use bytes::{Buf as _, Bytes};
use http::{HeaderMap, Request};
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{tls, BoxStream};

// Include the prost-generated `Hunk` struct (and `gun` module) from build.rs.
// Prost generates `data: Vec<u8>` for proto3 `bytes` fields by default.
include!(concat!(env!("OUT_DIR"), "/gun.rs"));

// ─── gRPC frame helper ───────────────────────────────────────────────────────

/// Number of bytes in the LEB128 varint encoding of `n`.
fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// Append the prost wire encoding of `Hunk { data }` (field 1, `bytes`) to `out`.
///
/// The `gun.proto` message is a single `bytes data = 1;` field, so the wire
/// encoding is `[0x0A][varint data.len()][data]` — hand-written here to avoid
/// the prost allocation. Byte-identical to `Hunk::encode_to_vec` (asserted by
/// `test_grpc_hand_encoded_matches_prost`).
fn append_hunk(out: &mut Vec<u8>, data: &[u8]) {
    out.push(0x0A); // field 1, wire type 2 (length-delimited)
    let mut len = data.len();
    loop {
        let mut b = (len & 0x7F) as u8;
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
}

/// Encode `data` as a gRPC DATA frame carrying a `Hunk` protobuf message,
/// appending the frame to `out`.
///
/// Wire layout:
/// ```text
/// [compressed-flag: 0x00][message-length: 4B BE][prost-encoded Hunk { data }]
/// ```
///
/// `out` is cleared first, then filled; callers reuse one buffer across writes
/// so the relay allocates nothing per frame.
pub fn encode_grpc_frame_to(out: &mut Vec<u8>, data: &[u8]) {
    let hunk_len = 1 + varint_len(data.len()) + data.len();
    out.clear();
    out.reserve(5 + hunk_len);
    out.push(0x00); // not compressed
    out.extend_from_slice(&(hunk_len as u32).to_be_bytes());
    append_hunk(out, data);
}

/// Encode `data` as a single gRPC DATA frame into a fresh buffer.
pub fn encode_grpc_frame(data: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(5 + data.len() + 8);
    encode_grpc_frame_to(&mut frame, data);
    Bytes::from(frame)
}

// ─── GrpcStream ──────────────────────────────────────────────────────────────

/// An async stream that tunnels bytes through a bidirectional gRPC RPC call.
///
/// Each `poll_write` call encodes the caller's buffer into a gRPC DATA frame
/// containing a `Hunk { data }` protobuf message and pushes it onto the h2
/// send stream.
///
/// `poll_read` performs the inverse: reads h2 DATA frames, accumulates partial
/// gRPC frames in `hdr_buf`, decodes `Hunk`, and surfaces the payload bytes.
pub struct GrpcStream {
    /// h2 send handle — writes gRPC-framed DATA frames to the server.
    send: h2::SendStream<Bytes>,
    /// h2 receive handle — reads gRPC-framed DATA frames from the server.
    recv: h2::RecvStream,
    /// Drives the h2 connection; aborted on `Drop` to avoid task leaks.
    _conn: tokio::task::JoinHandle<()>,

    // ── read-side state ──
    /// Unconsumed payload bytes from the current decoded `Hunk`.
    recv_buf: Bytes,
    /// Accumulates raw bytes from h2 DATA frames until a complete gRPC frame
    /// (5-byte header + message_length bytes) is available for prost decoding.
    hdr_buf: Vec<u8>,
    /// Payload bytes remaining to surface to the caller from `recv_buf`.
    data_remaining: usize,

    // ── write-side state ──
    /// Encoded gRPC frame pending drain to the h2 send stream.
    pending: Bytes,
    /// Reused scratch buffer for encoding the next gRPC frame.
    pending_buf: Vec<u8>,
    /// Original `buf.len()` from the write that produced `pending`.
    pending_data_len: usize,
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self._conn.abort();
    }
}

// ─── connect ─────────────────────────────────────────────────────────────────

/// Open a bidirectional gRPC `GunService.Tun` RPC over `stream`.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the proxy server
/// * `sni` — TLS SNI hostname (ignored when `use_tls` is `false`)
/// * `service_name` — gRPC service name prefix; `""` → path `/Tun`,
///   `"myservice"` → path `/myservice/Tun`
/// * `host_header` — value for the HTTP/2 `:authority` pseudo-header
/// * `use_tls` — wrap `stream` in TLS (ALPN `"h2"`) before h2 handshake
///
/// # Errors
///
/// Returns an error if TLS handshake, h2 handshake, or the initial HTTP
/// request fails, or if the server responds with a non-200 status.
pub async fn connect(
    stream: BoxStream,
    sni: &str,
    service_name: &str,
    host_header: &str,
    use_tls: bool,
) -> Result<GrpcStream> {
    // Optionally wrap in TLS with ALPN "h2".
    let io: BoxStream = if use_tls {
        let connector = tls::insecure_connector_h2();
        let domain = tls::server_name(sni).context("grpc")?;
        let tls_stream = connector
            .connect(domain, stream)
            .await
            .context("grpc: TLS handshake")?;
        Box::new(tls_stream)
    } else {
        stream
    };

    // Perform the h2 client handshake.
    let (send_request, connection) = h2::client::Builder::new()
        .initial_window_size(1 << 20) // 1 MiB — avoids flow-control stalls on large transfers
        .max_frame_size(16_384)
        .handshake(io)
        .await
        .context("grpc: h2 handshake")?;

    // Drive the h2 connection in a background task; `_conn.abort()` on Drop.
    let _conn = tokio::spawn(async move {
        let _ = connection.await;
    });

    // Build the gRPC request.  :path follows the GunService.Tun convention.
    let path = if service_name.is_empty() {
        "/Tun".to_owned()
    } else {
        format!("/{service_name}/Tun")
    };
    let scheme = if use_tls { "https" } else { "http" };
    let request = Request::builder()
        .method("POST")
        .uri(format!("{scheme}://{host_header}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.56.0")
        .body(())
        .context("grpc: build request")?;

    // `ready()` consumes the `SendRequest` and resolves to a new `SendRequest`
    // once the h2 connection has enough flow-control capacity for a new stream.
    let mut send_request = send_request
        .ready()
        .await
        .context("grpc: send_request ready")?;
    let (response_future, send) = send_request
        .send_request(request, false)
        .context("grpc: send_request")?;

    // Await the server response and verify :status == 200.
    let response = response_future.await.context("grpc: server response")?;
    anyhow::ensure!(
        response.status() == 200,
        "grpc: server returned status {}",
        response.status()
    );

    let recv = response.into_body();
    Ok(GrpcStream {
        send,
        recv,
        _conn,
        recv_buf: Bytes::new(),
        hdr_buf: Vec::new(),
        data_remaining: 0,
        pending: Bytes::new(),
        pending_buf: Vec::new(),
        pending_data_len: 0,
    })
}

// ─── AsyncWrite ──────────────────────────────────────────────────────────────

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();

        // Encode the caller's buffer into a gRPC frame on the first call.
        if me.pending.is_empty() {
            encode_grpc_frame_to(&mut me.pending_buf, buf);
            me.pending = Bytes::from(std::mem::take(&mut me.pending_buf));
            me.pending_data_len = buf.len();
        }

        // Drain `pending` into the h2 send stream, respecting flow control.
        while !me.pending.is_empty() {
            me.send.reserve_capacity(me.pending.len());
            let granted = match me.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::other("grpc: send stream closed")))
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Some(Ok(n))) => n,
            };
            let n = granted.min(me.pending.len());
            let chunk = me.pending.split_to(n);
            me.send.send_data(chunk, false).map_err(io::Error::other)?;
        }

        Poll::Ready(Ok(me.pending_data_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 transmits DATA frames as they are submitted; nothing to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        // Send an end-of-stream DATA frame followed by empty trailers so the
        // server knows the client half-closed the stream.
        me.send
            .send_data(Bytes::new(), true)
            .map_err(io::Error::other)?;
        me.send
            .send_trailers(HeaderMap::new())
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(()))
    }
}

// ─── AsyncRead ───────────────────────────────────────────────────────────────

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();

        loop {
            // Phase A — surface payload bytes from the current Hunk.
            if me.data_remaining > 0 {
                if !me.recv_buf.is_empty() {
                    let n = buf
                        .remaining()
                        .min(me.data_remaining)
                        .min(me.recv_buf.len());
                    buf.put_slice(&me.recv_buf[..n]);
                    // `Buf::advance` slides the start pointer forward without copying.
                    me.recv_buf.advance(n);
                    me.data_remaining -= n;
                    return Poll::Ready(Ok(()));
                }
                // recv_buf exhausted mid-Hunk; fetch more h2 DATA.
            } else {
                // Phase B — parse the next gRPC frame from hdr_buf.
                //
                // A complete gRPC frame is:
                //   hdr_buf[0]    = compressed flag (ignored)
                //   hdr_buf[1..5] = message length (BE u32)
                //   hdr_buf[5..]  = prost-encoded Hunk
                if me.hdr_buf.len() >= 5 {
                    let msg_len = u32::from_be_bytes(me.hdr_buf[1..5].try_into().unwrap()) as usize;
                    let full_len = 5 + msg_len;
                    if me.hdr_buf.len() >= full_len {
                        // Full frame available — decode the Hunk.
                        let hunk = Hunk::decode(&me.hdr_buf[5..full_len])
                            .map_err(|e| io::Error::other(format!("grpc: prost decode: {e}")))?;
                        // Drain used bytes; keep any bytes belonging to the next frame.
                        me.hdr_buf.drain(..full_len);
                        // `hunk.data` is `Vec<u8>`; convert to `Bytes` (zero-copy after first move).
                        me.recv_buf = Bytes::from(hunk.data);
                        me.data_remaining = me.recv_buf.len();
                        continue; // → Phase A
                    }
                }
                // Frame incomplete — fetch more h2 DATA frames.
            }

            // Fetch: pull the next h2 DATA frame from the recv stream.
            match Pin::new(&mut me.recv).poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())), // server closed stream
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    // Release flow-control window so the server can send more.
                    me.recv
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(io::Error::other)?;
                    me.hdr_buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

// ─── Unit tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_grpc_frame_structure() {
        let data = b"hello";
        let frame = encode_grpc_frame(data);
        assert_eq!(frame[0], 0x00, "compressed flag must be 0");
        let msg_len = u32::from_be_bytes(frame[1..5].try_into().unwrap()) as usize;
        assert_eq!(frame.len(), 5 + msg_len);
        // Decode the Hunk and verify the payload survives the round-trip.
        let hunk = Hunk::decode(&frame[5..]).unwrap();
        assert_eq!(hunk.data, data);
    }

    /// The hand-encoded `Hunk` must be byte-identical to prost's encoding for
    /// non-empty payloads of varying sizes (1 byte, 127, 128, 16 KiB), so
    /// servers using a prost/proto implementation decode our frames without
    /// ambiguity. (An *empty* payload is a proto3 default and prost omits it;
    /// both encodings decode to `data = ""`, asserted below.)
    #[test]
    fn test_grpc_hand_encoded_matches_prost() {
        for size in [1usize, 127, 128, 16 * 1024] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut out = Vec::new();
            append_hunk(&mut out, &data);
            let prost_bytes = Hunk { data: data.clone() }.encode_to_vec();
            assert_eq!(out, prost_bytes, "hunk mismatch at size {size}");

            let frame = encode_grpc_frame(&data);
            assert_eq!(
                &frame[5..],
                &prost_bytes,
                "frame hunk mismatch at size {size}"
            );
        }

        // Empty payload: our explicit `[0x0A, 0x00]` differs byte-wise from
        // prost's omission of the default field, but must decode identically.
        let frame = encode_grpc_frame(b"");
        let hunk = Hunk::decode(&frame[5..]).unwrap();
        assert!(hunk.data.is_empty());
    }

    #[test]
    fn test_path_empty_service_name() {
        // Non-const empty service name: exercises the empty branch at runtime
        // (a const `""` would make clippy flag the `is_empty` check as dead).
        let svc = String::new();
        let path = if svc.is_empty() {
            "/Tun".to_owned()
        } else {
            format!("/{svc}/Tun")
        };
        assert_eq!(path, "/Tun");
    }

    #[test]
    fn test_path_named_service() {
        let svc = "myservice";
        let path = if svc.is_empty() {
            "/Tun".to_owned()
        } else {
            format!("/{svc}/Tun")
        };
        assert_eq!(path, "/myservice/Tun");
    }
}

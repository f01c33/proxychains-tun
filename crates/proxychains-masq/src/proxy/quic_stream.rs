//! Loopback UDP bridge that carries QUIC datagrams over a relayed stream.
//!
//! A QUIC-based proxy reached as an *inner* chain hop (anything after hop 1)
//! must never open a fresh UDP socket from the local machine: that would
//! bypass every preceding hop and leak the connection's origin.  Instead its
//! datagrams ride the stream the previous hop already relayed to the QUIC
//! server's address.
//!
//! quinn's datagram transport is shaped as [`AsyncUdpSocket`], so instead of
//! implementing that trait (poller + GSO/segment semantics are fragile), we
//! bind a private loopback UDP pair and forward between it and the stream:
//!
//! * the quinn endpoint owns socket `Q` (wrapped via
//!   `Runtime::wrap_udp_socket`), addressing its peer as `127.0.0.1:<B>`;
//! * a background task owns socket `B`: `B.recv_from` → `[u16 BE len][datagram]`
//!   frames written to the stream; frames read from the stream →
//!   `B.send_to(…, Q)`.  The OS stamps `B`'s address as the source, which is
//!   exactly the peer address quinn validated, so address verification holds.
//!
//! No datagram ever leaves loopback.  Against a UDP-only real QUIC server the
//! preceding hop's TCP connect fails loudly (no bypass); against a
//! framing-capable server (our test helpers) the chain works end to end.

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use quinn::{ClientConfig, Endpoint, EndpointConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::BoxStream;

/// Build a client quinn [`Endpoint`] whose datagrams are carried over
/// `stream`, and return the loopback address the endpoint must connect to.
pub async fn endpoint_over_stream(
    client_config: ClientConfig,
    stream: BoxStream,
) -> Result<(Endpoint, SocketAddr)> {
    let runtime = quinn::default_runtime().context("no quinn async runtime available")?;
    let quic_sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).context("bind QUIC UDP socket")?;
    let quic_addr = quic_sock.local_addr().context("QUIC socket local addr")?;
    let inner = runtime
        .wrap_udp_socket(quic_sock)
        .context("wrap QUIC UDP socket")?;
    let mut endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, inner, runtime)
            .context("QUIC abstract endpoint")?;
    endpoint.set_default_client_config(client_config);
    let peer = spawn_bridge(quic_addr, stream).await?;
    Ok((endpoint, peer))
}

/// Build a server quinn [`Endpoint`] over a per-connection loopback socket and
/// start the bridge forwarding its datagrams to/from `stream`.
///
/// Used by framing-capable test servers: each accepted TCP connection carries
/// exactly one QUIC session.
pub async fn server_endpoint_over_stream(
    server_config: quinn::ServerConfig,
    stream: BoxStream,
) -> Result<(Endpoint, SocketAddr)> {
    let runtime = quinn::default_runtime().context("no quinn async runtime available")?;
    let quic_sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).context("bind QUIC UDP socket")?;
    let quic_addr = quic_sock.local_addr().context("QUIC socket local addr")?;
    let inner = runtime
        .wrap_udp_socket(quic_sock)
        .context("wrap QUIC UDP socket")?;
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_config),
        inner,
        runtime,
    )
    .context("QUIC abstract server endpoint")?;
    let peer = spawn_bridge(quic_addr, stream).await?;
    Ok((endpoint, peer))
}

/// Relay loopback UDP datagrams between the quinn-owned socket at `quic_addr`
/// and the framed stream, returning the bridge socket's address (`peer`).
///
/// Wire format on the stream: `[u16 BE length][payload]` per datagram.
pub async fn spawn_bridge(quic_addr: SocketAddr, stream: BoxStream) -> Result<SocketAddr> {
    let b = Arc::new(
        tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .context("bind bridge UDP socket")?,
    );
    let b_addr = b.local_addr().context("bridge socket local addr")?;
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);

    // stream → loopback: unframe datagrams and forward them to the quinn socket.
    let b_send = b.clone();
    let (closed_tx, mut closed_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        let mut len_buf = [0u8; 2];
        loop {
            if stream_read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let n = u16::from_be_bytes(len_buf) as usize;
            let mut data = vec![0u8; n];
            if stream_read.read_exact(&mut data).await.is_err() {
                break;
            }
            if b_send.send_to(&data, quic_addr).await.is_err() {
                break;
            }
        }
        let _ = closed_tx.send(()).await;
    });

    // loopback → stream: frame each datagram received from the quinn socket.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut frame = Vec::with_capacity(65538);
        loop {
            tokio::select! {
                r = b.recv_from(&mut buf) => {
                    let (n, _) = match r {
                        Ok(x) => x,
                        Err(_) => break,
                    };
                    if n == 0 {
                        continue;
                    }
                    frame.clear();
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                    frame.extend_from_slice(&buf[..n]);
                    if stream_write.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                _ = closed_rx.recv() => break,
            }
        }
    });

    Ok(b_addr)
}

//! Hysteria v1 protocol over QUIC.
//!
//! Hysteria is a QUIC-based proxy protocol. The client establishes a QUIC connection,
//! sends a JSON auth message on the first stream, reads the server response `{"ok": true, ...}`,
//! then for each TCP connection opens a new QUIC stream and writes a Hysteria TCP-request frame
//! (1-byte type + 2-byte host-len + host + 2-byte port).

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{bail, Context, Result};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, UdpPoller};
use rand::RngCore as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::chain::ProxyEntry;
use crate::proxy::{BoxStream, Target};

#[derive(Debug)]
struct SkipCertVerify;

impl ServerCertVerifier for SkipCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Salt length of the Hysteria "xplus" obfuscator, in bytes.
///
/// Matches `apernet/hysteria` v1.0.5 `pkg/obfs/xplus.go` exactly: every
/// datagram is `[16-byte salt][payload XOR keystream]` where the keystream is
/// `SHA256(key || salt)` repeated cyclically over the payload.
pub const XPLUS_SALT_LEN: usize = 16;

/// xplus keystream for a single datagram: `SHA256(key || salt)`.
fn xplus_keystream(key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    hasher.finalize().into()
}

/// XOR `dst` with the xplus keystream derived from `key` and `salt`.
///
/// `dst` must already hold the deobfuscated payload bytes (the salt has been
/// stripped); the salt is passed explicitly because it lives outside `dst`.
fn xplus_xor_in_place(key: &[u8], salt: &[u8], dst: &mut [u8]) {
    let keystream = xplus_keystream(key, salt);
    for (i, byte) in dst.iter_mut().enumerate() {
        *byte ^= keystream[i % keystream.len()];
    }
}

/// Append one obfuscated datagram to `out`: `salt || payload XOR keystream`,
/// with the XOR applied in place so the relay allocates nothing per datagram.
///
/// The salt is public (it travels in the packet); the keystream derives from
/// the shared `key`.
pub fn xplus_obfuscate_into(key: &[u8], salt: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(XPLUS_SALT_LEN + payload.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(payload);
    let start = out.len() - payload.len();
    xplus_xor_in_place(key, salt, &mut out[start..]);
}

/// Obfuscate `payload` for the wire with an explicit salt: `salt || payload
/// XOR keystream`, returned as a fresh buffer.
pub fn xplus_obfuscate(key: &[u8], salt: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(XPLUS_SALT_LEN + payload.len());
    xplus_obfuscate_into(key, salt, payload, &mut out);
    out
}

/// Deobfuscate a single datagram `[salt][payload XOR keystream]` in place:
/// strips the salt, XORs, and returns the payload length, or `None` for a
/// datagram of at most `XPLUS_SALT_LEN` bytes (invalid).
pub fn xplus_deobfuscate_datagram(key: &[u8], buf: &mut [u8]) -> Option<usize> {
    if buf.len() <= XPLUS_SALT_LEN {
        return None;
    }
    let mut salt = [0u8; XPLUS_SALT_LEN];
    salt.copy_from_slice(&buf[..XPLUS_SALT_LEN]);
    let payload_len = buf.len() - XPLUS_SALT_LEN;
    // Ascending copy: every write lands on bytes already consumed as source
    // (the salt was extracted above).
    for j in 0..payload_len {
        buf[j] = buf[XPLUS_SALT_LEN + j];
    }
    xplus_xor_in_place(key, &salt, &mut buf[..payload_len]);
    Some(payload_len)
}

/// A quinn [`AsyncUdpSocket`] transparently obfuscating every datagram with
/// the Hysteria v1 "xplus" scheme, so QUIC packets are unreadable on the wire
/// without the shared key.
///
/// Send: `[random 16B salt][payload XOR SHA256(key || salt)]`.
/// Recv: strip the salt, XOR with the same keystream, deobfuscate in place.
/// GSO/GRO batches are handled per datagram: each segment carries its own
/// salt and keeps its boundaries (`stride` shrinks by the salt length).
#[derive(Debug)]
pub struct XplusUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: Vec<u8>,
}

impl XplusUdpSocket {
    /// Wrap `inner` so every datagram is xplus-obfuscated with `key`.
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, key: Vec<u8>) -> Self {
        Self { inner, key }
    }

    /// Obfuscate one original datagram into `out` (salt + XOR payload).
    fn obfuscate_into(key: &[u8], payload: &[u8], out: &mut Vec<u8>) {
        let mut salt = [0u8; XPLUS_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        xplus_obfuscate_into(key, &salt, payload, out);
    }
}

impl AsyncUdpSocket for XplusUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // Salt is applied per datagram: a GSO batch of `seg`-byte segments
        // becomes a batch of `seg + XPLUS_SALT_LEN`-byte obfuscated segments,
        // preserving one `sendmsg` (atomic) and quinn-udp's partial-tail
        // handling (each `chunks()` piece carries its own salt).
        let num_segments = transmit
            .segment_size
            .map(|seg| transmit.contents.len().div_ceil(seg))
            .unwrap_or(1);
        let mut out = Vec::with_capacity(transmit.contents.len() + XPLUS_SALT_LEN * num_segments);
        for chunk in transmit
            .contents
            .chunks(transmit.segment_size.unwrap_or(usize::MAX))
        {
            Self::obfuscate_into(&self.key, chunk, &mut out);
        }
        let obfs = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &out,
            segment_size: transmit.segment_size.map(|seg| seg + XPLUS_SALT_LEN),
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&obfs)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, bufs, metas);
        let Poll::Ready(Ok(n)) = poll else {
            return poll;
        };
        for i in 0..n {
            let meta = &mut metas[i];
            if meta.len <= XPLUS_SALT_LEN {
                meta.len = 0;
                continue;
            }
            let buf = &mut bufs[i];
            // Datagram boundaries: `stride == len` for a single datagram,
            // smaller for a GRO batch of several.
            let starts: Vec<usize> = if meta.stride > 0 && meta.stride < meta.len {
                (0..meta.len).step_by(meta.stride).collect()
            } else {
                vec![0]
            };
            if starts.len() == 1 {
                if let Some(payload_len) =
                    xplus_deobfuscate_datagram(&self.key, &mut buf[..meta.len])
                {
                    meta.len = payload_len;
                    meta.stride = payload_len;
                } else {
                    meta.len = 0;
                }
                continue;
            }
            let mut removed = 0usize;
            for &start in starts.iter() {
                let seg_len = meta.stride.min(meta.len - start);
                if seg_len <= XPLUS_SALT_LEN {
                    continue;
                }
                let mut salt = [0u8; XPLUS_SALT_LEN];
                salt.copy_from_slice(&buf[start..start + XPLUS_SALT_LEN]);
                // Copy payload left past the salt (dest stays strictly left of
                // source), then XOR with the keystream in place. Ascending
                // order: every write lands on bytes already consumed as
                // source (the salt was extracted above).
                let dst_start = start - removed;
                let payload_len = seg_len - XPLUS_SALT_LEN;
                for j in 0..payload_len {
                    buf[dst_start + j] = buf[start + XPLUS_SALT_LEN + j];
                }
                xplus_xor_in_place(
                    &self.key,
                    &salt,
                    &mut buf[dst_start..dst_start + payload_len],
                );
                removed += XPLUS_SALT_LEN;
            }
            meta.len -= removed;
            meta.stride = meta.stride.saturating_sub(removed);
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Wraps a QUIC bidirectional stream as an [`AsyncRead`] + [`AsyncWrite`] stream.
/// Raw QUIC bidirectional relay stream for Hysteria (v1) tunnels.
///
/// Holds `_conn` and `_endpoint` to keep the UDP socket and QUIC connection
/// alive for the relay's lifetime, plus an optional H3 control stream that
/// must not be dropped (RESET_STREAM would terminate the connection).
pub(crate) struct QuicStream {
    pub(crate) send: quinn::SendStream,
    pub(crate) recv: quinn::RecvStream,
    pub(crate) _conn: quinn::Connection,
    pub(crate) _endpoint: quinn::Endpoint,
    pub(crate) _ctrl: Option<quinn::SendStream>,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Build a quinn [`ClientConfig`] with optional certificate verification skip.
fn tls_client_config(skip_verify: bool) -> Result<ClientConfig> {
    let mut tls_config = if skip_verify {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("Failed to set TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipCertVerify))
        .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let native_certs = rustls_native_certs::load_native_certs();
        let (added, _failed) = roots.add_parsable_certificates(native_certs.certs);
        if added == 0 {
            bail!("No trusted CA certificates found in the system store");
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("Failed to set TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth()
    };
    // Hysteria v1.0.5 requires the "hysteria" ALPN (cmd/config.go
    // `DefaultALPN`); without it the server aborts the QUIC handshake.
    tls_config.alpn_protocols = vec![b"hysteria".to_vec()];

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .context("Failed to create QUIC client config")?;
    Ok(ClientConfig::new(Arc::new(quic_config)))
}

/// Build a Quinn client endpoint with optional certificate verification skip.
///
/// # Arguments
///
/// * `skip_verify` - When `true`, certificate validation is skipped entirely.
///
/// # Errors
///
/// Returns an error if the endpoint cannot be created.
pub fn build_quic_client_endpoint(skip_verify: bool, proxy_addr: SocketAddr) -> Result<Endpoint> {
    let client_config = tls_client_config(skip_verify)?;

    let bind_addr: SocketAddr = if proxy_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let mut endpoint = Endpoint::client(bind_addr).context("QUIC client endpoint")?;
    endpoint.set_default_client_config(client_config);

    Ok(endpoint)
}

/// Build a Quinn client endpoint that obfuscates every datagram with the
/// Hysteria v1 "xplus" scheme (see [`XplusUdpSocket`]), using `obfs_key` as
/// the shared salt-derivation key.
///
/// The obfuscated socket is plugged into quinn via
/// [`Endpoint::new_with_abstract_socket`]; QUIC itself runs unchanged on top.
pub fn build_quic_client_endpoint_obfs(
    skip_verify: bool,
    proxy_addr: SocketAddr,
    obfs_key: &[u8],
) -> Result<Endpoint> {
    let client_config = tls_client_config(skip_verify)?;

    let bind_addr: SocketAddr = if proxy_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let runtime = quinn::default_runtime().context("no quinn async runtime available")?;
    let inner = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind(bind_addr).context("bind UDP socket")?)
        .context("wrap UDP socket")?;
    let socket = Arc::new(XplusUdpSocket::new(inner, obfs_key.to_vec()));
    let mut endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)
            .context("QUIC obfs client endpoint")?;
    endpoint.set_default_client_config(client_config);

    Ok(endpoint)
}

/// The v1.0.5 obfs key: the ENTIRE `obfs` config string (`obfs.NewXPlusObfuscator([]byte(config.Obfs))`
/// — there is no mode/param split).  Prefer an explicit `obfs-password`;
/// fall back to the raw obfs value so a bare `obfs=xplus` interops with a
/// server configured `"obfs": "xplus"`.
pub fn obfs_key_from_entry(entry: &ProxyEntry) -> Option<Vec<u8>> {
    entry.extra.get("obfs").map(|obfs| {
        entry
            .extra
            .get("obfs-password")
            .map(String::as_str)
            .unwrap_or(obfs)
            .as_bytes()
            .to_vec()
    })
}

/// Connect to a Hysteria v1 proxy and open a data stream to `target`.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the Hysteria proxy server.
/// * `target` - Destination host/port to forward to.
/// * `entry` - Proxy configuration; `username` is used as the auth string.
///   `extra["sni"]` overrides the TLS SNI (defaults to proxy hostname/IP).
///   `extra["skip-verify"]` set to `"true"` disables certificate validation.
/// * `tls_skip_verify` - When `true`, skips TLS certificate verification
///   (overrides `extra["skip-verify"]`; e.g. set by the CLI `-k` flag).
///
/// # Returns
///
/// A [`BoxStream`] wrapping the QUIC bidirectional data stream, ready for
/// tunnelled traffic.
///
/// # Errors
///
/// Returns an error if QUIC connection, auth handshake, or TCP-request frame
/// fails.
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let skip_verify = tls_skip_verify
        || entry
            .extra
            .get("skip-verify")
            .map(|v| v == "true")
            .unwrap_or(false);

    let endpoint = match obfs_key_from_entry(entry) {
        Some(key) => build_quic_client_endpoint_obfs(skip_verify, proxy_addr, &key)?,
        None => build_quic_client_endpoint(skip_verify, proxy_addr)?,
    };
    connect_with_endpoint(endpoint, proxy_addr, target, entry, tls_skip_verify).await
}

/// Connect to a Hysteria v1 proxy reached as an *inner* chain hop: the stream
/// `stream` was already relayed by the preceding hop to the QUIC server's
/// address, so the QUIC datagrams ride it (see [`super::quic_stream`])
/// instead of opening a fresh local UDP socket (which would bypass the chain).
///
/// When the entry is obfuscated, the xplus layer sits between quinn and the
/// loopback bridge socket, so the datagrams crossing the stream are
/// obfuscated exactly as they would be on a real wire (symmetric with the
/// obfs test server).
pub async fn connect_over_stream(
    stream: BoxStream,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let skip_verify = tls_skip_verify
        || entry
            .extra
            .get("skip-verify")
            .map(|v| v == "true")
            .unwrap_or(false);
    let client_config = tls_client_config(skip_verify)?;

    let runtime = quinn::default_runtime().context("no quinn async runtime available")?;
    let quic_sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).context("bind QUIC UDP socket")?;
    let quic_addr = quic_sock.local_addr().context("QUIC socket local addr")?;
    let inner = runtime
        .wrap_udp_socket(quic_sock)
        .context("wrap QUIC UDP socket")?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs_key_from_entry(entry) {
        Some(key) => Arc::new(XplusUdpSocket::new(inner, key)),
        None => inner,
    };
    let mut endpoint =
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)
            .context("QUIC stream client endpoint")?;
    endpoint.set_default_client_config(client_config);

    let peer = super::quic_stream::spawn_bridge(quic_addr, stream).await?;
    connect_with_endpoint(endpoint, peer, target, entry, tls_skip_verify).await
}

/// Shared v1.0.5 handshake: connect, authenticate on the control stream, and
/// open the data stream to `target`.  `server_addr` is the address the QUIC
/// layer dials (the real proxy address, or the loopback bridge peer for
/// stream-carried sessions).
async fn connect_with_endpoint(
    endpoint: Endpoint,
    server_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let _ = tls_skip_verify; // endpoint config is built by the callers
    let sni_raw = entry.extra.get("sni").map(String::as_str).unwrap_or("");
    let sni = if sni_raw.is_empty() {
        entry.addr.as_str()
    } else {
        sni_raw
    };
    let auth_str = entry.username.as_deref().unwrap_or("");

    let conn = endpoint
        .connect(server_addr, sni)
        .context("QUIC connect")?
        .await
        .context("QUIC handshake")?;

    // Control stream (v1.0.5 binary protocol, big-endian; see
    // `pkg/core/protocol.go`): send protocol version + clientHello
    // `[sendBPS u64][recvBPS u64][authLen u16][auth]`, then read the
    // serverHello `[ok u8][sendBPS u64][recvBPS u64][msgLen u16][msg]`.
    // The server rejects a zero send/recv rate, so report a nominal 100 Mbps.
    const NOMINAL_BPS: u64 = 100_000_000;
    let (mut auth_send, mut auth_recv) = conn.open_bi().await.context("open auth stream")?;
    auth_send
        .write_all(&[0x03u8])
        .await
        .context("write protocol version")?;
    let mut hello = Vec::with_capacity(17 + auth_str.len());
    hello.extend_from_slice(&NOMINAL_BPS.to_be_bytes());
    hello.extend_from_slice(&NOMINAL_BPS.to_be_bytes());
    hello.extend_from_slice(&(auth_str.len() as u16).to_be_bytes());
    hello.extend_from_slice(auth_str.as_bytes());
    auth_send
        .write_all(&hello)
        .await
        .context("write client hello")?;

    let mut ok = [0u8; 1];
    auth_recv
        .read_exact(&mut ok)
        .await
        .context("read auth response")?;
    // Skip the echoed rates.
    let mut rates = [0u8; 16];
    auth_recv
        .read_exact(&mut rates)
        .await
        .context("read rates")?;
    let mut msg_len = [0u8; 2];
    auth_recv
        .read_exact(&mut msg_len)
        .await
        .context("read msg len")?;
    let msg_len = u16::from_be_bytes(msg_len) as usize;
    let mut msg = vec![0u8; msg_len];
    let _ = auth_recv.read_exact(&mut msg).await;
    if ok[0] == 0 {
        bail!("hysteria auth rejected: {}", String::from_utf8_lossy(&msg));
    }
    // The server ignores further traffic on this stream; close ours cleanly
    // (a dropped SendStream would RESET_STREAM, which is harmless but noisy).
    auth_send.finish().context("finish auth stream")?;

    // Data stream: `clientRequest` `[udp u8=0][hostLen u16][host][port u16]`,
    // then read the `serverResponse` `[ok u8][session u32][msgLen u16][msg]`.
    let (data_send, mut data_recv) = conn.open_bi().await.context("open data stream")?;
    let host = match target {
        Target::Ip(IpAddr::V4(ip), _) => ip.to_string(),
        Target::Ip(IpAddr::V6(ip), _) => ip.to_string(),
        Target::Host(h, _) => h.clone(),
    };
    let port = target.port();
    let host_bytes = host.as_bytes();
    let mut frame = Vec::with_capacity(3 + host_bytes.len() + 2);
    frame.push(0x00u8); // TCP (not UDP)
    frame.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(host_bytes);
    frame.extend_from_slice(&port.to_be_bytes());

    let mut data_send = data_send;
    data_send
        .write_all(&frame)
        .await
        .context("write TCP request frame")?;

    // serverResponse on the same stream: `[ok u8][session u32][msgLen u16][msg]`.
    let mut ok = [0u8; 1];
    data_recv
        .read_exact(&mut ok)
        .await
        .context("read TCP response")?;
    let mut session = [0u8; 4];
    data_recv
        .read_exact(&mut session)
        .await
        .context("read session id")?;
    let mut msg_len = [0u8; 2];
    data_recv
        .read_exact(&mut msg_len)
        .await
        .context("read msg len")?;
    let msg_len = u16::from_be_bytes(msg_len) as usize;
    let mut msg = vec![0u8; msg_len];
    let _ = data_recv.read_exact(&mut msg).await;
    if ok[0] == 0 {
        bail!("hysteria: proxy refused: {}", String::from_utf8_lossy(&msg));
    }

    Ok(Box::new(QuicStream {
        send: data_send,
        recv: data_recv,
        _conn: conn,
        _endpoint: endpoint,
        _ctrl: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keystream is `SHA256(key || salt)` — verify against a manual digest.
    #[test]
    fn xplus_keystream_matches_sha256() {
        let key = b"obfs-secret";
        let salt = b"0123456789abcdef";
        let ks = xplus_keystream(key, salt);
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(salt);
        assert_eq!(ks.as_slice(), &hasher.finalize()[..]);
    }

    /// Round trip with a fixed salt, exercising keystream cycling (>32 bytes).
    #[test]
    fn xplus_roundtrip_fixed_salt() {
        let key = b"Vaundy";
        let salt = [0xAA; XPLUS_SALT_LEN];
        for payload in [
            &b"HelloWorld"[..],
            &b"Regret is just a horrible attempt at time travel that ends with you feeling like crap"[..],
            &b"To be, or not to be"[..],
            &[0u8; 33][..], // longer than one keystream
            &[0x42; 200][..],
        ] {
            let mut packet = xplus_obfuscate(key, &salt, payload);
            let n = xplus_deobfuscate_datagram(key, &mut packet).expect("valid datagram");
            assert_eq!(&packet[..n], payload, "payload mismatch");
        }
    }

    /// Every obfuscated packet starts with the salt and differs from the
    /// payload: the wire form is `[salt][xored]`.
    #[test]
    fn xplus_wire_format() {
        let key = b"k";
        let salt = *b"1234567890abcdef";
        let payload = b"payload";
        let packet = xplus_obfuscate(key, &salt, payload);
        assert_eq!(&packet[..XPLUS_SALT_LEN], &salt);
        assert_ne!(&packet[XPLUS_SALT_LEN..], payload);
        assert_eq!(packet.len(), XPLUS_SALT_LEN + payload.len());
    }

    /// Datagrams of at most salt length are invalid (matches the Go reference:
    /// `pLen <= 0` returns 0).
    #[test]
    fn xplus_invalid_datagram() {
        assert!(xplus_deobfuscate_datagram(b"k", &mut [0u8; 16]).is_none());
        assert!(xplus_deobfuscate_datagram(b"k", &mut [0u8; 8]).is_none());
    }
}

//! WireGuard proxy protocol — first-hop UDP tunnel using boringtun + smoltcp.
//!
//! Unlike TCP-based protocols, WireGuard cannot be layered inside an existing
//! stream.  It binds its own UDP socket and is always the first (and only) hop.
//!
//! # Architecture
//!
//! ```text
//! App (BoxStream)
//!      │  tokio UnixStream pair
//!      ▼
//! relay task (tokio)
//!      │  tokio mpsc channels (try_recv / blocking_send from smoltcp thread)
//!      ▼
//! smoltcp poll thread (std::thread)
//!      │  tokio mpsc channels (try_recv / blocking_send — both sync-safe)
//!      ▼
//! boringtun UDP task (tokio)
//!      │  UDP socket
//!      ▼
//!  WireGuard peer
//! ```
//!
//! The smoltcp poll thread uses `mpsc::Receiver::try_recv()` (non-blocking,
//! sync-safe) to read incoming IP packets and `mpsc::Sender::blocking_send()`
//! (sync-safe on a native thread) to send outgoing IP packets.  This avoids
//! any dependency on the tokio runtime from within the smoltcp thread.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use rand::rngs::OsRng;
use rand::RngCore;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self as tcp, Socket as TcpSocket},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

use crate::chain::ProxyEntry;
use crate::proxy::{BoxStream, Target};

// ─── WireGuard device for smoltcp ────────────────────────────────────────────

/// A smoltcp [`Device`] backed by in-process buffers.
///
/// `rx` holds the next decrypted IP packet to deliver to smoltcp.
/// `tx` accumulates IP packets that smoltcp wants to send outward.
struct WgDevice {
    rx: Option<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

impl WgDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: None,
            tx: Vec::new(),
            mtu,
        }
    }
}

struct OwnedRxToken(Vec<u8>);
impl RxToken for OwnedRxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

struct OwnedTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl<'a> TxToken for OwnedTxToken<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for WgDevice {
    type RxToken<'a> = OwnedRxToken;
    type TxToken<'a> = OwnedTxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(OwnedRxToken, OwnedTxToken<'_>)> {
        self.rx
            .take()
            .map(|p| (OwnedRxToken(p), OwnedTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<OwnedTxToken<'_>> {
        Some(OwnedTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ─── Thread-safe Tunn wrapper ─────────────────────────────────────────────────

/// [`Tunn`] wrapped in a `Mutex` so it can be shared between the async UDP task
/// and other synchronous contexts.
pub struct SharedTunn(Mutex<Tunn>);

impl SharedTunn {
    fn new(tunn: Tunn) -> Arc<Self> {
        Arc::new(Self(Mutex::new(tunn)))
    }
}

// ─── Owned action (avoids TunnResult lifetime issues) ────────────────────────

enum TunnAction {
    SendToNetwork(Vec<u8>),
    SendToTunnel(Vec<u8>),
    Done,
}

fn extract_action(result: TunnResult<'_>) -> TunnAction {
    match result {
        TunnResult::WriteToNetwork(p) => TunnAction::SendToNetwork(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            TunnAction::SendToTunnel(p.to_vec())
        }
        TunnResult::Done | TunnResult::Err(_) => TunnAction::Done,
    }
}

// ─── Public helpers ──────────────────────────────────────────────────────────

/// Decode a base64-encoded x25519 key (32 bytes) into a fixed-length array.
///
/// # Errors
///
/// Returns an error if base64 decoding fails or the key is not exactly 32 bytes.
pub fn decode_wg_key(b64: &str) -> Result<[u8; 32]> {
    let bytes = B64.decode(b64).context("base64 decode WireGuard key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard key must be 32 bytes"))
}

/// Encode a 32-byte x25519 key as base64.
pub fn encode_wg_key(bytes: &[u8; 32]) -> String {
    B64.encode(bytes)
}

/// Build a boringtun [`Tunn`] from raw 32-byte key material.
///
/// # Arguments
///
/// * `private_key` - The local x25519 static private key bytes.
/// * `peer_public_key` - The remote peer's x25519 static public key bytes.
/// * `psk` - Optional 32-byte pre-shared key.
///
/// # Errors
///
/// Always succeeds (boringtun `Tunn::new` is infallible); returns `Result` for
/// ergonomic use with the `?` operator in callers.
pub fn build_boringtun_tunnel(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
    psk: Option<[u8; 32]>,
) -> Result<Tunn> {
    let secret = StaticSecret::from(*private_key);
    let peer_pub = PublicKey::from(*peer_public_key);
    Ok(Tunn::new(secret, peer_pub, psk, None, 0, None))
}

/// Generate a random x25519 keypair.
///
/// # Returns
///
/// A tuple `(private_key_bytes, public_key_bytes)` each of 32 bytes.
pub fn generate_wg_keypair() -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let secret = StaticSecret::from(seed);
    let public = PublicKey::from(&secret);
    (*secret.as_bytes(), *public.as_bytes())
}

// ─── connect ─────────────────────────────────────────────────────────────────

/// Connect through a WireGuard peer and return a virtual TCP stream to `target`.
///
/// WireGuard is first-hop only: this function creates its own UDP socket and
/// cannot be chained after an existing TCP connection.
///
/// # Arguments
///
/// * `proxy_addr` - UDP socket address of the WireGuard peer.
/// * `target` - Destination IP:port to connect to inside the WireGuard tunnel.
///   Only IPv4 addresses or hostnames resolving to IPv4 are supported.
/// * `entry` - Proxy configuration:
///   - `username`: base64-encoded x25519 static private key (required).
///   - `extra["public-key"]`: base64-encoded peer static public key (required).
///   - `extra["address"]`: local WireGuard IP/prefix (e.g. `"10.200.0.1/30"`).
///     Defaults to `"10.200.0.1/30"`.
///   - `extra["psk"]`: optional base64-encoded 32-byte pre-shared key.
///
/// # Returns
///
/// A [`BoxStream`] connected to `target` through the WireGuard tunnel.
///
/// # Errors
///
/// Returns an error if key parsing, UDP setup, or the virtual TCP connection
/// cannot be established.
pub async fn connect(
    proxy_addr: SocketAddr,
    target: &Target,
    entry: &ProxyEntry,
) -> Result<BoxStream> {
    let private_key_b64 = entry
        .username
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("wireguard: missing private key (username)"))?;
    let peer_pub_b64 = entry
        .extra
        .get("public-key")
        .ok_or_else(|| anyhow::anyhow!("wireguard: missing peer public-key in extra"))?;

    let private_bytes = decode_wg_key(private_key_b64)?;
    let peer_pub_bytes = decode_wg_key(peer_pub_b64)?;
    let psk = entry
        .extra
        .get("psk")
        .map(|b| decode_wg_key(b))
        .transpose()?;

    let tunn = build_boringtun_tunnel(&private_bytes, &peer_pub_bytes, psk)?;
    let tunn = SharedTunn::new(tunn);

    let addr_str = entry
        .extra
        .get("address")
        .map(String::as_str)
        .unwrap_or("10.200.0.1/30");
    let (wg_ip, prefix_len) = parse_cidr(addr_str)?;
    let (target_ipv4, target_port) = resolve_target_ipv4(target)?;

    let udp = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .context("wireguard: bind UDP socket")?,
    );
    udp.connect(proxy_addr)
        .await
        .context("wireguard: UDP connect to peer")?;

    // Channel capacity chosen large enough to absorb bursts without blocking.
    const CAP: usize = 256;

    // wg_to_smol: decrypted IP packets from WG UDP task → smoltcp thread.
    // smol_to_wg: IP packets from smoltcp thread → WG UDP task.
    let (wg_to_smol_tx, wg_to_smol_rx) = mpsc::channel::<Vec<u8>>(CAP);
    let (smol_to_wg_tx, smol_to_wg_rx) = mpsc::channel::<Vec<u8>>(CAP);

    // smol_read: TCP payload from smoltcp thread → relay task.
    // smol_write: TCP payload from relay task → smoltcp thread.
    let (smol_read_tx, smol_read_rx) = mpsc::channel::<Vec<u8>>(CAP);
    let (smol_write_tx, smol_write_rx) = mpsc::channel::<Vec<u8>>(CAP);

    // Oneshot signal: smoltcp thread fires this once the TCP socket enters
    // ESTABLISHED state, allowing `connect()` to return a usable stream.
    let (established_tx, established_rx) = oneshot::channel::<Result<()>>();

    // Oneshot signal: wg_udp_task fires this after the first successful WireGuard
    // handshake round-trip so the smoltcp thread knows it's safe to send TCP SYNs.
    let (session_ready_tx, session_ready_rx) = oneshot::channel::<()>();

    let tunn_arc = tunn.clone();
    let udp_arc = udp.clone();
    tokio::spawn(wg_udp_task(
        tunn_arc,
        udp_arc,
        wg_to_smol_tx,
        smol_to_wg_rx,
        Some(session_ready_tx),
    ));

    thread::spawn(move || {
        smoltcp_poll_thread(SmolConfig {
            wg_ip,
            prefix_len,
            target_ip: target_ipv4,
            target_port,
            from_wg: wg_to_smol_rx,
            to_wg: smol_to_wg_tx,
            to_relay: smol_read_tx,
            from_relay: smol_write_rx,
            established_tx,
            session_ready: session_ready_rx,
        })
    });

    // Block until the virtual TCP connection inside the tunnel is established.
    established_rx
        .await
        .context("wireguard: smoltcp thread exited before TCP established")?
        .context("wireguard: TCP connect failed inside WireGuard tunnel")?;

    let (stream_caller, stream_relay) =
        tokio::net::UnixStream::pair().context("wireguard: create unix socket pair")?;

    tokio::spawn(relay_task(stream_relay, smol_read_rx, smol_write_tx));

    Ok(Box::new(stream_caller))
}

// ─── Relay task ──────────────────────────────────────────────────────────────

/// Async task: bridge the caller-facing tokio [`UnixStream`] to the smoltcp
/// channel pair.
async fn relay_task(
    stream: tokio::net::UnixStream,
    mut smol_read: mpsc::Receiver<Vec<u8>>,
    smol_write: mpsc::Sender<Vec<u8>>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            data = smol_read.recv() => {
                match data {
                    Some(d) => { if writer.write_all(&d).await.is_err() { break; } }
                    None => break,
                }
            }
            n = reader.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if smol_write.send(buf[..n].to_vec()).await.is_err() { break; }
                    }
                }
            }
        }
    }
}

// ─── boringtun UDP task ──────────────────────────────────────────────────────

/// Async task: ferry WireGuard datagrams to/from the UDP socket.
///
/// Decapsulates incoming UDP datagrams via boringtun and forwards inner IP
/// packets to the smoltcp channel.  Encapsulates outgoing IP packets from the
/// smoltcp channel and sends them via UDP.  Drives WireGuard timers every 250 ms.
///
/// Fires `session_ready_tx` once the first decapsulation produces a keepalive
/// (i.e., the WireGuard handshake round-trip has completed).
async fn wg_udp_task(
    tunn: Arc<SharedTunn>,
    udp: Arc<UdpSocket>,
    to_smol: mpsc::Sender<Vec<u8>>,
    mut from_smol: mpsc::Receiver<Vec<u8>>,
    mut session_ready_tx: Option<oneshot::Sender<()>>,
) {
    let mut udp_buf = vec![0u8; 2048];
    let mut timer_tick = tokio::time::interval(Duration::from_millis(250));

    // Initiate the WireGuard handshake.
    {
        let action = {
            let mut buf = vec![0u8; 2048];
            let r = tunn.0.lock().expect("tunn lock").encapsulate(&[], &mut buf);
            extract_action(r)
        };
        if let TunnAction::SendToNetwork(pkt) = action {
            let _ = udp.send(&pkt).await;
        }
    }

    loop {
        tokio::select! {
            recv_result = udp.recv(&mut udp_buf) => {
                let n = match recv_result { Ok(n) => n, Err(_) => break };
                let data = udp_buf[..n].to_vec();
                let session_established = handle_incoming(&tunn, &udp, &to_smol, &data).await;
                if session_established {
                    if let Some(tx) = session_ready_tx.take() {
                        let _ = tx.send(());
                    }
                }
            }
            outgoing = from_smol.recv() => {
                let ip_pkt = match outgoing { Some(p) => p, None => break };
                let action = {
                    let mut buf = vec![0u8; 2048];
                    let r = tunn.0.lock().expect("tunn lock").encapsulate(&ip_pkt, &mut buf);
                    extract_action(r)
                };
                if let TunnAction::SendToNetwork(pkt) = action {
                    let _ = udp.send(&pkt).await;
                }
            }
            _ = timer_tick.tick() => {
                let action = {
                    let mut buf = vec![0u8; 2048];
                    let r = tunn.0.lock().expect("tunn lock").update_timers(&mut buf);
                    extract_action(r)
                };
                if let TunnAction::SendToNetwork(pkt) = action {
                    let _ = udp.send(&pkt).await;
                }
            }
        }
    }
}

/// Decapsulate one UDP datagram and forward inner IP packets to smoltcp.
///
/// Returns `true` when the primary decapsulation result was
/// [`TunnAction::SendToNetwork`], which signals that the WireGuard session
/// was just established (boringtun emits a keepalive at that point).
///
/// After the first call, drains any queued packets that boringtun held during
/// the handshake by calling decapsulate with an empty slice until `Done`.
async fn handle_incoming(
    tunn: &Arc<SharedTunn>,
    udp: &Arc<UdpSocket>,
    to_smol: &mpsc::Sender<Vec<u8>>,
    datagram: &[u8],
) -> bool {
    let action = {
        let mut buf = vec![0u8; 2048];
        let r = tunn
            .0
            .lock()
            .expect("tunn lock")
            .decapsulate(None, datagram, &mut buf);
        extract_action(r)
    };
    let session_established = matches!(action, TunnAction::SendToNetwork(_));
    dispatch_to(udp, to_smol, action).await;

    loop {
        let action = {
            let mut buf = vec![0u8; 2048];
            let r = tunn
                .0
                .lock()
                .expect("tunn lock")
                .decapsulate(None, &[], &mut buf);
            extract_action(r)
        };
        let done = matches!(action, TunnAction::Done);
        dispatch_to(udp, to_smol, action).await;
        if done {
            break;
        }
    }
    session_established
}

async fn dispatch_to(udp: &Arc<UdpSocket>, to_smol: &mpsc::Sender<Vec<u8>>, action: TunnAction) {
    match action {
        TunnAction::SendToNetwork(pkt) => {
            let _ = udp.send(&pkt).await;
        }
        TunnAction::SendToTunnel(pkt) => {
            let _ = to_smol.send(pkt).await;
        }
        TunnAction::Done => {}
    }
}

// ─── smoltcp poll thread ─────────────────────────────────────────────────────

const SOCKET_BUF: usize = 64 * 1024;

/// Configuration bundle for [`smoltcp_poll_thread`].
struct SmolConfig {
    wg_ip: Ipv4Addr,
    prefix_len: u8,
    target_ip: Ipv4Addr,
    target_port: u16,
    from_wg: mpsc::Receiver<Vec<u8>>,
    to_wg: mpsc::Sender<Vec<u8>>,
    to_relay: mpsc::Sender<Vec<u8>>,
    from_relay: mpsc::Receiver<Vec<u8>>,
    established_tx: oneshot::Sender<Result<()>>,
    /// Fires once the WireGuard session is fully established (after the first
    /// successful handshake round-trip).  The smoltcp thread blocks on this
    /// before initiating the virtual TCP connection so that the first SYN is
    /// never sent before the WG crypto layer is ready.
    session_ready: oneshot::Receiver<()>,
}

/// Blocking OS thread: runs the smoltcp poll loop.
///
/// Opens a single virtual TCP connection to `(cfg.target_ip, cfg.target_port)`.
/// All I/O with the WireGuard layer and relay task uses
/// `tokio::sync::mpsc::Receiver::try_recv()` (non-blocking, sync-safe on a
/// native thread) and `tokio::sync::mpsc::Sender::blocking_send()` (safe on a
/// native OS thread).
fn smoltcp_poll_thread(cfg: SmolConfig) {
    let SmolConfig {
        wg_ip,
        prefix_len,
        target_ip,
        target_port,
        mut from_wg,
        to_wg,
        to_relay,
        mut from_relay,
        established_tx,
        session_ready,
    } = cfg;
    let mut device = WgDevice::new(1500);

    let mut iface_cfg = Config::new(HardwareAddress::Ip);
    iface_cfg.random_seed = {
        let mut seed = [0u8; 8];
        OsRng.fill_bytes(&mut seed);
        u64::from_le_bytes(seed)
    };
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(wg_ip)), prefix_len);
        let _ = addrs.push(cidr);
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::from(wg_ip))
        .expect("smoltcp route table full");

    let mut sockets = SocketSet::new(vec![]);

    // Block until the WireGuard session is established.  Without this gate the
    // first TCP SYN would arrive at the UDP task before the crypto session
    // exists, causing boringtun to emit a second handshake initiation instead
    // of an encrypted data packet — and the SYN would be silently discarded.
    let _ = session_ready.blocking_recv();

    let mut sock = TcpSocket::new(
        tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF]),
        tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF]),
    );
    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    let target_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(target_ip)), target_port);
    // smoltcp requires a non-zero source port; pick a random ephemeral port.
    let src_port = 49152u16.wrapping_add({
        let mut b = [0u8; 2];
        OsRng.fill_bytes(&mut b);
        u16::from_le_bytes(b) % 16383
    });
    let src_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(wg_ip)), src_port);
    sock.connect(iface.context(), target_ep, src_ep)
        .expect("smoltcp TCP connect");
    let handle = sockets.add(sock);

    // Wrap in Option so we can send exactly once when ESTABLISHED is reached.
    let mut established_tx = Some(established_tx);

    loop {
        // Inject decrypted IP packets from the WireGuard layer into smoltcp.
        while let Ok(pkt) = from_wg.try_recv() {
            device.rx = Some(pkt);
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            for pkt in device.tx.drain(..) {
                // blocking_send is safe on a native OS thread.
                let _ = to_wg.blocking_send(pkt);
            }
        }

        // Always poll to progress the TCP state machine.
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        for pkt in device.tx.drain(..) {
            let _ = to_wg.blocking_send(pkt);
        }

        let sock = sockets.get_mut::<TcpSocket>(handle);

        // Signal the caller once the TCP connection is fully established.
        if established_tx.is_some() && sock.may_send() && sock.state() == tcp::State::Established {
            let _ = established_tx
                .take()
                .expect("guarded by is_some() above")
                .send(Ok(()));
        }

        // smoltcp TCP socket → relay: forward received TCP payload.
        if sock.can_recv() {
            if let Ok(data) = sock.recv(|b| (b.len(), b.to_vec())) {
                if !data.is_empty() {
                    let _ = to_relay.blocking_send(data);
                }
            }
        }

        // relay → smoltcp TCP socket: inject outgoing TCP payload.
        while let Ok(data) = from_relay.try_recv() {
            let _ = sock.send_slice(&data);
        }

        if matches!(
            sock.state(),
            tcp::State::Closed | tcp::State::CloseWait | tcp::State::TimeWait
        ) && !sock.can_recv()
        {
            break;
        }

        thread::sleep(Duration::from_millis(1));
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Parse an IPv4 CIDR string such as `"10.200.0.1/30"`.
///
/// # Errors
///
/// Returns an error if the string is not a valid IPv4 CIDR.
fn parse_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid CIDR: {cidr}"))?;
    let ip: Ipv4Addr = ip_str.parse().context("invalid IP in CIDR")?;
    let prefix: u8 = prefix_str.parse().context("invalid prefix length")?;
    Ok((ip, prefix))
}

/// Extract the IPv4 address and port from a [`Target`].
///
/// # Errors
///
/// Returns an error if the target is IPv6 or a hostname that cannot be parsed
/// as an IPv4 address.
fn resolve_target_ipv4(target: &Target) -> Result<(Ipv4Addr, u16)> {
    match target {
        Target::Ip(IpAddr::V4(v4), port) => Ok((*v4, *port)),
        Target::Ip(IpAddr::V6(_), _) => bail!("wireguard: IPv6 targets not supported"),
        Target::Host(h, port) => {
            let ip: IpAddr = h
                .parse()
                .context("wireguard: host target must be a literal IP")?;
            match ip {
                IpAddr::V4(v4) => Ok((v4, *port)),
                IpAddr::V6(_) => bail!("wireguard: IPv6 targets not supported"),
            }
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    /// Verify that a two-party boringtun handshake completes and data flows
    /// through the encrypted tunnel (no I/O — purely in-memory).
    #[test]
    fn boringtun_peer_data_round_trip() {
        let (priv_a, pub_a) = generate_wg_keypair();
        let (priv_b, pub_b) = generate_wg_keypair();
        let mut ta = build_boringtun_tunnel(&priv_a, &pub_b, None).unwrap();
        let mut tb = build_boringtun_tunnel(&priv_b, &pub_a, None).unwrap();
        let mut buf = vec![0u8; 2048];

        let TunnResult::WriteToNetwork(init) = ta.encapsulate(&[], &mut buf) else {
            panic!("expected handshake init");
        };
        let init = init.to_vec();

        let TunnResult::WriteToNetwork(resp) = tb.decapsulate(None, &init, &mut buf) else {
            panic!("expected handshake response");
        };
        let resp = resp.to_vec();

        let TunnResult::WriteToNetwork(keepalive) = ta.decapsulate(None, &resp, &mut buf) else {
            panic!("expected keepalive");
        };
        let keepalive = keepalive.to_vec();
        tb.decapsulate(None, &keepalive, &mut buf);

        let inner_ip = vec![
            0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 200, 0, 1,
            10, 200, 0, 2,
        ];
        let TunnResult::WriteToNetwork(enc) = ta.encapsulate(&inner_ip, &mut buf) else {
            panic!("expected encrypted data packet from A");
        };
        let enc = enc.to_vec();

        let result = tb.decapsulate(None, &enc, &mut buf);
        assert!(
            matches!(result, TunnResult::WriteToTunnelV4(_, _)),
            "B should receive inner IPv4 packet after handshake"
        );
    }
}

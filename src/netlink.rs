//! Netlink helpers for configuring network interfaces.
//!
//! Each public function opens and closes its own netlink socket to avoid
//! holding privileged sockets after the relevant capability is dropped.
//! Based on the internals of the `rtnetlink` crate.

use std::net::IpAddr;

use netlink_packet_core::{
    ErrorMessage, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    NetlinkSerializable, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::{
    address::{AddressAttribute, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType},
    AddressFamily, RouteNetlinkMessage,
};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use thiserror::Error;
use tracing::debug;

const DEFAULT_BUF_SIZE: usize = 4096;

/// Errors from netlink operations.
#[derive(Error, Debug)]
pub enum NetlinkError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("netlink sent {expected} bytes instead of {found}")]
    Send { expected: usize, found: usize },
    #[error("netlink message could not be deserialized: {0}")]
    Decode(String),
    #[error("netlink operation failed: {0}")]
    Internal(String),
    #[error("interface {name} does not exist")]
    MissingInterface { name: String },
}

fn create_socket(protocol: isize) -> Result<Socket, NetlinkError> {
    let mut socket = Socket::new(protocol)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

fn send<I: NetlinkSerializable>(
    socket: &mut Socket,
    msg: &NetlinkMessage<I>,
) -> Result<(), NetlinkError> {
    let mut buf = vec![0; msg.header.length as usize];
    msg.serialize(&mut buf);
    let n = socket.send(&buf, 0)?;
    if n != buf.len() {
        return Err(NetlinkError::Send {
            found: n,
            expected: buf.len(),
        });
    }
    Ok(())
}

fn recv<I: NetlinkDeserializable>(socket: &mut Socket) -> Result<NetlinkMessage<I>, NetlinkError> {
    let mut buf = vec![0_u8; DEFAULT_BUF_SIZE];
    socket.recv(&mut &mut buf[..], 0)?;
    NetlinkMessage::deserialize(&buf).map_err(|e| NetlinkError::Decode(e.to_string()))
}

/// Return the index of a network interface by name.
///
/// # Errors
///
/// Returns [`NetlinkError::MissingInterface`] if no interface with that name exists.
pub fn get_index(name: &str) -> Result<u32, NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;
    debug!("looking up interface index for {name}");

    let mut link_msg = LinkMessage::default();
    link_msg.attributes.push(LinkAttribute::IfName(name.into()));
    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::GetLink(link_msg)),
    );
    msg.header.flags = NLM_F_REQUEST;
    msg.header.sequence_number = 1;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;

    let resp = match resp.payload {
        NetlinkPayload::InnerMessage(m) => m,
        _ => {
            return Err(NetlinkError::Internal(
                "expected InnerMessage payload".to_string(),
            ))
        }
    };
    let resp = match resp {
        RouteNetlinkMessage::NewLink(m) => m,
        _ => {
            return Err(NetlinkError::Internal(
                "expected NewLink message".to_string(),
            ))
        }
    };

    let exists = resp.attributes.iter().any(|a| match a {
        LinkAttribute::IfName(n) => n == name,
        _ => false,
    });
    if !exists {
        return Err(NetlinkError::MissingInterface {
            name: name.to_string(),
        });
    }

    Ok(resp.header.index)
}

/// Bring an interface up.
///
/// # Errors
///
/// Returns an error if the netlink operation fails.
pub fn set_up(index: u32) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;
    debug!("bringing interface {index} up");

    let mut link_msg = LinkMessage::default();
    link_msg.header.index = index;
    link_msg.header.flags = LinkFlags::Up;
    link_msg.header.change_mask = LinkFlags::Up;
    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::SetLink(link_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;

    match resp.payload {
        NetlinkPayload::Error(ErrorMessage { code: None, .. }) => {}
        _ => {
            return Err(NetlinkError::Internal(format!(
                "set_up failed for interface {index}"
            )))
        }
    }
    debug!("interface {index} is now up");
    Ok(())
}

/// Assign an IP address to an interface.
///
/// # Arguments
///
/// * `index` - Interface index from [`get_index`].
/// * `addr` - IPv4 or IPv6 address to assign.
/// * `prefix_len` - Subnet prefix length (e.g. 24 for a /24).
///
/// # Errors
///
/// Returns an error if the netlink operation fails.
pub fn add_address(index: u32, addr: IpAddr, prefix_len: u8) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;
    debug!("adding address {addr}/{prefix_len} to interface {index}");

    let mut addr_msg = AddressMessage::default();
    addr_msg.header.prefix_len = prefix_len;
    addr_msg.header.index = index;
    addr_msg.header.family = match addr {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    // IFA_LOCAL must be pushed before IFA_ADDRESS: the kernel only creates the
    // local /128 route (which makes the address routable for egress) when LOCAL
    // comes first — the exact order `ip -6 addr add` uses. Netlink attributes
    // are otherwise order-independent by type, so this looks like a no-op to a
    // future cleanup; it is not (verified byte-for-byte against iproute2).
    addr_msg.attributes.push(AddressAttribute::Local(addr));
    addr_msg.attributes.push(AddressAttribute::Address(addr));

    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::NewAddress(addr_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;

    match resp.payload {
        NetlinkPayload::Error(ErrorMessage { code: None, .. }) => {}
        _ => {
            return Err(NetlinkError::Internal(format!(
                "add_address failed for interface {index}"
            )))
        }
    }
    debug!("address {addr}/{prefix_len} added to interface {index}");
    Ok(())
}

/// Set an interface as the default gateway for the given address family.
///
/// # Errors
///
/// Returns an error if the netlink operation fails.
pub fn set_default_gateway(index: u32, af: AddressFamily) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;
    debug!("setting interface {index} as default gateway for {af:?}");

    let mut route_msg = RouteMessage::default();
    route_msg.header.table = RouteHeader::RT_TABLE_MAIN;
    route_msg.header.protocol = RouteProtocol::Static;
    route_msg.header.scope = RouteScope::Universe;
    route_msg.header.kind = RouteType::Unicast;
    route_msg.header.address_family = af;
    route_msg.attributes.push(RouteAttribute::Oif(index));

    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::NewRoute(route_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;

    match resp.payload {
        NetlinkPayload::Error(ErrorMessage { code: None, .. }) => {}
        e => {
            return Err(NetlinkError::Internal(format!(
                "set_default_gateway failed for interface {index}: {e:?}"
            )))
        }
    }
    debug!("default gateway set to interface {index} for {af:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sched::CloneFlags;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{Gid, Uid};

    /// T-32: loopback is always present; verifies the netlink GetLink path.
    #[test]
    fn test_netlink_get_lo_index() {
        let idx = get_index("lo").expect("loopback should always exist");
        assert!(idx > 0, "loopback index must be positive");
    }

    /// T-33: add_address and set_up configure a TUN interface correctly.
    ///
    /// Creates a fresh user + net namespace, creates a TUN interface via the
    /// `ip tuntap` command, then uses the netlink helpers to assign an address
    /// and bring the interface up.  The child process exits 0 on success.
    #[test]
    #[ignore = "requires unprivileged user namespaces (CLONE_NEWUSER); run with --ignored on a host that permits them"]
    fn test_netlink_configure_tun() {
        let uid = Uid::current();
        let gid = Gid::current();
        let mut stack = vec![0u8; 2 * 1024 * 1024];

        let child_pid = unsafe {
            nix::sched::clone(
                Box::new(move || {
                    // The cloned child's stderr is not captured by the test
                    // harness, so mirror diagnostics to /tmp/netlink_diag.log
                    // (also eprintln'd for --nocapture runs).
                    let diag = "/tmp/netlink_diag.log";
                    let note = |s: &str| {
                        eprintln!("{s}");
                        let _ = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(diag)
                            .and_then(|mut f| {
                                use std::io::Write;
                                f.write_all(s.as_bytes()).and_then(|_| f.write_all(b"\n"))
                            });
                    };
                    let _ = std::fs::remove_file(diag);

                    // Write uid/gid maps to become root inside the namespace.
                    if std::fs::write("/proc/self/setgroups", "deny\n").is_err()
                        || std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).is_err()
                        || std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).is_err()
                    {
                        note("failed to write uid/gid maps");
                        return 1;
                    }

                    // Create a TUN interface using iproute2.
                    let ok = std::process::Command::new("ip")
                        .args(["tuntap", "add", "dev", "tun0", "mode", "tun"])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if !ok {
                        note("ip tuntap add failed");
                        return 1;
                    }

                    // Get the interface index.
                    let idx = match get_index("tun0") {
                        Ok(i) => i,
                        Err(e) => {
                            note(&format!("get_index(tun0) failed: {e}"));
                            return 1;
                        }
                    };

                    // Assign 169.254.42.1/24.
                    let addr = "169.254.42.1".parse().unwrap();
                    if let Err(e) = add_address(idx, addr, 24) {
                        note(&format!("add_address failed: {e}"));
                        return 1;
                    }

                    // Bring the interface up.
                    if let Err(e) = set_up(idx) {
                        note(&format!("set_up failed: {e}"));
                        return 1;
                    }

                    // Verify: /proc/net/fib_trie should contain the assigned IP.
                    let trie = std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default();
                    if !trie.contains("169.254.42.1") {
                        note("IP not found in /proc/net/fib_trie");
                        return 1;
                    }

                    // Binary-side v6 child setup path (mirrors child_setup):
                    // assign fd00::1/64 exactly like the TUN child does.
                    let addr6: std::net::IpAddr = "fd00::1".parse().unwrap();
                    if let Err(e) = add_address(idx, addr6, 64) {
                        note(&format!("add_address(v6) failed: {e}"));
                        return 1;
                    }
                    // The address must be assigned to the interface.
                    let show = std::process::Command::new("ip")
                        .args(["-6", "addr", "show", "dev", "tun0"])
                        .output()
                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                        .unwrap_or_default();
                    if !show.contains("fd00::1/64") {
                        note(&format!("fd00::1/64 not assigned to tun0:\n{show}"));
                        return 1;
                    }
                    // ...and the kernel must have installed the connected /64
                    // route (main table, visible in /proc/net/ipv6_route as the
                    // expanded 32-hex network address + "40" = prefix 64).
                    let routes =
                        std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
                    let ip6 = match addr6 {
                        std::net::IpAddr::V6(a) => a,
                        std::net::IpAddr::V4(_) => unreachable!(),
                    };
                    let mut net = ip6.octets();
                    for b in &mut net[8..] {
                        *b = 0; // /64: zero the host bits
                    }
                    let net_hex: String = net.iter().map(|b| format!("{b:02x}")).collect();
                    if !routes.contains(&format!("{net_hex} 40")) {
                        note(&format!(
                            "connected /64 route missing from ipv6_route:\n{routes}"
                        ));
                        return 1;
                    }

                    // Default IPv6 route via this interface (same call as
                    // set_default_gateway(tun_idx, AddressFamily::Inet6)).
                    if let Err(e) = set_default_gateway(idx, AddressFamily::Inet6) {
                        note(&format!("set_default_gateway(v6) failed: {e}"));
                        return 1;
                    }
                    let routes =
                        std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
                    if !routes.contains("00000000000000000000000000000000 00") {
                        note("IPv6 default route missing from /proc/net/ipv6_route");
                        return 1;
                    }

                    0
                }),
                &mut stack,
                CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET,
                Some(nix::libc::SIGCHLD),
            )
            .expect("clone(2) failed")
        };

        match waitpid(child_pid, None).unwrap() {
            WaitStatus::Exited(_, 0) => {}
            other => panic!("child failed: {other:?}"),
        }
    }
}

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{Arc, RwLock},
};

use anyhow::{bail, Result};
use bimap::BiMap;

// ─── DnsMap ───────────────────────────────────────────────────────────────────

/// Fake-IP allocation for hostnames in the v6 family (ULA `fd00::/64`).  The
/// tunnel routes `fd00::/64` into the proxied namespace, so v6 connections
/// from inside the tunnel always reach the proxy chain (never host egress).
const V6_FAKE_PREFIX: u16 = 0xfd00;

/// Thread-safe bidirectional map between fake IP addresses (v4 and v6) and
/// hostnames.
///
/// Fake v4 IPs are allocated sequentially from `subnet.0.0.1` upwards; fake
/// v6 IPs are allocated from the same counter into `fd00::/64`.
#[derive(Debug, Clone)]
pub struct DnsMap {
    subnet: u8,
    inner: Arc<RwLock<DnsMapInner>>,
}

#[derive(Debug, Default)]
struct DnsMapInner {
    counter: u32,
    map: BiMap<Ipv4Addr, String>,
    map6: BiMap<Ipv6Addr, String>,
}

impl DnsMap {
    /// Create a new map that allocates from `subnet.x.x.x`.
    pub fn new(subnet: u8) -> Self {
        DnsMap {
            subnet,
            inner: Arc::new(RwLock::new(DnsMapInner::default())),
        }
    }

    /// Get or allocate a fake IPv4 for `hostname`.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the address space is exhausted (>= 16 million entries).
    pub fn get_or_alloc(&self, hostname: &str) -> Result<Ipv4Addr> {
        // Fast path: already allocated.
        {
            let r = self.inner.read().unwrap();
            if let Some(ip) = r.map.get_by_right(hostname) {
                return Ok(*ip);
            }
        }
        // Slow path: allocate a new entry.
        let mut w = self.inner.write().unwrap();
        // Double-check after lock upgrade.
        if let Some(ip) = w.map.get_by_right(hostname) {
            return Ok(*ip);
        }
        let index = w.counter;
        if index >= 0xFF_FFFF {
            bail!("dns map exhausted");
        }
        w.counter += 1;
        let ip = make_fake_ip(self.subnet, index);
        w.map.insert(ip, hostname.to_owned());
        Ok(ip)
    }

    /// Get or allocate a fake IPv6 (from `fd00::/64`) for `hostname`.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the address space is exhausted.
    pub fn get_or_alloc_v6(&self, hostname: &str) -> Result<Ipv6Addr> {
        {
            let r = self.inner.read().unwrap();
            if let Some(ip) = r.map6.get_by_right(hostname) {
                return Ok(*ip);
            }
        }
        let mut w = self.inner.write().unwrap();
        if let Some(ip) = w.map6.get_by_right(hostname) {
            return Ok(*ip);
        }
        let index = w.counter;
        if index >= 0xFF_FFFF {
            bail!("dns map exhausted");
        }
        w.counter += 1;
        let ip = make_fake_ip_v6(index);
        w.map6.insert(ip, hostname.to_owned());
        Ok(ip)
    }

    /// Reverse-lookup: hostname for a fake IP.
    pub fn lookup_hostname(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.read().unwrap().map.get_by_left(&ip).cloned()
    }

    /// Reverse-lookup: hostname for a fake IPv6.
    pub fn lookup_hostname_v6(&self, ip: Ipv6Addr) -> Option<String> {
        self.inner.read().unwrap().map6.get_by_left(&ip).cloned()
    }

    /// Check whether an IP belongs to this map's fake-IP space.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4.octets()[0] == self.subnet,
            IpAddr::V6(v6) => is_fake_ip_v6(v6),
        }
    }

    /// Parse a raw DNS wire-format query and return a response that assigns a
    /// fake IP for the queried hostname.
    ///
    /// Returns `None` if the packet is not a valid single-question A query.
    pub fn handle_dns_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        dns_handle_query(packet, self)
    }
}

fn make_fake_ip(subnet: u8, index: u32) -> Ipv4Addr {
    // index starts at 0 → .0.0.1
    let idx = index + 1;
    Ipv4Addr::new(
        subnet,
        ((idx >> 16) & 0xFF) as u8,
        ((idx >> 8) & 0xFF) as u8,
        (idx & 0xFF) as u8,
    )
}

/// `fd00:0:0:0:0:0:hi:lo` — ULA, 32-bit index space, never a real address.
fn make_fake_ip_v6(index: u32) -> Ipv6Addr {
    Ipv6Addr::new(
        V6_FAKE_PREFIX,
        0,
        0,
        0,
        0,
        0,
        ((index >> 16) & 0xFFFF) as u16,
        (index & 0xFFFF) as u16,
    )
}

/// The v6 fake-IP space is `fd00::/64` (ULA).
fn is_fake_ip_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == V6_FAKE_PREFIX && s[1] == 0 && s[2] == 0 && s[3] == 0
}

// ─── DnsServer ────────────────────────────────────────────────────────────────

/// Minimal UDP DNS server that answers A queries with fake IPs from a [`DnsMap`].
///
/// Runs in a dedicated blocking thread (DNS is inherently synchronous and
/// low-throughput enough that this is optimal).
pub struct DnsServer {
    socket: UdpSocket,
    map: DnsMap,
}

impl DnsServer {
    /// Bind to `addr` and create a server backed by `map`.
    pub fn bind(addr: SocketAddr, map: DnsMap) -> Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        Ok(DnsServer { socket, map })
    }

    /// Return the local address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    /// Run the server loop (blocks the calling thread indefinitely).
    pub fn run(self) {
        let mut buf = [0u8; 512];
        loop {
            let (n, src) = match self.socket.recv_from(&mut buf) {
                Ok(x) => x,
                Err(_) => continue,
            };
            let packet = &buf[..n];
            if let Some(response) = self.handle_query(packet) {
                let _ = self.socket.send_to(&response, src);
            }
        }
    }

    /// Parse a raw DNS query `packet` and return a DNS response allocating a
    /// fake IP from the map, or `None` if the packet is not a valid A query.
    pub fn handle_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        dns_handle_query(packet, &self.map)
    }
}

// ─── Shared DNS query handler ─────────────────────────────────────────────────

/// Parse a DNS wire-format query and build a response that allocates a fake IP
/// for the queried hostname using `map`.  Returns `None` for non-A queries,
/// malformed packets, or address-space exhaustion.
fn dns_handle_query(packet: &[u8], map: &DnsMap) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let txid = &packet[0..2];
    if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return None; // QDCOUNT must be 1
    }

    // Parse QNAME — build the dotted hostname directly into a single String to
    // avoid the N+1 allocations that Vec<String> + join() would incur.
    let mut offset = 12usize;
    // 64 bytes covers the vast majority of real-world domain names without
    // triggering a reallocation; the allocator will grow if needed.
    let mut qname = String::with_capacity(64);
    loop {
        if offset >= packet.len() {
            return None;
        }
        let len = packet[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None; // pointer compression not handled
        }
        offset += 1;
        if offset + len > packet.len() {
            return None;
        }
        if !qname.is_empty() {
            qname.push('.');
        }
        // DNS labels are ASCII in practice; from_utf8_lossy returns Cow::Borrowed
        // (zero-copy) for valid UTF-8, falling back to owned only for malformed input.
        qname.push_str(&String::from_utf8_lossy(&packet[offset..offset + len]));
        offset += len;
    }

    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    offset += 4;

    if qclass != 1 {
        return None;
    } // only class IN

    // A (1) → fake IPv4 from `subnet.x.x.x`; AAAA (28) → fake IPv6 from
    // `fd00::/64`.  Any other qtype is left unanswered (the resolver will
    // see NODATA and fall back to whatever it would do without us).
    let (rdlen, answer_bytes): (usize, [u8; 16]) = match qtype {
        1 => {
            let fake_ip = map.get_or_alloc(&qname).ok()?;
            (4, {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&fake_ip.octets());
                b
            })
        }
        28 => {
            let fake_ip = map.get_or_alloc_v6(&qname).ok()?;
            (16, fake_ip.octets())
        }
        _ => return None,
    };
    let question = &packet[12..offset];

    let mut resp = Vec::with_capacity(offset + 16);
    resp.extend_from_slice(txid);
    resp.extend_from_slice(&[0x84, 0x00]); // QR=1 AA=1
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
    resp.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    resp.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    resp.extend_from_slice(question);
    resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to offset 12
    resp.extend_from_slice(&qtype.to_be_bytes()); // TYPE: A or AAAA
    resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
    resp.extend_from_slice(&(rdlen as u16).to_be_bytes()); // RDLENGTH
    resp.extend_from_slice(&answer_bytes[..rdlen]);

    Some(resp)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket as StdUdpSocket, thread, time::Duration};

    fn bind_server(subnet: u8) -> (DnsMap, SocketAddr) {
        let map = DnsMap::new(subnet);
        let server = DnsServer::bind("127.0.0.1:0".parse().unwrap(), map.clone()).unwrap();
        let addr = server.local_addr();
        thread::spawn(move || server.run());
        (map, addr)
    }

    fn query_a(server: SocketAddr, name: &str) -> Option<Ipv4Addr> {
        let ans = query_answer(server, name, 1)?;
        if ans.len() != 4 {
            return None;
        }
        Some(Ipv4Addr::new(ans[0], ans[1], ans[2], ans[3]))
    }

    /// Send a DNS query for `qtype` and return the answer record bytes.
    fn query_answer(server: SocketAddr, name: &str, qtype: u16) -> Option<Vec<u8>> {
        let sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // Build minimal query
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAB, 0xCD]); // txid
        pkt.extend_from_slice(&[0x01, 0x00]); // QR=0 RD=1
        pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
        for label in name.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0); // root label
        pkt.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
        pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS IN

        sock.send_to(&pkt, server).ok()?;

        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        let resp = &buf[..n];

        // Skip to answer section: header (12) + question
        let mut off = 12usize;
        loop {
            if off >= resp.len() {
                return None;
            }
            let l = resp[off] as usize;
            if l == 0 {
                off += 1;
                break;
            }
            if l & 0xC0 != 0 {
                off += 2;
                break;
            }
            off += 1 + l;
        }
        off += 4; // QTYPE + QCLASS
                  // Answer RR starts here; skip name (pointer = 2 bytes), type(2), class(2), ttl(4), rdlen(2)
        off += 2 + 2 + 2 + 4;
        let rdlen = u16::from_be_bytes([resp[off], resp[off + 1]]) as usize;
        off += 2;
        if off + rdlen > resp.len() {
            return None;
        }
        Some(resp[off..off + rdlen].to_vec())
    }

    // T-25
    #[test]
    fn test_dns_a_query_returns_fake_ip() {
        let (_, addr) = bind_server(224);
        let ip = query_a(addr, "example.com").unwrap();
        assert_eq!(ip.octets()[0], 224);
    }

    // T-26
    #[test]
    fn test_dns_same_hostname_same_ip() {
        let (_, addr) = bind_server(224);
        let ip1 = query_a(addr, "example.com").unwrap();
        let ip2 = query_a(addr, "example.com").unwrap();
        assert_eq!(ip1, ip2);
    }

    // T-27
    #[test]
    fn test_dns_map_reverse_lookup() {
        let map = DnsMap::new(224);
        let ip = map.get_or_alloc("example.com").unwrap();
        assert_eq!(map.lookup_hostname(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn test_dns_map_different_hostnames_different_ips() {
        let map = DnsMap::new(224);
        let ip1 = map.get_or_alloc("a.example.com").unwrap();
        let ip2 = map.get_or_alloc("b.example.com").unwrap();
        assert_ne!(ip1, ip2);
        assert_eq!(map.lookup_hostname(ip1).as_deref(), Some("a.example.com"));
        assert_eq!(map.lookup_hostname(ip2).as_deref(), Some("b.example.com"));
    }

    #[test]
    fn test_dns_map_is_fake_ip() {
        let map = DnsMap::new(224);
        let ip = map.get_or_alloc("test.com").unwrap();
        assert!(map.is_fake_ip(IpAddr::V4(ip)));
        assert!(!map.is_fake_ip("8.8.8.8".parse().unwrap()));
    }

    // T-28
    #[test]
    fn test_dns_map_exhaustion() {
        let map = DnsMap::new(224);
        // Force counter to max
        map.inner.write().unwrap().counter = 0xFF_FFFF;
        let result = map.get_or_alloc("overflow.com");
        assert!(
            result.is_err(),
            "should fail when address space is exhausted"
        );
    }

    // T-49: v6 fake-IP allocation + reverse lookup
    #[test]
    fn test_dns_map_v6_alloc_and_reverse() {
        let map = DnsMap::new(224);
        let v6 = map.get_or_alloc_v6("v6.example.com").unwrap();
        assert_eq!(
            map.lookup_hostname_v6(v6).as_deref(),
            Some("v6.example.com")
        );
        // Repeated alloc is idempotent
        assert_eq!(map.get_or_alloc_v6("v6.example.com").unwrap(), v6);
    }

    #[test]
    fn test_dns_map_v6_is_fake_ip() {
        let map = DnsMap::new(224);
        let v6 = map.get_or_alloc_v6("x.com").unwrap();
        assert!(map.is_fake_ip(IpAddr::V6(v6)));
        assert!(!map.is_fake_ip("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn test_dns_map_v6_exhaustion() {
        let map = DnsMap::new(224);
        map.inner.write().unwrap().counter = 0xFF_FFFF;
        assert!(map.get_or_alloc_v6("overflow.com").is_err());
    }

    #[test]
    fn test_aaaa_query_returns_fake_v6() {
        let (map, server) = bind_server(224);
        let ans = query_answer(server, "ipv6.example.com", 28).unwrap();
        assert_eq!(ans.len(), 16);
        let v6 = Ipv6Addr::from([
            ans[0], ans[1], ans[2], ans[3], ans[4], ans[5], ans[6], ans[7], ans[8], ans[9],
            ans[10], ans[11], ans[12], ans[13], ans[14], ans[15],
        ]);
        let s = v6.segments();
        assert_eq!(s[0], V6_FAKE_PREFIX);
        assert!(s[1..6].iter().all(|&x| x == 0));
        // The tunnel must resolve the fake v6 back to the hostname.
        assert_eq!(
            map.lookup_hostname_v6(v6).as_deref(),
            Some("ipv6.example.com")
        );
    }

    #[test]
    fn test_aaaa_query_same_hostname_stable_v6() {
        let (map, server) = bind_server(224);
        let a = query_answer(server, "stable.example.com", 28).unwrap();
        let b = query_answer(server, "stable.example.com", 28).unwrap();
        assert_eq!(a, b);
        // The same hostname also gets a stable v4 fake IP (shared counter).
        let v4 = query_a(server, "stable.example.com").unwrap();
        assert!(map.is_fake_ip(IpAddr::V4(v4)));
    }

    #[test]
    fn test_a_query_returns_fake_v4() {
        let (_, server) = bind_server(224);
        let ans = query_answer(server, "v4.example.com", 1).unwrap();
        assert_eq!(ans.len(), 4);
        let v4 = Ipv4Addr::new(ans[0], ans[1], ans[2], ans[3]);
        assert_eq!(v4.octets()[0], 224);
    }
}

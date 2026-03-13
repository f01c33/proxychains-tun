use std::{
    env, fmt,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{bail, Context, Result};
use indexmap::IndexMap;

// ─── Public types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainType {
    Strict,
    Dynamic,
    Random,
    RoundRobin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyType {
    Socks4,
    Socks5,
    Http,
    /// HTTP CONNECT over TLS.  Certificate verification is controlled by the
    /// `--tls-skip-verify` CLI flag at runtime.
    Https,
    Raw,
    ShadowSocks,
    Trojan,
    Vless,
    Vmess,
    Hysteria,
    Hysteria2,
    Tuic,
    WireGuard,
}

impl fmt::Display for ProxyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyType::Socks4 => write!(f, "socks4"),
            ProxyType::Socks5 => write!(f, "socks5"),
            ProxyType::Http => write!(f, "http"),
            ProxyType::Https => write!(f, "https"),
            ProxyType::Raw => write!(f, "raw"),
            ProxyType::ShadowSocks => write!(f, "ss"),
            ProxyType::Trojan => write!(f, "trojan"),
            ProxyType::Vless => write!(f, "vless"),
            ProxyType::Vmess => write!(f, "vmess"),
            ProxyType::Hysteria => write!(f, "hysteria"),
            ProxyType::Hysteria2 => write!(f, "hysteria2"),
            ProxyType::Tuic => write!(f, "tuic"),
            ProxyType::WireGuard => write!(f, "wireguard"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyEntry {
    pub proxy_type: ProxyType,
    pub addr: IpAddr,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    #[allow(dead_code)]
    pub extra: IndexMap<String, String>,
}

impl Default for ProxyEntry {
    fn default() -> Self {
        ProxyEntry {
            proxy_type: ProxyType::Socks5,
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            port: 1080,
            username: None,
            password: None,
            extra: IndexMap::new(),
        }
    }
}

/// A localnet exclusion rule: direct connections (bypassing proxy) for matching IPs.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LocalNet {
    pub addr: IpAddr,
    /// For IPv4: subnet mask. For IPv6: prefix length.
    pub mask_v4: Option<Ipv4Addr>,
    pub prefix_v6: Option<u8>,
    pub port: Option<u16>,
}

/// A DNAT rewrite rule: redirect connections to `orig` → `new`.
#[derive(Debug, Clone)]
pub struct DnatRule {
    pub orig_addr: Ipv4Addr,
    pub orig_port: Option<u16>,
    pub new_addr: Ipv4Addr,
    pub new_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub chain_type: ChainType,
    /// Number of proxies to use for random/round-robin chains.
    pub chain_len: usize,
    /// How many additional attempts to make with a fresh proxy selection when
    /// all proxies in a random or round-robin chain fail.  Default: 3.
    pub chain_retries: usize,
    /// Number of consecutive failures before a proxy is excluded from chain
    /// selection.  Set to `0` to disable.  Default: 3.
    pub proxy_dead_threshold: usize,
    pub proxies: Vec<ProxyEntry>,
    /// Subnet for fake DNS IPs (0–255, default 224).
    pub dns_subnet: u8,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub quiet: bool,
    pub localnets: Vec<LocalNet>,
    pub dnats: Vec<DnatRule>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            chain_type: ChainType::Dynamic,
            chain_len: 1,
            chain_retries: 3,
            proxy_dead_threshold: 3,
            proxies: Vec::new(),
            dns_subnet: 224,
            connect_timeout_ms: 10_000,
            read_timeout_ms: 4_000,
            quiet: false,
            localnets: Vec::new(),
            dnats: Vec::new(),
        }
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

impl Config {
    /// Load configuration from an explicit path or fall back to the standard search order.
    ///
    /// Search order (same as proxychains-ng):
    /// 1. `explicit` argument (or `$PROXYCHAINS_CONF_FILE` env var)
    /// 2. `./proxychains.conf`
    /// 3. `~/.proxychains/proxychains.conf`
    /// 4. `/etc/proxychains.conf`
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        let path = find_config(explicit)?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read config file: {}", path.display()))?;
        parse_str(&text)
    }
}

// ─── Internal parser ──────────────────────────────────────────────────────────

/// Parse a proxychains.conf from a string.  Used by tests and by [`Config::load`].
pub fn parse_str(input: &str) -> Result<Config> {
    let mut cfg = Config::default();
    let mut in_proxy_list = false;

    for (lineno, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line == "[ProxyList]" {
            in_proxy_list = true;
            continue;
        }

        if in_proxy_list {
            let entry = parse_proxy_entry(line)
                .with_context(|| format!("line {}: invalid proxy entry: {line:?}", lineno + 1))?;
            cfg.proxies.push(entry);
            continue;
        }

        // — Chain type ——————————————————————————
        if line == "strict_chain" {
            cfg.chain_type = ChainType::Strict;
        } else if line == "dynamic_chain" {
            cfg.chain_type = ChainType::Dynamic;
        } else if line == "random_chain" {
            cfg.chain_type = ChainType::Random;
        } else if line == "round_robin_chain" {
            cfg.chain_type = ChainType::RoundRobin;
        }
        // — Chain length ————————————————————————
        else if line.starts_with("chain_len") {
            let val = after_eq(line)
                .with_context(|| format!("line {}: missing '=' in chain_len", lineno + 1))?;
            cfg.chain_len = val
                .trim()
                .parse::<usize>()
                .with_context(|| format!("line {}: invalid chain_len value", lineno + 1))?;
            if cfg.chain_len == 0 {
                cfg.chain_len = 1;
            }
        }
        // — Chain retries ———————————————————————
        else if line.starts_with("chain_retries") {
            let val = after_eq(line)
                .with_context(|| format!("line {}: missing '=' in chain_retries", lineno + 1))?;
            cfg.chain_retries = val
                .trim()
                .parse::<usize>()
                .with_context(|| format!("line {}: invalid chain_retries value", lineno + 1))?;
        }
        // — Dead proxy threshold ————————————————
        else if line.starts_with("proxy_dead_threshold") {
            let val = after_eq(line).with_context(|| {
                format!("line {}: missing '=' in proxy_dead_threshold", lineno + 1)
            })?;
            cfg.proxy_dead_threshold = val.trim().parse::<usize>().with_context(|| {
                format!("line {}: invalid proxy_dead_threshold value", lineno + 1)
            })?;
        }
        // — DNS ————————————————————————————————
        else if line == "proxy_dns" || line == "proxy_dns_old" {
            // Both enable DNS proxying; we use the same fake-IP mechanism.
        } else if let Some(rest) = line.strip_prefix("proxy_dns_daemon") {
            let _ = rest; // daemon mode not needed — we run our own DNS server
        } else if let Some(rest) = line.strip_prefix("remote_dns_subnet") {
            let n: u8 = rest
                .trim()
                .parse()
                .with_context(|| format!("line {}: invalid remote_dns_subnet", lineno + 1))?;
            cfg.dns_subnet = n;
        }
        // — Timeouts ————————————————————————————
        else if let Some(rest) = line.strip_prefix("tcp_connect_time_out") {
            cfg.connect_timeout_ms = rest
                .trim()
                .parse()
                .with_context(|| format!("line {}: invalid tcp_connect_time_out", lineno + 1))?;
        } else if let Some(rest) = line.strip_prefix("tcp_read_time_out") {
            cfg.read_timeout_ms = rest
                .trim()
                .parse()
                .with_context(|| format!("line {}: invalid tcp_read_time_out", lineno + 1))?;
        }
        // — Quiet mode ——————————————————————————
        else if line == "quiet_mode" {
            cfg.quiet = true;
        }
        // — Localnet ————————————————————————————
        else if let Some(rest) = line.strip_prefix("localnet") {
            let rule = parse_localnet(rest.trim())
                .with_context(|| format!("line {}: invalid localnet rule", lineno + 1))?;
            cfg.localnets.push(rule);
        }
        // — DNAT ————————————————————————————————
        else if let Some(rest) = line.strip_prefix("dnat") {
            let rule = parse_dnat(rest.trim())
                .with_context(|| format!("line {}: invalid dnat rule", lineno + 1))?;
            cfg.dnats.push(rule);
        }
        // Silently skip unknown directives (forward-compat).
    }

    if cfg.proxies.is_empty() {
        bail!("no valid proxies found in config");
    }

    Ok(cfg)
}

// ─── Proxy entry parser ───────────────────────────────────────────────────────

fn parse_proxy_entry(s: &str) -> Result<ProxyEntry> {
    // Try URI form first: socks5://user:pass@host:port
    if s.contains("://") {
        return parse_proxy_uri(s);
    }
    // Space/tab separated: type ip port [user [pass]]
    let mut parts = s.split_whitespace();
    let type_str = parts.next().context("missing proxy type")?;
    let host_str = parts.next().context("missing proxy host")?;
    let port_str = parts.next().context("missing proxy port")?;
    let username = parts.next().map(str::to_owned);
    let password = parts.next().map(str::to_owned);

    let proxy_type = parse_proxy_type(type_str)?;
    let addr = parse_host_to_ip(host_str)?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port: {port_str:?}"))?;

    Ok(ProxyEntry {
        proxy_type,
        addr,
        port,
        username,
        password,
        extra: IndexMap::new(),
    })
}

fn parse_proxy_uri(s: &str) -> Result<ProxyEntry> {
    let (scheme, rest) = s.split_once("://").context("missing '://'")?;

    if scheme == "vmess" {
        return parse_vmess_uri(rest);
    }

    let proxy_type = parse_proxy_type(scheme)?;

    let (userinfo, hostport) = if let Some(at) = rest.rfind('@') {
        let ui = &rest[..at];
        let hp = &rest[at + 1..];
        (Some(ui), hp)
    } else {
        (None, rest)
    };

    let (username, password) = match userinfo {
        None => (None, None),
        Some(ui) => {
            if let Some((u, p)) = ui.split_once(':') {
                (Some(u.to_owned()), Some(p.to_owned()))
            } else {
                (Some(ui.to_owned()), None)
            }
        }
    };

    let (host, port, extra) = if let Some((hp, query)) = hostport.rsplit_once('?') {
        let (h, port_str) = hp.rsplit_once(':').context("missing ':port'")?;
        let addr = parse_host_to_ip(h)?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port: {port_str:?}"))?;
        let extra = parse_query_params(query);
        (addr, port, extra)
    } else {
        let (h, port_str) = hostport.rsplit_once(':').context("missing ':port'")?;
        let addr = parse_host_to_ip(h)?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port: {port_str:?}"))?;
        (addr, port, IndexMap::new())
    };

    Ok(ProxyEntry {
        proxy_type,
        addr: host,
        port,
        username,
        password,
        extra,
    })
}

fn parse_proxy_type(s: &str) -> Result<ProxyType> {
    match s {
        "socks4" => Ok(ProxyType::Socks4),
        "socks5" => Ok(ProxyType::Socks5),
        "http" => Ok(ProxyType::Http),
        "https" => Ok(ProxyType::Https),
        "raw" => Ok(ProxyType::Raw),
        "ss" | "ssr" => Ok(ProxyType::ShadowSocks),
        "trojan" => Ok(ProxyType::Trojan),
        "vless" => Ok(ProxyType::Vless),
        "vmess" => Ok(ProxyType::Vmess),
        "hy" | "hysteria" | "hhysteria" => Ok(ProxyType::Hysteria),
        "hy2" | "hysteria2" | "hhy2" | "hhysteria2" => Ok(ProxyType::Hysteria2),
        "tuic" => Ok(ProxyType::Tuic),
        "wireguard" => Ok(ProxyType::WireGuard),
        other => bail!("unknown proxy type: {other:?}"),
    }
}

fn parse_host_to_ip(s: &str) -> Result<IpAddr> {
    IpAddr::from_str(s).with_context(|| format!("invalid IP address: {s:?}"))
}

fn parse_query_params(query: &str) -> IndexMap<String, String> {
    let mut map = IndexMap::new();
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            map.insert(key.to_owned(), urlencoding_decode(value));
        }
    }
    map
}

fn urlencoding_decode(s: &str) -> String {
    let mut result = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push('%');
            result.push_str(&hex);
        } else if c == '+' {
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    result
}

fn parse_vmess_uri(rest: &str) -> Result<ProxyEntry> {
    use base64::Engine;

    let base64_str = rest.trim_end_matches('/');
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(base64_str)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(base64_str))
        .context("failed to decode vmess base64")?;

    let json_str = String::from_utf8(decoded).context("vmess JSON not valid UTF-8")?;
    let json: serde_json::Value =
        serde_json::from_str(&json_str).context("failed to parse vmess JSON")?;

    let add = json["add"].as_str().context("vmess: missing 'add'")?;
    let port_str = json["port"]
        .as_str()
        .map(|s| s.to_owned())
        .or_else(|| json["port"].as_u64().map(|p| p.to_string()))
        .context("vmess: missing 'port'")?;
    let id = json["id"].as_str().context("vmess: missing 'id'")?;

    let addr = parse_host_to_ip(add)?;
    let port: u16 = port_str.parse().context("vmess: invalid port")?;

    let mut extra = IndexMap::new();
    if let Some(net) = json["net"].as_str() {
        extra.insert("net".to_owned(), net.to_owned());
    }
    if let Some(tls) = json["tls"].as_str() {
        extra.insert("tls".to_owned(), tls.to_owned());
    }
    if let Some(typ) = json["type"].as_str() {
        extra.insert("type".to_owned(), typ.to_owned());
    }
    if let Some(sni) = json["sni"].as_str() {
        extra.insert("sni".to_owned(), sni.to_owned());
    }
    if let Some(aid) = json["aid"]
        .as_str()
        .map(|s| s.to_owned())
        .or_else(|| json["aid"].as_u64().map(|a| a.to_string()))
    {
        extra.insert("aid".to_owned(), aid);
    }

    Ok(ProxyEntry {
        proxy_type: ProxyType::Vmess,
        addr,
        port,
        username: Some(id.to_owned()),
        password: None,
        extra,
    })
}

// ─── Localnet parser ──────────────────────────────────────────────────────────

fn parse_localnet(s: &str) -> Result<LocalNet> {
    // Formats:
    //   192.168.0.0/255.255.0.0
    //   192.168.0.0:80/255.255.0.0
    //   10.0.0.0/8
    //   [::1]/128
    //   [::]:80/0

    // Split off optional port prefix for IPv4: addr_or_addr:port/mask
    let (addr_port, mask_str) = s.split_once('/').context("localnet missing '/'")?;

    let (addr_str, port) = if addr_port.starts_with('[') {
        // IPv6 with brackets
        let end = addr_port.find(']').context("localnet: unclosed '['")?;
        let addr = &addr_port[1..end];
        let rest = &addr_port[end + 1..];
        let port = if let Some(port_str) = rest.strip_prefix(':') {
            Some(port_str.parse::<u16>().context("localnet: invalid port")?)
        } else {
            None
        };
        (addr.to_owned(), port)
    } else if let Some(colon) = addr_port.rfind(':') {
        // Might be IPv4:port — only if there's exactly one colon
        if addr_port.chars().filter(|&c| c == ':').count() == 1 {
            let addr = &addr_port[..colon];
            let port: u16 = addr_port[colon + 1..]
                .parse()
                .context("localnet: invalid port")?;
            (addr.to_owned(), Some(port))
        } else {
            // IPv6 without brackets
            (addr_port.to_owned(), None)
        }
    } else {
        (addr_port.to_owned(), None)
    };

    let addr: IpAddr = addr_str
        .parse()
        .with_context(|| format!("localnet: invalid address: {addr_str:?}"))?;

    match addr {
        IpAddr::V4(v4) => {
            // mask can be dotted (255.255.0.0) or prefix length (16)
            let mask_v4 = if mask_str.contains('.') {
                mask_str
                    .parse::<Ipv4Addr>()
                    .context("localnet: invalid IPv4 mask")?
            } else {
                let prefix: u8 = mask_str
                    .parse()
                    .context("localnet: invalid prefix length")?;
                let bits = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ipv4Addr::from(bits)
            };
            Ok(LocalNet {
                addr: IpAddr::V4(v4),
                mask_v4: Some(mask_v4),
                prefix_v6: None,
                port,
            })
        }
        IpAddr::V6(v6) => {
            let prefix: u8 = mask_str
                .parse()
                .context("localnet: invalid IPv6 prefix length")?;
            Ok(LocalNet {
                addr: IpAddr::V6(v6),
                mask_v4: None,
                prefix_v6: Some(prefix),
                port,
            })
        }
    }
}

// ─── DNAT parser ─────────────────────────────────────────────────────────────

fn parse_dnat(s: &str) -> Result<DnatRule> {
    let mut parts = s.split_whitespace();
    let orig = parts.next().context("dnat: missing original")?;
    let new = parts.next().context("dnat: missing new")?;

    let (orig_addr, orig_port) = parse_addrport_v4(orig)?;
    let (new_addr, new_port) = parse_addrport_v4(new)?;

    Ok(DnatRule {
        orig_addr,
        orig_port,
        new_addr,
        new_port,
    })
}

fn parse_addrport_v4(s: &str) -> Result<(Ipv4Addr, Option<u16>)> {
    if let Some((addr_str, port_str)) = s.split_once(':') {
        let addr: Ipv4Addr = addr_str
            .parse()
            .with_context(|| format!("dnat: invalid address: {addr_str:?}"))?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("dnat: invalid port: {port_str:?}"))?;
        Ok((addr, Some(port)))
    } else {
        let addr: Ipv4Addr = s
            .parse()
            .with_context(|| format!("dnat: invalid address: {s:?}"))?;
        Ok((addr, None))
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn after_eq(s: &str) -> Option<&str> {
    s.split_once('=').map(|(_, v)| v)
}

fn find_config(explicit: Option<&Path>) -> Result<PathBuf> {
    // 1. Explicit argument
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_owned());
        }
        bail!("config file not found: {}", p.display());
    }
    // 2. Environment variable
    if let Ok(val) = env::var("PROXYCHAINS_CONF_FILE") {
        let p = PathBuf::from(val);
        if p.exists() {
            return Ok(p);
        }
    }
    // 3. ./proxychains.conf
    let cwd = PathBuf::from("proxychains.conf");
    if cwd.exists() {
        return Ok(cwd);
    }
    // 4. ~/.proxychains/proxychains.conf
    if let Some(home) = dirs_home() {
        let p = home.join(".proxychains/proxychains.conf");
        if p.exists() {
            return Ok(p);
        }
    }
    // 5. /etc/proxychains.conf
    let sys = PathBuf::from("/etc/proxychains.conf");
    if sys.exists() {
        return Ok(sys);
    }
    bail!("no proxychains.conf found (tried CWD, ~/.proxychains/, /etc/)")
}

fn dirs_home() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::net::Ipv4Addr;

    fn socks5_entry() -> &'static str {
        "[ProxyList]\nsocks5 127.0.0.1 1080"
    }

    // T-01
    #[test]
    fn test_chain_type_strict() {
        let cfg = parse_str(&format!("strict_chain\n{}", socks5_entry())).unwrap();
        assert_eq!(cfg.chain_type, ChainType::Strict);
    }

    #[test]
    fn test_chain_type_dynamic() {
        let cfg = parse_str(&format!("dynamic_chain\n{}", socks5_entry())).unwrap();
        assert_eq!(cfg.chain_type, ChainType::Dynamic);
    }

    #[test]
    fn test_chain_type_random() {
        let cfg = parse_str(&format!("random_chain\nchain_len = 3\n{}", socks5_entry())).unwrap();
        assert_eq!(cfg.chain_type, ChainType::Random);
        assert_eq!(cfg.chain_len, 3);
    }

    #[test]
    fn test_chain_type_round_robin() {
        let cfg = parse_str(&format!(
            "round_robin_chain\nchain_len = 2\n{}",
            socks5_entry()
        ))
        .unwrap();
        assert_eq!(cfg.chain_type, ChainType::RoundRobin);
        assert_eq!(cfg.chain_len, 2);
    }

    // T-02
    #[test]
    fn test_proxy_list_socks5_with_auth() {
        let cfg =
            parse_str("strict_chain\n[ProxyList]\nsocks5 192.168.1.1 1080 alice secret").unwrap();
        assert_eq!(cfg.proxies.len(), 1);
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.addr, "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.port, 1080);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.as_deref(), Some("secret"));
    }

    #[test]
    fn test_proxy_list_multiple_types() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\n\
             socks4 10.0.0.1 1080\n\
             http   10.0.0.2 8080 user pass\n\
             raw    10.0.0.3 9999",
        )
        .unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Socks4);
        assert_eq!(cfg.proxies[1].proxy_type, ProxyType::Http);
        assert_eq!(cfg.proxies[2].proxy_type, ProxyType::Raw);
    }

    // T-03
    #[test]
    fn test_proxy_uri_socks5_with_auth() {
        let cfg =
            parse_str("strict_chain\n[ProxyList]\nsocks5://alice:secret@192.168.1.1:1080").unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.port, 1080);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.as_deref(), Some("secret"));
    }

    #[test]
    fn test_proxy_uri_http_no_auth() {
        let cfg = parse_str("strict_chain\n[ProxyList]\nhttp://10.0.0.1:3128").unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Http);
        assert_eq!(cfg.proxies[0].username, None);
    }

    #[test]
    fn test_proxy_uri_socks4() {
        let cfg = parse_str("strict_chain\n[ProxyList]\nsocks4://10.0.0.1:1080").unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Socks4);
    }

    // T-04
    #[test]
    fn test_dns_and_timeouts() {
        let cfg = parse_str(
            "strict_chain\nproxy_dns\nremote_dns_subnet 10\n\
             tcp_connect_time_out 5000\ntcp_read_time_out 3000\n\
             [ProxyList]\nsocks5 127.0.0.1 1080",
        )
        .unwrap();
        assert_eq!(cfg.dns_subnet, 10);
        assert_eq!(cfg.connect_timeout_ms, 5000);
        assert_eq!(cfg.read_timeout_ms, 3000);
    }

    // T-05
    #[test]
    fn test_localnet_cidr_dotted() {
        let cfg = parse_str(
            "strict_chain\nlocalnet 192.168.0.0/255.255.0.0\n[ProxyList]\nsocks5 127.0.0.1 1080",
        )
        .unwrap();
        assert_eq!(cfg.localnets.len(), 1);
        assert_eq!(
            cfg.localnets[0].addr,
            "192.168.0.0".parse::<IpAddr>().unwrap()
        );
        let mask = cfg.localnets[0].mask_v4.unwrap();
        assert_eq!(mask, Ipv4Addr::new(255, 255, 0, 0));
    }

    #[test]
    fn test_localnet_cidr_prefix() {
        let cfg =
            parse_str("strict_chain\nlocalnet 10.0.0.0/8\n[ProxyList]\nsocks5 127.0.0.1 1080")
                .unwrap();
        let ln = &cfg.localnets[0];
        assert_eq!(ln.addr, "10.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(ln.mask_v4.unwrap(), Ipv4Addr::new(255, 0, 0, 0));
    }

    #[test]
    fn test_localnet_with_port() {
        let cfg = parse_str(
            "strict_chain\nlocalnet 192.168.1.0:80/255.255.255.0\n[ProxyList]\nsocks5 127.0.0.1 1080",
        )
        .unwrap();
        assert_eq!(cfg.localnets[0].port, Some(80));
    }

    #[test]
    fn test_dnat() {
        let cfg = parse_str(
            "strict_chain\ndnat 1.1.1.1:80 1.1.1.2:443\n[ProxyList]\nsocks5 127.0.0.1 1080",
        )
        .unwrap();
        assert_eq!(cfg.dnats.len(), 1);
        assert_eq!(cfg.dnats[0].orig_addr, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(cfg.dnats[0].orig_port, Some(80));
        assert_eq!(cfg.dnats[0].new_addr, Ipv4Addr::new(1, 1, 1, 2));
        assert_eq!(cfg.dnats[0].new_port, Some(443));
    }

    #[test]
    fn test_dnat_no_port() {
        let cfg =
            parse_str("strict_chain\ndnat 1.1.1.1 1.1.1.2\n[ProxyList]\nsocks5 127.0.0.1 1080")
                .unwrap();
        assert_eq!(cfg.dnats[0].orig_port, None);
        assert_eq!(cfg.dnats[0].new_port, None);
    }

    // T-06
    #[test]
    fn test_load_from_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxychains.conf");
        std::fs::write(&path, "strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        assert_eq!(cfg.chain_type, ChainType::Strict);
    }

    #[test]
    fn test_load_missing_file_errors() {
        let result = Config::load(Some(Path::new("/nonexistent/proxychains.conf")));
        assert!(result.is_err());
    }

    // T-07
    #[test]
    fn test_empty_proxylist_errors() {
        let result = parse_str("strict_chain\n[ProxyList]\n");
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_proxy_type_errors() {
        let result = parse_str("strict_chain\n[ProxyList]\nftp 127.0.0.1 21");
        assert!(result.is_err());
    }

    #[test]
    fn test_comments_and_empty_lines_ignored() {
        let cfg =
            parse_str("# comment\n\nstrict_chain\n# another\n[ProxyList]\nsocks5 127.0.0.1 1080")
                .unwrap();
        assert_eq!(cfg.chain_type, ChainType::Strict);
    }

    #[test]
    fn test_quiet_mode() {
        let cfg =
            parse_str("strict_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 1080").unwrap();
        assert!(cfg.quiet);
    }

    // T-A01: Parse ss:// and ssr:// URIs
    #[test]
    fn test_parse_ss_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\nss://chacha20-ietf-poly1305:mypassword@1.2.3.4:8388",
        )
        .unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::ShadowSocks);
        assert_eq!(p.addr, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(p.port, 8388);
        assert_eq!(p.username.as_deref(), Some("chacha20-ietf-poly1305"));
        assert_eq!(p.password.as_deref(), Some("mypassword"));
    }

    #[test]
    fn test_parse_ssr_uri_aliases_to_ss() {
        let cfg =
            parse_str("strict_chain\n[ProxyList]\nssr://aes-128-gcm:pass@1.2.3.4:8388").unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::ShadowSocks);
    }

    // T-A02: Parse trojan:// URIs
    #[test]
    fn test_parse_trojan_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\ntrojan://mysecret@1.2.3.4:443?sni=example.com&skip-verify=true"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Trojan);
        assert_eq!(p.username.as_deref(), Some("mysecret"));
        assert_eq!(p.extra.get("sni").map(|s| s.as_str()), Some("example.com"));
        assert_eq!(p.extra.get("skip-verify").map(|s| s.as_str()), Some("true"));
    }

    // T-A03: Parse vless:// URIs
    #[test]
    fn test_parse_vless_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\nvless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443?flow=xtls-rprx-vision&sni=example.com"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Vless);
        assert_eq!(
            p.username.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            p.extra.get("flow").map(|s| s.as_str()),
            Some("xtls-rprx-vision")
        );
    }

    // T-A04: Parse vmess:// URIs
    #[test]
    fn test_parse_vmess_uri() {
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"add":"1.2.3.4","port":"443","id":"550e8400-e29b-41d4-a716-446655440000","aid":"0","net":"tcp","type":"none","tls":"tls"}"#);
        let line = format!("strict_chain\n[ProxyList]\nvmess://{blob}");
        let cfg = parse_str(&line).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Vmess);
        assert_eq!(p.addr, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(p.port, 443);
        assert_eq!(
            p.username.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
    }

    // T-A05: Parse hy:// URIs and scheme aliases
    #[test]
    fn test_parse_hy_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\nhy://myuuid@1.2.3.4:36712?obfs=xplus&obfs-password=secret&sni=example.com"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Hysteria);
        assert_eq!(p.username.as_deref(), Some("myuuid"));
        assert_eq!(p.extra.get("obfs").map(|s| s.as_str()), Some("xplus"));
    }

    #[test]
    fn test_parse_hysteria_alias() {
        let cfg = parse_str("strict_chain\n[ProxyList]\nhysteria://myuuid@1.2.3.4:36712").unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria);
    }

    #[test]
    fn test_parse_hhysteria_alias() {
        let cfg = parse_str("strict_chain\n[ProxyList]\nhhysteria://myuuid@1.2.3.4:36712").unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria);
    }

    // T-A06: Parse hy2:// URIs and scheme aliases
    #[test]
    fn test_parse_hy2_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\nhy2://mypassword@1.2.3.4:443?sni=example.com&skip-verify=true"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Hysteria2);
        assert_eq!(p.username.as_deref(), Some("mypassword"));
        assert_eq!(p.extra.get("sni").map(|s| s.as_str()), Some("example.com"));
    }

    #[test]
    fn test_parse_hysteria2_aliases() {
        for scheme in &["hysteria2", "hhy2", "hhysteria2"] {
            let cfg = parse_str(&format!(
                "strict_chain\n[ProxyList]\n{scheme}://pw@1.2.3.4:443"
            ))
            .unwrap();
            assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Hysteria2);
        }
    }

    // T-A07: Parse tuic:// and wireguard:// URIs
    #[test]
    fn test_parse_tuic_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\ntuic://myuuid:mypassword@1.2.3.4:443?congestion-controller=bbr&sni=example.com"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::Tuic);
        assert_eq!(p.username.as_deref(), Some("myuuid"));
        assert_eq!(p.password.as_deref(), Some("mypassword"));
        assert_eq!(
            p.extra.get("congestion-controller").map(|s| s.as_str()),
            Some("bbr")
        );
    }

    #[test]
    fn test_parse_wireguard_uri() {
        let cfg = parse_str(
            "strict_chain\n[ProxyList]\nwireguard://privkey@1.2.3.4:51820?public-key=pubkey&allowed-ips=0.0.0.0/0"
        ).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, ProxyType::WireGuard);
        assert_eq!(p.username.as_deref(), Some("privkey"));
        assert_eq!(
            p.extra.get("public-key").map(|s| s.as_str()),
            Some("pubkey")
        );
        assert_eq!(
            p.extra.get("allowed-ips").map(|s| s.as_str()),
            Some("0.0.0.0/0")
        );
    }
}

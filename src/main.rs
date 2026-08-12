mod mount;
mod netlink;
mod user;

use std::{
    net::Ipv4Addr,
    os::unix::{io::AsRawFd, io::FromRawFd, net::UnixDatagram},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use netlink_packet_route::AddressFamily;
use nix::{
    sched::CloneFlags,
    sys::wait::{waitpid, WaitStatus},
    unistd::{Gid, Uid},
};
use proxychains_masq::{
    chain::{ChainConfig, ChainType, DnatRule, LocalNet, ProxyEntry, ProxyType},
    dns::DnsMap,
    tunnel::{ProxyChainTunnel, TunnelConfig},
};
use proxychains_tun::config;
use sendfd::{RecvWithFd, SendWithFd};
use smoltcp::phy::{Medium, TunTapInterface};
use tracing::{debug, info};
use tracing_subscriber::EnvFilter;

// The DNS server IP injected into the child's resolv.conf.
// Traffic to this address is intercepted by the smoltcp poll loop.
const DNS_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 42, 53);

// /30 subnet for the TUN link.  Child = .1, smoltcp (parent) = .2.
const TUN_CHILD_IP: &str = "10.99.0.1";
const TUN_PARENT_IP: &str = "10.99.0.2";
const TUN_PREFIX: u8 = 30;

// ULA prefix for the IPv6 side of the TUN link.  Child = fd00::1, smoltcp
// (parent) = fd00::2 (see `TUN_IPV6` in proxychains-masq/src/tunnel.rs).
const TUN_CHILD_IPV6: &str = "fd00::1";
const TUN_IPV6_PREFIX: u8 = 64;

/// TUN/namespace-based transparent proxy — routes all traffic through a
/// configurable SOCKS/HTTP proxy chain without `LD_PRELOAD`.
#[derive(Parser, Debug)]
#[command(name = "proxychains-tun", version, author)]
struct Args {
    /// Path to proxychains.conf. Falls back to `$PROXYCHAINS_CONF_FILE`,
    /// `./proxychains.conf`, `~/.proxychains/proxychains.conf`,
    /// `/etc/proxychains.conf` in that order.
    #[arg(short = 'f', long = "config", value_name = "FILE")]
    config: Option<PathBuf>,

    /// Tracing log level (error, warn, info, debug, trace).
    #[arg(short = 'l', long = "log-level", default_value = "warn")]
    log_level: String,

    /// Skip TLS certificate verification for HTTPS proxies.
    ///
    /// Use only when the proxy presents a self-signed or internal-CA certificate
    /// and you trust the proxy host and network path by other means.
    #[arg(short = 'k', long = "tls-skip-verify")]
    tls_skip_verify: bool,

    /// Print a fully-commented example config (chain modes, self-healing,
    /// QUIC-first rule, ProxyList format) to stdout and exit.
    #[arg(long = "gen-config")]
    gen_config: bool,

    /// Command and arguments to run inside the isolated network namespace.
    #[arg(trailing_var_arg = true, required_unless_present = "gen_config")]
    cmd: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.gen_config {
        // The example config is the single source of truth: it documents the
        // chain modes, per-mode self-healing behaviour, the QUIC-first rule,
        // and the ProxyList format.  `include_str!` keeps this copy in sync
        // with proxychains.example.conf at build time.
        print!("{}", include_str!("../proxychains.example.conf"));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&args.log_level)),
        )
        .init();

    let cfg = config::Config::load(args.config.as_deref())
        .context("failed to load proxychains config")?;
    info!(
        "loaded config: chain_type={:?}, {} proxies",
        cfg.chain_type,
        cfg.proxies.len()
    );

    let chain_config = to_chain_config(&cfg, args.tls_skip_verify);
    let dns_map = DnsMap::new(cfg.dns_subnet);

    // Write a throwaway resolv.conf pointing to our intercept IP.
    // The NamedTempFile must outlive the child process so the bind-mount
    // source stays valid until the program exits.
    let resolv = tempfile::Builder::new()
        .prefix("pcresolvconf")
        .tempfile()
        .context("failed to create temp resolv.conf")?;
    std::fs::write(resolv.path(), format!("nameserver {DNS_IP}\n"))
        .context("failed to write temp resolv.conf")?;
    let resolv_path = resolv.path().to_owned();

    let (parent_sock, child_sock) =
        UnixDatagram::pair().context("failed to create Unix socket pair")?;

    let uid = Uid::current();
    let gid = Gid::current();
    let cmd_args = args.cmd.clone();

    // The clone callback must be `FnMut`, so wrap non-Copy values in Option
    // and take them on the first (and only) invocation.
    let mut stack = vec![0u8; 4 * 1024 * 1024];
    let mut child_sock_opt = Some(child_sock);

    // Clone the child into fresh user + mount + network namespaces.
    // Requires `kernel.unprivileged_userns_clone=1` on kernels that restrict
    // unprivileged user namespaces (e.g. Ubuntu < 23.10 without AppArmor bypass).
    let child_pid = unsafe {
        nix::sched::clone(
            Box::new(move || {
                let sock = child_sock_opt.take().expect("clone callback invoked twice");
                child_main(sock, uid, gid, &resolv_path, &cmd_args)
            }),
            &mut stack,
            CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWNET,
            Some(nix::libc::SIGCHLD),
        )
        .context("clone(2) failed")?
    };
    debug!("cloned child PID {:?}", child_pid);

    // ── Parent: receive TUN fd, start tunnel, signal child ───────────────────

    let mut dummy = [0u8; 1];
    let mut raw_fds = [-1i32; 1];
    parent_sock
        .recv_with_fd(&mut dummy, &mut raw_fds)
        .context("recv_with_fd failed — child may have crashed during setup")?;
    anyhow::ensure!(raw_fds[0] >= 0, "received invalid TUN fd from child");

    // Set O_NONBLOCK so reads return immediately when no packet is available.
    // nix::fcntl::fcntl is a safe function; no unsafe block needed here.
    {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        let current = OFlag::from_bits_truncate(
            fcntl(raw_fds[0], FcntlArg::F_GETFL).context("fcntl F_GETFL on TUN fd")?,
        );
        fcntl(raw_fds[0], FcntlArg::F_SETFL(current | OFlag::O_NONBLOCK))
            .context("fcntl F_SETFL O_NONBLOCK on TUN fd")?;
    }

    // Convert the raw fd to an owned `File`.  This is the single unsafe boundary
    // in the program: we assert that `raw_fds[0]` is a valid, exclusively-owned fd
    // that was just duplicated into our process by `recv_with_fd`.
    // SAFETY: `raw_fds[0]` is a fresh fd received from the child via sendfd.
    //         We have exclusive ownership and are responsible for closing it.
    let tun_file = unsafe { std::fs::File::from_raw_fd(raw_fds[0]) };
    debug!("received TUN fd from child");

    let tunnel_config = TunnelConfig {
        chain: chain_config,
        dns_map,
        tun_ip: TUN_PARENT_IP.parse().unwrap(),
        prefix_len: TUN_PREFIX,
        dns_ip: Some(DNS_IP),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let tunnel = ProxyChainTunnel::new(tunnel_config);
    let _tunnel_thread = tunnel.spawn(tun_file, rt.handle().clone());

    // Tell the child the tunnel is ready; it will now exec the target program.
    parent_sock
        .send(&[1u8])
        .context("failed to send ready signal to child")?;

    // Wait for the child process (and therefore the execvp'd program) to exit.
    let status = waitpid(child_pid, None).context("waitpid failed")?;
    match status {
        WaitStatus::Exited(_, code) => {
            debug!("child exited with code {code}");
            if code != 0 {
                std::process::exit(code);
            }
        }
        WaitStatus::Signaled(_, sig, _) => {
            debug!("child killed by signal {sig:?}");
            std::process::exit(128 + sig as i32);
        }
        _ => {}
    }

    Ok(())
}

// ─── Child namespace entry point ──────────────────────────────────────────────

/// Entry point for the cloned child process.
///
/// Returns an exit code (0 = success).  On success, `execvp` replaces the
/// process image so this function never actually returns 0 — it either
/// returns a non-zero error code or diverges into the execvp'd program.
fn child_main(
    sock: UnixDatagram,
    uid: Uid,
    gid: Gid,
    resolv_path: &std::path::Path,
    cmd: &[String],
) -> isize {
    if let Err(e) = child_setup(&sock, uid, gid, resolv_path) {
        eprintln!("proxychains-tun: namespace setup failed: {e:#}");
        return 1;
    }

    // Block until the parent signals that the tunnel is ready.
    let mut buf = [0u8; 1];
    if sock.recv(&mut buf).is_err() {
        eprintln!("proxychains-tun: failed to receive ready signal from parent");
        return 1;
    }

    // Replace this process image with the target command.
    // `CommandExt::exec` is a Unix-only method that calls execvp(3) directly.
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(&cmd[0]).args(&cmd[1..]).exec();
    eprintln!("proxychains-tun: exec {:?} failed: {err}", cmd[0]);
    1
}

/// Perform all namespace setup steps inside the cloned child.
///
/// Order matters:
/// 1. uid/gid maps — grants full capabilities inside the user namespace.
/// 2. `init_namespace` — makes mounts private so bind-mounts don't leak.
/// 3. TUN creation + fd handoff — must happen while /dev/net/tun is accessible.
/// 4. Network interface configuration via netlink.
/// 5. resolv.conf bind-mount — redirects DNS to our intercept IP.
fn child_setup(
    sock: &UnixDatagram,
    uid: Uid,
    gid: Gid,
    resolv_path: &std::path::Path,
) -> Result<()> {
    // 1. User namespace mappings.
    // `deny` must be written to setgroups before gid_map for unprivileged clones.
    user::setgroups(false).context("setgroups deny")?;
    user::uid_map(Uid::from_raw(0), uid).context("uid_map")?;
    user::gid_map(Gid::from_raw(0), gid).context("gid_map")?;

    // 2. Make the mount namespace private so our bind-mounts don't propagate.
    mount::init_namespace().context("init_namespace")?;

    // 3. Create the TUN interface.  The fd is dup'd into the parent's fd space
    //    by `send_with_fd`; dropping `tun` here closes the child's copy while
    //    the parent's copy keeps the interface alive.
    let tun = TunTapInterface::new("tun0", Medium::Ip)
        .map_err(|e| anyhow::anyhow!("TunTapInterface::new failed: {e}"))?;
    sock.send_with_fd(&[0u8], &[tun.as_raw_fd()])
        .context("send_with_fd")?;
    drop(tun);

    // 4. Bring up loopback.
    let lo = netlink::get_index("lo").context("get lo index")?;
    netlink::add_address(lo, "127.0.0.1".parse().unwrap(), 8).context("lo ipv4 addr")?;
    netlink::add_address(lo, "::1".parse().unwrap(), 128).context("lo ipv6 addr")?;
    netlink::set_up(lo).context("lo up")?;

    // Configure tun0: assign the child-side IP and set it as the default route.
    let tun_idx = netlink::get_index("tun0").context("get tun0 index")?;
    netlink::add_address(tun_idx, TUN_CHILD_IP.parse().unwrap(), TUN_PREFIX)
        .context("tun0 addr")?;
    netlink::set_up(tun_idx).context("tun0 up")?;
    netlink::set_default_gateway(tun_idx, AddressFamily::Inet).context("tun0 default gateway")?;

    // IPv6 mirrors the parent side: tun0 gets fd00::1/64 plus a default v6
    // route through the tunnel.  TUN devices are IFF_NOARP, so the kernel
    // skips NDP and emits plain IPv6 packets into the tunnel; smoltcp
    // (fd00::2/64, any_ip, default v6 route via itself) proxies every v6 flow.
    netlink::add_address(tun_idx, TUN_CHILD_IPV6.parse().unwrap(), TUN_IPV6_PREFIX)
        .context("tun0 ipv6 addr")?;
    netlink::set_default_gateway(tun_idx, AddressFamily::Inet6)
        .context("tun0 ipv6 default gateway")?;

    // 5. Redirect DNS: bind-mount our fake resolv.conf over the system one.
    mount::bind(resolv_path, std::path::Path::new("/etc/resolv.conf"))
        .context("bind-mount resolv.conf")?;

    Ok(())
}

// ─── Config conversion ────────────────────────────────────────────────────────

/// Convert a parsed `proxychains.conf` into the chain engine's [`ChainConfig`].
fn to_chain_config(cfg: &config::Config, tls_skip_verify: bool) -> ChainConfig {
    let proxies = cfg
        .proxies
        .iter()
        .map(|p| ProxyEntry {
            proxy_type: convert_proxy_type(&p.proxy_type),
            addr: p.addr.clone(),
            port: p.port,
            username: p.username.clone(),
            password: p.password.clone(),
            extra: p.extra.clone(),
        })
        .collect();

    let chain_type = match cfg.chain_type {
        config::ChainType::Strict => ChainType::Strict,
        config::ChainType::Dynamic => ChainType::Dynamic,
        config::ChainType::Random => ChainType::Random,
        config::ChainType::RoundRobin => ChainType::RoundRobin,
    };

    let localnets = cfg
        .localnets
        .iter()
        .map(|ln| LocalNet {
            addr: ln.addr,
            mask_v4: ln.mask_v4,
            prefix_v6: ln.prefix_v6,
            port: ln.port,
        })
        .collect();

    let dnats = cfg
        .dnats
        .iter()
        .map(|d| DnatRule {
            orig_addr: d.orig_addr,
            orig_port: d.orig_port,
            new_addr: d.new_addr,
            new_port: d.new_port,
        })
        .collect();

    ChainConfig {
        proxies,
        chain_type,
        chain_len: cfg.chain_len,
        chain_retries: cfg.chain_retries,
        connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
        localnets,
        dnats,
        tls_skip_verify,
        proxy_dead_threshold: cfg.proxy_dead_threshold,
    }
}

fn convert_proxy_type(t: &config::ProxyType) -> ProxyType {
    match t {
        config::ProxyType::Socks4 => ProxyType::Socks4,
        config::ProxyType::Socks5 => ProxyType::Socks5,
        config::ProxyType::Http => ProxyType::Http,
        config::ProxyType::Https => ProxyType::Https,
        config::ProxyType::Raw => ProxyType::Raw,
        config::ProxyType::ShadowSocks => ProxyType::ShadowSocks,
        config::ProxyType::Trojan => ProxyType::Trojan,
        config::ProxyType::Vless => ProxyType::Vless,
        config::ProxyType::Vmess => ProxyType::Vmess,
        config::ProxyType::Hysteria => ProxyType::Hysteria,
        config::ProxyType::Hysteria2 => ProxyType::Hysteria2,
        config::ProxyType::Tuic => ProxyType::Tuic,
        config::ProxyType::WireGuard => ProxyType::WireGuard,
    }
}

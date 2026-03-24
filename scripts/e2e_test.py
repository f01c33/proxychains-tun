#!/usr/bin/env python3
"""
End-to-end proxy tester for proxychains-tun.

Downloads free proxy lists, generates per-proxy configs, and runs
`proxychains-tun -f <conf> curl -s --max-time 10 http://example.com`
for each one, tracking pass/fail.
"""

import argparse
import base64
import json
import re
import random
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.error import URLError

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _is_valid_vmess_uri(line: str) -> bool:
    """Return True if *line* is a parseable vmess:// URI.

    UUID-style URIs (containing '@' before any '?') are accepted as-is.
    Legacy base64 URIs must decode to JSON with at least 'add' and 'port' fields.
    Truncated base64 (from <br/> splits) is rejected here before reaching the binary.
    """
    rest = line.removeprefix("vmess://").split("#")[0].rstrip("/")
    at = rest.find("@")
    q = rest.find("?")
    if at >= 0 and (q < 0 or at < q):
        return True  # UUID-style: trust the generic parser
    for pad in (rest, rest + "=="):
        for dec in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                obj = json.loads(dec(pad))
                if obj.get("add") and obj.get("port"):
                    return True
            except Exception:
                pass
    return False


def _is_valid_ss_userinfo(userinfo: str) -> bool:
    """Return True if *userinfo* looks like a Shadowsocks credential (not VMess/VLESS)."""
    if not userinfo:
        return False
    # Decode percent-encoding before UUID check so that %61fb9d5dd-… style
    # VLESS/VMess proxies mis-labelled as ss:// are caught.
    try:
        from urllib.parse import unquote
        decoded_ui = unquote(userinfo)
    except Exception:
        decoded_ui = userinfo
    if _UUID_RE.match(decoded_ui):
        return False
    if ":" in userinfo:
        return True
    for pad in (userinfo, userinfo + "=="):
        for dec in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = dec(pad).decode("utf-8", errors="replace")
                if decoded.startswith("{"):
                    return False
                if ":" in decoded:
                    return True
            except Exception:
                pass
    return False

# Proxy list sources.
# Each entry maps a proxychains-tun protocol label to one or more raw URLs.
# Lines from all URLs are merged and deduplicated before sampling.
SOURCES: dict[str, list[str]] = {
    "vmess": [
        # igoryokhin: ping-tested 0-20ms proxies (higher quality)
        "https://raw.githubusercontent.com/igoryokhin/my-proxy-list/main/results/vmess/vmess_ping_0-20_working_proxies.txt",
        # gfpcom: regularly updated per-protocol lists
        "https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/sources/vmess.txt",
        # ebrasha: large pool (heavily watermarked, lower hit rate)
        "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/vmess_configs.txt",
    ],
    "vless": [
        "https://raw.githubusercontent.com/igoryokhin/my-proxy-list/main/results/vless/vless_ping_0-20_working_proxies.txt",
        "https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/sources/vless.txt",
        "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/vless_configs.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    ],
    "trojan": [
        "https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/sources/trojan.txt",
        "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/trojan_configs.txt",
    ],
    "ss": [
        "https://raw.githubusercontent.com/igoryokhin/my-proxy-list/main/results/shadowsocks/shadowsocks_ping_0-20_working_proxies.txt",
        "https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/sources/ss.txt",
        "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/ss_configs.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    ],
}

# How many proxies to sample per protocol
SAMPLE_SIZE = 5

# Timeout for curl inside the namespace (seconds).
# Must be longer than RELAY_FIRST_BYTE_SECS so a working-but-slow proxy has
# time to respond after the relay confirms it is live.
CURL_TIMEOUT = 25

# Timeout for the whole proxychains-tun process.
# relay: up to 2 retries × 10 s first-byte window + connect overhead ≈ 25 s worst case.
# Add CURL_TIMEOUT for the response window after the last retry connects.
PROC_TIMEOUT = 55

# Binary location
BINARY = str(Path(__file__).parent.parent / "target" / "release" / "proxychains-tun")

# Target URL to fetch through each proxy.
# checkip.amazonaws.com returns the caller's IP as plain text (200) for any
# valid HTTP connection — useful for verifying the proxy is actually forwarding
# traffic, not just accepting the handshake.
TARGET_URL = "http://checkip.amazonaws.com"


@dataclass
class ProxyResult:
    protocol: str
    uri: str
    success: bool
    elapsed: float
    error: str = ""


@dataclass
class Stats:
    results: list[ProxyResult] = field(default_factory=list)

    def add(self, r: ProxyResult) -> None:
        self.results.append(r)
        status = "PASS" if r.success else "FAIL"
        print(
            f"  [{status}] {r.protocol} {r.elapsed:.1f}s"
            + (f" — {r.error}" if r.error else ""),
            flush=True,
        )

    def summary(self) -> None:
        by_proto: dict[str, list[ProxyResult]] = defaultdict(list)
        for r in self.results:
            by_proto[r.protocol].append(r)

        print("\n" + "=" * 60)
        print("SUMMARY")
        print("=" * 60)
        for proto, results in sorted(by_proto.items()):
            passed = sum(1 for r in results if r.success)
            total = len(results)
            print(f"  {proto:12s}  {passed}/{total} passed")
        total_pass = sum(1 for r in self.results if r.success)
        total = len(self.results)
        print(f"\n  TOTAL: {total_pass}/{total} passed")


def _fetch_url(url: str) -> list[str]:
    """Fetch a single URL and return non-empty, non-comment lines.

    Handles ebrasha-style files where multiple URIs are joined with ``<br/>``
    HTML tags on a single text line.
    """
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "proxychains-tun-e2e/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        # Normalise HTML line breaks before splitting on newlines.
        raw = re.sub(r"<br\s*/?>", "\n", raw, flags=re.IGNORECASE)
        return [
            l.strip()
            for l in raw.splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
    except URLError as e:
        print(f"  WARNING: could not fetch {url}: {e}", flush=True)
        return []


def fetch_lines(protocol: str) -> list[str]:
    """Fetch and merge proxy lines for *protocol* from all configured sources.

    Lines are filtered to only include URIs whose scheme matches *protocol*
    (e.g. V2RAY_RAW.txt contains mixed schemes; we keep only the relevant ones).
    Duplicates are removed before returning.
    """
    urls = SOURCES.get(protocol, [])
    if not urls:
        return []

    scheme_prefix = f"{protocol}://"
    seen: set[str] = set()
    merged: list[str] = []

    for url in urls:
        print(f"  Fetching {url} ...", flush=True)
        for line in _fetch_url(url):
            if not line.lower().startswith(scheme_prefix):
                continue
            # Reject non-SS lines mislabelled as ss://:
            #   - UUID-format userinfo (VLESS/VMess share links)
            #   - base64 that decodes to JSON (VMess share links)
            if protocol == "ss":
                at = line.find("@")
                userinfo = line[len("ss://"):at] if at > 0 else ""
                if _UUID_RE.match(userinfo):
                    continue
                if not _is_valid_ss_userinfo(userinfo):
                    continue
            if protocol == "vmess" and not _is_valid_vmess_uri(line):
                continue
            if line not in seen:
                seen.add(line)
                merged.append(line)

    print(f"  Got {len(merged)} unique {protocol} entries", flush=True)
    return merged


def vmess_addr(uri: str) -> Optional[str]:
    """Extract the server address from a vmess:// URI for display.

    Handles both the legacy base64-JSON format and the newer UUID-style
    format (``vmess://uuid@host:port?...``).
    """
    try:
        rest = uri.removeprefix("vmess://").split("#")[0].strip("/")
        # UUID-style: contains '@' before any '?' or '/'.
        # Use rfind so that '@' inside the userinfo (e.g. channel names) doesn't
        # mask the true userinfo/host separator.
        at = rest.rfind("@")
        q = rest.find("?")
        if at >= 0 and (q < 0 or at < q):
            hostport = rest[at + 1:].split("?")[0].split("/")[0]
            return hostport.split(":")[0] if ":" in hostport else hostport
        # Legacy base64-JSON
        for pad in (rest, rest + "=="):
            for dec in (base64.urlsafe_b64decode, base64.b64decode):
                try:
                    obj = json.loads(dec(pad))
                    return str(obj.get("add", "?"))
                except Exception:
                    pass
    except Exception:
        pass
    return None


def make_conf(uri: str, chain_type: str = "dynamic_chain") -> str:
    """Generate a minimal proxychains-tun config for a single proxy URI."""
    return f"""{chain_type}
tcp_connect_time_out 5000
tcp_read_time_out 8000

[ProxyList]
{uri}
"""


def run_proxy(protocol: str, uri: str, stats: Stats) -> None:
    """Test a single proxy URI and record the result."""
    # Show a short description
    if protocol == "vmess":
        addr = vmess_addr(uri) or "?"
        print(f"  Testing {protocol} addr={addr}", flush=True)
    else:
        short = uri[:80] + ("..." if len(uri) > 80 else "")
        print(f"  Testing {short}", flush=True)

    conf_content = make_conf(uri)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".conf", prefix="pct_e2e_", delete=False
    ) as f:
        f.write(conf_content)
        conf_path = f.name

    try:
        t0 = time.monotonic()
        result = subprocess.run(
            [
                BINARY,
                "-f", conf_path,
                "-k",  # skip TLS cert verify (free proxies use self-signed certs)
                "curl",
                "-s",
                "--max-time", str(CURL_TIMEOUT),
                "-o", "/dev/null",
                "-w", "%{http_code}",
                TARGET_URL,
            ],
            capture_output=True,
            text=True,
            timeout=PROC_TIMEOUT,
        )
        elapsed = time.monotonic() - t0

        http_status = result.stdout.strip()
        if result.returncode == 0 and http_status in ("200", "301", "302"):
            stats.add(ProxyResult(protocol, uri, True, elapsed))
        else:
            # Strip ANSI escape codes and find the last meaningful stderr line.
            ansi_re = re.compile(r"\x1b\[[0-9;]*m")
            clean_lines = [
                ansi_re.sub("", l).strip()
                for l in (result.stderr or "").splitlines()
            ]
            # Prefer the proxychains-tun summary line (contains "dynamic -")
            chain_lines = [l for l in clean_lines if "dynamic -" in l]
            last_line = chain_lines[-1] if chain_lines else (clean_lines[-1] if clean_lines else "")
            status_info = f"HTTP {http_status}" if http_status and http_status not in ("", "000") else ""
            detail = last_line[:110]
            if status_info and status_info not in detail:
                detail = f"{detail} | {status_info}".strip(" |")
            if not detail:
                detail = f"exit={result.returncode}"
            stats.add(ProxyResult(protocol, uri, False, elapsed, detail))
    except subprocess.TimeoutExpired:
        stats.add(ProxyResult(protocol, uri, False, PROC_TIMEOUT, "timeout"))
    except Exception as e:
        stats.add(ProxyResult(protocol, uri, False, 0.0, str(e)[:120]))
    finally:
        Path(conf_path).unlink(missing_ok=True)


def sample_random(lines: list[str], n: int) -> list[str]:
    """Return up to n randomly-chosen entries from lines."""
    if not lines:
        return []
    return random.sample(lines, min(n, len(lines)))


def sample_evenly(lines: list[str], n: int) -> list[str]:
    """Return up to n evenly-spaced entries from lines."""
    if not lines:
        return []
    if len(lines) <= n:
        return lines
    step = len(lines) // n
    return [lines[i * step] for i in range(n)]


def load_local_conf(path: Path) -> dict[str, list[str]]:
    """Parse a proxychains conf file and bucket URIs by scheme."""
    by_proto: dict[str, list[str]] = defaultdict(list)
    in_list = False
    supported = {"vmess", "vless", "trojan", "ss", "hy2", "hy", "tuic", "wireguard"}
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if line.lower() == "[proxylist]":
            in_list = True
            continue
        if not in_list or not line or line.startswith("#"):
            continue
        scheme = line.split("://")[0].lower() if "://" in line else ""
        if scheme in supported:
            by_proto[scheme].append(line)
    return by_proto


def main() -> None:
    parser = argparse.ArgumentParser(description="proxychains-tun e2e tester")
    parser.add_argument(
        "--conf",
        type=Path,
        help="Local .conf file to sample proxies from instead of downloading GFP lists",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=SAMPLE_SIZE,
        help=f"Proxies per protocol to test (default {SAMPLE_SIZE})",
    )
    args = parser.parse_args()

    if not Path(BINARY).exists():
        print(f"ERROR: binary not found at {BINARY}", file=sys.stderr)
        print("Run: cargo build --release", file=sys.stderr)
        sys.exit(1)

    stats = Stats()

    if args.conf:
        # Local conf mode: read proxies from file, sample randomly per protocol
        by_proto = load_local_conf(args.conf)
        for label in ("vmess", "vless", "trojan", "ss", "hy2", "tuic", "wireguard"):
            lines = by_proto.get(label, [])
            proxies = sample_random(lines, args.runs)
            if not proxies:
                continue
            print(f"\nTesting {len(proxies)} {label} proxies from {args.conf.name}:", flush=True)
            for uri in proxies:
                run_proxy(label, uri, stats)
    else:
        # Online mode: download from configured sources
        for label in ("vmess", "vless", "trojan", "ss"):
            print(f"\nFetching {label} proxies:", flush=True)
            lines = fetch_lines(label)
            proxies = sample_random(lines, args.runs)
            if not proxies:
                print(f"  No {label} proxies available, skipping", flush=True)
                continue
            print(f"\nTesting {len(proxies)} {label} proxies:", flush=True)
            for uri in proxies:
                run_proxy(label, uri, stats)

    stats.summary()


if __name__ == "__main__":
    main()

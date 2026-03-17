#!/usr/bin/env python3
"""
End-to-end proxy tester for proxychains-tun.

Downloads free proxy lists, generates per-proxy configs, and runs
`proxychains-tun -f <conf> curl -s --max-time 10 http://example.com`
for each one, tracking pass/fail.
"""

import base64
import json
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

# Proxy list base URL
BASE_URL = "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists"

# How many proxies to sample per protocol
SAMPLE_SIZE = 5

# Timeout for curl inside the namespace (seconds)
CURL_TIMEOUT = 15

# Timeout for the whole proxychains-tun process
PROC_TIMEOUT = 25

# Binary location
BINARY = str(Path(__file__).parent.parent / "target" / "release" / "proxychains-tun")

# Target URL to fetch through each proxy
TARGET_URL = "http://example.com"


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


def fetch_lines(protocol: str) -> list[str]:
    """Download the proxy list for a protocol and return non-empty lines."""
    url = f"{BASE_URL}/{protocol}.txt"
    print(f"\nFetching {protocol} list from {url} ...", flush=True)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "proxychains-tun-e2e/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            content = resp.read().decode("utf-8", errors="replace")
        lines = [l.strip() for l in content.splitlines() if l.strip()]
        print(f"  Got {len(lines)} entries", flush=True)
        return lines
    except URLError as e:
        print(f"  ERROR fetching {protocol}: {e}", flush=True)
        return []


def vmess_addr(uri: str) -> Optional[str]:
    """Extract 'add' field from a vmess:// URI for display."""
    try:
        rest = uri.removeprefix("vmess://").split("#")[0].strip("/")
        decoded = base64.urlsafe_b64decode(rest + "==").decode("utf-8", errors="replace")
        obj = json.loads(decoded)
        return str(obj.get("add", "?"))
    except Exception:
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

        if result.returncode == 0 and result.stdout.strip() in ("200", "301", "302"):
            stats.add(ProxyResult(protocol, uri, True, elapsed))
        else:
            err = (result.stderr or result.stdout or "").strip().splitlines()
            last_err = err[-1] if err else f"exit={result.returncode}"
            stats.add(ProxyResult(protocol, uri, False, elapsed, last_err[:120]))
    except subprocess.TimeoutExpired:
        stats.add(ProxyResult(protocol, uri, False, PROC_TIMEOUT, "timeout"))
    except Exception as e:
        stats.add(ProxyResult(protocol, uri, False, 0.0, str(e)[:120]))
    finally:
        Path(conf_path).unlink(missing_ok=True)


def sample(lines: list[str], n: int) -> list[str]:
    """Return up to n evenly-spaced entries from lines."""
    if not lines:
        return []
    if len(lines) <= n:
        return lines
    step = len(lines) // n
    return [lines[i * step] for i in range(n)]


def main() -> None:
    if not Path(BINARY).exists():
        print(f"ERROR: binary not found at {BINARY}", file=sys.stderr)
        print("Run: cargo build --release", file=sys.stderr)
        sys.exit(1)

    stats = Stats()

    # Protocol → filename in the wiki
    protocols = [
        ("vmess",    "vmess"),
        ("vless",    "vless"),
        ("trojan",   "trojan"),
        ("ss",       "ss"),
        ("hy2",      "hy2"),
        ("tuic",     "tuic"),
    ]

    for label, filename in protocols:
        lines = fetch_lines(filename)
        proxies = sample(lines, SAMPLE_SIZE)
        if not proxies:
            print(f"  No {label} proxies available, skipping", flush=True)
            continue

        print(f"\nTesting {len(proxies)} {label} proxies:", flush=True)
        for uri in proxies:
            run_proxy(label, uri, stats)

    stats.summary()


if __name__ == "__main__":
    main()

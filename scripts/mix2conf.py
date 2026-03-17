#!/usr/bin/env python3
"""
Read a mix.txt proxy list and print supported proxy URIs, one per line.
Strips #fragment labels and deduplicates by (scheme, host, port).

Usage:
    python3 mix2conf.py mix.txt
    python3 mix2conf.py mix.txt >> proxychains.conf
"""

import sys
import base64
import json
from urllib.parse import urlsplit

SUPPORTED = {"ss", "trojan", "vless", "vmess"}


def host_port_of(uri: str) -> tuple[str, str] | None:
    """Return (host, port) from a URI for deduplication, or None on failure."""
    scheme, _, rest = uri.partition("://")
    if scheme == "vmess":
        b64 = rest.rstrip("/")
        for pad in (b64, b64 + "=="):
            for dec in (base64.urlsafe_b64decode, base64.b64decode):
                try:
                    obj = json.loads(dec(pad))
                    return obj.get("add", ""), str(obj.get("port", ""))
                except Exception:
                    pass
        return None
    # strip query and fragment, find last @ then last :
    bare = rest.split("?")[0]
    at = bare.rfind("@")
    hostport = bare[at + 1 :] if at >= 0 else bare
    colon = hostport.rfind(":")
    if colon < 0:
        return None
    return hostport[:colon], hostport[colon + 1 :]


def main() -> None:
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <mix.txt>", file=sys.stderr)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        lines = f.read().decode("utf-8", errors="replace").splitlines()

    seen: set[tuple[str, str, str]] = set()
    skipped = 0

    for raw in lines:
        line = raw.strip()
        if not line or "://" not in line:
            continue

        scheme = line.split("://")[0].lower()
        if scheme not in SUPPORTED:
            skipped += 1
            continue

        # strip fragment label
        uri = line.split("#")[0].rstrip()

        key_parts = host_port_of(uri)
        if key_parts is None:
            skipped += 1
            continue

        key = (scheme, key_parts[0], key_parts[1])
        if key in seen:
            continue
        seen.add(key)

        print(uri)

    print(
        f"# {len(seen)} unique proxies, {skipped} skipped",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()

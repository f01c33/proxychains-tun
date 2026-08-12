#!/usr/bin/env python3
"""
Read a mix.txt proxy list and print supported proxy URIs, one per line.
Strips #fragment labels and deduplicates by (scheme, host, port).

Usage:
    python3 mix2conf.py mix.txt
    python3 mix2conf.py mix.txt >> proxychains.conf
"""

import re
import sys
import base64
import json
from urllib.parse import urlsplit
import html

SUPPORTED = {"ss", "trojan", "vless", "vmess"}

# Shadowsocks userinfo must decode from base64 to "cipher:password" (containing ":"),
# or be a literal "cipher:password" pair.  UUID-format share-links (no cipher prefix)
# are VLESS/VMess URIs mislabelled as ss:// — skip them.
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _is_valid_ss_userinfo(userinfo: str) -> bool:
    """Return True if *userinfo* is a plausible Shadowsocks credential.

    Rejects:
    - UUID-format strings (VLESS/VMess URIs mislabelled as ss://)
    - Base64-encoded JSON (VMess share-links with ss:// prefix)
    """
    if not userinfo:
        return False
    # Literal cipher:password form
    if ":" in userinfo:
        return True
    # UUID with no cipher — not a valid SS URI
    if _UUID_RE.match(userinfo):
        return False
    # Try base64-decode; accept only if result looks like "cipher:password"
    # and not like a JSON object (VMess share-link mislabelled as ss://).
    for pad in (userinfo, userinfo + "=="):
        for dec in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = dec(pad).decode("utf-8", errors="replace")
                if decoded.startswith("{"):
                    return False  # JSON → VMess, not SS
                if ":" in decoded:
                    return True
            except Exception:
                pass
    return False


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
        raw = f.read().decode("utf-8", errors="replace")
    # Normalise HTML line breaks (ebrasha-style files pack multiple URIs per line)
    raw = re.sub(r"<br\s*/?>", "\n", raw, flags=re.IGNORECASE)
    lines = raw.splitlines()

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

        # Reject UUID-format ss:// URIs (VLESS/VMess links mislabelled as ss://)
        if scheme == "ss":
            at = uri.find("@")
            userinfo = uri[len("ss://"):at] if at > 0 else ""
            if not _is_valid_ss_userinfo(userinfo):
                skipped += 1
                continue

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

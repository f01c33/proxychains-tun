#!/usr/bin/env bash
# Local mixed-chain permutation matrix for proxychains-tun.
#
# Tests every ordered pair of protocol hops through the REAL release binary
# against LOCAL real servers (Xray-core: vmess/vless/trojan/ss; sing-box:
# hysteria2/tuic/hysteria1).  Each chain relays curl to a local HTTP echo
# returning a known token; the token coming back proves the full chain's data
# path works.
#
# Chain semantics (mirrors matrix_real.sh):
#   * QUIC protocols (hy2/tuic/hy1) open their own UDP transport, so they can
#     only be the FIRST hop.  A QUIC hop later in the chain is a NEGATIVE
#     test: the preceding hop's TCP connect to the UDP-only server must fail
#     fast with no bypass (the token must NOT come back).
#   * Every other ordered pair (TCP-only hops in any order, QUIC first ->
#     TCP last) must relay the token.
#
# Requires the local lab: external/xray/config.json + external/sing-box.json.
#
# Usage: bash scripts/proxy/matrix_local.sh

set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/../../target/release/proxychains-tun"
CURL="$(command -v curl || echo /usr/bin/curl)"
UUID="6873ada6-be81-4e69-818a-699552ab63e2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; sed -i "/echotest.lan/d" /etc/hosts' EXIT
PASS=0; FAIL=0; NEG=0

# Local HTTP echo returning a fixed token.
TOKEN="perm-chain-ok-$(date +%s)"
python3 - "$TOKEN" > /tmp/matrix_echo.log 2>&1 <<'PYEOF' &
import http.server, socketserver, sys
TOKEN = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = TOKEN.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
srv = socketserver.TCPServer(("127.0.0.1", 29091), H)
srv.serve_forever()
PYEOF
ECHO_PID=$!
sleep 1

# The chain target resolves on the host (last hop uses the host resolver) to
# the local echo.
echo "127.0.0.1 echotest.lan" >> /etc/hosts
SITE="http://echotest.lan:29091/"

b64() { python3 -c "import base64,sys;print(base64.urlsafe_b64encode(sys.argv[1].encode()).decode().rstrip('='))" "$1"; }

vmess_uri="vmess://$(b64 "{\"v\":\"2\",\"ps\":\"local-vmess\",\"add\":\"127.0.0.1\",\"port\":\"24001\",\"id\":\"$UUID\",\"aid\":\"0\",\"net\":\"tcp\",\"type\":\"none\",\"host\":\"\",\"path\":\"\",\"tls\":\"\",\"scy\":\"aes-128-gcm\"}")"
vless_uri="vless://$UUID@127.0.0.1:24002?type=tcp&security=none"
trojan_uri="trojan://test-password-1@127.0.0.1:24003?type=tcp&security=none"
ss_aes_uri="ss://$(b64 'aes-128-gcm:test-password-2')@127.0.0.1:24004"
ss_chacha_uri="ss://$(b64 'chacha20-ietf-poly1305:test-password-3')@127.0.0.1:24005"
hy2_uri="hy2://hy2-pass-1@127.0.0.1:24401?insecure=1&sni=localhost"
tuic_uri="tuic://$UUID:tuic-pass-1@127.0.0.1:24402?congestion-controller=bbr&insecure=1&sni=localhost"
hy1_uri="hy://hysteria-auth-1@127.0.0.1:24403?obfs=xplus&insecure=1&sni=localhost"

# Protocol label | URI | is_quic
PROTOCOLS="vmess|$vmess_uri|no
vless|$vless_uri|no
trojan|$trojan_uri|no
ss-aes|$ss_aes_uri|no
ss-chacha|$ss_chacha_uri|no
hy2|$hy2_uri|yes
tuic|$tuic_uri|yes
hy1|$hy1_uri|yes"

run_chain() { # run_chain <first_uri> <last_uri> -> 0 if the token came back
  local conf="$TMP/c.conf"
  {
    echo "strict_chain"
    echo "remote_dns_subnet 198"
    echo "tcp_connect_time_out 8000"
    echo "[ProxyList]"
    echo "$1"
    echo "$2"
  } > "$conf"
  local out
  out=$("$BIN" -f "$conf" -l error -- "$CURL" -sS --max-time 15 "$SITE" 2>/dev/null)
  [ "$out" = "$TOKEN" ]
}

firsts=(); lasts=()
while IFS='|' read -r label uri quic; do
  [ -n "$label" ] || continue
  firsts+=("$label|$uri|$quic"); lasts+=("$label|$uri|$quic")
done <<< "$PROTOCOLS"

for f in "${firsts[@]}"; do
  fl="${f%%|*}"; rest="${f#*|}"; fu="${rest%%|*}"; fq="${rest#*|}"
  for l in "${lasts[@]}"; do
    ll="${l%%|*}"; rest2="${l#*|}"; lu="${rest2%%|*}"; lq="${rest2#*|}"

    if [ "$lq" = "yes" ]; then
      # QUIC as a non-first hop: negative test — must fail with no bypass.
      if run_chain "$fu" "$lu"; then
        echo "chain $fl -> $ll NEG-FAIL (token relayed — BYPASS!)"; FAIL=$((FAIL+1))
      else
        echo "chain $fl -> $ll neg-ok (no bypass)"; NEG=$((NEG+1))
      fi
    else
      if run_chain "$fu" "$lu"; then
        echo "chain $fl -> $ll PASS"; PASS=$((PASS+1))
      else
        echo "chain $fl -> $ll FAIL"; FAIL=$((FAIL+1))
      fi
    fi
  done
done

kill "$ECHO_PID" 2>/dev/null

echo
echo "== local matrix done: PASS=$PASS NEG-OK=$NEG FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]

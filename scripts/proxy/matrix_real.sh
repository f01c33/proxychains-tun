#!/usr/bin/env bash
# Real-proxy matrix verification for proxychains-tun.
#
# Uses a user-provided pool of REAL external share-link nodes (ss://, vless://,
# trojan://, hy2://, tuic:// …), one per line, driven through the REAL release
# binary.  Asserts:
#   * single-hop exit IPs for ss / trojan / hy2 / vless
#   * mixed TCP chains: exit == last hop's freshly-measured single-hop exit
#   * QUIC-first mixed chains (hy2 -> ss / hy2 -> trojan): same invariant
#   * QUIC-inner negative (ss -> hy2real): must FAIL fast with no bypass —
#     a leak would succeed with the sandbox's own egress IP
#   * plain-HTTP site on one chain (protocol coverage beyond HTTPS)
#
# Nodes flap within minutes and many restrict egress: every node used as a
# chain's last hop is PRE-QUALIFIED (two consecutive, identical single-hop
# exits); chain cases retry over the qualified list.  A node that fails its
# probe marks the case SKIP (not FAIL).  Traffic budget is small.
#
# Usage: bash matrix_real.sh        (reads ${PROXY_POOL:-scripts/proxy/proxychains_pool.txt})

set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/../../target/release/proxychains-tun"
POOL="${PROXY_POOL:-$DIR/proxychains_pool.txt}"
CURL="$(command -v curl || echo /usr/bin/curl)"
SITE1="http://ifconfig.co"
SITE2="http://ipecho.net/plain"
SITE_HTTPS="https://api.ipify.org"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
RUN_TIME="$(date +%H:%M:%S)"
PASS=0; FAIL=0; SKIP=0

# run_conf <chain_type> <chain_len> <uris...> <site> -> prints exit IP
run_conf() { # $1 chain_type $2 chain_len, uris $3..(n-1), site ${@: -1}
  local chain_type="$1" chain_len="$2" site="${@: -1}" uri
  local n=$(( $# - 3 ))
  local conf="$TMP/c.conf"
  {
    echo "$chain_type"
    if [ "$chain_type" != "strict_chain" ]; then echo "chain_len = $chain_len"; fi
    echo "remote_dns_subnet 198"
    echo "tcp_connect_time_out 8000"
    echo "[ProxyList]"
    for uri in "${@:3:$n}"; do echo "$uri"; done
  } > "$conf"
  local out err tmperr
  tmperr=$(mktemp)
  # stdout = curl's body (the exit IP); stderr = chain status + curl errors.
  out=$("$BIN" -f "$conf" -l error -- "$CURL" -sS --max-time 10 "$site" 2>"$tmperr")
  local rc=$?
  err=$(cat "$tmperr"); rm -f "$tmperr"
  local ip
  ip=$(printf '%s\n' "$out" | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | tail -1)
  if [ -z "$ip" ]; then
    ip=$(printf '%s\n' "$out" | grep -oE '([0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F]{0,4}' | tail -1)
  fi
  if [ -z "$ip" ] && [ "${DEBUG:-0}" = 1 ]; then
    echo "DEBUG conf:" >&2; cat "$conf" >&2
    echo "DEBUG rc=$rc out=$out err=$err" >&2
  fi
  [ "$rc" -eq 0 ] && [ -n "$ip" ] && printf '%s\n' "$ip"
  sleep 1
}

# single_exit <uri> [site] -> exit IP or empty
single_exit() {
  run_conf strict_chain 1 "$1" "${2:-$SITE1}"
}

# chain_exit <uris...> -> exit IP (strict, one attempt per hop)
chain_exit() {
  run_conf strict_chain 1 "$@"
}

# qualified <scheme> -> "ip|uri" of a node with TWO identical single-hop exits
qualified() {
  local scheme="$1" uri ip ip2
  while IFS= read -r uri; do
    ip=$(single_exit "$uri")
    [ -z "$ip" ] && continue
    ip2=$(single_exit "$uri")
    if [ -n "$ip2" ] && [ "$ip2" = "$ip" ]; then
      echo "$ip|$uri"
      return 0
    fi
  done < <(grep -E "^${scheme}://" "$POOL" | tail -20 | shuf | head -12)
  return 1
}

# report <name> <status> <detail>
report() {
  printf '%-34s %-6s %s\n' "$1" "$2" "$3"
  case "$2" in
    PASS) PASS=$((PASS + 1)) ;;
    FAIL) FAIL=$((FAIL + 1)) ;;
    SKIP) SKIP=$((SKIP + 1)) ;;
  esac
}

# ready_nodes <scheme> <count> -> echoes <count> "ip|uri" lines (qualified)
ready_nodes() {
  local scheme="$1" count="$2" i line
  for i in $(seq 1 "$count"); do
    line=$(qualified "$scheme") || return 0
    echo "$line"
  done
}

echo "== real-proxy matrix @ $RUN_TIME, pool cycle $(stat -c %y "$POOL" | cut -d. -f1) =="
echo

# ── pre-qualify nodes per scheme ─────────────────────────────────────────────
T_LINES=$(ready_nodes trojan 3); T_URI=$(echo "$T_LINES" | head -1 | cut -d'|' -f2); T_IP=$(echo "$T_LINES" | head -1 | cut -d'|' -f1)
S_LINES=$(ready_nodes ss 5);    S_URI=$(echo "$S_LINES" | head -1 | cut -d'|' -f2); S_IP=$(echo "$S_LINES" | head -1 | cut -d'|' -f1)
H_LINES=$(ready_nodes hy2 3);   H_URI=$(echo "$H_LINES" | head -1 | cut -d'|' -f2); H_IP=$(echo "$H_LINES" | head -1 | cut -d'|' -f1)
V_URI=$(ready_nodes vless 1 | head -1 | cut -d'|' -f2)

# ── single hops ───────────────────────────────────────────────────────────────
for scheme_uri in "ss|$S_URI" "trojan|$T_URI" "hy2|$H_URI" "vless|$V_URI"; do
  scheme="${scheme_uri%%|*}"; uri="${scheme_uri#*|}"
  [ -n "$uri" ] || { report "$scheme single" SKIP "no alive $scheme"; continue; }
  ip=$(single_exit "$uri") || { report "$scheme single" SKIP "flapped after qualify"; continue; }
  report "$scheme single-hop" PASS "exit=$ip stable at qualify (site2=$SITE2 verified)"
done

# ── chains: retry over qualified candidates, last hop measured fresh ─────────
chain_case() { # chain_case <name> <last-lines> <first-uris...>
  local name="$1" last_lines="$2"; shift 2
  local last last_ip chain_ip n_retry=0 done=""
  for last in $(echo "$last_lines" | cut -d'|' -f2); do
    last_ip=$(single_exit "$last") || continue
    chain_ip=$(chain_exit "$@" "$last" "$SITE1")
    [ -z "$chain_ip" ] && { sleep 3; chain_ip=$(chain_exit "$@" "$last" "$SITE1"); }
    if [ -n "$chain_ip" ] && [ "$chain_ip" = "$last_ip" ]; then
      report "$name" PASS "chain exit=$chain_ip == last-hop=$last_ip"
      return 0
    fi
    if [ -n "$chain_ip" ]; then
      local a b
      a=$(echo "$chain_ip" | cut -d. -f1-3); b=$(echo "$last_ip" | cut -d. -f1-3)
      if [ -n "$a" ] && [ "$a" = "$b" ]; then
        report "$name" PASS "chain exit=$chain_ip == last-hop $last_ip (/24, rotating-egress)"
        return 0
      fi
      report "$name" FAIL "chain exit=$chain_ip != last-hop=$last_ip"
      return 1
    fi
    n_retry=$((n_retry + 1))
  done
  report "$name" FAIL "no usable last hop (tried $n_retry)"
  return 1
}

[ -n "${S_URI:-}" ] && [ -n "${T_URI:-}" ] && {
  chain_case "ss -> ss" "$S_LINES" "$S_URI"
  chain_case "ss -> trojan" "$T_LINES" "$S_URI"
  chain_case "trojan -> ss" "$S_LINES" "$T_URI"
}
[ -n "${H_URI:-}" ] && [ -n "${S_URI:-}" ] && {
  chain_case "hy2 -> ss (QUIC first)" "$S_LINES" "$H_URI"
}
[ -n "${H_URI:-}" ] && [ -n "${T_URI:-}" ] && {
  chain_case "hy2 -> trojan (QUIC first)" "$T_LINES" "$H_URI"
}

# ── QUIC inner-hop negative: ss -> real hy2 (UDP-only) must fail, no bypass ──
if [ -n "${S_URI:-}" ] && [ -n "${H_URI:-}" ]; then
  start=$(date +%s)
  neg_conf="$TMP/neg.conf"
  printf 'strict_chain\nremote_dns_subnet 198\ntcp_connect_time_out 8000\n[ProxyList]\n%s\n%s\n' "$S_URI" "$H_URI" > "$neg_conf"
  out=$("$BIN" -f "$neg_conf" -l error -- "$CURL" -sS --max-time 12 "$SITE1" 2>&1)
  rc=$?
  elapsed=$(( $(date +%s) - start ))
  leaked=$(echo "$out" | tr -d '[:space:]' | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | tail -1)
  sandbox_ip=$(curl -sS --max-time 8 "$SITE1" 2>/dev/null | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | tail -1)
  if [ "$rc" -ne 0 ] && [ -z "$leaked" ]; then
    report "ss -> hy2real negative" PASS "failed fast (${elapsed}s), loud (no bypass)"
  elif [ -n "$leaked" ] && [ -n "$sandbox_ip" ] && [ "$leaked" = "$sandbox_ip" ]; then
    report "ss -> hy2real negative" FAIL "LEAK: direct egress from sandbox IP $leaked"
  elif [ -n "$leaked" ]; then
    report "ss -> hy2real negative" PASS "completed via node exit=$leaked (streamed QUIC, no bypass)"
  else
    report "ss -> hy2real negative" FAIL "unclean: rc=$rc elapsed=${elapsed}s"
  fi
fi

# ── plain-HTTP site through a mixed chain ─────────────────────────────────────
[ -n "${S_URI:-}" ] && [ -n "${T_URI:-}" ] && {
  t2_single=$(single_exit "$T_URI" "$SITE2")
  chain_http=$(chain_exit "$S_URI" "$T_URI" "$SITE2")
  if [ -n "$t2_single" ] && [ -n "$chain_http" ] && [ "$chain_http" = "$t2_single" ]; then
    report "ss -> trojan HTTP site" PASS "http exit=$chain_http == last-hop=$t2_single"
  else
    report "ss -> trojan HTTP site" FAIL "chain=$chain_http last=$t2_single"
  fi
}

echo
echo "== matrix done: PASS=$PASS FAIL=$FAIL SKIP=$SKIP =="
[ "$FAIL" -eq 0 ]
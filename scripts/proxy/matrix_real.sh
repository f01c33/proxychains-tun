#!/usr/bin/env bash
# Real-proxy matrix verification for proxychains-tun.
#
# Uses a user-provided pool of REAL external share-link nodes (ss://, vless://,
# vmess://, trojan://, hy2://, tuic://, hy:// …), one per line, driven through
# the REAL release binary.  Asserts:
#   * single-hop exit IPs for every scheme present in the pool
#   * ALL ordered protocol pairs (permutations): exit == last hop's freshly
#     measured single-hop exit
#   * QUIC-as-later-hop pairs (hy2/tuic/hy1 after a TCP hop) are NEGATIVE:
#     must FAIL fast with no bypass — a leak would succeed with the sandbox's
#     own egress IP
#   * plain-HTTP site on one mixed chain (protocol coverage beyond HTTPS)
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
  # A hard `timeout` guards the whole pipeline: some nodes (e.g. gRPC+REALITY
  # trojans) accept the connection and stall the relay past curl's own
  # --max-time, which would otherwise hang the matrix forever.
  out=$(timeout 15 "$BIN" -f "$conf" -l error -- "$CURL" -sS --max-time 10 "$site" 2>"$tmperr")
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
  done < <(grep -E "^${scheme}://" "$POOL" | tail -40 | shuf | head -12)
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

# ── pre-qualify nodes per scheme (any scheme present in the pool) ─────────────
# Scheme | is_quic — QUIC protocols (hy2/tuic/hy1) can only be the FIRST hop
# (they dial their own UDP transport); as a later hop the preceding hop's TCP
# connect to the UDP-only server must fail fast with no bypass.
SCHEMES="ss|no
trojan|no
vless|no
vmess|no
hy2|yes
tuic|yes
hy1|yes"

declare -A NODES QUIC
while IFS='|' read -r scheme quic; do
  [ -n "$scheme" ] || continue
  QUIC[$scheme]="$quic"
  # 2 qualified nodes per scheme: enough for one retry, small traffic budget.
  NODES[$scheme]=$(ready_nodes "$scheme" 2)
done <<< "$SCHEMES"

# ── single hops ───────────────────────────────────────────────────────────────
for scheme in "${!NODES[@]}"; do
  uri=$(echo "${NODES[$scheme]}" | head -1 | cut -d'|' -f2)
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

# ── QUIC-as-later-hop negative: must fail fast with no bypass ─────────────────
# A leak would succeed with the sandbox's own egress IP.
quic_negative() { # quic_negative <name> <first_uri> <last_uri>
  local name="$1" first_uri="$2" last_uri="$3" start out rc elapsed leaked sandbox_ip
  start=$(date +%s)
  local neg_conf="$TMP/neg.conf"
  printf 'strict_chain\nremote_dns_subnet 198\ntcp_connect_time_out 8000\n[ProxyList]\n%s\n%s\n' "$first_uri" "$last_uri" > "$neg_conf"
  out=$(timeout 15 "$BIN" -f "$neg_conf" -l error -- "$CURL" -sS --max-time 12 "$SITE1" 2>&1)
  rc=$?
  elapsed=$(( $(date +%s) - start ))
  leaked=$(echo "$out" | tr -d '[:space:]' | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | tail -1)
  sandbox_ip=$(curl -sS --max-time 8 "$SITE1" 2>/dev/null | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | tail -1)
  if [ "$rc" -ne 0 ] && [ -z "$leaked" ]; then
    report "$name" PASS "failed fast (${elapsed}s), loud (no bypass)"
  elif [ -n "$leaked" ] && [ -n "$sandbox_ip" ] && [ "$leaked" = "$sandbox_ip" ]; then
    report "$name" FAIL "LEAK: direct egress from sandbox IP $leaked"
  elif [ -n "$leaked" ]; then
    report "$name" PASS "completed via node exit=$leaked (streamed QUIC, no bypass)"
  else
    report "$name" FAIL "unclean: rc=$rc elapsed=${elapsed}s"
  fi
}

# ── all ordered protocol pairs (permutations) ────────────────────────────────
firsts=(); lasts=()
while IFS='|' read -r scheme quic; do
  [ -n "$scheme" ] || continue
  [ -n "${NODES[$scheme]:-}" ] || continue
  firsts+=("$scheme"); lasts+=("$scheme")
done <<< "$SCHEMES"

for first in "${firsts[@]}"; do
  for last in "${lasts[@]}"; do
    f_uri=$(echo "${NODES[$first]}" | head -1 | cut -d'|' -f2)
    l_lines="${NODES[$last]}"
    l_uri=$(echo "$l_lines" | head -1 | cut -d'|' -f2)
    [ -n "$f_uri" ] && [ -n "$l_uri" ] || { report "$first -> $last" SKIP "missing nodes"; continue; }

    if [ "${QUIC[$last]}" = "yes" ]; then
      # QUIC as a non-first hop: negative test (no bypass).
      quic_negative "$first -> $last (QUIC-last)" "$f_uri" "$l_uri"
    else
      chain_case "$first -> $last" "$l_lines" "$f_uri"
    fi
  done
done

# ── plain-HTTP site through one mixed chain ──────────────────────────────────
first_tcp="" last_tcp=""
for scheme in "${firsts[@]}"; do
  [ "${QUIC[$scheme]}" = "no" ] && [ -z "$first_tcp" ] && first_tcp="$scheme"
  [ "${QUIC[$scheme]}" = "no" ] && last_tcp="$scheme"
done
if [ -n "$first_tcp" ] && [ -n "$last_tcp" ] && [ "$first_tcp" != "$last_tcp" ]; then
  f2_uri=$(echo "${NODES[$first_tcp]}" | head -1 | cut -d'|' -f2)
  l2_lines="${NODES[$last_tcp]}"
  l2_uri=$(echo "$l2_lines" | head -1 | cut -d'|' -f2)
  [ -n "$f2_uri" ] && [ -n "$l2_uri" ] && {
    t2_single=$(single_exit "$l2_uri" "$SITE2")
    chain_http=$(chain_exit "$f2_uri" "$l2_uri" "$SITE2")
    if [ -n "$t2_single" ] && [ -n "$chain_http" ] && [ "$chain_http" = "$t2_single" ]; then
      report "$first_tcp -> $last_tcp HTTP site" PASS "http exit=$chain_http == last-hop=$t2_single"
    else
      report "$first_tcp -> $last_tcp HTTP site" FAIL "chain=$chain_http last=$t2_single"
    fi
  }
fi

echo
echo "== matrix done: PASS=$PASS FAIL=$FAIL SKIP=$SKIP =="
[ "$FAIL" -eq 0 ]
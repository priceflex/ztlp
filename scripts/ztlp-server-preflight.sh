#!/usr/bin/env bash
set -euo pipefail

# ZTLP server-side preflight validation
# Runs infra checks that should be green before Steve tests on phone.

NS_HOST="${NS_HOST:-34.217.62.46}"
RELAY_HOST="${RELAY_HOST:-34.219.64.205}"
GATEWAY_HOST="${GATEWAY_HOST:-44.246.33.34}"
# SEC-212 review: the bootstrap server's Rails/Puma listener is plain HTTP on
# port 3000 (see its health check and Puma config), so an HTTPS default targets
# a port that does not serve TLS and turns a healthy deployment red whenever
# BOOTSTRAP_TOKEN is set. There is no known HTTPS endpoint; operators must
# supply one via BOOTSTRAP_API. Keep the HTTPS-only restriction (SEC-222) and
# require the operator to point at a working HTTPS endpoint explicitly.
BOOTSTRAP_API="${BOOTSTRAP_API-}"
BOOTSTRAP_TOKEN="${BOOTSTRAP_TOKEN-}"
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)

# SEC-105..108: All check output (port checks, gateway logs, NS query, and
# the token-authenticated benchmark API response) used to be written to
# predictable shared /tmp paths with inherited permissions. Any local user
# could preplant a symlink to redirect the truncating writes, and a permissive
# umask could expose the benchmark response (device logs + identifiers).
# Everything now lives in one operator-owned private directory removed by an
# exit trap.
WORK_DIR=$(mktemp -d)
chmod 700 "$WORK_DIR"
cleanup() {
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

FAILS=0
WARNS=0

section() {
  echo
  echo -e "${BLUE}== $1 ==${NC}"
}

pass() {
  echo -e "${GREEN}PASS${NC} $1"
}

warn() {
  echo -e "${YELLOW}WARN${NC} $1"
  WARNS=$((WARNS + 1))
}

fail() {
  echo -e "${RED}FAIL${NC} $1"
  FAILS=$((FAILS + 1))
}

run_ssh() {
  local host="$1"
  shift
  ssh "${SSH_OPTS[@]}" "ubuntu@${host}" "$@"
}

section "NS checks (${NS_HOST})"
if run_ssh "$NS_HOST" "docker ps --filter name=ztlp-ns --format '{{.Names}} {{.Status}} {{.Ports}}'" >"$WORK_DIR/ns_status.txt" 2>"$WORK_DIR/ns_err.txt"; then
  cat "$WORK_DIR/ns_status.txt"
  if grep -q 'ztlp-ns Up' "$WORK_DIR/ns_status.txt"; then
    pass "NS container is running"
  else
    fail "NS container is not running"
  fi
else
  fail "Cannot SSH to NS host"
fi

if run_ssh "$NS_HOST" "docker inspect ztlp-ns --format '{{range .Config.Env}}{{println .}}{{end}}'" >"$WORK_DIR/ns_env.txt" 2>/dev/null; then
  grep -q 'ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false' "$WORK_DIR/ns_env.txt" && pass "NS registration auth disabled for current bootstrap path" || fail "NS registration auth flag missing"
  grep -q "ZTLP_NS_RELAY_RECORDS=name=${RELAY_NAME:-example-relay}," "$WORK_DIR/ns_env.txt" && pass "NS relay record typo fixed" || fail "NS relay record still wrong"
fi

if run_ssh "$NS_HOST" "docker logs ztlp-ns --tail 20 2>&1" >"$WORK_DIR/ns_logs.txt" 2>/dev/null; then
  grep -q "Seeded relay: ${RELAY_NAME:-example-relay}" "$WORK_DIR/ns_logs.txt" && pass "NS seeded relay record on startup" || warn "Did not see relay seeding in recent NS logs"
fi

section "Relay checks (${RELAY_HOST})"
if run_ssh "$RELAY_HOST" "docker ps --filter name=ztlp-relay --format '{{.Names}} {{.Image}} {{.Status}}'" >"$WORK_DIR/relay_status.txt" 2>"$WORK_DIR/relay_err.txt"; then
  cat "$WORK_DIR/relay_status.txt"
  grep -q 'ztlp-relay .* Up' "$WORK_DIR/relay_status.txt" && pass "Relay container is running" || fail "Relay container is not running"
else
  fail "Cannot SSH to relay host"
fi

if run_ssh "$RELAY_HOST" "docker logs ztlp-relay --since 2m 2>&1" >"$WORK_DIR/relay_logs.txt" 2>/dev/null; then
  if grep -q 'Registered dynamic gateway' "$WORK_DIR/relay_logs.txt"; then
    pass "Relay is receiving gateway registrations"
  else
    fail "Relay is not seeing fresh gateway registrations"
  fi
fi

section "Gateway checks (${GATEWAY_HOST})"
if run_ssh "$GATEWAY_HOST" "docker ps --filter name=ztlp-gateway --format '{{.Names}} {{.Image}} {{.Status}}'" >"$WORK_DIR/gw_status.txt" 2>"$WORK_DIR/gw_err.txt"; then
  cat "$WORK_DIR/gw_status.txt"
  grep -q 'ztlp-gateway .* Up' "$WORK_DIR/gw_status.txt" && pass "Gateway container is running" || fail "Gateway container is not running"
else
  fail "Cannot SSH to gateway host"
fi

if run_ssh "$GATEWAY_HOST" "docker inspect ztlp-gateway --format '{{.HostConfig.NetworkMode}}'" >"$WORK_DIR/gw_net.txt" 2>/dev/null; then
  cat "$WORK_DIR/gw_net.txt"
  grep -qx 'host' "$WORK_DIR/gw_net.txt" && pass "Gateway uses host networking" || fail "Gateway is not using host networking"
fi

if run_ssh "$GATEWAY_HOST" "docker exec ztlp-gateway /app/bin/ztlp_gateway rpc \"IO.inspect({ZtlpGateway.Config.get(:ns_server_host), ZtlpGateway.Config.get(:ns_server_port)})\"" >"$WORK_DIR/gw_ns_rpc.txt" 2>/dev/null; then
  cat "$WORK_DIR/gw_ns_rpc.txt"
  grep -q '{{172, 26, 13, 85}, 23096}' "$WORK_DIR/gw_ns_rpc.txt" && pass "Gateway runtime NS config is correct" || fail "Gateway runtime NS config is wrong"
else
  fail "Could not query gateway runtime NS config"
fi

if run_ssh "$GATEWAY_HOST" "for p in 8080 8180; do timeout 2 bash -lc '</dev/tcp/127.0.0.1/'\"\$p\"'' && echo PORT:\$p:OK || echo PORT:\$p:FAIL; done" >"$WORK_DIR/gw_ports.txt" 2>/dev/null; then
  cat "$WORK_DIR/gw_ports.txt"
  grep -q 'PORT:8080:OK' "$WORK_DIR/gw_ports.txt" && pass "Gateway can reach backend 127.0.0.1:8080" || fail "Gateway cannot reach backend 127.0.0.1:8080"
  grep -q 'PORT:8180:OK' "$WORK_DIR/gw_ports.txt" && pass "Gateway can reach backend 127.0.0.1:8180" || fail "Gateway cannot reach backend 127.0.0.1:8180"
fi

if run_ssh "$GATEWAY_HOST" "docker logs ztlp-gateway --since 10m 2>&1" >"$WORK_DIR/gw_logs.txt" 2>/dev/null; then
  if grep -q 'Backend connect failed: {:connect_failed, :econnrefused}' "$WORK_DIR/gw_logs.txt"; then
    fail "Gateway still shows backend econnrefused in recent logs"
  else
    pass "No backend econnrefused seen in recent gateway logs"
  fi

  if grep -q 'send_queue already overloaded' "$WORK_DIR/gw_logs.txt"; then
    fail "Gateway still rejecting mux streams due to send_queue overload"
  else
    pass "No send_queue overload rejections seen in recent gateway logs"
  fi

  if grep -q 'Sent msg2' "$WORK_DIR/gw_logs.txt"; then
    pass "Gateway is actively completing handshake step msg2"
  else
    warn "No recent handshake activity observed"
  fi
fi

section "Gateway -> NS UDP synthetic query"
if run_ssh "$GATEWAY_HOST" "docker exec ztlp-gateway /app/bin/ztlp_gateway rpc \"{:ok, sock} = :gen_udp.open(0, [:binary, active: false]); name = \\\"test\\\"; packet = <<0x01, byte_size(name)::16, name::binary, 0x02::8>>; :gen_udp.send(sock, {172,26,13,85}, 23096, packet); result = :gen_udp.recv(sock, 0, 3000); :gen_udp.close(sock); IO.inspect(result)\"" >"$WORK_DIR/ns_query.txt" 2>/dev/null; then
  cat "$WORK_DIR/ns_query.txt"
  grep -q '{:ok,' "$WORK_DIR/ns_query.txt" && pass "Gateway can query NS over UDP" || fail "Gateway could not query NS over UDP"
else
  fail "Synthetic gateway->NS query failed"
fi

section "Bootstrap benchmark API"
# SEC-222 (CWE-319): reject non-HTTPS endpoints before sending the bearer
# credential; a plaintext segment would expose it to on-path observers.
# SEC-212 review: there is no default HTTPS endpoint (the bootstrap Rails/Puma
# listener is plain HTTP on port 3000), so the check requires an explicit
# BOOTSTRAP_API override instead of guessing a URL that cannot work.
if [[ -z "${BOOTSTRAP_API}" ]]; then
  warn "BOOTSTRAP_API not set, skipping benchmark API check (the bootstrap server's Rails/Puma listener is plain HTTP on port 3000; set BOOTSTRAP_API to a working HTTPS endpoint to enable this check)"
elif [[ "${BOOTSTRAP_API}" != https://* ]]; then
  fail "BOOTSTRAP_API must use HTTPS (refusing to send bearer token over plaintext): ${BOOTSTRAP_API}"
elif [[ -z "${BOOTSTRAP_TOKEN-}" ]]; then
  warn "BOOTSTRAP_TOKEN not set, skipping benchmark API check"
elif curl --proto '=https' -fsS -H "Authorization: Bearer ${BOOTSTRAP_TOKEN}" "$BOOTSTRAP_API" >"$WORK_DIR/bench_api.json" 2>"$WORK_DIR/bench_api.err"; then
  pass "Bootstrap benchmark API reachable"
  # SEC-108: read the response from the private working directory (passed as
  # argv so no predictable shared path is ever opened).
  python3 - "$WORK_DIR/bench_api.json" <<'PY'
import json, sys
obj=json.load(open(sys.argv[1]))
items=obj if isinstance(obj,list) else obj.get('benchmarks') or obj.get('data') or obj
if isinstance(items,dict): items=[items]
print(f"recent_records={len(items)}")
for b in items[:3]:
    print(f"id={b.get('id')} score={b.get('benchmarks_passed')}/{b.get('benchmarks_total')} err={b.get('error_details')} logs={'yes' if (b.get('device_logs') or '') else 'no'} gw={b.get('gateway_address')}")
PY
else
  fail "Bootstrap benchmark API unreachable"
fi

section "Summary"
echo "warnings=${WARNS} failures=${FAILS}"
if [[ "$FAILS" -eq 0 ]]; then
  echo -e "${GREEN}PRECHECK GREEN${NC} server-side stack is ready for phone testing"
  exit 0
else
  echo -e "${RED}PRECHECK RED${NC} fix the failures above before phone testing"
  exit 1
fi

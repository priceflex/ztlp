#!/usr/bin/env bash
set -euo pipefail

ROOT=${ROOT:-/home/trs/ztlp}
MAC=${MAC:-stevenprice@10.78.72.234}
PHONE_UDID=${PHONE_UDID:-39659E7B-0554-518C-94B1-094391466C12}
GATEWAY=${GATEWAY:-ubuntu@44.246.33.34}
RELAY=${RELAY:-ubuntu@34.219.64.205}
OUT_BASE=${OUT_BASE:-$ROOT/captures}
STAMP=${STAMP:-$(date -u +%Y%m%d-%H%M%S)}
OUT="$OUT_BASE/vault-$STAMP"
SINCE=${SINCE:-15m}
TCPDUMP_SECONDS=${TCPDUMP_SECONDS:-0}

mkdir -p "$OUT"
echo "capture_dir=$OUT"
date -u +%FT%TZ > "$OUT/capture-start-utc.txt"

# SEC-104: Do not use predictable shared /tmp paths on the remote hosts.
# Another local user could preplant a symlink there and redirect this
# operator's truncating writes into a different file. Each remote command
# creates a private directory with mktemp -d, keeps all diagnostic artifacts
# inside it, and removes it (exit trap) after the data is streamed back.
# Phone app-group log via the Mac: copy status + phone log in one session.
ssh "$MAC" "set -eu
REMOTE_TMP=\$(mktemp -d)
chmod 700 \"\$REMOTE_TMP\"
trap 'rm -rf \"\$REMOTE_TMP\"' EXIT
xcrun devicectl device copy from --device '$PHONE_UDID' --domain-type appGroupDataContainer --domain-identifier group.com.ztlp.shared --source ztlp.log --destination \"\$REMOTE_TMP/ztlp-phone.log\" > \"\$REMOTE_TMP/devcopy.out\" 2>&1
echo COPY_STATUS=\$?
cat \"\$REMOTE_TMP/devcopy.out\"
if [ -f \"\$REMOTE_TMP/ztlp-phone.log\" ]; then
  echo '-----BEGIN PHONE LOG-----'
  cat \"\$REMOTE_TMP/ztlp-phone.log\"
fi" > "$OUT/phone-copy.txt" 2>&1 || true
# Split the phone log out of the capture for the summary step.
# The marker starts with dashes, so `--` is required to stop grep treating
# it as an option (SEC-XX review: without it the check always fails and the
# phone log is never extracted).
if grep -q -- '-----BEGIN PHONE LOG-----' "$OUT/phone-copy.txt" 2>/dev/null; then
  sed -n '/-----BEGIN PHONE LOG-----/,$p' "$OUT/phone-copy.txt" | sed '1d' > "$OUT/ztlp-phone.log"
fi

# Server logs. Do not restart anything here.
ssh "$GATEWAY" "docker logs --since '$SINCE' ztlp-gateway 2>&1" > "$OUT/gateway.log" 2>&1 || true
ssh "$RELAY" "docker logs --since '$SINCE' ztlp-relay 2>&1" > "$OUT/relay.log" 2>&1 || true

if [[ "$TCPDUMP_SECONDS" != "0" ]]; then
  # SEC-104: tcpdump writes into a private remote directory created with
  # mktemp -d; the pcap is streamed back over the same session and the
  # directory removed by an exit trap. No predictable shared /tmp paths.
  # SEC-XX: `timeout` exits 124 when the requested duration elapses — under
  # remote `set -e` that aborted the shell before base64 ran, and `2>&1`
  # mixed tcpdump diagnostics into the encoded payload. Handle 124 as the
  # expected stop condition and keep diagnostics out of the encoded stream.
  ssh "$GATEWAY" "set -u
REMOTE_TMP=\$(mktemp -d)
chmod 700 \"\$REMOTE_TMP\"
trap 'rm -rf \"\$REMOTE_TMP\"' EXIT
sudo timeout $TCPDUMP_SECONDS tcpdump -i any -n -tttt -s 200 udp port 23097 -w \"\$REMOTE_TMP/gw.pcap\" 2>\"\$REMOTE_TMP/tcpdump.err\"
rc=\$?
if [ \"\$rc\" -ne 0 ] && [ \"\$rc\" -ne 124 ]; then
  echo \"tcpdump failed rc=\$rc\" >&2
  cat \"\$REMOTE_TMP/tcpdump.err\" >&2
fi
if [ -s \"\$REMOTE_TMP/gw.pcap\" ]; then
  cat \"\$REMOTE_TMP/gw.pcap\" | base64
fi" > "$OUT/gateway-tcpdump.b64" 2>"$OUT/gateway-tcpdump.err" || true
  if [[ -s "$OUT/gateway-tcpdump.b64" ]]; then
    base64 -d "$OUT/gateway-tcpdump.b64" > "$OUT/ztlp-gw-vault.pcap" 2>/dev/null || true
    rm -f "$OUT/gateway-tcpdump.b64"
  fi
  ssh "$RELAY" "set -u
REMOTE_TMP=\$(mktemp -d)
chmod 700 \"\$REMOTE_TMP\"
trap 'rm -rf \"\$REMOTE_TMP\"' EXIT
sudo timeout $TCPDUMP_SECONDS tcpdump -i any -n -tttt -s 200 udp port 23095 -w \"\$REMOTE_TMP/relay.pcap\" 2>\"\$REMOTE_TMP/tcpdump.err\"
rc=\$?
if [ \"\$rc\" -ne 0 ] && [ \"\$rc\" -ne 124 ]; then
  echo \"tcpdump failed rc=\$rc\" >&2
  cat \"\$REMOTE_TMP/tcpdump.err\" >&2
fi
if [ -s \"\$REMOTE_TMP/relay.pcap\" ]; then
  cat \"\$REMOTE_TMP/relay.pcap\" | base64
fi" > "$OUT/relay-tcpdump.b64" 2>"$OUT/relay-tcpdump.err" || true
  if [[ -s "$OUT/relay-tcpdump.b64" ]]; then
    base64 -d "$OUT/relay-tcpdump.b64" > "$OUT/ztlp-relay-vault.pcap" 2>/dev/null || true
    rm -f "$OUT/relay-tcpdump.b64"
  fi
fi

python3 - "$OUT" > "$OUT/summary.txt" <<'PY'
import sys,re, pathlib
out=pathlib.Path(sys.argv[1])
phone=(out/'ztlp-phone.log').read_text(errors='ignore') if (out/'ztlp-phone.log').exists() else ''
gw=(out/'gateway.log').read_text(errors='ignore') if (out/'gateway.log').exists() else ''
patterns={
 'phone_wk': r'WKWebView', 'phone_wk_fail': r'WKWebView .*failed', 'phone_dns': r'Rust fd dns responder wrote response',
 'phone_open': r'RouterAction send OpenStream', 'phone_close': r'RouterAction send CloseStream',
 'phone_rwnd16': r'Advertised rwnd=16', 'phone_rwnd12': r'Advertised rwnd=12', 'phone_rwnd8': r'Advertised rwnd=8', 'phone_rwnd4': r'Advertised rwnd=4',
 'phone_reconnect': r'Reconnect', 'phone_vpn': r'VPN status changed', 'phone_bench_ok': r'Benchmark upload complete', 'phone_bench_fail': r'Benchmark upload failed',
 'gw_open': r'FRAME_OPEN', 'gw_close': r'FRAME_CLOSE', 'gw_ack_rwnd': r'CLIENT_ACK .*rwnd=', 'gw_rto': r'RTO retransmit', 'gw_stall': r'STALL', 'gw_overload': r'send_queue already overloaded|queue=6\d{3,}'
}
for name,pat in patterns.items():
    text=phone if name.startswith('phone') else gw
    print(f'{name}={len(re.findall(pat,text))}')
qs=[int(m.group(1)) for m in re.finditer(r'queue=(\d+)', gw)]
print('gw_queue_max=' + (str(max(qs)) if qs else 'NA'))
for title,text,pat in [('recent_phone_failures',phone,r'WKWebView|Benchmark .*failed|VPN status changed|Session health|Advertised rwnd='),('recent_gateway_close',gw,r'FRAME_CLOSE|FRAME_OPEN|CLIENT_ACK .*rwnd=|Backpressure|STALL|RTO')]:
    print('\n## '+title)
    lines=[l for l in text.splitlines() if re.search(pat,l)]
    for l in lines[-80:]: print(l[:1000])
PY

echo "summary=$OUT/summary.txt"

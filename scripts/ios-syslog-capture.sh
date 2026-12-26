#!/usr/bin/env bash
set -euo pipefail

# SEC-212 (CWE-377): the collector PID is now captured directly from the
# backgrounding shell ($!) into a shell variable and NEVER recovered from
# a mutable file. Another local user who could replace a PID file in a
# shared directory can no longer redirect cleanup's kill to an unrelated
# operator process. The remote work dir is a fresh private mktemp -d
# directory (mode 700) removed by a remote exit trap.

MAC_HOST="${MAC_HOST:-stevenprice@10.78.72.234}"
UDID="${UDID:-00008130-000255C11A88001C}"
REMOTE_PMD3="${REMOTE_PMD3:-/Users/stevenprice/Library/Python/3.9/bin/pymobiledevice3}"
DURATION="${1:-180}"

ssh "$MAC_HOST" "set -eu
umask 077
REMOTE_TMP=\$(mktemp -d)
chmod 700 \"\$REMOTE_TMP\"
trap 'rm -rf \"\$REMOTE_TMP\"' EXIT
REMOTE_RAW=\"\$REMOTE_TMP/ztlp-ios-syslog.raw.log\"
REMOTE_FILTERED=\"\$REMOTE_TMP/ztlp-ios-syslog.filtered.log\"
# SEC-212 fix: start the collector directly (no extra subshell layer) so \$!
# captures the collector's own PID, not a wrapper subshell's. A wrapper exits
# immediately, leaving the real collector running and holding open log files
# after the kill window.
# Greptile #1 fix: REMOTE_PMD3, UDID, and DURATION are local values that must
# expand locally before being sent to the remote shell.  The previous
# '\$REMOTE_PMD3' form sent a literal '\$REMOTE_PMD3' string to the remote
# side, so it tried to execute a command named '\$REMOTE_PMD3' and sleep
# rejected '\$DURATION'.  These three values now expand here; remote-only
# variables remain escaped.
'$REMOTE_PMD3' --no-color syslog live --udid '$UDID' --out \"\$REMOTE_RAW\" --label \\
    -ei 'ztlp|networkextension|packet tunnel|packettunnel|nesession|neagent|nehelper|nesm|vpn|jetsam|memorystatus|crash|exception|watchdog|termination|terminated|runningboard|assertion|com\\\\.ztlp|ZTLPTunnel' \\
    > \"\$REMOTE_FILTERED\" 2>&1 &
COLLECTOR_PID=\$!
echo 'Started iOS syslog capture'
echo 'PID='\"\$COLLECTOR_PID\"
echo 'RAW='\"\$REMOTE_RAW\"
echo 'FILTERED='\"\$REMOTE_FILTERED\"
sleep '$DURATION'
# Stop the collector itself and wait for it before the trap removes the
# directory, so no collector is left holding open log files.
if kill -0 \"\$COLLECTOR_PID\" 2>/dev/null; then kill \"\$COLLECTOR_PID\" 2>/dev/null || true; fi
wait \"\$COLLECTOR_PID\" 2>/dev/null || true
echo '--- filtered tail ---'
tail -n 220 \"\$REMOTE_FILTERED\" || true"

echo "Remote capture finished (private temp dir on $MAC_HOST removed on exit)."

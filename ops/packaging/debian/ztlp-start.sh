#!/bin/sh
# ──────────────────────────────────────────────────────────────────────
# ZTLP release startup wrapper (installed by the Debian packages).
#
# SEC-65: The Mix-generated release startup scripts consume RELEASE_COOKIE
# from the environment, but the packaged templates fall back to a
# build-time cookie baked into the release. This wrapper makes the
# installation-specific cookie authoritative:
#
#   1. If RELEASE_COOKIE_FILE is set and readable, its (first-line)
#      contents REPLACE RELEASE_COOKIE before the release starts.
#   2. If RELEASE_COOKIE_FILE is set but cannot be read, startup FAILS
#      (fail closed) — a cookie obtained from the public build artifact
#      must never authenticate to an installed daemon.
#   3. If RELEASE_COOKIE_FILE is unset, a warning is printed and the
#      environment/component override is used as before.
#
# Usage (as the release's bin script):  ztlp-start.sh <component> [args...]
#   e.g. /usr/lib/ztlp/relay/bin/ztlp_relay foreground
# ──────────────────────────────────────────────────────────────────────
set -eu

COOKIE_FILE="${RELEASE_COOKIE_FILE:-}"

if [ -n "$COOKIE_FILE" ]; then
    if [ ! -r "$COOKIE_FILE" ]; then
        echo "FATAL: RELEASE_COOKIE_FILE=$COOKIE_FILE is not readable; refusing to start with the packaged build-time cookie" >&2
        exit 1
    fi
    # Take only the first line (cookie files may end with a newline).
    COOKIE_CONTENT=$(head -n 1 "$COOKIE_FILE")
    if [ -z "$COOKIE_CONTENT" ]; then
        echo "FATAL: RELEASE_COOKIE_FILE=$COOKIE_FILE is empty; refusing to start" >&2
        exit 1
    fi
    RELEASE_COOKIE="$COOKIE_CONTENT"
    export RELEASE_COOKIE
else
    echo "WARNING: RELEASE_COOKIE_FILE is not set; using component/environment cookie override (set RELEASE_COOKIE_FILE in the service unit for installation-specific authentication)" >&2
fi

# Hand off to the real release startup script with the same arguments.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Load the sibling settings file written by packaging (build-deb.sh records
# ZTLP_RELEASE_BIN=<component> here). Without it the wrapper falls through to
# the generic `ztlp_start` / `$1` candidates below, which do not exist in a
# packaged release, so every packaged service fails to start.
if [ -f "$SCRIPT_DIR/ztlp-start.env" ]; then
    . "$SCRIPT_DIR/ztlp-start.env"
fi
REAL="$SCRIPT_DIR/${ZTLP_RELEASE_BIN:-ztlp_start}"
if [ ! -x "$REAL" ]; then
    # Mix release layout: bin/<app> is a wrapper around bin/<app>_start.
    for candidate in "${ZTLP_RELEASE_BIN:-}" "${1:-}"; do
        [ -n "$candidate" ] || continue
        base=$(basename "$candidate")
        if [ -x "$SCRIPT_DIR/${base}_start" ]; then
            REAL="$SCRIPT_DIR/${base}_start"
            break
        fi
    done
fi
if [ ! -x "$REAL" ]; then
    echo "FATAL: cannot locate release startup script in $SCRIPT_DIR" >&2
    exit 1
fi

exec "$REAL" "$@"
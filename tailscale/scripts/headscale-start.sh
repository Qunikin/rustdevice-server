#!/usr/bin/env bash
# Start the user-mode Headscale control server (listen 0.0.0.0:8080) and wait for /health.
# Idempotent. Secrets stay in tailscale/runtime/ (0600); nothing sensitive is printed.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077

[ -x "$HS_BIN" ] || { echo "ERROR: missing $HS_BIN" >&2; exit 1; }
[ -f "$HS_CONFIG" ] || { echo "ERROR: missing $HS_CONFIG" >&2; exit 1; }
mkdir -p "$TS_RUNTIME"
chmod 700 "$TS_RUNTIME"

if [ -f "$HS_PID_FILE" ] && kill -0 "$(cat "$HS_PID_FILE")" 2>/dev/null; then
  echo "headscale already running pid=$(cat "$HS_PID_FILE")"
else
  rm -f "$HS_PID_FILE"
  nohup "$HS_BIN" serve -c "$HS_CONFIG" >>"$HS_LOG" 2>&1 &
  echo $! >"$HS_PID_FILE"
  echo "headscale started pid=$(cat "$HS_PID_FILE") config=$HS_CONFIG log=$HS_LOG"
fi

for _ in $(seq 1 40); do
  if curl -fsS -m 1 "$HS_HEALTH_URL" >/dev/null 2>&1; then
    chmod 600 "$TS_RUNTIME"/db.sqlite* 2>/dev/null || true
    chmod 600 "$HS_CONFIG" 2>/dev/null || true
    echo "headscale health: ok ($HS_HEALTH_URL)"
    exit 0
  fi
  sleep 0.5
done
echo "ERROR: headscale health check failed; see $HS_LOG" >&2
exit 1

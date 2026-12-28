#!/usr/bin/env bash
# Stop the local Headscale started by scripts/headscale-start.sh.
# Only touches the PID recorded in tailscale/runtime/headscale.pid, and only if it is headscale.
set -euo pipefail
. "$(dirname "$0")/env.sh"

if [ ! -f "$HS_PID_FILE" ]; then
  echo "headscale not running (no pid file)"
  exit 0
fi
pid="$(cat "$HS_PID_FILE" 2>/dev/null || true)"
if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
  rm -f "$HS_PID_FILE"
  echo "headscale not running (stale pid file removed)"
  exit 0
fi
cmd="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)"
case "$cmd" in
  *headscale*serve*) ;;
  *) echo "refusing to kill pid=$pid: not our headscale ($cmd)" >&2; exit 1 ;;
esac
kill "$pid" 2>/dev/null || true
for _ in $(seq 1 20); do
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.25
done
if kill -0 "$pid" 2>/dev/null; then
  echo "headscale still running pid=$pid after SIGTERM" >&2
  exit 1
fi
rm -f "$HS_PID_FILE" "$HS_SOCKET"
echo "headscale stopped (pid=$pid)"

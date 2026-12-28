#!/usr/bin/env bash
# Stop the userspace tailscaled started by scripts/host-start.sh.
# Only touches the PID recorded in tailscale/runtime/tailscaled/tailscaled.pid.
set -euo pipefail
. "$(dirname "$0")/env.sh"

if [ -S "$TS_SOCKET" ]; then
  "$TAILSCALE" --socket="$TS_SOCKET" down 2>/dev/null || true
fi
if [ ! -f "$TS_PID_FILE" ]; then
  echo "tailscaled not running (no pid file)"
  exit 0
fi
pid="$(cat "$TS_PID_FILE" 2>/dev/null || true)"
if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
  rm -f "$TS_PID_FILE"
  echo "tailscaled not running (stale pid file removed)"
  exit 0
fi
cmd="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)"
case "$cmd" in
  *tailscaled*userspace-networking*) ;;
  *) echo "refusing to kill pid=$pid: not our userspace tailscaled ($cmd)" >&2; exit 1 ;;
esac
kill "$pid" 2>/dev/null || true
for _ in $(seq 1 20); do
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.25
done
if kill -0 "$pid" 2>/dev/null; then
  echo "tailscaled still running pid=$pid after SIGTERM" >&2
  exit 1
fi
rm -f "$TS_PID_FILE" "$TS_SOCKET"
echo "tailscaled stopped (pid=$pid)"

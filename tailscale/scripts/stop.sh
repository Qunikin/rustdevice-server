#!/usr/bin/env bash
# Stop the local tailnet component started by tailscale/scripts/*:
#   - a root kernel-TUN tailscaled (if root-start.sh was used; may need sudo to stop)
#   - the userspace tailscaled
#   - headscale
# Does NOT touch RustDevice hub / hbbs / hbbr / bridge / DSH or any other service.
set -euo pipefail
. "$(dirname "$0")/env.sh"
HERE="$(dirname "$0")"

ROOT_RUN="$TS_RUNTIME/tailscaled-root"
ROOT_PID="$ROOT_RUN/tailscaled.pid"
if [ -f "$ROOT_PID" ] && kill -0 "$(cat "$ROOT_PID")" 2>/dev/null; then
  rpid="$(cat "$ROOT_PID")"
  if kill "$rpid" 2>/dev/null; then
    for _ in $(seq 1 20); do kill -0 "$rpid" 2>/dev/null || break; sleep 0.25; done
    if kill -0 "$rpid" 2>/dev/null; then
      echo "kernel-TUN tailscaled pid=$rpid did not stop; try: sudo kill $rpid" >&2
    else
      rm -f "$ROOT_PID" "$ROOT_RUN/tailscaled.sock"
      echo "stopped kernel-TUN tailscaled (pid=$rpid)"
    fi
  else
    echo "kernel-TUN tailscaled is running as root (pid=$rpid); stop it with: sudo kill $rpid" >&2
  fi
fi

"$HERE/host-stop.sh" || true
"$HERE/headscale-stop.sh" || true

#!/usr/bin/env bash
# Ping a tailnet peer from the host via the local tailscaled socket.
# Usage: scripts/ping.sh [peer-ip-or-name]   (default: TS_PING_TARGET, else first peer)
set -euo pipefail
. "$(dirname "$0")/env.sh"

[ -S "$TS_SOCKET" ] || { echo "ERROR: tailscaled socket missing; run scripts/host-start.sh" >&2; exit 1; }
target="${1:-${TS_PING_TARGET:-}}"
if [ -z "$target" ]; then
  target="$("$TAILSCALE" --socket="$TS_SOCKET" status --json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for p in (d.get("Peer") or {}).values():
    ips = p.get("TailscaleIPs") or []
    if ips:
        print(ips[0]); break
' 2>/dev/null || true)"
fi
[ -n "$target" ] || { echo "ERROR: no peer found; pass a peer IP or run after the tablet joins" >&2; exit 1; }
echo "tailscale ping $target"
"$TAILSCALE" --socket="$TS_SOCKET" ping -c 3 "$target" 2>&1 || true

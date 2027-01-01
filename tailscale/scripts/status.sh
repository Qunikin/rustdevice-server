#!/usr/bin/env bash
# Status of the local Headscale + userspace Tailscale runtime. Never prints key material.
set -euo pipefail
. "$(dirname "$0")/env.sh"

echo "== headscale =="
if curl -fsS -m 2 "$HS_HEALTH_URL" 2>/dev/null; then echo; else echo "health: DOWN ($HS_HEALTH_URL)"; fi
if [ -f "$HS_PID_FILE" ] && kill -0 "$(cat "$HS_PID_FILE")" 2>/dev/null; then
  echo "pid: $(cat "$HS_PID_FILE")"
else
  echo "pid: not running"
fi
if curl -fsS -m 2 "$HS_HEALTH_URL" >/dev/null 2>&1; then
  "$HS_BIN" -c "$HS_CONFIG" nodes list -o json 2>/dev/null | python3 -c '
import json, sys
nodes = json.load(sys.stdin)
if not nodes:
    print("nodes: (none)")
for n in nodes:
    print("node: %-18s %-16s online=%-5s user=%s" % (
        n.get("given_name") or n.get("name"), ",".join(n.get("ip_addresses") or []),
        str(n.get("online")), (n.get("user") or {}).get("name")))
' || echo "nodes: (query failed)"
fi

echo "== host tailscale =="
# Root kernel-TUN instance (scripts/root-start.sh) uses a separate socket; prefer it if active.
ACTIVE_SOCKET="$TS_SOCKET"
ROOT_PID_FILE="$TS_RUNTIME/tailscaled-root/tailscaled.pid"
ROOT_SOCKET="$TS_RUNTIME/tailscaled-root/tailscaled.sock"
if [ -f "$ROOT_PID_FILE" ] && kill -0 "$(cat "$ROOT_PID_FILE")" 2>/dev/null && [ -S "$ROOT_SOCKET" ]; then
  ACTIVE_SOCKET="$ROOT_SOCKET"
  echo "mode: kernel TUN (root instance, pid=$(cat "$ROOT_PID_FILE"))"
elif [ -S "$TS_SOCKET" ]; then
  echo "mode: userspace-networking"
fi
if [ -S "$ACTIVE_SOCKET" ]; then
  "$TAILSCALE" --socket="$ACTIVE_SOCKET" status --json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("BackendState:", d.get("BackendState"), "| Health:", d.get("Health"))
s = d.get("Self") or {}
print("self: %s %s online=%s" % (s.get("HostName"), s.get("TailscaleIPs"), s.get("Online")))
for p in (d.get("Peer") or {}).values():
    print("peer: %s %s online=%s relay=%s curAddr=%s" % (
        p.get("HostName"), p.get("TailscaleIPs"), p.get("Online"), p.get("Relay"), p.get("CurAddr")))
' || echo "tailscale status: failed"
  echo "ipv4: $("$TAILSCALE" --socket="$ACTIVE_SOCKET" ip -4 2>/dev/null | head -1)"
  echo "-- serve --"
  "$TAILSCALE" --socket="$ACTIVE_SOCKET" serve status 2>&1 | sed -n '1,20p' || true
else
  echo "tailscaled: socket missing ($TS_SOCKET)"
fi

echo "== local sockets =="
ss -ltnp 2>/dev/null | grep -E ':(2111|9091|2114|2115|2116|2117|2118|2119|2120|21123|47984|47989|47990|48010)\b' | awk '{print $4, $6}' | sed -E 's/users:\(\("([^"]+)".*pid=([0-9]+).*/\1 pid=\2/' | sort -u || true
echo "== authkey files (perms only) =="
ls -l "$TS_RUNTIME"/authkey-*.txt 2>/dev/null | awk '{print $1, $NF}' || true

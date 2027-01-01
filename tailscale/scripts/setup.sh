#!/usr/bin/env bash
# One-shot local setup for the RustDevice 0.5.3-F tailnet component
# (Headscale control server + Tailscale host client in userspace mode).
#
# Usage:
#   tailscale/scripts/setup.sh [--host-ip IP] [--no-fetch] [--no-start]
#
# Steps:
#   1. fetch pinned binaries into tailscale/bin if missing (rustdevice-server/scripts/fetch-tailscale.sh)
#   2. render tailscale/runtime/headscale-config.yaml from config/headscale-config.example.yaml
#   3. start headscale, create user + reusable preauth keys (0600), start tailscaled userspace,
#      join the tailnet as "rustdevice-host" and publish the RustDevice/Sunshine TCP ports.
#
# This is user-mode only: no root, no systemd, no system DNS/firewall changes.
# Kernel TUN (needs one-off sudo) is opt-in: tailscale/scripts/root-start.sh, see docs/tailscale.md.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077
HERE="$(dirname "$0")"

HOST_IP=""
DO_FETCH=1
DO_START=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --host-ip) HOST_IP="${2:?--host-ip requires an IPv4 address}"; shift 2 ;;
    --no-fetch) DO_FETCH=0; shift ;;
    --no-start) DO_START=0; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$HOST_IP" ]; then
  HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}' || true)"
fi
if [ -z "$HOST_IP" ]; then
  HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
if ! [[ "$HOST_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "ERROR: cannot determine a LAN IPv4; pass --host-ip <address> (must be reachable by the tablet)" >&2
  exit 1
fi
echo "host LAN IP (control server): $HOST_IP"

# 1. binaries
if [ "$DO_FETCH" -eq 1 ] && { [ ! -x "$HS_BIN" ] || [ ! -x "$TAILSCALED" ] || [ ! -x "$TAILSCALE" ]; }; then
  echo "fetching pinned headscale/tailscale binaries into $TS_BIN ..."
  if ! "$ROOT/scripts/fetch-tailscale.sh" --dest "$TS_BIN"; then
    echo "ERROR: fetch failed. On networks where github.com release downloads time out, retry with FETCH_GITHUB_API=1." >&2
    exit 1
  fi
fi
[ -x "$HS_BIN" ] || { echo "ERROR: missing $HS_BIN; run scripts/fetch-tailscale.sh --dest $TS_BIN" >&2; exit 1; }
[ -x "$TAILSCALED" ] || { echo "ERROR: missing $TAILSCALED; run scripts/fetch-tailscale.sh --dest $TS_BIN" >&2; exit 1; }
[ -x "$TAILSCALE" ] || { echo "ERROR: missing $TAILSCALE; run scripts/fetch-tailscale.sh --dest $TS_BIN" >&2; exit 1; }

# 2. runtime config
mkdir -p "$TS_RUNTIME" "$TS_RUN" "$TS_STATE"
chmod 700 "$TS_RUNTIME" "$TS_RUN" "$TS_STATE"
TEMPLATE="$TS_HOME/config/headscale-config.example.yaml"
[ -f "$TEMPLATE" ] || { echo "ERROR: missing $TEMPLATE" >&2; exit 1; }
if [ -f "$HS_CONFIG" ]; then
  echo "keeping existing $HS_CONFIG (delete it to re-render with a different host IP)"
else
  sed -e "s#__HOST_IP__#${HOST_IP}#g" -e "s#__RUNTIME_DIR__#${TS_RUNTIME}#g" "$TEMPLATE" >"$HS_CONFIG"
  chmod 600 "$HS_CONFIG"
  echo "rendered $HS_CONFIG (server_url http://${HOST_IP}:2111)"
fi

# 3. start
if [ "$DO_START" -eq 1 ]; then
  "$HERE/headscale-start.sh"
  "$HERE/keygen.sh"
  "$HERE/host-start.sh"
  "$HERE/serve-start.sh" >"$TS_RUNTIME/serve.log" 2>&1 || { echo "ERROR: serve-start failed; see $TS_RUNTIME/serve.log" >&2; exit 1; }
  echo "serve forwards:"
  "$TAILSCALE" --socket="$TS_SOCKET" serve status 2>&1 | grep -E '^\|-- tcp://[0-9]' | sed 's/^/  /' || true
else
  echo "config rendered only (--no-start). Start with:"
  echo "  $HERE/headscale-start.sh && $HERE/keygen.sh && $HERE/host-start.sh && $HERE/serve-start.sh"
fi

echo
echo "control server : http://${HOST_IP}:2111  (tablet: custom control server URL)"
echo "authkey files  : $TS_RUNTIME/authkey-host.txt, $TS_RUNTIME/authkey-tablet.txt (0600; never print/commit)"
echo "tablet APK     : run scripts/fetch-tailscale.sh --apk  (pinned 1.106.7)"
echo "status         : $HERE/status.sh"
echo "stop           : $HERE/stop.sh"
echo "docs           : docs/tailscale.md"
echo "Note: userspace tailscaled has no tailscale0; inbound is TCP-only via tailscale serve."

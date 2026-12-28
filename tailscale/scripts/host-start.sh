#!/usr/bin/env bash
# Start tailscaled in USERSPACE mode (no root, no /dev/net/tun, no system config) and join the
# local Headscale tailnet as "rustdevice-host". Prints only non-sensitive status.
#
# Inbound note: userspace networking cannot receive raw tailnet connections on arbitrary ports;
# use scripts/serve-start.sh (tailscale serve --tcp) to publish local TCP services on the
# host's tailnet 100.x address.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077

[ -x "$TAILSCALED" ] || { echo "ERROR: missing $TAILSCALED" >&2; exit 1; }
[ -x "$TAILSCALE" ] || { echo "ERROR: missing $TAILSCALE" >&2; exit 1; }
[ -s "$TS_AUTHKEY_FILE" ] || { echo "ERROR: missing preauth key file $TS_AUTHKEY_FILE (run scripts/keygen.sh first)" >&2; exit 1; }
chmod 600 "$TS_AUTHKEY_FILE" 2>/dev/null || true
curl -fsS -m 2 "$HS_HEALTH_URL" >/dev/null 2>&1 || { echo "ERROR: headscale not healthy at $HS_HEALTH_URL; run scripts/headscale-start.sh first" >&2; exit 1; }

mkdir -p "$TS_RUN" "$TS_STATE"
chmod 700 "$TS_RUN" "$TS_STATE"

if [ -f "$TS_PID_FILE" ] && kill -0 "$(cat "$TS_PID_FILE")" 2>/dev/null && [ -S "$TS_SOCKET" ]; then
  echo "tailscaled already running pid=$(cat "$TS_PID_FILE")"
else
  rm -f "$TS_PID_FILE" "$TS_SOCKET"
  nohup "$TAILSCALED" \
    --tun=userspace-networking \
    --socket="$TS_SOCKET" \
    --statedir="$TS_STATE" \
    --port=41641 \
    >>"$TS_LOG" 2>&1 &
  echo $! >"$TS_PID_FILE"
  echo "tailscaled started pid=$(cat "$TS_PID_FILE") log=$TS_LOG"
  for _ in $(seq 1 40); do [ -S "$TS_SOCKET" ] && break; sleep 0.25; done
fi
[ -S "$TS_SOCKET" ] || { echo "ERROR: tailscaled socket missing: $TS_SOCKET (see $TS_LOG)" >&2; exit 1; }

state="$("$TAILSCALE" --socket="$TS_SOCKET" status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null || true)"
if [ "$state" = "Running" ]; then
  echo "tailscale already up (BackendState=Running)"
else
  echo "tailscale up: login-server=$TS_CTL_URL hostname=$TS_HOSTNAME authkey=file:$TS_AUTHKEY_FILE (not printed)"
  # --auth-key=file:... keeps key material out of argv; --accept-dns=false avoids touching host DNS.
  if ! "$TAILSCALE" --socket="$TS_SOCKET" up \
      --login-server="$TS_CTL_URL" \
      --auth-key="file:$TS_AUTHKEY_FILE" \
      --hostname="$TS_HOSTNAME" \
      --accept-dns=false \
      --reset; then
    echo "ERROR: tailscale up failed; see $TS_LOG" >&2
    exit 1
  fi
fi

ipv4=""
for _ in $(seq 1 40); do
  ipv4="$("$TAILSCALE" --socket="$TS_SOCKET" ip -4 2>/dev/null | head -1 || true)"
  [ -n "$ipv4" ] && break
  sleep 0.25
done
[ -n "$ipv4" ] || { echo "ERROR: no tailnet IPv4 assigned yet; see $TS_LOG" >&2; exit 1; }
echo "tailnet IPv4: $ipv4"
"$TAILSCALE" --socket="$TS_SOCKET" status --peers=false 2>/dev/null | sed -n '1,6p' || true

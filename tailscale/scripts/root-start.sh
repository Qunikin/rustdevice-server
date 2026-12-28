#!/usr/bin/env bash
# Kernel-TUN alternative for the host (NOT executed during 0.5.3-F validation; needs one-off sudo from the user).
#
# Why: userspace-networking tailscaled has no tailscale0 interface, so ONLY TCP is reachable
# inbound (via `tailscale serve --tcp`). Kernel TUN gives a real tailscale0 with 100.64.0.1 and
# lets local 0.0.0.0 TCP+UDP services (hbbs UDP 21116, RustDevice UDP 34381, Sunshine video
# UDP 47998-48000, DERP, ...) be reached over the tailnet directly.
#
# Run (user must type the sudo password; the agent does not):
#   sudo bash scripts/root-start.sh
#
# What it does (idempotent):
#   1. stops the userspace tailscaled (if running) and keeps its state untouched;
#   2. copies the userspace tailscaled state ONCE into tailscale/runtime/tailscaled-root/state
#      so the node keeps its identity / tailnet IP 100.64.0.1 (same machine+node key);
#   3. starts `tailscaled --tun=tailscale0 --socket=... --statedir=...` as root;
#   4. brings the tailnet up with the same login-server/hostname/authkey file (never printed);
#   5. prints status; existing `tailscale serve` forwards stay in the state and keep working.
# To revert: `sudo kill $(cat tailscale/runtime/tailscaled-root/tailscaled.pid)` then
#            `scripts/host-start.sh` (userspace instance).
set -euo pipefail
. "$(dirname "$0")/env.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: must run as root: sudo bash $0" >&2
  exit 1
fi
[ -x "$TAILSCALED" ] || { echo "ERROR: missing $TAILSCALED" >&2; exit 1; }
[ -x "$TAILSCALE" ] || { echo "ERROR: missing $TAILSCALE" >&2; exit 1; }
[ -s "$TS_AUTHKEY_FILE" ] || { echo "ERROR: missing preauth key file $TS_AUTHKEY_FILE" >&2; exit 1; }
[ -f "$TS_STATE/tailscaled.state" ] || { echo "ERROR: userspace state missing ($TS_STATE/tailscaled.state); run scripts/host-start.sh once first" >&2; exit 1; }
curl -fsS -m 2 "$HS_HEALTH_URL" >/dev/null 2>&1 || { echo "ERROR: headscale not healthy at $HS_HEALTH_URL" >&2; exit 1; }

ROOT_RUN="$TS_RUNTIME/tailscaled-root"
ROOT_STATE="$ROOT_RUN/state"
ROOT_SOCKET="$ROOT_RUN/tailscaled.sock"
ROOT_PID="$ROOT_RUN/tailscaled.pid"
ROOT_LOG="$ROOT_RUN/tailscaled.log"
mkdir -p "$ROOT_RUN" "$ROOT_STATE"
chmod 700 "$ROOT_RUN" "$ROOT_STATE"
umask 077

start_root_tailscaled() {
  rm -f "$ROOT_PID" "$ROOT_SOCKET"
  # Copy identity/state once; later runs reuse it so the node keeps 100.64.0.1.
  if [ ! -f "$ROOT_STATE/tailscaled.state" ]; then
    cp -a "$TS_STATE/." "$ROOT_STATE/"
    chmod 600 "$ROOT_STATE/tailscaled.state" 2>/dev/null || true
    echo "copied userspace tailscaled state -> $ROOT_STATE (same node identity)"
  fi
  nohup "$TAILSCALED" \
    --tun=tailscale0 \
    --socket="$ROOT_SOCKET" \
    --statedir="$ROOT_STATE" \
    --port=41641 \
    >>"$ROOT_LOG" 2>&1 &
  echo $! >"$ROOT_PID"
  echo "root tailscaled (kernel TUN) started pid=$(cat "$ROOT_PID") log=$ROOT_LOG"
  for _ in $(seq 1 60); do [ -S "$ROOT_SOCKET" ] && break; sleep 0.25; done
  [ -S "$ROOT_SOCKET" ] || { echo "ERROR: root tailscaled socket missing ($ROOT_SOCKET); see $ROOT_LOG" >&2; exit 1; }
}

if [ -f "$ROOT_PID" ] && kill -0 "$(cat "$ROOT_PID")" 2>/dev/null && [ -S "$ROOT_SOCKET" ]; then
  echo "root tailscaled already running pid=$(cat "$ROOT_PID")"
else
  # Stop the userspace instance cleanly so only one node connection exists. Its state is kept.
  if [ -f "$TS_PID_FILE" ] && kill -0 "$(cat "$TS_PID_FILE")" 2>/dev/null; then
    upid="$(cat "$TS_PID_FILE")"
    ucmd="$(tr '\0' ' ' <"/proc/$upid/cmdline" 2>/dev/null || true)"
    case "$ucmd" in
      *tailscaled*userspace-networking*)
        [ -S "$TS_SOCKET" ] && "$TAILSCALE" --socket="$TS_SOCKET" down 2>/dev/null || true
        kill "$upid" 2>/dev/null || true
        for _ in $(seq 1 20); do kill -0 "$upid" 2>/dev/null || break; sleep 0.25; done
        if kill -0 "$upid" 2>/dev/null; then
          echo "ERROR: userspace tailscaled pid=$upid did not stop; not starting a second instance" >&2
          exit 1
        fi
        rm -f "$TS_PID_FILE" "$TS_SOCKET"
        echo "stopped userspace tailscaled (pid=$upid); its state stays at $TS_STATE"
        ;;
      *)
        echo "ERROR: pid=$upid in $TS_PID_FILE is not our userspace tailscaled; refusing to stop it" >&2
        exit 1
        ;;
    esac
  fi
  start_root_tailscaled
fi

state="$("$TAILSCALE" --socket="$ROOT_SOCKET" status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null || true)"
if [ "$state" = "Running" ]; then
  echo "tailscale already up (root kernel TUN, BackendState=Running)"
else
  echo "tailscale up (kernel TUN; login-server=$TS_CTL_URL hostname=$TS_HOSTNAME authkey=file:$TS_AUTHKEY_FILE, not printed)"
  "$TAILSCALE" --socket="$ROOT_SOCKET" up \
    --login-server="$TS_CTL_URL" \
    --auth-key="file:$TS_AUTHKEY_FILE" \
    --hostname="$TS_HOSTNAME" \
    --accept-dns=false \
    --reset
fi

ipv4=""
for _ in $(seq 1 40); do
  ipv4="$("$TAILSCALE" --socket="$ROOT_SOCKET" ip -4 2>/dev/null | head -1 || true)"
  [ -n "$ipv4" ] && break
  sleep 0.25
done
[ -n "$ipv4" ] || { echo "ERROR: no tailnet IPv4 yet; see $ROOT_LOG" >&2; exit 1; }
echo "kernel TUN tailnet IPv4: $ipv4 (expected 100.64.0.1)"
ip -4 addr show dev tailscale0 2>/dev/null | sed -n '1,3p' || true
echo "--- tailscale status ---"
"$TAILSCALE" --socket="$ROOT_SOCKET" status 2>&1 | sed -n '1,12p' || true
echo "--- serve status (state carried over; forwards should still be listed) ---"
"$TAILSCALE" --socket="$ROOT_SOCKET" serve status 2>&1 | sed -n '1,6p' || true
echo
echo "Kernel TUN is up. Inbound TCP+UDP on 0.0.0.0 services is now reachable via $ipv4"
echo "(e.g. hbbs 21116/UDP+TCP, RustDevice UDP 34381, Sunshine UDP 47998-48000)."
echo "To revert to userspace: sudo kill \$(cat $ROOT_PID) ; then run: scripts/host-start.sh"

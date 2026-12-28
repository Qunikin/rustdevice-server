#!/usr/bin/env bash
# Publish local TCP services on the host's tailnet IP using `tailscale serve --tcp`.
# Needed because userspace-networking tailscaled cannot accept inbound TCP directly on the
# tailnet 100.x address; serve forwards tailnet:PORT -> 127.0.0.1:LOCAL_PORT.
#
# Defaults (override with args, format "PUBLIC:127.0.0.1:LOCAL"):
#   21116 hbbs ID TCP, 21117 hbbr relay, 21118 hbbs websocket, 21122 agent hub,
#   21123 DSH bridge direct listener,
#   47984/47989/47990/48010 Sunshine HTTPS/HTTP/Web UI/control (TCP only; Sunshine video
#   UDP 47998-48000 cannot traverse userspace tailscaled).
# Idempotent: re-running re-registers the same forwards.
set -euo pipefail
. "$(dirname "$0")/env.sh"

[ -S "$TS_SOCKET" ] || { echo "ERROR: tailscaled socket missing; run scripts/host-start.sh first" >&2; exit 1; }
"$TAILSCALE" --socket="$TS_SOCKET" status --json 2>/dev/null | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(0 if s.get("BackendState")=="Running" else 1)' \
  || { echo "ERROR: tailscale is not Running; run scripts/host-start.sh first" >&2; exit 1; }

DEFAULT_MAPPINGS=(
  "21116:127.0.0.1:21116"
  "21117:127.0.0.1:21117"
  "21118:127.0.0.1:21118"
  "21122:127.0.0.1:21122"
  "21123:127.0.0.1:21123"
  "47984:127.0.0.1:47984"
  "47989:127.0.0.1:47989"
  "47990:127.0.0.1:47990"
  "48010:127.0.0.1:48010"
)
mappings=("${DEFAULT_MAPPINGS[@]}")
if [ "$#" -gt 0 ]; then
  mappings=("$@")
fi

for m in "${mappings[@]}"; do
  pub="${m%%:*}"; rest="${m#*:}"; target="$rest"
  echo "serve: tailnet:$pub -> $target"
  "$TAILSCALE" --socket="$TS_SOCKET" serve --bg --tcp="$pub" "tcp://$target"
done

echo "--- serve status ---"
"$TAILSCALE" --socket="$TS_SOCKET" serve status 2>&1 || true

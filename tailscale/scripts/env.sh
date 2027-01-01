#!/usr/bin/env bash
# Shared environment for the optional RustDevice 0.5.3-F tailnet component
# (Headscale control server + Tailscale client in userspace mode).
#
# Default layout (all user-mode; no root, no system services, no system config changes):
#   rustdevice-server/tailscale/
#     bin/        fetched binaries/APK (gitignored; populate with scripts/fetch-tailscale.sh)
#     runtime/    generated config, sqlite, noise keys, preauth keys, tailscaled state (0600; gitignored)
#     config/     headscale-config.example.yaml template
#     scripts/    env.sh + setup/start/stop/keygen/status/serve/ping/root-start scripts
#
# Source this file from the scripts; do not execute it directly.
# Paths can be overridden via environment (RUSTDEVICE_TAILSCALE_HOME, TS_BIN, TS_RUNTIME,
# TS_HOSTNAME, TS_CTL_URL, HS_CONFIG).
_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TS_HOME="${RUSTDEVICE_TAILSCALE_HOME:-$(cd "$_HERE/.." && pwd)}"
ROOT="$(cd "$TS_HOME/.." && pwd)" # rustdevice-server repo root

TS_BIN="${TS_BIN:-$TS_HOME/bin}"
TS_RUNTIME="${TS_RUNTIME:-$TS_HOME/runtime}"

HS_BIN="$TS_BIN/headscale"
HS_CONFIG="${HS_CONFIG:-$TS_RUNTIME/headscale-config.yaml}"
HS_SOCKET="$TS_RUNTIME/headscale.sock"
HS_PID_FILE="$TS_RUNTIME/headscale.pid"
HS_LOG="$TS_RUNTIME/headscale.log"
HS_HEALTH_URL="${HS_HEALTH_URL:-http://127.0.0.1:2111/health}"

TS_DIR="$TS_BIN/tailscale_1.106.6_amd64"
TAILSCALE="$TS_DIR/tailscale"
TAILSCALED="$TS_DIR/tailscaled"
TS_RUN="$TS_RUNTIME/tailscaled"
TS_STATE="$TS_RUN/state"
TS_SOCKET="$TS_RUN/tailscaled.sock"
TS_PID_FILE="$TS_RUN/tailscaled.pid"
TS_LOG="$TS_RUN/tailscaled.log"
TS_HOSTNAME="${TS_HOSTNAME:-rustdevice-host}"
TS_AUTHKEY_FILE="$TS_RUNTIME/authkey-host.txt"

# Control server URL advertised to clients. Derived from the headscale config unless overridden.
TS_CTL_URL="${TS_CTL_URL:-}"
if [ -z "$TS_CTL_URL" ] && [ -f "$HS_CONFIG" ]; then
  TS_CTL_URL="$(awk '/^server_url:/{print $2; exit}' "$HS_CONFIG")"
fi
TS_CTL_URL="${TS_CTL_URL:-http://127.0.0.1:2111}"
HS_PORT="${HS_PORT:-2111}"

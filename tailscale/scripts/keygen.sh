#!/usr/bin/env bash
# Ensure the Headscale user and the reusable preauth keys for host/tablet exist.
# Raw keys are written ONLY to tailscale/runtime/authkey-{host,tablet}.txt (0600) and are never
# printed. Pass --force to rotate them.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077

USER_NAME="${TS_USER:-rustdevice}"
EXPIRATION="${TS_KEY_EXPIRATION:-72h}"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

[ -x "$HS_BIN" ] || { echo "ERROR: missing $HS_BIN" >&2; exit 1; }
[ -f "$HS_CONFIG" ] || { echo "ERROR: missing $HS_CONFIG" >&2; exit 1; }
curl -fsS -m 2 "$HS_HEALTH_URL" >/dev/null 2>&1 || { echo "ERROR: headscale not healthy; run scripts/headscale-start.sh first" >&2; exit 1; }
mkdir -p "$TS_RUNTIME"
chmod 700 "$TS_RUNTIME"

HS=("$HS_BIN" -c "$HS_CONFIG")

user_uid() {
  "${HS[@]}" users list -o json 2>/dev/null | python3 -c '
import json, sys
name = sys.argv[1]
for u in json.load(sys.stdin):
    if u.get("name") == name:
        print(u["id"])
        break
' "$USER_NAME" 2>/dev/null || true
}

uid="$(user_uid)"
if [ -z "$uid" ]; then
  "${HS[@]}" users create "$USER_NAME" >/dev/null 2>&1 || true
  uid="$(user_uid)"
fi
[ -n "$uid" ] || { echo "ERROR: cannot resolve user '$USER_NAME'" >&2; exit 1; }
echo "user: $USER_NAME (id=$uid)"

for kind in host tablet; do
  out="$TS_RUNTIME/authkey-$kind.txt"
  if [ -s "$out" ] && [ "$FORCE" -eq 0 ]; then
    chmod 600 "$out"
    echo "keep existing $out (0600); use --force to rotate"
    continue
  fi
  tmp="$(mktemp "$TS_RUNTIME/.preauth-$kind.XXXXXX")"
  chmod 600 "$tmp"
  "${HS[@]}" preauthkeys create --user "$uid" --reusable --expiration "$EXPIRATION" -o json >"$tmp" 2>/dev/null
  python3 - "$tmp" "$out" <<'PY'
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))
key = d.get("key") or d.get("authKey") or d.get("auth_key")
if not isinstance(key, str) or len(key.strip()) < 16:
    raise SystemExit("ERROR: preauth key missing in headscale JSON output")
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(key.strip() + "\n")
os.chmod(dst, 0o600)
PY
  rm -f "$tmp"
  echo "wrote $out (0600; key not printed)"
done

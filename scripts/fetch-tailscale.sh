#!/usr/bin/env bash
# Fetch pinned artifacts for the RustDevice 0.5.3-F tailnet integration (Headscale + Tailscale).
#
# Binaries are NOT committed to git. This script pins version + URL + sha256, downloads with
# retries, verifies sha256 and only then moves each artifact into place.
#
# Usage:
#   scripts/fetch-tailscale.sh [--dest DIR] [--apk] [--all] [--force]
#
#   --dest DIR   destination directory (default: rustdevice-server/tailscale/bin)
#   --apk        also fetch the Tailscale Android universal APK (into <dest>/apk/)
#   --all        host components + Android APK
#   --force      re-download even if a verified file already exists
#
# Environment:
#   FETCH_GITHUB_API=1   use the GitHub release-asset API route for GitHub-hosted artifacts
#                        (github.com release downloads are blocked on some networks; the API
#                        route resolves to release-assets.githubusercontent.com instead).
#
# Pinned set (0.5.3-F):
#   headscale                v0.29.9   linux/amd64
#   tailscale + tailscaled   1.106.6   linux/amd64
#   Tailscale Android APK    1.106.7   universal
set -euo pipefail
umask 022

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
DEST="$REPO_ROOT/tailscale/bin"
WANT_APK=0
FORCE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dest) DEST="${2:?--dest requires a directory}"; shift 2 ;;
    --apk) WANT_APK=1; shift ;;
    --all) WANT_APK=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# --- pinned versions, URLs, sha256 -----------------------------------------------------------
HEADSCALE_VERSION="0.29.9"
HEADSCALE_TAG="v0.29.9"
HEADSCALE_ASSET="headscale_0.29.9_linux_amd64"
HEADSCALE_URL="https://github.com/juanfont/headscale/releases/download/${HEADSCALE_TAG}/${HEADSCALE_ASSET}"
HEADSCALE_SHA256="b40becb5d94675a05fa7ec11a5ccd0c5c92ecaf03aee80afd3b0c05ef1cfe746"

TAILSCALE_VERSION="1.106.6"
TAILSCALE_TGZ="tailscale_${TAILSCALE_VERSION}_amd64.tgz"
TAILSCALE_URL="https://pkgs.tailscale.com/stable/${TAILSCALE_TGZ}"
TAILSCALE_SHA256="c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7"
TAILSCALE_DIR_NAME="tailscale_${TAILSCALE_VERSION}_amd64"

APK_VERSION="1.106.7"
APK_TAG="1.106.7-t6e0a772fa-gcadacfb78"
APK_NAME="tailscale-android-universal-${APK_VERSION}.apk"
APK_URL="https://github.com/tailscale/tailscale-android/releases/download/${APK_TAG}/${APK_NAME}"
APK_SHA256="de7e58c3c3fbda418580a9048a5d4e12edebf57990ac2c2aa44ddc78f3109463"

CURL=(curl --fail --location --silent --show-error --retry 4 --retry-delay 3 --connect-timeout 15)

log() { printf '[fetch-tailscale] %s\n' "$*"; }
die() { printf '[fetch-tailscale] ERROR: %s\n' "$*" >&2; exit 1; }

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

# Print the GitHub release-asset API URL for OWNER/REPO TAG ASSET (no download).
github_api_asset_url() {
  local owner="$1" repo="$2" tag="$3" asset="$4" rel_json id
  rel_json="$(mktemp)"
  "${CURL[@]}" -m 40 "https://api.github.com/repos/${owner}/${repo}/releases/tags/${tag}" -o "$rel_json" \
    || { rm -f "$rel_json"; die "GitHub API release lookup failed for ${owner}/${repo}@${tag}"; }
  id="$(python3 - "$rel_json" "$asset" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = sys.argv[2]
for a in d.get("assets", []):
    if a.get("name") == want:
        print(a["id"]); break
PY
)" || true
  rm -f "$rel_json"
  [ -n "$id" ] || die "asset ${asset} not found in GitHub release ${owner}/${repo}@${tag}"
  printf 'https://api.github.com/repos/%s/%s/releases/assets/%s' "$owner" "$repo" "$id"
}

# download_github_asset OWNER REPO TAG ASSET_NAME SHA256 OUT [API_ROUTE]
download_github_asset() {
  local owner="$1" repo="$2" tag="$3" asset="$4" want_sha="$5" out="$6" api_first="${7:-0}"
  local direct="https://github.com/${owner}/${repo}/releases/download/${tag}/${asset}"
  if [ "$api_first" = "1" ] || [ "${FETCH_GITHUB_API:-0}" = "1" ]; then
    local api_url
    api_url="$(github_api_asset_url "$owner" "$repo" "$tag" "$asset")"
    _fetch_verify "$api_url" "$want_sha" "$out" -H "Accept: application/octet-stream"
  else
    _fetch_verify "$direct" "$want_sha" "$out"
  fi
}

# _fetch_verify URL SHA256 OUT [extra curl args...]
_fetch_verify() {
  local url="$1" want_sha="$2" out="$3"; shift 3
  if [ -f "$out" ] && [ "$FORCE" -eq 0 ] && [ "$(sha256_of "$out")" = "$want_sha" ]; then
    log "ok (cached) $(basename "$out") sha256=${want_sha:0:12}..."
    return 0
  fi
  local part="${out}.part"
  rm -f "$part"
  log "downloading $(basename "$out")"
  # Large files: allow a long transfer, but keep connect-timeout short so a blocked host fails fast.
  if ! "${CURL[@]}" --max-time 1800 "$@" -o "$part" "$url"; then
    rm -f "$part"
    return 1
  fi
  local got
  got="$(sha256_of "$part")"
  if [ "$got" != "$want_sha" ]; then
    rm -f "$part"
    die "sha256 mismatch for $(basename "$out"): got ${got}, want ${want_sha}"
  fi
  mv -f "$part" "$out"
  log "ok $(basename "$out") sha256=${want_sha:0:12}..."
}

mkdir -p "$DEST"

# --- headscale --------------------------------------------------------------------------------
if [ "${FETCH_GITHUB_API:-0}" = "1" ]; then
  # Resolve through the API route first; if that fails, still try the direct URL once.
  if ! download_github_asset juanfont headscale "$HEADSCALE_TAG" "$HEADSCALE_ASSET" "$HEADSCALE_SHA256" "$DEST/headscale" 1; then
    log "API route failed; trying direct GitHub release URL"
    download_github_asset juanfont headscale "$HEADSCALE_TAG" "$HEADSCALE_ASSET" "$HEADSCALE_SHA256" "$DEST/headscale" 0 \
      || die "could not download headscale ${HEADSCALE_VERSION}"
  fi
else
  if ! download_github_asset juanfont headscale "$HEADSCALE_TAG" "$HEADSCALE_ASSET" "$HEADSCALE_SHA256" "$DEST/headscale" 0; then
    log "direct GitHub release URL failed; retrying via GitHub API asset route"
    download_github_asset juanfont headscale "$HEADSCALE_TAG" "$HEADSCALE_ASSET" "$HEADSCALE_SHA256" "$DEST/headscale" 1 \
      || die "could not download headscale ${HEADSCALE_VERSION}"
  fi
fi
chmod 755 "$DEST/headscale"

# --- tailscale host binaries ------------------------------------------------------------------
TGZ_OUT="$DEST/$TAILSCALE_TGZ"
if [ -f "$TGZ_OUT" ] && [ "$FORCE" -eq 0 ] && [ "$(sha256_of "$TGZ_OUT")" = "$TAILSCALE_SHA256" ]; then
  log "ok (cached) $TAILSCALE_TGZ sha256=${TAILSCALE_SHA256:0:12}..."
else
  if ! _fetch_verify "$TAILSCALE_URL" "$TAILSCALE_SHA256" "$TGZ_OUT"; then
    # Fallback: the same tarball attached to the GitHub release.
    rm -f "$TGZ_OUT.part"
    log "pkgs.tailscale.com failed; trying GitHub release asset"
    _fetch_verify "https://github.com/tailscale/tailscale/releases/download/v${TAILSCALE_VERSION}/${TAILSCALE_TGZ}" \
      "$TAILSCALE_SHA256" "$TGZ_OUT" || die "could not download ${TAILSCALE_TGZ}"
  fi
fi
if [ ! -x "$DEST/$TAILSCALE_DIR_NAME/tailscaled" ] || [ ! -x "$DEST/$TAILSCALE_DIR_NAME/tailscale" ] || [ "$FORCE" -eq 1 ]; then
  tar -xzf "$TGZ_OUT" -C "$DEST"
  chmod 755 "$DEST/$TAILSCALE_DIR_NAME/tailscale" "$DEST/$TAILSCALE_DIR_NAME/tailscaled" 2>/dev/null || true
  log "extracted $TAILSCALE_DIR_NAME/"
fi
rm -f "$TGZ_OUT"

# --- optional Android APK ---------------------------------------------------------------------
if [ "$WANT_APK" -eq 1 ]; then
  mkdir -p "$DEST/apk"
  APK_OUT="$DEST/apk/$APK_NAME"
  if [ "${FETCH_GITHUB_API:-0}" = "1" ]; then
    if ! download_github_asset tailscale tailscale-android "$APK_TAG" "$APK_NAME" "$APK_SHA256" "$APK_OUT" 1; then
      log "API route failed; trying direct GitHub release URL"
      download_github_asset tailscale tailscale-android "$APK_TAG" "$APK_NAME" "$APK_SHA256" "$APK_OUT" 0 \
        || die "could not download $APK_NAME"
    fi
  else
    if ! download_github_asset tailscale tailscale-android "$APK_TAG" "$APK_NAME" "$APK_SHA256" "$APK_OUT" 0; then
      log "direct GitHub release URL failed; retrying via GitHub API asset route"
      download_github_asset tailscale tailscale-android "$APK_TAG" "$APK_NAME" "$APK_SHA256" "$APK_OUT" 1 \
        || die "could not download $APK_NAME"
    fi
  fi
fi

# --- summary ----------------------------------------------------------------------------------
log "done. dest=$DEST"
"$DEST/headscale" version 2>/dev/null | sed -n '1p' || true
"$DEST/$TAILSCALE_DIR_NAME/tailscale" version 2>/dev/null | sed -n '1p' || true
[ -f "$DEST/apk/$APK_NAME" ] && log "android apk: $DEST/apk/$APK_NAME sha256=${APK_SHA256:0:12}..."
echo "SHA256 pinned:"
echo "  headscale ${HEADSCALE_VERSION}  ${HEADSCALE_SHA256}"
echo "  tailscale ${TAILSCALE_VERSION}  ${TAILSCALE_SHA256}"
echo "  android   ${APK_VERSION}  ${APK_SHA256}"

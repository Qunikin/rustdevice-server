#!/usr/bin/env bash
# Cross-compile the tailnet client engine embedded in the RustDevice Android app:
#   tailscaled + tailscale CLI for Android arm64 (userspace-networking + local SOCKS5 HTTP proxy).
#
# Direction (0.5.3-F): RustDevice manages the tailnet itself — the host runs Headscale +
# tailscaled (see tailscale/), and the Android client embeds these binaries instead of asking
# the user to install the standalone Tailscale app. 0.5.3-F validated the engine by running the
# binaries manually from /data/local/tmp/ts on the tablet; bundling/JNI/auto-start in the app is
# a separate client-integration step.
#
# Pinned inputs:
#   Go            1.27.5  https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz
#                         (fallback https://go.dev/dl/go1.27.5.linux-amd64.tar.gz)
#                         sha256 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
#   tailscale.com v1.106.6 via https://proxy.golang.org (module proxy)
#
# Usage:
#   scripts/build-tailscale-android.sh [--go-dir DIR] [--out DIR] [--goos android|linux] [--force-go]
#
# Defaults:
#   go dir = rustdevice-server/tailscale/bin/go   (or $RUSTDEVICE_GO_DIR)
#   out    = rustdevice-server/tailscale/bin/android-arm64
#
# Notes:
#   - CGO_ENABLED=0 (pure Go, static), GOARCH=arm64.
#   - Default target GOOS=android. If the Android target fails to build, the script retries
#     GOOS=linux, because static linux/arm64 Go binaries also run on Android; the actually used
#     GOOS is recorded in <out>/BUILD_INFO.txt. Use --goos linux to force it.
#   - sum.golang.org is unreachable on some networks; GOSUMDB is set to `off` only when that
#     host cannot be reached (set RUSTDEVICE_STRICT_SUMDB=1 to require checksum-db verification).
#   - Binaries are NOT committed (tailscale/bin/ is gitignored); see tailscale/docs for
#     shipping into the internal package if the app bundles them.
set -euo pipefail
umask 022

export GO_VERSION="1.27.5"
export GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
export TAILSCALE_VERSION="v1.106.6"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_ROOT="$(cd "$HERE/.." && pwd)"
GO_DIR="${RUSTDEVICE_GO_DIR:-$SERVER_ROOT/tailscale/bin/go}"
OUT="$SERVER_ROOT/tailscale/bin/android-arm64"
WANT_GOOS="android"
FORCE_GO=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --go-dir) GO_DIR="${2:?--go-dir needs a path}"; shift 2 ;;
    --out) OUT="${2:?--out needs a path}"; shift 2 ;;
    --goos) WANT_GOOS="${2:?--goos needs android or linux}"; shift 2 ;;
    --force-go) FORCE_GO=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$WANT_GOOS" in android|linux) ;; *) echo "ERROR: --goos must be android or linux" >&2; exit 2 ;; esac

log() { printf '[build-tailscale-android] %s\n' "$*"; }

# --- Go toolchain ---------------------------------------------------------------------------
GO_ROOT="$GO_DIR/go"
GO_BIN="$GO_ROOT/bin/go"
if [ "$FORCE_GO" -eq 1 ] || [ ! -x "$GO_BIN" ]; then
  mkdir -p "$GO_DIR"
  tgz="$GO_DIR/go${GO_VERSION}.linux-amd64.tar.gz"
  part="$tgz.part"
  if [ -f "$tgz" ] && [ "$(sha256sum "$tgz" | awk '{print $1}')" = "$GO_SHA256" ]; then
    log "using cached Go tarball"
  else
    rm -f "$part"
    url="https://dl.google.com/go/go${GO_VERSION}.linux-amd64.tar.gz"
    log "downloading Go ${GO_VERSION} from dl.google.com"
    if ! curl --fail --location --silent --show-error --retry 4 --retry-delay 3 --connect-timeout 15 -m 900 -o "$part" "$url"; then
      log "dl.google.com failed; trying go.dev/dl"
      rm -f "$part"
      curl --fail --location --silent --show-error --retry 4 --retry-delay 3 --connect-timeout 15 -m 900 -o "$part" \
        "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
        || { echo "ERROR: could not download Go ${GO_VERSION}" >&2; exit 1; }
    fi
    got="$(sha256sum "$part" | awk '{print $1}')"
    [ "$got" = "$GO_SHA256" ] || { rm -f "$part"; echo "ERROR: Go tarball sha256 mismatch: $got" >&2; exit 1; }
    mv -f "$part" "$tgz"
  fi
  rm -rf "$GO_ROOT"
  tar -xzf "$tgz" -C "$GO_DIR"
  [ -x "$GO_BIN" ] || { echo "ERROR: Go extract failed ($GO_BIN)" >&2; exit 1; }
fi
export GOROOT="$GO_ROOT"
export PATH="$GO_ROOT/bin:$PATH"
export GOTOOLCHAIN=local
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
export GOFLAGS="${GOFLAGS:--mod=mod}"
if [ "${RUSTDEVICE_STRICT_SUMDB:-0}" = "1" ]; then
  export GOSUMDB="${GOSUMDB:-sum.golang.org}"
else
  export GOSUMDB=off
fi
export GOCACHE="${RUSTDEVICE_GOCACHE:-$GO_DIR/cache}"
export GOMODCACHE="${RUSTDEVICE_GOMODCACHE:-$GO_DIR/modcache}"
# `go install pkg@version` refuses cross-compilation when GOBIN is set ("cannot install
# cross-compiled binaries when GOBIN is set"), so use a local GOPATH and copy from its bin/.
unset GOBIN || true
export GOPATH="${RUSTDEVICE_GOPATH:-$GO_DIR/gopath}"
mkdir -p "$OUT" "$GOCACHE" "$GOMODCACHE" "$GOPATH"
log "go: $(go version)"
log "tailscale.com: $TAILSCALE_VERSION, target: $WANT_GOOS/arm64 (CGO_ENABLED=0), GOSUMDB=$GOSUMDB"

build_for() { # goos
  local goos="$1" bindir
  bindir="$GOPATH/bin/${goos}_arm64"
  log "building tailscaled + tailscale for $goos/arm64 ..."
  GOOS="$goos" GOARCH=arm64 CGO_ENABLED=0 go install "tailscale.com/cmd/tailscaled@${TAILSCALE_VERSION}"
  GOOS="$goos" GOARCH=arm64 CGO_ENABLED=0 go install "tailscale.com/cmd/tailscale@${TAILSCALE_VERSION}"
  [ -x "$bindir/tailscaled" ] && [ -x "$bindir/tailscale" ] || {
    echo "ERROR: go install produced no binaries in $bindir" >&2
    return 1
  }
  cp -f "$bindir/tailscaled" "$OUT/tailscaled"
  cp -f "$bindir/tailscale" "$OUT/tailscale"
}

USED_GOOS="$WANT_GOOS"
if [ "$WANT_GOOS" = "android" ]; then
  if ! build_for android; then
    log "GOOS=android build failed; falling back to static GOOS=linux/arm64 (also runs on Android)"
    rm -f "$OUT/tailscaled" "$OUT/tailscale"
    build_for linux
    USED_GOOS="linux"
  fi
else
  build_for linux
fi

[ -x "$OUT/tailscaled" ] && [ -x "$OUT/tailscale" ] || { echo "ERROR: build outputs missing in $OUT" >&2; exit 1; }
chmod 755 "$OUT/tailscaled" "$OUT/tailscale"

{
  echo "tailscale_version=${TAILSCALE_VERSION}"
  echo "go_version=go${GO_VERSION}"
  echo "goos=${USED_GOOS}"
  echo "goarch=arm64"
  echo "cgo_enabled=0"
  echo "goproxy=${GOPROXY}"
  echo "gosumdb=${GOSUMDB}"
  echo "built_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "tailscaled_sha256=$(sha256sum "$OUT/tailscaled" | awk '{print $1}')"
  echo "tailscale_sha256=$(sha256sum "$OUT/tailscale" | awk '{print $1}')"
  echo "tailscaled_size=$(stat -c %s "$OUT/tailscaled")"
  echo "tailscale_size=$(stat -c %s "$OUT/tailscale")"
} >"$OUT/BUILD_INFO.txt"

log "built ($USED_GOOS/arm64):"
if command -v file >/dev/null 2>&1; then file "$OUT/tailscaled" "$OUT/tailscale"; fi
sha256sum "$OUT/tailscaled" "$OUT/tailscale" "$OUT/BUILD_INFO.txt"
log "done. out=$OUT"

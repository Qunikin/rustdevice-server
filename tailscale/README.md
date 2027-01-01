# RustDevice 0.5.3-F — Tailscale + Headscale component (optional)

RustDevice-managed tailnet: a self-hosted **Headscale** control server, a **Tailscale** client on
the host, and an **embedded Tailscale engine** in the Android client (no separate Tailscale app,
no Android VPN). Host tailnet IP `100.64.0.1`; Android node `100.64.0.2` in validation.

> **Managed by the hub:** `rustdevice-agent-server` starts and manages this host tailnet
> by default on startup: Headscale on `0.0.0.0:2111`, userspace tailscaled joined as
> `rustdevice-host`, `tailscale serve` forwards, and the schema-1 `tailnet.json` read by
> `GET /api/tailnet`. Opt out with `--no-tailnet` or `RUSTDEVICE_TAILNET_DISABLED=1`
> (`RUSTDEVICE_TAILNET_AUTOSTART=0` also works). Missing binaries/runtime are logged as a warning
> and never stop the hub. Healthy processes, configs, keys and serve forwards are reused; a legacy
> config on port 8080 is rewritten to 2111 in place (SQLite, noise/DERP keys and tailscaled state
> are preserved) and the host is rejoined to the new control URL. The manual scripts below remain
> available for setup/debug.
>
> Ports in this README use the current defaults (hbbs/hbbr 2114-2119, agent hub 2120, Headscale
> 2111). The original 0.5.3-F validation used the pre-0.5.10 numbering.

- Architecture, ports, configuration, security, validation evidence, limits and the full Android
  integration notes: [`../docs/tailscale.md`](../docs/tailscale.md)
- Binaries are **not** in git:
  - `scripts/fetch-tailscale.sh` — pinned Headscale 0.29.9 + Tailscale 1.106.6 (+ optional APK).
  - `scripts/build-tailscale-android.sh` — builds the Android arm64 engine (`tailscaled` +
    `tailscale`) from source; `GOOS=android` fails (`feature/ssh` constraints) → static
    `GOOS=linux/arm64` fallback, `CGO_ENABLED=0`, Go 1.27.5.
- The hub integration lives in `src/agent_server/tailnet_host/` (`config`, `state`, `ops`).
- 0.5.3-F validated: Headscale + host userspace tailscaled + `tailscale serve`; Android engine
  running in userspace with `--socks5-server=127.0.0.1:1055`; tailnet ping both ways (9 ms / 37 ms,
  direct LAN); SOCKS5 → `100.64.0.1` RustDevice hub 2120 / DSH bridge 21123 / hbbs 2118 /
  Sunshine 47984 reachable on a real tablet.
- **Not in 0.5.3-F**: app-process bundling (`jniLibs`/JNI, auto-start, SOCKS5 routing inside
  RustDevice) — `tailnet-client`; DERP relay (needs TLS/domain); Peer Relay; cross-subnet; kernel
  TUN (script provided, not executed); RustDesk media/UDP over the tailnet. The standalone
  Tailscale app path was abandoned per user direction (app installed but force-stopped, not
  logged in, no VPN).

## Layout

```
tailscale/
  config/headscale-config.example.yaml   # rendered by scripts/setup.sh -> runtime/headscale-config.yaml
  scripts/
    env.sh            # shared paths/defaults (overridable via env)
    setup.sh          # fetch (if needed) + render config + start headscale + keys + host + serve
    headscale-start.sh / headscale-stop.sh
    host-start.sh / host-stop.sh    # userspace tailscaled + `tailscale up` (no root)
    serve-start.sh    # tailscale serve --tcp for RustDevice/Sunshine ports
    keygen.sh         # headscale user + reusable preauth keys -> runtime/authkey-{host,tablet}.txt (0600)
    status.sh         # health, nodes, tailnet IP, serve config, local sockets, key file perms
    ping.sh [peer]    # tailscale ping from the host
    root-start.sh     # OPTIONAL kernel-TUN fallback (run with sudo; not executed in 0.5.3-F)
    stop.sh           # stops the tailnet component only
  bin/                # fetched/built binaries (gitignored)
  runtime/            # config, sqlite, keys, state, logs (gitignored; 0600 secrets)
```

## Quick start (host, user-mode, no root)

From `rustdevice-server/`:

```bash
# 1. pinned bins (headscale 0.29.9 + tailscale 1.106.6) -> tailscale/bin/
scripts/fetch-tailscale.sh
#    on networks where github.com release downloads time out:
#    FETCH_GITHUB_API=1 scripts/fetch-tailscale.sh

# 2. render config + start headscale + create keys + join host (100.64.0.1) + publish TCP ports
tailscale/scripts/setup.sh --host-ip <LAN-IP-reachable-by-client>

# 3. checks
tailscale/scripts/status.sh
tailscale/scripts/ping.sh 100.64.0.2
```

`setup.sh` keeps an existing `runtime/headscale-config.yaml`; delete it to re-render. All secrets
(noise/DERP keys, SQLite, `authkey-*.txt`, tailscaled state) stay under `runtime/` at 0600/0700
and are never printed. `scripts/setup.sh` also writes runtime files for host automation; the
validation runtime additionally has `debug/runtime/ts/tailnet.json` (see docs).

## Hub-managed host: paths, binaries and overrides

`rustdevice-agent-server` runs the same start sequence on a background thread. Its defaults match
the hub `GET /api/tailnet` lookup rules:

- Control plane: Headscale on `0.0.0.0:2111`, `control_url` = `http://<LAN-IP>:2111` on first
  start (existing `server_url` host is preserved; a legacy 8080 config migrates to 2111).
- State file: `RUSTDEVICE_TAILNET_STATE`, else `RUSTDEVICE_TAILNET_RUNTIME/tailnet.json`, else
  `../debug/runtime/ts/tailnet.json` relative to the hub working directory.
- Runtime directory (config, SQLite, keys, tailscaled state, logs): `RUSTDEVICE_TAILNET_RUNTIME`,
  else the parent directory of an explicit state file, else the default state's directory
  (`<workspace>/debug/runtime/ts` when the hub is started from `rustdevice-server/`).
- Binaries: `RUSTDEVICE_TAILNET_DIR`; bundled `<hub-exe-dir>/tailnet/`; or the repository
  `debug/tools/ts` / `tailscale/bin` found walking up from the hub executable and working
  directory. `scripts/fetch-tailscale.sh` populates `tailscale/bin/` with the pinned
  `headscale`, `tailscale` and `tailscaled` executables.
- To share this layout (`tailscale/runtime`) with the manual scripts, start the hub with
  `RUSTDEVICE_TAILNET_RUNTIME=$PWD/tailscale/runtime` (and optionally
  `RUSTDEVICE_TAILNET_DIR=$PWD/tailscale/bin`). Otherwise the hub uses the default
  `debug/runtime/ts` runtime.
- Other overrides: `RUSTDEVICE_TAILNET_CONTROL_PORT` (default 2111),
  `RUSTDEVICE_TAILNET_CONTROL_URL`, `RUSTDEVICE_TAILNET_LAN_IP`,
  `RUSTDEVICE_TAILNET_SERVE_PORTS`, `RUSTDEVICE_TAILNET_HOSTNAME`,
  `RUSTDEVICE_TAILNET_USER`, `RUSTDEVICE_TAILNET_METRICS_PORT`,
  `RUSTDEVICE_TAILNET_STUN_PORT`, `RUSTDEVICE_TAILNET_WG_PORT`.

**Packaging:** the three host executables are not committed and must be shipped or installed
separately. Bundle them in a `tailnet/` directory next to `rustdevice-agent-server`, place them in
`tailscale/bin/`, or set `RUSTDEVICE_TAILNET_DIR`; missing executables only log a warning and the
hub continues without the managed tailnet. `tailscale`/`tailscaled` are required for the host
node, `headscale` for the control server. The runtime directory must be writable by the hub user
(mode 0700; files 0600).

## Ports published on the host tailnet IP (`tailscale serve --tcp`)

| tailnet TCP | local `127.0.0.1` | purpose |
|---|---|---|
| 2116 | 2116 | hbbs ID/rendezvous TCP |
| 2117 | 2117 | hbbr relay TCP |
| 2118 | 2118 | hbbs WebSocket |
| 2120 | 2120 | RustDevice agent hub (DSH relay) — `/health` public, rest token-gated |
| 21123 | 21123 | RustDevice DSH bridge direct listener — `/health` public |
| 47984, 47989, 47990, 48010 | same | Sunshine HTTPS/HTTP/Web UI/control (TCP only) |

Userspace tailscaled has no `tailscale0`: inbound is TCP-only via serve. UDP (RustDesk media,
hbbs 2116/UDP, Sunshine video 47998–48000) is not carried. Kernel TUN (root) is opt-in via
`sudo bash tailscale/scripts/root-start.sh` (stops userspace, copies state to `runtime/tailscaled-root/`,
keeps identity/`100.64.0.1`; **not executed in 0.5.3-F**).

## Android embedded engine (`tailscaled` + `tailscale`)

```bash
# build (Go 1.27.5 + tailscale v1.106.6; pinned by scripts/build-tailscale-android.sh)
scripts/build-tailscale-android.sh
# -> tailscale/bin/android-arm64/{tailscaled,tailscale,BUILD_INFO.txt}
```

On-device runtime (validated manually from `/data/local/tmp/ts`, shell domain):

```bash
# start: userspace engine + local SOCKS5; --socket=@name is an abstract Unix socket and is
# REQUIRED from adb shell (SELinux denies binding a socket file in /data/local/tmp).
tailscaled --tun=userspace-networking --socket=@r93-ts \
  --statedir=/data/local/tmp/ts/state --socks5-server=127.0.0.1:1055 \
  --port=0 --no-logs-no-support
# join (key via 0600 file, never argv; replace hostname with the app's e.g. rustdevice-tablet)
tailscale --socket=@r93-ts up --login-server=http://10.222.137.205:2111 \
  --auth-key=file:/data/local/tmp/ts/authkey --hostname=tablet-embed --accept-dns=false --reset
# route traffic through the proxy (SOCKS5, TCP CONNECT); examples:
curl --socks5-hostname 127.0.0.1:1055 http://100.64.0.1:2120/health
```

App integration notes (owner: `tailnet-client`/lead; not done in 0.5.3-F):

- `run-as` domains (Termux/RustDevice) can execute copied binaries but have **no network**;
  the real app process (`untrusted_app`) has network. App-data execution is W^X-restricted for
  API 36 → ship the engine in `nativeLibraryDir` (`jniLibs` e.g. `libtailscaled.so` /
  `libtailscalecli.so`, `extractNativeLibs=true`) or link it as a library.
- Start `tailscaled` with `--tun=userspace-networking`, a local `--socks5-server=127.0.0.1:<port>`
  (dynamic port recommended; 1055 was the validation port), writable `--statedir`/`HOME`; use
  `--socket=@<abstract-name>` or a socket in the app's data dir.
- Get `control_url` and the node preauth key from the hub (`/api/tailnet`, host side
  `runtime/authkey-tablet.txt`); pass the key via `--auth-key=file:<0600 file>`; use
  `--accept-dns=false`; hostname e.g. `rustdevice-tablet`; delete the key file after `up`.
- Route RustDesk/DSH through the SOCKS5 proxy (TCP CONNECT). UDP/media over the tailnet is not
  covered by this path; evaluate TCP relay vs. TUN in the client task.

## Config notes

- Headscale 0.29.x refuses to start with an empty DERP map. The template enables the embedded DERP
  region (999, STUN 3478) only to satisfy that; with an HTTP `server_url` its TLS endpoint is not
  usable, so DERP relay is **not** validated (LAN direct works without it; host `tailscale status`
  shows a DERP health warning).
- MagicDNS is disabled (`dns.magic_dns: false`) so joining does not change DNS; address tailnet
  nodes by IP (`100.64.0.0/10`).
- `server_url` must be the host's LAN IP (not `127.0.0.1`) so the Android client can reach the
  control server; host tailnet IP is `100.64.0.1`.
- Key files: `runtime/authkey-host.txt`, `runtime/authkey-tablet.txt` (0600, reusable 72h).
  Rotate with `tailscale/scripts/keygen.sh --force`; expire old keys via
  `headscale preauthkeys list|expire`.

## Security

- Treat `runtime/` as secret material: never commit, print, or share. Keys are passed via
  `--auth-key=file:`; scripts never echo them. Delete any key file copied to a mobile device
  right after enrolment.
- Control plane is plain HTTP on the LAN (no TLS, no socket password; Unix socket dir 0700). Use
  only on a trusted LAN or put TLS in front before untrusted networks.
- `tailscale serve` exposes only the listed TCP ports to tailnet members (registered in this
  Headscale). Hub (2120) and bridge (21123) keep their own tokens; `/health` is public.
- `root-start.sh` needs root once; review it, never run unattended.

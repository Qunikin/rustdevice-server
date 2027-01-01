# Tailscale + Headscale integration (0.5.3-F)

RustDevice-managed tailnet: a self-hosted **Headscale** control server, a **Tailscale** client on
the host, and an **embedded Tailscale engine** on Android — users do **not** install a separate
Tailscale app. The host and the Android client join a private tailnet (`100.64.0.0/10`) and
RustDevice traffic (hub/DSH, hbbs/hbbr, Sunshine TCP) is reachable on the host's tailnet IP
(`100.64.0.1` in the 0.5.3-F validation setup). No Tailscale SaaS dependency; the control plane is
local (`http://<host-lan-ip>:2111`) and the data plane is WireGuard between peers.

> **0.5.3-F scope & status**
> - Validated on a real tablet: Android-arm64 `tailscaled`/`tailscale` built from source
>   (tailscale 1.106.6, static linux/arm64, CGO=0) run in userspace-networking mode with a local
>   SOCKS5 proxy, join Headscale as `tablet-embed` (`100.64.0.2`), and reach RustDevice services on
>   `100.64.0.1` through the SOCKS5 proxy. Host side: Headscale + host tailscaled + `tailscale
>   serve --tcp` on `100.64.0.1`.
> - **Not yet done in 0.5.3-F**: binding the binaries into the RustDevice APK process
>   (`jniLibs`/native lib dir, auto-start, SOCKS5 routing inside RustDevice) — client integration
>   by `tailnet-client`; DERP relay (needs TLS/domain), Peer Relay, cross-subnet routing, kernel
>   TUN (script provided, not executed), RustDesk media/UDP over the tailnet (needs client
>   integration and/or kernel TUN).
> - The standalone Tailscale Android app path was tried first and abandoned per user direction
>   (14:47): the app is installed on the validation tablet but **force-stopped, never logged in,
>   no VPN enabled**; it can be uninstalled. See [History](#history-standalone-app-path-abandoned).
>
> Implementation: [`../tailscale/`](../tailscale/) (config template, scripts, README).
> Binaries are not committed: [`../scripts/fetch-tailscale.sh`](../scripts/fetch-tailscale.sh)
> pins Headscale/Tailscale/APK versions+URLs+sha256 and
> [`../scripts/build-tailscale-android.sh`](../scripts/build-tailscale-android.sh) builds the
> Android arm64 engine. Validation evidence: `debug/tmp/r93_tailscale_report.md` and
> `debug/tmp/r93_tailscale_evidence.txt` (working tree, not committed here).
>
> **Port numbering:** operational text below uses the current defaults (hbbs/hbbr 2114-2119,
> agent hub 2120, Headscale 2111). The original 0.5.3-F validation used the pre-0.5.10 numbering (hbbs
> 21115-21119, agent hub 21122, Headscale 8080); those references are normalized here.

## Managed by `rustdevice-agent-server`

Starting `rustdevice-agent-server` starts and manages the host tailnet by default
(on a background thread, so the hub serves immediately):

1. ensures Headscale on `0.0.0.0:2111` and waits for its `/health`;
2. ensures the Headscale user and reusable preauth key files (0600, never printed);
3. starts userspace `tailscaled`, joins it to the control URL as `rustdevice-host`, and verifies
   the assigned `100.64.0.0/10` IPv4;
4. publishes the default `tailscale serve --tcp` forwards and reads them back;
5. writes the schema-1 `tailnet.json` consumed by `GET /api/tailnet`.

Opt out with `--no-tailnet` or `RUSTDEVICE_TAILNET_DISABLED=1` (`RUSTDEVICE_TAILNET_AUTOSTART=0`
also disables it). If the three host executables or the runtime directory are unavailable, the
hub logs a clear `[tailnet] warning: ...` and keeps running; it never crashes because of the
tailnet. The start is idempotent: a healthy Headscale matching the managed config, a running
tailscaled with the expected socket, an already-joined host, existing valid key files and
already-published serve ports are reused without restarting processes.

### Migration from the legacy 8080 layout

- The Headscale config is rewritten in place: only `server_url` and `listen_addr` change to the
  new control URL/port (2111 by default). SQLite (`db.sqlite*`), `noise_private.key`,
  `derp_server_private.key` and all other settings stay untouched, so node records, users and
  keys survive.
- The running host tailscaled is detected via `tailscale debug prefs`/`ControlURL`; when it still
  points at the old control URL, `tailscale up --login-server=<new> --force-reauth` is run with
  the host preauth key (via `--auth-key=file:`, never argv) to rejoin the same Headscale
  database. The existing tailscaled state keeps the machine key/node identity.
- The new `tailnet.json` carries `control_url` with the new port; `/api/tailnet` returns it.
- Set `RUSTDEVICE_TAILNET_CONTROL_PORT=8080` to keep the old port deliberately.

### Paths, binaries and overrides

- State file: `RUSTDEVICE_TAILNET_STATE`, else `RUSTDEVICE_TAILNET_RUNTIME/tailnet.json`, else
  `../debug/runtime/ts/tailnet.json` relative to the hub working directory (the same rules as
  `GET /api/tailnet`).
- Runtime directory: `RUSTDEVICE_TAILNET_RUNTIME`, else the parent of an explicit state file,
  else the parent of the default state path (`<workspace>/debug/runtime/ts` when the hub runs from
  `rustdevice-server/`).
- Binaries: `RUSTDEVICE_TAILNET_DIR`; bundled `<hub-exe-dir>/tailnet/`; or the repository
  `debug/tools/ts` / `tailscale/bin` discovered walking up from the hub executable and working
  directory.
- Other overrides: `RUSTDEVICE_TAILNET_CONTROL_PORT` (default 2111),
  `RUSTDEVICE_TAILNET_CONTROL_URL`, `RUSTDEVICE_TAILNET_LAN_IP`,
  `RUSTDEVICE_TAILNET_SERVE_PORTS`, `RUSTDEVICE_TAILNET_HOSTNAME`,
  `RUSTDEVICE_TAILNET_USER`, `RUSTDEVICE_TAILNET_METRICS_PORT`,
  `RUSTDEVICE_TAILNET_STUN_PORT`, `RUSTDEVICE_TAILNET_WG_PORT`.
- The manual `tailscale/scripts` layout (`tailscale/runtime`, `tailscale/bin`) is shared by
  starting the hub with `RUSTDEVICE_TAILNET_RUNTIME=$PWD/tailscale/runtime` and optionally
  `RUSTDEVICE_TAILNET_DIR=$PWD/tailscale/bin`.

**Packaging:** binaries are not committed. `scripts/fetch-tailscale.sh` pins and populates
`headscale` 0.29.9 and `tailscale`/`tailscaled` 1.106.6 under `tailscale/bin/`; deployments must
ship those three executables (for example in a `tailnet/` directory next to
`rustdevice-agent-server`, or via `RUSTDEVICE_TAILNET_DIR`). Without them the hub logs a warning
and continues. The managed runtime directory must be writable by the hub user and is kept 0700
with 0600 config/keys/state/logs; auth keys are only referenced by file path.

The default serve forwards (2116, 2117, 2118, 2120, 21123, 47984, 47989, 47990, 48010) match the
client's `rustdevice --tailnet` defaults; `RUSTDEVICE_TAILNET_SERVE_PORTS` overrides the list.
Headscale's 2115 NAT-test and 2119 hbbr WebSocket ports are not published by default.

## Architecture (final, 0.5.3-F)

```
                       LAN 10.222.x.x (plain HTTP control + WireGuard direct)
  ┌──────────────────────────── host ─────────────────────────────┐
  │ Headscale 0.29.9: listen 0.0.0.0:2111, /health                │
  │   SQLite/noise keys in runtime/ (0600); embedded DERP region  │
  │   999 + STUN 3478 (only to satisfy headscale's non-empty      │
  │   DERP map requirement; DERP relay not usable over HTTP)      │
  │                                                               │
  │ tailscaled 1.106.6 userspace-networking (rustdevice-host)     │
  │   tailnet IP 100.64.0.1, UDP 41641                             │
  │   `tailscale serve --tcp`: 2116 2117 2118 2120 21123      │
  │     47984 47989 47990 48010 -> 127.0.0.1:<same>               │
  │                                                               │
  │ Existing services (unchanged): hbbs 2115-2118, hbbr         │
  │   2117/2119, agent hub 2120, DSH bridge direct 21123,      │
  │   Sunshine 47984/47989/47990/48010 (+UDP 47998-48000)         │
  └───────────────────────────────────────────────────────────────┘
          ▲ control http://10.222.137.205:2111       ▲ WireGuard direct (LAN)
          │                                           │
  ┌───────┴──────────── Android client ───────────────┴───────────┐
  │ RustDevice app (final target: embedded tailscaled + SOCKS5)   │
  │   tailscaled 1.106.6 (static linux/arm64, userspace)          │
  │     --tun=userspace-networking --socks5-server=127.0.0.1:1055 │
  │     node: tablet-embed (validation) / rustdevice-tablet (app) │
  │     tailnet IP 100.64.0.2                                     │
  │   RustDesk/DSH traffic -> local SOCKS5 127.0.0.1:1055 ->      │
  │     WireGuard -> 100.64.0.1:<port> -> host serve -> local    │
  │   no Android VPN / no standalone Tailscale app required       │
  └───────────────────────────────────────────────────────────────┘
```

Both peers were on the same LAN in validation, so Tailscale connected them **directly**
(`tailscale status`: `active; direct 10.222.57.77:41641, tx 8020 rx 9164`); no DERP was used for
data. A remote network needs DERP (TLS) or reachable endpoints — not validated.

### Android runtime findings (important for app integration)

- **`GOOS=android` build does not compile** (`tailscale.com/feature/ssh: build constraints exclude
  all Go files` with CGO=0). Fallback: static **`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`** binaries
  (ET_EXEC, non-PIE). They **run on the tablet** (`--version` → 1.106.6; daemon + CLI work).
- **Shell domain** (`adb shell`, uid 2000) has network and can execute the binaries from
  `/data/local/tmp/ts/`, but SELinux denies creating a Unix socket there
  (`safesocket.Listen: listen unix /data/local/tmp/ts/ts.sock: bind: permission denied`).
  **Workaround used in validation: Go abstract Unix socket** — `--socket=@r93-ts` (works for both
  `tailscaled` and `tailscale --socket=@r93-ts`; `--socket=tcp:...` is unsupported and treated as a
  path). `--socks5-server=127.0.0.1:1055` listens on loopback and works from the shell domain.
- **`run-as` domains have no network.** Both `run-as com.termux` and
  `run-as com.carriez.flutter_hbb` (SELinux `runas_app`) can run binaries copied into their app
  data dirs (Termux home / app `files/`), but `curl` from those domains times out to the LAN and
  cannot resolve DNS (`Could not resolve host`). So `run-as` is **not** a valid way to test
  tailnet connectivity; the real app process (`untrusted_app`, which has network — RustDevice
  already reaches the LAN hub) is the place to run the embedded engine.
- **App process execution**: `run-as com.carriez.flutter_hbb` cannot execute binaries directly
  from `/data/local/tmp` (`exec failed: Permission denied`) and the app targets API 36, so
  app-data execution is W^X-restricted. The final app must ship the engine in `nativeLibraryDir`
  (`jniLibs`, e.g. `libtailscaled.so`/`libtailscalecli.so`, `extractNativeLibs=true`) or link the
  engine as a library (tsnet/JNI). `tailnet-client`/lead handle that; validation only proves the
  engine works on-device in the shell domain.
- `tailscaled` needs a writable `HOME`/`XDG_CACHE_HOME` (set them to the device dir) and a
  writable `--statedir`; use `--port=0` (ephemeral) or 41641. `tailscaled --version` prints
  `1.106.6-ERR-BuildInfo` (module version stamp from `go install`; cosmetic, functionality
  unaffected).
- The tablet preauth key was fed to the device as a 0600 file (`--auth-key=file:...`), never in
  argv or logs, and deleted after enrolment; `tailscaled` state persists the node identity.

## Components and pinned versions

| Component | Version | Source / sha256 | Where |
|---|---|---|---|
| Headscale | 0.29.9 linux/amd64 | `headscale_0.29.9_linux_amd64`, `b40becb5d94675a05fa7ec11a5ccd0c5c92ecaf03aee80afd3b0c05ef1cfe746` | `debug/tools/ts/headscale`; fetch script → `tailscale/bin/headscale` |
| Tailscale host | 1.106.6 linux/amd64 | `tailscale_1.106.6_amd64.tgz`, `c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7` | `debug/tools/ts/tailscale_1.106.6_amd64/` |
| Tailscale Android engine | built from `tailscale.com@v1.106.6`, Go 1.27.5, static linux/arm64 | `tailscaled` `c6adca2d410e21852e475dae7601065f54501c46b6dfd8f83d1a408c98d60e65` (41,767,579 B); `tailscale` `31c2ed04029b28ecfcb1b1a1c27c2a5e3a64c476332a74fb6f8298d951b87936` (32,241,030 B) | `debug/tools/ts/android-arm64/{tailscaled,tailscale}`; build script → `tailscale/bin/android-arm64/` |
| Tailscale Android app (abandoned path) | 1.106.7 universal | `de7e58c3c3fbda418580a9048a5d4e12edebf57990ac2c2aa44ddc78f3109463` (107,919,953 B) | tablet `com.tailscale.ipn`, installed + force-stopped, not logged in |
| RustDevice | 0.5.2-beta build 71 + 0.5.3 work tree | — | unchanged services |

Go toolchain: `go1.27.5.linux-amd64.tar.gz` sha256
`174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` (downloads from
`dl.google.com/go/`; `go.dev/dl` hung on the validation network). `sum.golang.org` was unreachable,
so the build script sets `GOSUMDB=off` (module proxy `proxy.golang.org` worked).

## Ports

Headscale / Tailscale:

| Port | Proto | Bind | Purpose |
|---|---|---|---|
| 2111 | TCP | 0.0.0.0 | Headscale control HTTP (`server_url`) + embedded DERP HTTP endpoint |
| 9091 | TCP | 127.0.0.1 | Headscale metrics/debug (local only) |
| 3478 | UDP | 0.0.0.0 | Embedded DERP STUN (region 999) |
| 41641 | UDP | 0.0.0.0 | Host tailscaled WireGuard/disco endpoint |
| Unix socket | — | `runtime/headscale.sock` (dir 0700) | Headscale CLI/API |
| Unix socket | — | `runtime/tailscaled/tailscaled.sock` (0666 inside 0700 dir) | host `tailscale` CLI |
| abstract `@r93-ts` | — | tablet shell domain | **validation only**: CLI↔tailscaled on the tablet |
| 1055 | TCP | tablet `127.0.0.1` | embedded `tailscaled --socks5-server` (SOCKS5, TCP CONNECT) |

Host `tailscale serve --tcp` (all → `127.0.0.1:<same>`): **2116** hbbs ID TCP, **2117** hbbr
relay TCP, **2118** hbbs WebSocket, **2120** agent hub, **21123** DSH bridge direct listener,
**47984 / 47989 / 47990 / 48010** Sunshine HTTPS/HTTP/Web UI/control (TCP only).

Existing LAN listeners are unchanged; the only new host listeners are Headscale (2111, 3478,
9091) and userspace tailscaled UDP 41641.

## Configuration & runtime files

| Path (`debug/runtime/ts/` hub default; `tailscale/runtime/` manual scripts; or `RUSTDEVICE_TAILNET_RUNTIME`) | Mode | Notes |
|---|---|---|
| `headscale-config.yaml` | 0600 | rendered from `tailscale/config/headscale-config.example.yaml` |
| `noise_private.key`, `derp_server_private.key` | 0600 | auto-generated; **secret** |
| `db.sqlite*` | 0600 | Headscale state |
| `headscale.sock` | socket | CLI/API over Unix socket |
| `authkey-host.txt`, `authkey-tablet.txt` | 0600 | reusable preauth keys; **secret, never printed/committed**; 72h default |
| `tailscaled/state/tailscaled.state` | 0600 | host node identity |
| `tailscaled/tailscaled.sock` | 0666 | host CLI socket |
| `tailnet.json` | 0600 | machine-readable registry for host automation, see below |
| logs | — | `headscale.log`, `tailscaled/tailscaled.log` (no key material) |

Config decisions:

- `server_url: http://<HOST_LAN_IP>:2111` (LAN IP, not `127.0.0.1`; the Android client must reach
  the control server), `listen_addr: 0.0.0.0:2111`.
- **DERP**: Headscale 0.29.x refuses an empty DERP map (`initial DERPMap is empty, Headscale
  requires at least one entry`), so the template enables the embedded region (999, STUN 3478,
  `urls: []`, `auto_update_enabled: false`). **Over plain HTTP the embedded DERP TLS endpoint is
  unusable** (`tls: first record does not look like a TLS handshake`; host `tailscale status`
  shows the DERP health warning). Direct LAN connections do not need DERP. Real DERP relay needs
  TLS (domain + cert) or a TLS DERP map in `derp.urls` — not validated in 0.5.3-F.
- `dns.magic_dns: false`, `override_local_dns: false`, empty `nameservers.global` — joining does
  not change DNS; address tailnet nodes by IP (`100.64.0.0/10`); no MagicDNS names.
- `prefixes.v4: 100.64.0.0/10`, sequential → `100.64.0.1` host, `100.64.0.2` second node.
- Host name `rustdevice-host`; auth key passed as `--auth-key=file:<path>` (never argv/logs).
- `unix_socket` under `runtime/`, `unix_socket_permission: "0700"`; CLI uses `-c <config>`.

## Running

Host (user-mode, no root; from `rustdevice-server/`):

```bash
scripts/fetch-tailscale.sh                         # headscale 0.29.9 + tailscale 1.106.6 -> tailscale/bin
#   FETCH_GITHUB_API=1 scripts/fetch-tailscale.sh  # if github.com release downloads are blocked
tailscale/scripts/setup.sh --host-ip <LAN-IP>      # render config, headscale, keys, host up, serve
tailscale/scripts/status.sh                        # health/nodes/status/ip/serve/key perms
tailscale/scripts/ping.sh 100.64.0.2
tailscale/scripts/stop.sh                          # stops tailnet component only
```

Validation scripts (`debug/tools/`, same logic, runtime under `debug/runtime/ts/`):
`r93_tailscale_headscale_start.sh`, `r93_tailscale_headscale_stop.sh`,
`r93_tailscale_keygen.sh`, `r93_tailscale_host_start.sh`, `r93_tailscale_host_stop.sh`,
`r93_tailscale_serve_start.sh`, `r93_tailscale_status.sh`, `r93_tailscale_ping.sh`,
`r93_tailscale_tailnet_json.sh`, `r93_tailscale_root_start.sh` (kernel TUN, not executed).

Host automation interface: both `rustdevice-agent-server` (managed host, see above) and
`rustdevice --tailnet` write **`debug/runtime/ts/tailnet.json`** (0600, schema 1; paths/URLs/IPs
only, no key material), and the hub serves it at `GET /api/tailnet` (Bearer hub token):

```json
{
  "schema": 1,
  "control_url": "http://10.222.137.205:2111",
  "host_tailnet_ip": "100.64.0.1",
  "host_id": "100.64.0.1",
  "enrollment": {"authkey_file": "/abs/path/debug/runtime/ts/authkey-tablet.txt"},
  "served_ports": [2116, 2117, 2118, 2120, 21123, 47984, 47989, 47990, 48010],
  "updated_at": "2027-01-01T00:00:00Z"
}
```

The older `rustdevice.tailnet.v1` file is replaced on start; `/api/tailnet` expects schema 1.
`enrollment.authkey_file` is an absolute path (relative paths are resolved from the state file
directory and must not contain `..`). The tablet preauth key contents are **only** in
`authkey-tablet.txt`; the hub reads it per request and never logs or returns the path. The key
prefix is `hskey-auth-` (headscale 0.29 format).

### Android engine build & manual validation (repeatable)

```bash
# build (Go 1.27.5 + tailscale v1.106.6; static linux/arm64 fallback; no binaries committed)
rustdevice-server/scripts/build-tailscale-android.sh
# -> rustdevice-server/tailscale/bin/android-arm64/{tailscaled,tailscale,BUILD_INFO.txt}

# manual validation on the tablet (what 0.5.3-F executed; shell domain + abstract socket):
adb push <android-arm64>/tailscaled /data/local/tmp/ts/tailscaled
adb push <android-arm64>/tailscale  /data/local/tmp/ts/tailscale
adb push debug/runtime/ts/authkey-tablet.txt /data/local/tmp/ts/authkey   # 0600; delete after
adb shell 'chmod 755 /data/local/tmp/ts/tailscaled /data/local/tmp/ts/tailscale; chmod 600 /data/local/tmp/ts/authkey'
adb shell 'cd /data/local/tmp/ts && HOME=/data/local/tmp/ts XDG_CACHE_HOME=/data/local/tmp/ts/.cache \
  nohup ./tailscaled --tun=userspace-networking --socket=@r93-ts --statedir=/data/local/tmp/ts/state \
  --socks5-server=127.0.0.1:1055 --port=0 --no-logs-no-support >> /data/local/tmp/ts/ts.log 2>&1 &'
adb shell 'cd /data/local/tmp/ts && HOME=/data/local/tmp/ts ./tailscale --socket=@r93-ts up \
  --login-server=http://10.222.137.205:2111 --auth-key=file:/data/local/tmp/ts/authkey \
  --hostname=tablet-embed --accept-dns=false --reset'
adb shell 'rm -f /data/local/tmp/ts/authkey'
# checks
adb shell 'cd /data/local/tmp/ts && HOME=/data/local/tmp/ts ./tailscale --socket=@r93-ts status'
adb shell '/system/bin/curl -sS -m 8 --socks5-hostname 127.0.0.1:1055 http://100.64.0.1:2120/health'
# stop
adb shell 'cd /data/local/tmp/ts && HOME=/data/local/tmp/ts ./tailscale --socket=@r93-ts down; kill $(cat /data/local/tmp/ts/ts.pid)'
```

`tailnet-embed` on the tablet is only a validation node (`tablet-embed`); the app will use its own
hostname (e.g. `rustdevice-tablet`) and should pass the key from `/api/tailnet` rather than a
pushed file.

## RustDevice over the tailnet

Validated from the tablet **through the embedded client's SOCKS5 proxy** (`127.0.0.1:1055`):

| Target (host) | Result |
|---|---|
| `http://100.64.0.1:2120/health` | `{"devices":1,"dsh":1,"ok":true,"service":"rustdevice-agent-server","version":"0.1.0"}` |
| `http://100.64.0.1:21123/health` | `{"ok":true,"service":"rustdevice-dsh-direct","version":"0.4.0"}` |
| `100.64.0.1:2118` (hbbs WebSocket) | TCP connect succeeds (empty HTTP reply = reached hbbs) |
| `https://100.64.0.1:47984` (Sunshine HTTPS) | TCP/TLS reaches Sunshine (it requires a client certificate → BoringSSL `CERTIFICATE_REQUIRED`) |
| `tailscale ping 100.64.0.1` from tablet | pong via 10.222.137.205:41641, 9 ms |
| `tailscale ping 100.64.0.2` from host | pong via 10.222.29.116:58391, 37 ms |
| host/tablet `tailscale status` | `tablet-embed 100.64.0.2`, `rustdevice-host 100.64.0.1`; peer `active; direct 10.222.57.77:41641, tx 8020 rx 9164` |

So the tailnet path host↔tablet is proven at transport level (TCP SOCKS5 → tailnet → serve →
local service), including the RustDevice hub, the DSH bridge direct listener, hbbs and Sunshine
TCP. **What remains for "RustDevice uses tailnet automatically" is client integration**, not the
network:

- The RustDevice client must start the embedded `tailscaled` (as a native child process or
  in-process library), pass `--socks5-server=127.0.0.1:<port>` (TCP) and — for the
  `tailscale` control plane — read `control_url` and the preauth key from the hub (`/api/tailnet`)
  or from the host runtime, then route RustDesk/DSH connections through that SOCKS5 proxy.
  `tailnet-client`/lead own this (APK with `jniLibs`, auto-start, proxy wiring).
- **RustDesk media/UDP over the tailnet is not validated**: the validated SOCKS5 path is TCP
  CONNECT only. RustDesk's direct/relay traffic can use TCP (hbbs 2116 TCP, hbbr 2117/2119,
  TCP hole-punching / relay), but UDP hole-punching/media via SOCKS5 or `tailscaled` userspace
  was not exercised. For full TUN (UDP inbound/outbound: RustDesk direct UDP, Sunshine video
  47998-48000, DERP) use the kernel-TUN fallback on the host (below); on Android a VPN service
  would be needed (the very thing the new direction avoids) — evaluate TCP relay vs. TUN for the
  Android side in the client task.
- **DSH hub URL**: since 0.6.2 the app has no manual DSH relay settings card; the hub URL is derived
  automatically from the RustDesk ID/deployment server address, and auth comes from
  `rustdevice-dsh-token` or the RustDesk server key. To use the tailnet address, point the client's
  deployment server at `100.64.0.1` (or set the host bridge's derived hub via the same server
  options). The bridge's `/api/dsh` `direct.urls` only include `100.64.0.1` after the bridge
  (re)starts with the tailnet up or with `--direct-advertise 100.64.0.1`; this part was unchanged
  in 0.5.3-F, and the direct listener's `/health` and token-gated UI work on `100.64.0.1:21123`.
- `host_capabilities` / `/api/dsh` have **no** tailnet fields in 0.5.3-F (frozen caps contract);
  adding e.g. a tailnet online/IP hint is a follow-up (tailnet-host/tailnet-client).

## Kernel-TUN fallback (optional; needs one-off sudo; **not executed in 0.5.3-F**)

Userspace tailscaled has no `tailscale0`; inbound is TCP-only via `tailscale serve` and our
Android engine reaches the host through SOCKS5 (TCP). For full TUN on the host (UDP RustDesk
media, Sunshine video, hbbs UDP 2116, direct-IP access):

```bash
sudo bash debug/tools/r93_tailscale_root_start.sh     # deployment: sudo bash tailscale/scripts/root-start.sh
```

It runs only as root, stops the userspace tailscaled (only if the PID matches our invocation),
copies the userspace state once to `runtime/tailscaled-root/state` so the node keeps **100.64.0.1**,
starts `tailscaled --tun=tailscale0 --socket=runtime/tailscaled-root/tailscaled.sock --statedir=...
--port=41641`, runs the same `tailscale up` (key via file, never printed), and prints status +
`ip -4 addr show dev tailscale0` + serve status. Revert: `sudo kill $(cat
debug/runtime/ts/tailscaled-root/tailscaled.pid)` then `debug/tools/r93_tailscale_host_start.sh`.
Requirements/risks: user types the sudo password; creates `tailscale0`/routes; root daemon; no
systemd unit, no DNS/firewall changes, no boot persistence. **Not executed**; command list is in
the validation report for the user/lead.

## History: standalone app path (abandoned)

The initial 0.5.3-F attempt followed the Headscale Android docs (standalone Tailscale app 1.106.7:
`Use an alternate server` = `http://10.222.137.205:2111` + `Use an auth key`). The APK was
installed via MIUI's system installer (USB-install confirmation + Shell install permission + the
unverified-app prompt), VPN consent was granted and the custom control server was entered, but
the user redirected on 2026-12-28 14:47 to embedded-engine integration instead of a separate app.
The app was **force-stopped**, never logged in, and no VPN interface is active; the APK remains
installed (can be uninstalled once the embedded path is integrated). The Key findings from that
attempt are retained above (MIUI install quirks, custom control server UI, auth-key flow) in case
a fallback to the standalone app is ever desired.

## Security

- **Secrets** (`runtime/`): Headscale noise/DERP keys, SQLite DB, raw preauth keys
  (`authkey-*.txt`), `tailscaled.state` (node private key). All 0600 in 0700 dirs; scripts never
  print them; keys go via `--auth-key=file:`; the tablet key was removed from the device after
  enrolment. Rotate with `scripts/keygen.sh --force`; expire old keys with `headscale preauthkeys
  list|expire`. On the tablet, remove `/data/local/tmp/ts/authkey` immediately after `up`
  (validation did).
- **Control plane is plain HTTP** on the LAN (`http://<host>:2111`), no TLS, no password on the
  Unix socket (0700). Preauth keys gate node registration; any LAN host can read `/health` and
  reach control endpoints. Use only on a trusted LAN or put TLS/reverse proxy in front before
  untrusted networks. Headscale docs recommend TLS; HTTP is a 0.5.3-F LAN simplification.
- **Data plane** is WireGuard between peers, keys distributed by the local Headscale. DERP is not
  used for data in validation (its HTTP endpoint is unusable).
- **Exposure**: `tailscale serve` publishes only the listed TCP ports to tailnet members (must be
  registered in this Headscale), not to the LAN. Hub (2120) and direct listener (21123) keep their
  own tokens; `/health` is public. Existing LAN listeners are unchanged.
- **Tablet**: validation used `/data/local/tmp/ts` (world-writable dir, shell domain) and an
  abstract socket; binaries are static and read-only to the shell user; no VPN was enabled.
  The final app should place the engine in `nativeLibraryDir` (not world-writable storage), use
  the app's own socket/state under its data dir or an abstract name, and keep key material out of
  logs/argv. The standalone Tailscale app (installed) is inactive; remove it if not needed.
- **Supply chain**: pinned Headscale/Tailscale/APK sha256 (fetch script) and Go toolchain sha256
  (build script); module downloads from `proxy.golang.org` with `GOSUMDB=off` only because
  `sum.golang.org` was unreachable in validation — use `RUSTDEVICE_STRICT_SUMDB=1` where possible.
  Binaries are not committed.
- **Root fallback**: review `root-start.sh`; starts a root network daemon and creates
  `tailscale0`; do not run unattended.

## Limits / not validated

| Area | Status in 0.5.3-F |
|---|---|
| Headscale control + host/tablet tailnet join (host authkey; Android engine authkey) | validated (host 100.64.0.1, tablet-embed 100.64.0.2) |
| Tailnet transport both ways (ping 9 ms / 37 ms, direct LAN) | validated |
| Android arm64 engine on real device (static linux/arm64, userspace + SOCKS5) | validated in shell domain (`/data/local/tmp` + `@r93-ts`); **not** inside the RustDevice app process |
| SOCKS5 → tailnet → host serve → RustDevice hub (2120), DSH bridge direct (21123), hbbs TCP 2118, Sunshine TCP 47984 | validated reachability/health |
| RustDevice app automatically starting engine + routing RustDesk/DSH via SOCKS5 (`jniLibs`, `/api/tailnet`) | **not done** — `tailnet-client`/lead |
| RustDevice full e2e over tailnet (remote desktop, DSH page) | **not done** (lead/e2e; client integration pending) |
| Standalone Tailscale Android app | abandoned (installed, force-stopped, not logged in, no VPN) |
| RustDesk media / UDP over tailnet; Sunshine video UDP 47998-48000 | **not validated** (userspace SOCKS5 TCP only; needs client/TUN decision) |
| DERP relay over the internet | **not validated** (embedded DERP over HTTP lacks TLS; needs domain+cert or TLS DERP map) |
| Peer Relay / cross-subnet routes / exit node / IPv6 tailnet | not implemented/validated (IPv6 `fd7a:...` allocated but unused; `--accept-routes` false) |
| Public-internet traversal (different networks) | not validated; both peers on one LAN; would need DERP or reachable endpoints |
| MagicDNS / tailnet hostnames | disabled; addressed by IP |
| Reboot/persistence (Headscale, host tailscaled, tablet engine) | not tested; processes started manually in the working tree; no systemd/auto-start |
| Kernel-TUN fallback | script provided, **not executed** |
| `host_capabilities`/client UI tailnet state | not added (frozen caps contract; client UX follow-up) |
| DERP health warning | host shows "could not connect to the 'Local Embedded DERP' relay server"; BackendState Running and direct peers connect; must be resolved for remote use |
| Tailscale version stamp | `1.106.6-ERR-BuildInfo` from `go install`; cosmetic |

## Troubleshooting

- `initial DERPMap is empty, Headscale requires at least one entry` → template enables embedded
  DERP; do not disable it with `urls: []`.
- `tls: first record does not look like a TLS handshake` → embedded DERP over HTTP; expected.
- `safesocket.Listen ... bind: permission denied` on Android → Unix socket in `/data/local/tmp`
  denied by SELinux; use `--socket=@name` (abstract) in the shell-domain test, or the app's own
  data dir/native lib dir in the real app.
- `run-as` shows no network → `runas_app` domain has no network; test in the real app process or
  shell domain.
- `tailscale up` hangs / `fetch control key ... connection timed out` → the process domain has no
  network (run-as) or `server_url` is not reachable (must be LAN IP for clients); check
  `curl http://<LAN-IP>:2111/health` from the same domain.
- `100.64.0.1:PORT` unreachable via SOCKS5 → check the port is in `serve-start.sh` and listed by
  `tailscale serve status`; check the host node is online in `headscale nodes list`; use
  `curl --socks5-hostname 127.0.0.1:1055` (not `--socks5`, to resolve via proxy).
- `tailscene` `direct_urls` lack `100.64.0.1` → bridge registered before tailnet was up; restart
  bridge or pass `--direct-advertise 100.64.0.1`, or set the app's DSH hub URL.
- `INSTALL_FAILED_USER_RESTRICTED: Install canceled by user` (standalone APK) → MIUI
  `AdbInstallActivity` auto-cancels in ~10 s; use the system installer UI / `am start ... VIEW`
  and confirm promptly.
- `go: cannot install cross-compiled binaries when GOBIN is set` → build script uses a local
  GOPATH and copies from `$GOPATH/bin/<goos>_<arch>/`.
- Android `GOOS=android` build: `feature/ssh: build constraints exclude all Go files` → fallback
  to static `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`.

## Deliverables & follow-ups

0.5.3-F deliverables: `rustdevice-server/tailscale/**` (config template, scripts, README),
`rustdevice-server/docs/tailscale.md` (this file), `rustdevice-server/scripts/fetch-tailscale.sh`,
`rustdevice-server/scripts/build-tailscale-android.sh`, `debug/tools/r93_tailscale_*.sh`,
`debug/tmp/r93_tailscale_report.md`, `debug/tmp/r93_tailscale_evidence.txt`,
`debug/runtime/ts/tailnet.json`, Android binaries in `debug/tools/ts/android-arm64/`.

Follow-ups: (1) app integration (`jniLibs`/native process, auto-start, SOCKS5 routing of
RustDesk/DSH, `/api/tailnet` key+control URL delivery, hostname `rustdevice-tablet`, client UI
tailnet state); (2) RustDesk media/UDP over tailnet decision (TCP relay via SOCKS5 vs Android
VPN/TUN); (3) TLS+domain for Headscale/embedded DERP and DERP/public-network validation;
(4) kernel-TUN review/automation if used; (5) bridge `direct_urls` tailnet advertisement and
optional `host_capabilities` tailnet fields; (6) uninstall the unused standalone Tailscale app
after app integration lands.

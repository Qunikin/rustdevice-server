# RustDevice Agent Server (port 2120)

`rustdevice-agent-server` is the RustDevice control hub on service port **2120**.
It complements the existing `hbbs` / `hbbr` rendezvous and relay servers. The hub is built from the
main `rustdevice-server` package as the `rustdevice-agent-server` binary
([`src/agent_server/`](../src/agent_server/main.rs)) and shares the root `Cargo.toml`/`Cargo.lock`
and toolchain, while still running as its own process alongside hbbs/hbbr.

The hub implements the DSH and delegated-control work described in the RustDevice requirements:

- devices keep an outbound WebSocket to the hub and register as a `client` (the RustDevice app) or
  a `dsh` bridge (the companion `rustdevice-agent-bridge` project that owns the local DeepSeek
  Harness connection);
- the current device can ask the hub to tell another device to control a chosen peer. The target
  device, not the current device, starts the RustDesk connection. The same path is used to let a
  target device control the current device (the current device shares itself outward);
- the hub records which devices have registered a DSH bridge and relays their local DeepSeek Harness
  web UI under `/dsh/<device-id>/` (HTTP + the `/api/remote.mux` WebSocket). The companion bridge
  project is [`rustdevice-agent-bridge`](../../rustdevice-agent-bridge).

## Build and run

```bash
cd rustdevice-server
cargo build --release --bin rustdevice-agent-server
RUSTDEVICE_AGENT_TOKEN='change-this-secret' ./target/release/rustdevice-agent-server \
  --bind 0.0.0.0 --port 2120
```

`cargo build --release` builds the hub together with `hbbs`, `hbbr` and `rustdesk-utils`.

For a local-only test (loopback, token optional):

```bash
cargo run --bin rustdevice-agent-server -- --bind 127.0.0.1 --port 2120
```

The server refuses to bind a non-loopback address without `--token` or
`RUSTDEVICE_AGENT_TOKEN`. Put the port behind TLS/WireGuard or a TLS-terminating reverse proxy
before exposing it to untrusted networks.

### Authentication

All `/api/*` endpoints, the `/ws/agent` WebSocket (both `role=client` and `role=dsh`), and the
`/dsh/<id>/?token=...` relay entry accept either of two Bearer credentials:

- the explicit shared token from `--token` / `RUSTDEVICE_AGENT_TOKEN` (unchanged); or
- the deployment's **RustDesk public key**, i.e. the contents of the hbbs `id_ed25519.pub`, which
  is the same value every RustDevice client already has as its RustDesk `key` option.

The second form lets the RustDevice client and the host agent bridge authenticate automatically
after the hub address is derived from the ID-server option, without a manually configured
`rustdevice-dsh-token`. The hub looks for the key in this order: `--auth-key-file <path>`, then
`RUSTDEVICE_AGENT_AUTH_KEY_FILE`, then `./id_ed25519.pub` when present. Use `--no-key-auth` to
disable the alternate credential (for example when the hub is managed only with an explicit
token). An explicitly configured file must be readable and contain one non-empty key; the key is
never logged.

**Security tradeoff:** the public key is shared with every client (it is the RustDesk server key,
not a per-user secret). Anyone who can read it can authenticate to the hub with the same
privileges as the shared token. That is the intended deployment model on a trusted LAN/VPN, but
do not expose port 2120 to untrusted networks. Rotating the hbbs key pair (and updating clients)
invalidates old key credentials; rotating the explicit `--token` still invalidates that token.
The explicit token remains accepted for deployments that want a separate credential.

The hub was originally a standalone `agent-server/` Cargo project. It is now native source in the
root package, so the shared `Cargo.lock` covers hbbs/hbbr as well as the hub. Its HTTP/WebSocket
server uses axum 0.7 (`[[bin]]` target `rustdevice-agent-server`); hbbs/hbbr continue to use the
existing dependencies, and the hub reports its compatible `0.1.0` version on `/health` and `--help`.

## Managed host tailnet

Starting the hub also starts and manages the host tailnet by default on a background thread:
Headscale listening on `0.0.0.0:2111`, a userspace `tailscaled` joined as `rustdevice-host`,
`tailscale serve` forwards for the RustDevice/Sunshine TCP ports, and the schema-1
`tailnet.json` read by `GET /api/tailnet`. Opt out with `--no-tailnet` or
`RUSTDEVICE_TAILNET_DISABLED=1` (`RUSTDEVICE_TAILNET_AUTOSTART=0` also works). The Headscale and
Tailscale executables are not committed; the hub looks in `RUSTDEVICE_TAILNET_DIR`, a `tailnet/`
directory next to the executable, or the repository `debug/tools/ts` / `tailscale/bin`. Missing
executables or runtime directories are logged as a warning and the hub keeps running. Healthy
processes, configs, keys and serve forwards are reused; a legacy Headscale config on port 8080 is
migrated to 2111 in place and the host rejoins the same database. See
[tailscale.md](tailscale.md) for the full runtime layout, environment overrides and packaging.

## API

All `/api/*` calls use `Authorization: Bearer <token>` when a token is configured; the RustDesk public key is accepted as an alternate Bearer as described under Authentication.

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Public liveness response (never exposes direct listeners or tokens) |
| `GET /api/devices` | Registered devices, roles and capabilities (never includes `direct` or tokens) |
| `GET /api/dsh` | Devices that have registered a DSH bridge; each entry may include `direct: {urls, token}`, `agent` and `host_capabilities`, and always includes `agents: [...]` (empty until reported) |
| `GET /api/agents` | Online DSH bridges with their advertised `agents` list (`{devices:[{deviceId,name,online,agents}]}`); same Bearer auth as `/api/dsh` |
| `GET /api/tailnet` | Host tailnet enrollment for embedded clients (`{schema,controlUrl,hostTailnetIp,enrollment:{authKey},updatedAt}`); reads the host registry written by `rustdevice --tailnet`; `404 tailnet_unavailable` when absent; same Bearer auth |
| `GET /api/delegated` | Active delegated-control sessions tracked by the hub; optional `?fromDevice=<id>` filter for coordinator reconnect restoration |
| `POST /api/control` | Signal a target device to control a peer |
| `WS /ws/agent` | Device agent registration and control-request delivery |
| `GET /dsh/<device-id>/?token=<hub-token>` | DSH web UI relay entry; exchanges the hub token for an HttpOnly `rustdevice_dsh` cookie |
| `/dsh/<device-id>/...` | Relayed DSH HTTP responses and static assets |
| `WS /dsh/<device-id>/api/remote.mux` | Relayed DSH WebSocket stream |

### Agent socket

```
WS /ws/agent?device_id=<id>&role=client|dsh&token=<token>&name=<display-name>
```

After the upgrade the hub sends `hello_ack`:

```json
{"type":"hello_ack","deviceId":"…","connectionId":"…","role":"client","serverTime":0}
```

A device may keep one connection per role. A newer connection for the same device and role
replaces the older one.

A `role=dsh` agent may advertise an optional direct listener (`rustdevice-agent-bridge` does this on
every hub WebSocket open/reconnect):

```json
{"type":"register","direct":{"hosts":["192.168.1.20","100.64.1.5"],"port":21123,"token":"<16..256 chars>"}}
```

- Only `role=dsh` messages are accepted; the hosts list must have 1–8 non-empty entries of at most
  255 characters without whitespace, `/` or `\`; `port` must be 1–65535; `token` 16–256 characters.
  Invalid registrations are ignored and logged without the token.
- `"direct":null` clears the advertisement (bridge started with `--direct-listen off` or could not
  bind). It is also cleared when the `dsh` connection disconnects or is replaced.
- `GET /api/dsh` (Bearer auth) adds `direct: {"urls":["http://host:port",...],"token":"..."}` to the
  device entry, bracketing raw IPv6 hosts. This is the only place the direct token is exposed;
  `/api/devices` and `/health` remain unchanged.

#### Multi-agent advertisement (`agents`, 0.5.3)

A `role=dsh` bridge may also advertise the agents it hosts. `agents` is optional and independent of
`direct` in the same `register` message (either field may be omitted; a bridge may send both):

```json
{
  "type": "register",
  "direct": {"hosts": ["192.168.1.20"], "port": 21123, "token": "<16..256 chars>"},
  "agents": [
    {"id": "dsh", "name": "DeepSeek Harness", "kind": "dsh", "state": "managed", "path": ""},
    {"id": "codex", "name": "Codex", "kind": "codex", "state": "available", "path": "codex/"}
  ]
}
```

- `agents` is an array of **at most 8** objects. Every entry must have `id`, `name`, `kind`, `state`
  and `path`; unknown fields inside an entry are ignored. `id`, `kind` and `state` are
  `[a-z0-9_-]{1,16}` tokens (for example `managed`/`external`/`offline` or
  `available`/`unavailable`); `name` is safe display text of 1–32 characters with no control
  characters, `/` or `\` (and not blank); `path` is either `""` or a route prefix
  `[a-z0-9_-]{1,24}/` (e.g. `"codex/"`). `id` values must be unique within the list.
- **All-or-nothing**: a non-array, more than 8 entries, or any invalid entry rejects the entire
  `agents` update and the hub keeps the previous valid list (or its empty default). Rejections are
  logged with a fixed reason and never the raw payload; the direct token is never logged either.
- `agents` omitted (old bridge) leaves the list unchanged; `"agents": null` or `[]` clears it. The
  current `role=dsh` connection is the only one allowed to update it (same ownership check as
  `direct`); replacing the DSH connection or disconnecting clears `agents` along with `direct`,
  `agent` and `host_capabilities`.
- `GET /api/dsh` entries always include `agents` in bridge report order (each item has exactly the
  validated `id,name,kind,state,path`); devices with no report expose `"agents": []`. Existing
  fields (`roles`, `capabilities`, `host_capabilities`, optional `direct`/`agent`) are unchanged;
  `/api/devices` and `/health` do not expose `agents`.
- `GET /api/agents` (same Bearer auth as `/api/dsh`; `401 {"error":"unauthorized"}` otherwise) lists
  the online DSH bridges from the same registry snapshot:

  ```json
  {
    "devices": [
      {
        "deviceId": "host-id",
        "name": "Host",
        "online": true,
        "agents": [
          {"id": "dsh", "name": "DeepSeek Harness", "kind": "dsh", "state": "managed", "path": ""},
          {"id": "codex", "name": "Codex", "kind": "codex", "state": "available", "path": "codex/"}
        ]
      }
    ]
  }
  ```

  Every online DSH bridge is listed (sorted by `deviceId`), even when its `agents` is `[]`;
  `online` means the hub registry currently holds a `role=dsh` connection for the device. Devices
  with no live DSH bridge are not listed at all (the hub keeps no offline agent history), and
  client-only devices are omitted.
- The existing wildcard relay `GET /dsh/<device-id>/*path` forwards agent-prefixed subpaths
  unchanged: `/dsh/<id>/codex/...` reaches the bridge as `/codex/...`, while legacy
  `/dsh/<id>/...` keeps working as before. The hub strips the hub `token` query and validates the
  path exactly as for DSH; routing inside the bridge (for example `/codex/` to a Codex page) is the
  bridge's responsibility, and the hub does not proxy agents over a bridge's direct listener.
  `GET /api/agents` and the `/dsh/...` relay share the hub token as their credential.

### Tailnet enrollment

`GET /api/tailnet` (Bearer auth, same token as `/api/dsh`; `401{"error":"unauthorized"}` otherwise) returns the
host tailnet registry written by the managed host tailnet (or `rustdevice --tailnet start`) so a
RustDevice client can join the tailnet with its embedded `tailscaled` (userspace + SOCKS5) and
route RustDesk through it.

```json
{
  "schema": 1,
  "controlUrl": "http://10.222.137.205:2111",
  "hostTailnetIp": "100.64.0.1",
  "enrollment": {"authKey": "hskey-auth-..."},
  "updatedAt": "2026-12-28T07:15:41Z"
}
```

- State file: `RUSTDEVICE_TAILNET_STATE` (default `../debug/runtime/ts/tailnet.json` relative to the hub cwd),
  or `RUSTDEVICE_TAILNET_RUNTIME/tailnet.json`; written 0600 by the managed host or
  `rustdevice --tailnet` (`{"schema":1,"control_url","host_tailnet_ip","host_id",
  "enrollment":{"authkey_file"},"served_ports","updated_at"}`). The file holds **no key text**: `authkey_file`
  (absolute, or relative to the state file directory; `..` and symlinks rejected) is read on each request.
- The file is read per request (no caching); missing / unreadable / malformed / oversized (>64 KiB) state yields a
  fixed `404 {"error":"tailnet_unavailable"}` that never leaks the path or contents. A missing or invalid key file
  still returns `200` with `"enrollment":{"authKey":null}`. Preauth keys are accepted with either the Headscale
  `hskey-auth-` or the legacy `tskey-auth-` prefix (`[A-Za-z0-9_-]`, at most 256 bytes trimmed).
- Only `hostTailnetIp`, `controlUrl`, `enrollment.authKey`, `updatedAt` and `schema` are returned; internal state
  (`served_ports`, `host_id`, file paths, key path) is never exposed, and neither the hub log nor `/health` prints
  key material. On `rustdevice --tailnet stop` the registry is removed and this endpoint answers 404.

### Delegated control

The current device (the coordinator) calls:

```http
POST /api/control
Authorization: Bearer <token>
Content-Type: application/json

{"fromDevice":"current-id","targetDevice":"controller-id","peerId":"controlled-id","mode":"both"}
```

The hub sends to the **target controller's** `client` socket:

```json
{"type":"control_request","requestId":"…","fromDevice":"current-id","targetDevice":"controller-id","peerId":"controlled-id","mode":"both"}
```

The target RustDevice client is expected to call its normal RustDesk connect path for `peerId`.
It reports progress with `control_result` frames:

```json
{"type":"control_result","requestId":"…","status":"started","fromDevice":"current-id","targetDevice":"controller-id","peerId":"controlled-id","mode":"both"}
```

- `started` moves the request into the active session table (`GET /api/delegated`) and the hub sends
  the coordinator's `client` socket:
  `{"type":"delegated_session","requestId":"…","fromDevice":"…","targetDevice":"…","peerId":"…","mode":"both","status":"started"}`.
- `ended` removes the session and forwards the same notification with `status: "ended"`.
- `failed` / `unsupported` remove any pending session and forward that status plus `error`.
- If the target's `client` socket disconnects while a session is active, the hub ends its sessions
  and notifies the coordinator; pending requests that never started fail with `target disconnected`.
  If the coordinator disconnects, its sessions/pending requests are dropped silently.
- A coordinator may receive a failure notification before its own `POST /api/control` response; the
  RustDevice client tracks this race so a failed link is not re-added.
- The target client polls its local session every two seconds and re-reports active sessions as
  `started` after a reconnect; the hub can rebuild sessions from the result's device/peer fields.
- A coordinator that reconnects/restarts queries `GET /api/delegated?fromDevice=<own-id>` and
  rebuilds its delegated links from the returned sessions. Already ended requests are tombstoned
  client-side so a restore snapshot that raced an end notification is ignored.

This means the current device only signals the controller; it does not itself control the target
controller. Dragging a remote device card to another remote device, or from the current device to a
remote device, uses this path in the RustDevice client.

### DSH presence and web relay

A DSH bridge connects with `role=dsh` (see `rustdevice-agent-bridge`, which owns the local DSH process
or attaches to one using its launch URL). Its device appears in `GET /api/dsh`.

The hub relays the bridge's local DSH UI:

```text
http://<hub>:2120/dsh/<device-id>/?token=<hub-token>
```

- The first request validates the hub token, sets `rustdevice_dsh` (HttpOnly, scoped to `/dsh`,
  12h), and redirects to the clean `/dsh/<id>/` path. Later page/asset/API/WebSocket requests use
  that cookie; a bare `/dsh/<id>/` without it is rejected. Restarting the hub invalidates these
  in-memory relay sessions, so reload the page after a hub restart.
- The hub strips the `/dsh/<device-id>` prefix and consumes the hub `token` query before forwarding
  to the bridge. DSH sees normal origin-root paths (`/`, `/api/...`) and its own launch token is
  never exposed to controllers.
- The bridge injects its private DSH auth cookie and local DSH origin. Remote browser cookies are
  not forwarded to DSH.
- `manifest.webmanifest` and favicon/apple-touch icons are allowed unauthenticated because browsers
  fetch the manifest without credentials and DSH serves this metadata publicly.
- The browser address bar shows the clean `/dsh/<id>/` URL; the hub token only appears in the initial
  request that performs the cookie exchange.
- The hub advertises DSH bridges' optional direct listeners in `GET /api/dsh` (see the agent socket
  `register` message above). A controller may try those direct URLs on the LAN/Tailscale and fall
  back to this hub relay; direct traffic never passes through the hub. The direct listener is plain
  HTTP/WebSocket with its own token, so keep it on trusted networks or a VPN/TLS tunnel.
- **0.4.3 (`07af646`) — DSH agent status and host capabilities**: a `role=dsh` bridge may send an
  `agent_status` message on its current connection. The hub accepts `agent` (frozen 7 keys:
  `state`, `mode`, `since`, `version`, `lastError`, `externalDetected`, `dshPort`; unknown keys are
  dropped, `state`/`mode` are whitelisted, `lastError`/`version` are length-limited and rejected if
  they contain token/URL-like patterns, and `hostCapabilities` is an object capped at 16 KiB) and
  stores the validated values per device. Invalid/unknown/stale-connection updates are ignored and
  logged with a fixed reason only (never payloads). `GET /api/dsh` keeps the role array
  `capabilities: ["dsh"]` and adds optional `agent` (present once reported) and `host_capabilities`
  (object or `null`); `GET /api/devices` and `/health` do not expose them. Replacing a DSH connection
  or disconnecting clears `direct`, `agent` and `host_capabilities`. Old hubs ignore `agent_status`;
  old bridges omit `agent` and report `host_capabilities: null`. The endpoint is still the only
  Bearer-protected API for these fields; the hub token remains a shared agent/controller credential.
- **0.5.0 (`b4cd3fa`) — strict capabilities and relay-session hygiene**: `host_capabilities` is now
  validated against the full schema-1 shape (exact keys, `schema=1`, ISO-8601 `Z` timestamps,
  `os`/`backend`/`arch`/`version` enums/ranges, booleans, 16 KiB cap); an unknown key, wrong type, or
  invalid reason rejects the whole payload (old value kept), while `null` clears it. `lastError` is
  sanitized (control characters stripped, word-level secret/path redaction, length-capped) and
  `version` is whitelisted (`0.5.0-agent`; legacy values rejected); rejected payloads are counted
  with fixed reasons only. Replacing a DSH connection now closes relay WebSocket sessions bound to
  the old bridge connection (`ws_sessions` cleanup; P2-1 open-vs-replace race remains documented).
  `/dsh` proxy/direct/hub reject leading-`/` paths containing `//`, `@`, or `\` with 404. Hub unit
  tests 11/11. `AGENT_SERVER_VERSION`/`--help` remain `0.1.0`; protocol `1.5.5`, capabilities schema 1.
- **0.5.1 — optional Sunshine runtime capabilities**: `sunshine` keeps the legacy five keys
  (`installed`, `enabled`, `running`, `version`, `reason`) required and may add optional `managed`
  (object or `null`: `state` + `installed` required; optional `version`, `health_ok`, `last_error`;
  short code-like tokens only, no paths/spaces), `engine` (`not_integrated` | `available` |
  `unknown`) and `whitelisted` (bool). Old five-key payloads stay valid; a malformed optional key
  rejects the whole payload (previous value kept, fixed reason only, no payload logged). Live hub
  verification: 8-field payload relayed verbatim, malformed optionals rejected, old payload
  accepted (hub unit tests 11/11, r73 e2e 162, legacy 130, live raw-WS 27/27; evidence
  `debug/tmp/r91_hub_caps_report.md`). `managed` is a read-only snapshot of the host-side
  supervisor state; the client never treats `engine=not_integrated` as selectable, so 0.5.1
  keeps `Sunshine连接` disabled and the embedded engine lands in 0.5.2.
- **0.5.3 — multi-agent advertisement and Xvfb host capabilities**: `register` accepts an optional
  `agents` array (validated/cleared as described above); `GET /api/dsh` always exposes `agents`
  (bridge order, `[]` when unreported) and `GET /api/agents` lists online DSH bridges with
  `{deviceId,name,online,agents}`; `/dsh/<id>/codex/...` is forwarded unchanged to the current
  bridge, so legacy `/dsh/<id>/...` traffic keeps working. Old bridges that never send `agents`
  stay compatible (`agents: []`, same 0.5.2 behavior). `host_capabilities.virtual_display` now
  also accepts the `xvfb` backend plus optional runtime keys (`running`, `display`, `width`,
  `height`, `sunshine_running`, `sunshine_ports`) alongside the four required keys; unknown keys
  or bad types/ranges still reject the whole document (previous value kept). Hub unit tests 22/22
  (11 existing + 11 new); loopback smoke 37 checks (`debug/tmp/r93_d2_smoke.mjs`); evidence
  `debug/tmp/r93_agent_bridge_server.md`. No live 18646/2120 restart was performed for this
  change; the rebuilt binary is `rustdevice-server/target/release/rustdevice-agent-server`.
- **0.5.5 — GNOME/Mutter extended display host capabilities**: `host_capabilities.virtual_display`
  additionally accepts the `gnome-mutter` backend and the optional extended-display keys `mode`
  (only `"extended"`), `connector` (connector identifier, e.g. `Meta-0`), `scale` (finite,
  0.5–8.0), `logical_width`/`logical_height` (1–16384) and `controller_fit` (bool), alongside the
  0.5.3 runtime keys. The running shape is `{backend:"gnome-mutter", available:true,
  installed:true, reason:null, running:true, mode:"extended", connector:"Meta-0", width:3200,
  height:2136, scale:2.0, logical_width:1600, logical_height:1068, controller_fit:true,
  sunshine_running, sunshine_ports}`; the idle shape keeps `available`/`installed`/`mode`/
  `controller_fit` without `connector` or dimensions. Xvfb and legacy payloads are unchanged,
  and unknown keys/backends or bad types/ranges still reject the whole document (previous value
  kept). On the host, a running extended display (helper state file
  `extended-display.json` + live helper pid) wins over the Xvfb runtime; otherwise Xvfb is
  reported as before; without either, a GNOME host that advertises the portal VIRTUAL source
  bit reports `gnome-mutter` available/idle.
- **0.5.6 — physical-screen Sunshine targets (`virtual_display.desktops`)**: the hub now also
  accepts an optional `desktops` array (at most 8 entries) on `host_capabilities.virtual_display`.
  Each entry is `{index, connector, port_base, running}` plus optional `primary`/`pending` flags
  (`index` 0–32 and unique, `connector` a short connector identifier such as `eDP-1`/`DP-3`,
  `port_base` 1–65535, booleans for the rest). `index` is the RustDesk display-list index (the
  client's `A1`/`A2` screen row), `port_base` is the Sunshine instance serving that monitor
  (`47989` primary desktop, `49989` second desktop instance, `48989` extended instance);
  `running` is that instance's state, `pending:true` marks a configured target that is not up
  yet, and `primary:true` is only present on the session's primary monitor. The shape is e.g.
  `desktops:[{index:0, connector:"eDP-1", port_base:49989, running:true},
  {index:1, connector:"DP-3", port_base:47989, running:true, primary:true}]`. The field is
  additive: xvfb/legacy payloads omit it and stay valid, unknown keys or bad types/ranges reject
  the whole document (previous value kept). Hub unit tests cover the accepted running/pending
  shapes and the rejection cases.
- **Security boundary (0.5.0)**: the hub validates shape, size, schema and common secret patterns
  for `lastError`/`version`/`hostCapabilities` (0.5.0 closes the 0.4.3 P2-5 schema-whitelist gap),
  but redaction remains heuristic (short bare tokens may not be caught; `/api/dsh` is Bearer
  protected, defense in depth; a trusted bridge is still required). The agent host (`agent-host.mjs`
  in `rustdevice-agent-bridge`) passes the hub token and DSH launch URL only over stdin, removes
  token-bearing variables from child environments (P1-1 fixed) and writes 0600 config/state files.
  See `rustdevice-agent-bridge/README.md` "Managed agent host", `design/11-0.4.3-update-record.md`
  and `design/12-0.5.0-update-record.md`.
- `POST /api/control` remains a separate API for the delegated RustDesk control signal.

The relay is verified against the real local DSH install using headless Chrome: the page loaded with
title `DeepSeek Harness`, all static assets and `/api/*` calls returned 200, and `/api/remote.mux`
carried DSH stream traffic. Browser requests showed no errors after the manifest allowance.

### Limitations

- Only the `/api/remote.mux` WebSocket is relayed through the hub. Other DSH WebSocket endpoints (for
  example a future terminal stream) would need explicit routes; a direct-listener client can reach
  them without the hub.
- HTTP bodies are base64 JSON over the agent WebSocket; uploads are buffered and not optimized.
- Browser UI actions that rely on DSH's OAuth callback/origin (external account login) may need
  additional allowed authorities on the DSH host; the default local/chat UI works through the relay.
- The hub token is shared by agents and the browser relay entry. Rotate it like a server credential.
- The alternate client public-key credential is also shared with every RustDesk client (see Authentication); rotate the hbbs key pair to revoke it.
- Multi-agent support is bridge-side: the hub validates/exposes `agents` and forwards agent-prefixed
  subpaths (e.g. `/dsh/<id>/codex/...` → `/codex/...`), but the bridge owns the actual Codex page and
  routing. A pre-0.5.3 bridge reports no agents and keeps serving only the DSH web UI.
- 0.5.0 known residual: a narrow `ws_sessions` open-vs-replace race can still leave a stale relay
  WebSocket if a controller session is inserted after the new DSH connection's cleanup (P2-1);
  `lastError`/capability redaction is word/list-based rather than semantic; legacy manual bridge
  `--token`/`--dsh-url` argv remains visible in process lists; the agent host's `executableAvailable`
  is POSIX-only (Windows/macOS unverified); `host_capabilities` probing is real on Linux only.

## Manual smoke test

```bash
# run from rustdevice-server/
node scripts/agent-server-smoke.mjs ws://127.0.0.1:2120 <token>
```

The script connects client agents for a target and a coordinator plus a `dsh` agent, verifies the
device lists, sends a control request, checks delivery, and exercises `started`/`ended`
notifications, `/api/delegated` (including the `fromDevice` filter), target-disconnect cleanup and a `failed` result. For the DSH web
relay, run the bridge's `scripts/relay-smoke.mjs` (or load the URL in a browser) as described in its
README.

For the 0.5.3 agent listing and relay forwarding, run the loopback smoke from the workspace root:

```bash
node debug/tmp/r93_d2_smoke.mjs
```

It spawns its own hub on a free loopback port (never the live 2120/18646), registers a fake
`role=dsh` bridge with agents, checks `/api/agents`, `/api/dsh` agents, invalid/cleared lists, auth,
`/dsh/<id>/codex/...` and legacy `/dsh/<id>/...` relay paths (37 checks).

## Status

This project implements presence, delegated-control signalling with in-memory session tracking, and
the DSH web relay. 0.4.3 added DSH `agent_status` plus `agent`/`host_capabilities` on `/api/dsh`;
0.5.0 (`b4cd3fa`) adds strict schema-1 validation/sanitization, `version` whitelist (`0.5.0-agent`),
relay-WebSocket cleanup on DSH connection replacement, and `/@` path rejection; 0.5.1 adds optional
`sunshine.managed`/`engine`/`whitelisted` (legacy five-key payloads still accepted; 8-field and
malformed-optional cases verified live); 0.5.3 adds multi-agent advertisement (`agents` on
`register`, `/api/dsh` and the new `GET /api/agents`), `/dsh/<id>/codex/...` relay paths and the
Xvfb `virtual_display` capability extension (hub unit tests 22/22, loopback smoke 37 checks); the
managed `agent-host.mjs` supervisor lives in `rustdevice-agent-bridge` 0.4.0 (`0.5.0-agent`).
Remaining work:

- delegated sessions are in memory only: a hub restart drops them and relies on the target agent
  re-reporting active sessions after reconnect;
- Android/iOS targets can present the session when their app UI/navigator is alive; they report
  `unsupported` when the UI is unavailable (no pure-background window launch);
- deployment integration alongside `hbbs`/`hbbr` (the binary is already part of the main server
  build; a systemd unit or child-process wiring is not added yet, and the agent host still has no
  service unit);
- the DSH bridge is a separate Node project rather than a DSH plugin (it needs the launch token or
  owns the DSH process; 0.4.3 managed mode passes that token only over stdin);
- known 0.5.0 residual items (P2-1 `ws_sessions` open-vs-replace race, heuristic redaction, legacy
  manual argv tokens, POSIX-only `executableAvailable`, Linux-only real capabilities) are tracked in
  `design/12-0.5.0-update-record.md`.

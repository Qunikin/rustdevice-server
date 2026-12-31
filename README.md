# RustDevice Server

RustDevice Server is a modified version of [RustDesk Server](https://github.com/rustdesk/rustdesk-server), protocol compatible with the RustDesk rendezvous and relay protocol. It adds an agent hub (`rustdevice-agent-server`) and optional tailnet/Headscale support.

## Components

- `hbbs`: ID and rendezvous server, protocol compatible.
- `hbbr`: relay server, protocol compatible.
- `rustdevice-agent-server`: agent hub for device registration, delegated control and DSH/agent relay.
- Tailnet/Headscale: optional self-hosted mesh control server for remote access.

## Ports

Ports below are the target state after the pending migration (hbbs/hbbr 2114-2119, agent hub 2120, Headscale 2111):

| Port | Service |
| --- | --- |
| 2114 | hbbs API / HTTPS |
| 2115 | hbbs NAT test |
| 2116 | hbbs rendezvous, TCP and UDP |
| 2117 | hbbr relay |
| 2118 | hbbs WebSocket |
| 2119 | hbbr WebSocket |
| 2120 | agent hub |
| 2111 | Headscale |

## Build

```bash
cargo build --release
```

This produces `hbbs`, `hbbr`, `rustdesk-utils` and `rustdevice-agent-server`. Run `hbbs --help`, `hbbr --help` or `rustdevice-agent-server --help` for flags.

More: [agent hub API](docs/agent-server.md), [environment variables](docs/environment-variables.md), [tailnet](docs/tailscale.md), [RustDevice server notes](docs/RUSTDEVICE.md).

## Links

- Upstream: [rustdesk-server](https://github.com/rustdesk/rustdesk-server)
- This repo: [Qunikin/rustdevice-server](https://github.com/Qunikin/rustdevice-server)
- Project: [Qunikin/rustdevice](https://github.com/Qunikin/rustdevice)

// RustDevice 21122 device-agent hub.
//
// This module was originally the standalone `agent-server` crate; it now builds as the
// `rustdevice-agent-server` binary of the main `rustdevice-server` package and shares the root
// Cargo.lock and toolchain, while keeping its own CLI (`--bind`, `--port`, `--token`).
//
// Entry point, routing, shared state and the agent WebSocket loop live here. `caps` owns host
// capability validation, `agent` owns supervisor status and delegated control, `dsh` owns DSH
// bridge registration and the web/WebSocket relay, and `tests` holds the unit tests.

mod agent;
mod caps;
mod dsh;
mod tailnet;
#[cfg(target_os = "linux")]
mod tailnet_host;

#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::AtomicU64,
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// How often the hub pings an agent connection.
const AGENT_PING_INTERVAL: Duration = Duration::from_secs(10);
/// An agent connection with no traffic (Pong included) for this long is dead and is unregistered
/// so a powered-off host disappears from `/api/devices`, `/api/dsh` and `/api/agents` promptly.
const AGENT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(30);

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{any, get, post},
    Router,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use agent::{
    cleanup_delegated_on_disconnect, dispatch_agent_message, list_delegated, send_control,
    send_host_action,
    ControlRecord, DshAgentStatus,
};
use dsh::{close_relay_ws_sessions, list_agents, list_dsh, DshAgent, DshDirect};
use tailnet::tailnet;

// The hub ships as part of the main RustDevice server crate, but keeps its own reported version
// so `/health`, `--help` and startup output stay compatible with existing 21122 deployments.
const AGENT_SERVER_VERSION: &str = "0.1.0";
const DEFAULT_PORT: u16 = 2120;

struct Config {
    bind: IpAddr,
    port: u16,
    token: Option<String>,
    /// Alternate Bearer credential: the deployment's RustDesk client public key. Same value as
    /// the clients' RustDesk `key` option, so new clients need no manual hub token.
    auth_key: Option<String>,
    /// Start the managed Headscale/tailscaled host tailnet unless explicitly opted out.
    tailnet: bool,
}

struct AppState {
    token: Option<String>,
    /// Alternate Bearer credential accepted for the same endpoints as `token`.
    auth_key: Option<String>,
    registry: Mutex<Registry>,
    relay: RelayState,
    control_requests: Mutex<HashMap<String, ControlRecord>>,
    delegated_sessions: Mutex<HashMap<String, ControlRecord>>,
    /// Count of rejected/invalid `agent_status` payloads (agent or host capabilities). Logged as a
    /// counter only; payload contents are never logged or exposed.
    rejected_agent_payloads: AtomicU64,
}

#[derive(Default)]
struct RelayState {
    pending_http: Mutex<HashMap<String, oneshot::Sender<RelayHttpResponse>>>,
    /// request_id -> (device_id, owning dsh connection_id, client-side sender). The connection id
    /// lets a replaced DSH connection's stale relay WebSockets be closed without touching sessions
    /// that already belong to the newer connection or to other devices.
    ws_sessions: Mutex<HashMap<String, (String, String, mpsc::UnboundedSender<Value>)>>,
    sessions: Mutex<HashMap<String, Instant>>,
}

#[derive(Default)]
struct Registry {
    devices: HashMap<String, DeviceEntry>,
}

struct DeviceEntry {
    name: String,
    roles: HashMap<String, RoleConnection>,
    /// Direct listener advertised by the device's role=dsh bridge via a `register` message.
    direct: Option<DshDirect>,
    /// Non-sensitive supervisor status forwarded by the bridge's `agent_status` message.
    agent: Option<DshAgentStatus>,
    /// Validated host capability document (task-29 schema) forwarded by the bridge.
    host_capabilities: Option<Value>,
    /// Validated remote agents advertised by the bridge's `register` message (e.g. DSH, Codex).
    agents: Vec<DshAgent>,
}

impl DeviceEntry {
    /// True when the entry's connection for `role` is `connection_id`; stale closes and replaced
    /// connections must not touch the newer connection's state.
    fn owns_connection(&self, role: &str, connection_id: &str) -> bool {
        self.roles
            .get(role)
            .map(|connection| connection.connection_id == connection_id)
            .unwrap_or(false)
    }
}

/// Drops bridge-reported state that must never outlive its `role=dsh` connection (direct listener,
/// supervisor status, host capabilities and advertised agents). Used when a newer DSH bridge
/// replaces the previous connection and when the owning connection disconnects.
fn clear_dsh_state(entry: &mut DeviceEntry) {
    entry.direct = None;
    entry.agent = None;
    entry.host_capabilities = None;
    entry.agents.clear();
}

struct RoleConnection {
    connection_id: String,
    tx: mpsc::UnboundedSender<String>,
}

struct RelayHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSummary {
    device_id: String,
    name: String,
    roles: Vec<String>,
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct AgentQuery {
    device_id: String,
    token: Option<String>,
    role: Option<String>,
    name: Option<String>,
}

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, ApiError>;

fn main() {
    let config = match parse_config() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("rustdevice-agent-server: {err}");
            std::process::exit(2);
        }
    };
    if let Err(err) = run(config) {
        eprintln!("rustdevice-agent-server: {err}");
        std::process::exit(1);
    }
}

fn run(config: Config) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to start tokio runtime: {err}"))?;
    runtime.block_on(async move {
        let addr = SocketAddr::new(config.bind, config.port);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|err| format!("failed to bind {addr}: {err}"))?;
        let token_enabled = config.token.is_some();
        let key_auth_enabled = config.auth_key.is_some();
        let state = Arc::new(AppState {
            token: config.token,
            auth_key: config.auth_key,
            registry: Mutex::new(Registry::default()),
            relay: RelayState::default(),
            control_requests: Mutex::new(HashMap::new()),
            delegated_sessions: Mutex::new(HashMap::new()),
            rejected_agent_payloads: AtomicU64::new(0),
        });
        let app = app(state);
        println!(
            "rustdevice-agent-server {} listening on http://{} (token {})",
            AGENT_SERVER_VERSION,
            addr,
            if token_enabled {
                "required"
            } else {
                "disabled"
            }
        );
        if key_auth_enabled {
            println!(
                "[auth] client public-key Bearer enabled (same RustDesk key used by clients)"
            );
        }
        if config.tailnet {
            #[cfg(target_os = "linux")]
            {
                tailnet_host::spawn_autostart();
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("[tailnet] warning: managed tailnet is only supported on Linux; continuing without it");
            }
        } else {
            println!("[tailnet] managed tailnet autostart disabled");
        }
        axum::serve(listener, app)
            .await
            .map_err(|err| format!("server error: {err}"))
    })
}

fn app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/devices", get(list_devices))
        .route("/api/dsh", get(list_dsh))
        .route("/api/agents", get(list_agents))
        .route("/api/tailnet", get(tailnet))
        .route("/api/delegated", get(list_delegated))
        .route("/api/control", post(send_control))
        .route("/api/host-action", post(send_host_action))
        .route("/ws/agent", get(ws_agent))
        .route("/dsh/:device_id", get(dsh::dsh_redirect))
        .route("/dsh/:device_id/", any(dsh::dsh_proxy_root))
        .route("/dsh/:device_id/api/remote.mux", get(dsh::dsh_ws))
        .route("/dsh/:device_id/*path", any(dsh::dsh_proxy))
        .with_state(state)
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    let devices = state
        .registry
        .lock()
        .map(|registry| registry.devices.len())
        .unwrap_or(0);
    let dsh = device_summaries(&state)
        .into_iter()
        .filter(|device| device.roles.iter().any(|role| role == "dsh"))
        .count();
    Json(json!({
        "ok": true,
        "service": "rustdevice-agent-server",
        "version": AGENT_SERVER_VERSION,
        "devices": devices,
        "dsh": dsh,
    }))
}

async fn list_devices(headers: HeaderMap, State(state): State<Arc<AppState>>) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let devices = device_summaries(&state);
    Ok(Json(json!({ "devices": devices })))
}

async fn ws_agent(
    ws: WebSocketUpgrade,
    Query(query): Query<AgentQuery>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if !is_authorized(&state, query.token.as_deref()) {
        return unauthorized().into_response();
    }
    let device_id = query.device_id.trim();
    if device_id.is_empty() || device_id.len() > 128 {
        return bad_request("deviceId is required").into_response();
    }
    let role = query.role.unwrap_or_else(|| "client".to_owned());
    if role != "client" && role != "dsh" {
        return bad_request("role must be client or dsh").into_response();
    }
    let name = query
        .name
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| device_id.to_owned());
    let device_id = device_id.to_owned();
    ws.on_upgrade(move |socket| handle_agent(socket, state, device_id, name, role))
}

async fn handle_agent(
    socket: WebSocket,
    state: Arc<AppState>,
    device_id: String,
    name: String,
    role: String,
) {
    let connection_id = Uuid::new_v4().to_string();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    {
        let mut registry = match state.registry.lock() {
            Ok(registry) => registry,
            Err(_) => return,
        };
        let entry = registry
            .devices
            .entry(device_id.clone())
            .or_insert_with(|| DeviceEntry {
                name: name.clone(),
                roles: HashMap::new(),
                direct: None,
                agent: None,
                host_capabilities: None,
                agents: Vec::new(),
            });
        // `name` is never empty: `ws_agent` falls back to the validated device id.
        entry.name = name;
        if role == "dsh" && entry.roles.contains_key("dsh") {
            // A newer DSH bridge replaces the previous connection; never keep advertising the old
            // connection's direct listener, agent status, host capabilities or agents until the
            // new connection reports them.
            clear_dsh_state(entry);
        }
        entry.roles.insert(
            role.clone(),
            RoleConnection {
                connection_id: connection_id.clone(),
                tx: tx.clone(),
            },
        );
    }

    if role == "dsh" {
        // A new DSH connection replaces any older one: close controller relay WebSockets that
        // belonged to a previous connection (sessions already owned by this new connection and
        // sessions of other devices are kept).
        let closed = close_relay_ws_sessions(
            &state,
            &device_id,
            Some(&connection_id),
            "DSH bridge reconnected",
        );
        if closed > 0 {
            println!(
                "[relay] {device_id} closed {closed} stale relay websocket(s) from a replaced DSH connection"
            );
        }
    }

    let ack = json!({
        "type": "hello_ack",
        "deviceId": device_id,
        "connectionId": connection_id,
        "role": role,
        "serverTime": now_secs(),
    });
    let _ = tx.send(ack.to_string());
    drop(tx);
    println!(
        "[agent] connected device={} role={} connection={}",
        device_id, role, connection_id
    );

    let (mut sink, mut stream) = socket.split();
    // Liveness: agents answer Ping with Pong automatically (node `ws` and browsers both do).
    // Without this a host that loses power without closing its socket stays in the registry
    // forever and keeps showing as online on the clients.
    let mut ping = tokio::time::interval(AGENT_PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut last_seen = Instant::now();
    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                match outgoing {
                    Some(text) => {
                        if sink.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_seen = Instant::now();
                        dispatch_agent_message(&state, &device_id, &role, &connection_id, &text);
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_seen = Instant::now();
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {
                        last_seen = Instant::now();
                    }
                    Some(Err(_)) => break,
                }
            }
            _ = ping.tick() => {
                if last_seen.elapsed() >= AGENT_LIVENESS_TIMEOUT {
                    println!(
                        "[agent] liveness timeout device={} role={} connection={}",
                        device_id, role, connection_id
                    );
                    break;
                }
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }

    unregister(&state, &device_id, &role, &connection_id);
    println!(
        "[agent] disconnected device={} role={} connection={}",
        device_id, role, connection_id
    );
}

fn role_sender(
    state: &AppState,
    device_id: &str,
    role: &str,
) -> Option<(String, mpsc::UnboundedSender<String>)> {
    let registry = state.registry.lock().ok()?;
    registry
        .devices
        .get(device_id)
        .and_then(|device| device.roles.get(role))
        .map(|connection| (connection.connection_id.clone(), connection.tx.clone()))
}

fn send_to_role(state: &AppState, device_id: &str, role: &str, payload: String) -> bool {
    let Some((connection_id, tx)) = role_sender(state, device_id, role) else {
        return false;
    };
    if tx.send(payload).is_err() {
        unregister(state, device_id, role, &connection_id);
        return false;
    }
    true
}

fn unregister(state: &AppState, device_id: &str, role: &str, connection_id: &str) {
    let Ok(mut registry) = state.registry.lock() else {
        return;
    };
    let removed = {
        let Some(entry) = registry.devices.get_mut(device_id) else {
            return;
        };
        let matches = entry.owns_connection(role, connection_id);
        if matches {
            entry.roles.remove(role);
            if role == "dsh" {
                // The bridge's direct listener, supervisor status, host capabilities and agents
                // die with its hub connection; never advertise data from a disconnected bridge.
                clear_dsh_state(entry);
            }
        }
        matches
    };
    if !removed {
        // A stale close event for a connection that has already been replaced must not clean up
        // the newer connection's relay or delegated state.
        return;
    }
    if registry
        .devices
        .get(device_id)
        .map(|entry| entry.roles.is_empty())
        .unwrap_or(false)
    {
        registry.devices.remove(device_id);
    }
    drop(registry);

    if role == "dsh" {
        let closed = close_relay_ws_sessions(state, device_id, None, "DSH bridge disconnected");
        if closed > 0 {
            println!(
                "[relay] {device_id} closed {closed} relay websocket session(s) on DSH disconnect"
            );
        }
    }
    if role == "client" {
        cleanup_delegated_on_disconnect(state, device_id);
    }
}

fn sorted_role_names(entry: &DeviceEntry) -> Vec<String> {
    let mut roles: Vec<String> = entry.roles.keys().cloned().collect();
    roles.sort();
    roles
}

fn capabilities_for_roles(roles: &[String]) -> Vec<String> {
    let mut capabilities: Vec<String> = roles
        .iter()
        .map(|role| match role.as_str() {
            "client" => "control".to_owned(),
            "dsh" => "dsh".to_owned(),
            other => other.to_owned(),
        })
        .collect();
    capabilities.sort();
    capabilities.dedup();
    capabilities
}

fn device_summaries(state: &AppState) -> Vec<DeviceSummary> {
    let Ok(registry) = state.registry.lock() else {
        return Vec::new();
    };
    let mut devices: Vec<DeviceSummary> = registry
        .devices
        .iter()
        .map(|(device_id, entry)| {
            let roles = sorted_role_names(entry);
            let capabilities = capabilities_for_roles(&roles);
            DeviceSummary {
                device_id: device_id.clone(),
                name: entry.name.clone(),
                roles,
                capabilities,
            }
        })
        .collect();
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    devices
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

fn is_authorized(state: &AppState, token: Option<&str>) -> bool {
    let Some(expected) = state.token.as_deref() else {
        return true;
    };
    let Some(actual) = token else {
        return false;
    };
    tokens_match(actual, expected)
        || state
            .auth_key
            .as_deref()
            .map(|key| tokens_match(actual, key))
            .unwrap_or(false)
}

fn tokens_match(actual: &str, expected: &str) -> bool {
    let actual = actual.as_bytes();
    let expected = expected.as_bytes();
    if actual.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in actual.iter().zip(expected.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn unauthorized() -> ApiError {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
}

fn bad_request(message: &str) -> ApiError {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message })))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

const AUTH_KEY_FILE_ENV: &str = "RUSTDEVICE_AGENT_AUTH_KEY_FILE";

/// Load the alternate Bearer credential: the RustDesk public key (id_ed25519.pub) whose value is
/// also the clients' RustDesk `key` option. An explicit --auth-key-file / env path must be
/// readable and non-empty; otherwise ./id_ed25519.pub is used when present. Disabled with
/// --no-key-auth. The key is never logged.
fn read_client_auth_key(explicit: Option<&str>) -> Result<Option<String>, String> {
    let configured = explicit
        .filter(|path| !path.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var(AUTH_KEY_FILE_ENV)
                .ok()
                .filter(|path| !path.trim().is_empty())
        });
    let path = match configured {
        Some(path) => std::path::PathBuf::from(path),
        None => {
            let candidate = std::path::PathBuf::from("id_ed25519.pub");
            if candidate.is_file() {
                candidate
            } else {
                return Ok(None);
            }
        }
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read client auth key file {}: {err}", path.display()))?;
    let key = text.trim().to_owned();
    if key.is_empty() {
        return Err(format!("client auth key file {} is empty", path.display()));
    }
    if key.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(format!(
            "client auth key file {} must contain one key without whitespace",
            path.display()
        ));
    }
    Ok(Some(key))
}

fn parse_config() -> Result<Config, String> {
    let mut bind = std::env::var("RUSTDEVICE_AGENT_BIND").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let mut port = std::env::var("RUSTDEVICE_AGENT_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    let mut token = std::env::var("RUSTDEVICE_AGENT_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    let mut tailnet = true;
    let mut auth_key_file: Option<String> = None;
    let mut key_auth = true;
    if std::env::var("RUSTDEVICE_TAILNET_DISABLED")
        .map(|value| env_truthy(&value))
        .unwrap_or(false)
        || std::env::var("RUSTDEVICE_TAILNET_AUTOSTART")
            .map(|value| env_falsey(&value))
            .unwrap_or(false)
    {
        tailnet = false;
    }

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--bind" => {
                bind = args
                    .next()
                    .ok_or_else(|| "--bind requires an IP address".to_owned())?;
            }
            "--port" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--port requires a port".to_owned())?;
                port = value
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port: {value}"))?;
            }
            "--token" => {
                token = args.next().filter(|value| !value.is_empty());
            }
            "--auth-key-file" => {
                auth_key_file = Some(
                    args.next()
                        .ok_or_else(|| "--auth-key-file requires a path".to_owned())?,
                );
            }
            "--no-key-auth" => {
                key_auth = false;
            }
            "--no-tailnet" => {
                tailnet = false;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let bind: IpAddr = if bind == "localhost" {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        bind.parse()
            .map_err(|_| format!("invalid bind address: {bind}"))?
    };
    if !bind.is_loopback() && token.is_none() {
        return Err(
            "RUSTDEVICE_AGENT_TOKEN or --token is required when binding a non-loopback address"
                .to_owned(),
        );
    }
    let auth_key = if key_auth {
        read_client_auth_key(auth_key_file.as_deref())?
    } else {
        None
    };
    Ok(Config {
        bind,
        port,
        token,
        auth_key,
        tailnet,
    })
}

fn env_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn env_falsey(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn print_help() {
    println!(
        "rustdevice-agent-server {}\n\n\
RustDevice device-agent hub on port {DEFAULT_PORT}.\n\n\
USAGE:\n  rustdevice-agent-server [--bind <ip>] [--port <port>] [--token <secret>] [--auth-key-file <path>] [--no-key-auth] [--no-tailnet]\n\n\
OPTIONS:\n  --bind <ip>      Bind address (default 0.0.0.0 or RUSTDEVICE_AGENT_BIND)\n  --port <port>    Listen port (default 2120 or RUSTDEVICE_AGENT_PORT)\n  --token <secret> Shared agent token (required for non-loopback bind; also RUSTDEVICE_AGENT_TOKEN)\n  --auth-key-file <path>\n                   Accept the RustDesk client public key (id_ed25519.pub, same value as the\n                   client RustDesk `key` option) as an alternate Bearer (also\n                   RUSTDEVICE_AGENT_AUTH_KEY_FILE; defaults to ./id_ed25519.pub when present)\n  --no-key-auth    Disable the client public-key Bearer\n  --no-tailnet     Do not start the managed Headscale/tailscaled host tailnet (also RUSTDEVICE_TAILNET_DISABLED=1)\n  -h, --help       Show this help\n\n\
ENDPOINTS:\n  GET  /health\n  GET  /api/devices\n  GET  /api/dsh\n  GET  /api/agents\n  GET  /api/tailnet\n  POST /api/control\n  POST /api/host-action\n  WS   /ws/agent?device_id=...&role=client|dsh&token=...&name=...\n  GET  /dsh/<device_id>/?token=<hub-token>   (DSH web UI relay; sets a DSH relay cookie)\n  WS   /dsh/<device_id>/api/remote.mux      (DSH WebSocket relay)\n",
        AGENT_SERVER_VERSION
    );
}

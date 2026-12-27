// RustDevice 21122 device-agent hub.
//
// This module was originally the standalone `agent-server` crate; it now builds as the
// `rustdevice-agent-server` binary of the main `rustdevice-server` package and shares the root
// Cargo.lock and toolchain, while keeping its own CLI (`--bind`, `--port`, `--token`).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{Body, Bytes},
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        OriginalUri, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Json, Redirect, Response},
    routing::{any, get, post},
    Router,
};
use base64v22::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

// The hub ships as part of the main RustDevice server crate, but keeps its own reported version
// so `/health`, `--help` and startup output stay compatible with existing 21122 deployments.
const AGENT_SERVER_VERSION: &str = "0.1.0";
const DEFAULT_PORT: u16 = 21122;
const DSH_SESSION_COOKIE: &str = "rustdevice_dsh";
const DSH_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const RELAY_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_WS_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_HEADERS_SKIPPED: &[&str] = &[
    "host",
    "connection",
    "upgrade",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "accept-encoding",
    "cookie",
    "origin",
    "referer",
];
const RESPONSE_HEADERS_SKIPPED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "content-length",
    "content-encoding",
    "set-cookie",
];

#[derive(Clone)]
struct Config {
    bind: IpAddr,
    port: u16,
    token: Option<String>,
}

struct AppState {
    token: Option<String>,
    registry: Mutex<Registry>,
    relay: RelayState,
    control_requests: Mutex<HashMap<String, ControlRecord>>,
    delegated_sessions: Mutex<HashMap<String, ControlRecord>>,
    /// Count of rejected/invalid `agent_status` payloads (agent or host capabilities). Logged as a
    /// counter only; payload contents are never logged or exposed.
    rejected_agent_payloads: AtomicU64,
}

/// A delegated-control request, tracked from the coordinator POST to the target's started session.
#[derive(Clone)]
struct ControlRecord {
    request_id: String,
    from_device: String,
    target_device: String,
    peer_id: String,
    mode: String,
    created_at: u64,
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
}

/// A bridge's optional direct HTTP/WebSocket listener, advertised over the hub connection.
#[derive(Clone)]
struct DshDirect {
    hosts: Vec<String>,
    port: u16,
    token: String,
}

const AGENT_STATES: [&str; 5] = ["managed", "starting", "external_detected", "dsh_missing", "error"];
const AGENT_MODES: [&str; 2] = ["managed", "external"];
const MAX_LAST_ERROR_CHARS: usize = 512;
const MAX_VERSION_CHARS: usize = 64;
const MAX_CAPABILITIES_BYTES: usize = 16 * 1024;
const CAPABILITY_OS: [&str; 4] = ["linux", "windows", "macos", "android"];
const CAPABILITY_BACKENDS: [&str; 3] = ["windows-idd", "gnome-portal", "none"];
const SUNSHINE_REASONS: [&str; 5] = [
    "sunshine_not_installed",
    "sunshine_not_enabled",
    "sunshine_not_running",
    "sunshine_state_unverified",
    "unsupported_platform",
];
const VIRTUAL_DISPLAY_REASONS: [&str; 6] = [
    "portal_unavailable",
    "gnome_portal_virtual_source_type_not_advertised",
    "gnome_portal_virtual_source_type_advertised_not_implemented",
    "unsupported_desktop",
    "vdd_driver_missing",
    "unsupported_platform",
];

/// Frozen `/api/dsh` `agent` shape: state, mode, since, lastError, version, externalDetected,
/// dshPort. Deliberately contains no token, URL or path, and unknown input fields are dropped.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DshAgentStatus {
    state: String,
    mode: String,
    since: u64,
    last_error: Option<String>,
    version: String,
    external_detected: bool,
    dsh_port: Option<u16>,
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

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSummary {
    device_id: String,
    name: String,
    roles: Vec<String>,
    capabilities: Vec<String>,
}

/// `/api/dsh` device entry; unlike `/api/devices` it also exposes the optional direct listener,
/// the supervisor `agent` status and the host `host_capabilities` document (task-29 schema or
/// null). `capabilities` remains the existing role-capability list (e.g. `["dsh"]`).
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DshDeviceSummary {
    device_id: String,
    name: String,
    roles: Vec<String>,
    capabilities: Vec<String>,
    #[serde(rename = "host_capabilities")]
    host_capabilities: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct: Option<DshDirectSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<DshAgentStatus>,
}

#[derive(Clone, Serialize)]
struct DshDirectSummary {
    urls: Vec<String>,
    token: String,
}

#[derive(Deserialize, Serialize)]
struct AgentQuery {
    device_id: String,
    token: Option<String>,
    role: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlRequest {
    from_device: String,
    target_device: String,
    peer_id: String,
    mode: Option<String>,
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
        let state = Arc::new(AppState {
            token: config.token,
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
        .route("/api/delegated", get(list_delegated))
        .route("/api/control", post(send_control))
        .route("/ws/agent", get(ws_agent))
        .route("/dsh/:device_id", get(dsh_redirect))
        .route("/dsh/:device_id/", any(dsh_proxy_root))
        .route("/dsh/:device_id/api/remote.mux", get(dsh_ws))
        .route("/dsh/:device_id/*path", any(dsh_proxy))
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

async fn list_dsh(headers: HeaderMap, State(state): State<Arc<AppState>>) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let devices = dsh_device_summaries(&state);
    Ok(Json(json!({ "devices": devices })))
}

async fn send_control(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(request): Json<ControlRequest>,
) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let from = request.from_device.trim();
    let target = request.target_device.trim();
    let peer = request.peer_id.trim();
    if from.is_empty() || target.is_empty() || peer.is_empty() {
        return Err(bad_request(
            "fromDevice, targetDevice and peerId are required",
        ));
    }
    let mode = request.mode.unwrap_or_else(|| "both".to_owned());
    if !matches!(mode.as_str(), "screen" | "audio" | "both") {
        return Err(bad_request("mode must be screen, audio or both"));
    }

    let request_id = Uuid::new_v4().to_string();
    let payload = json!({
        "type": "control_request",
        "requestId": request_id,
        "fromDevice": from,
        "targetDevice": target,
        "peerId": peer,
        "mode": mode,
    })
    .to_string();

    let sender = role_sender(&state, target, "client");
    let Some((connection_id, tx)) = sender else {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "target_not_connected" })),
        ));
    };
    let record = ControlRecord {
        request_id: request_id.clone(),
        from_device: from.to_owned(),
        target_device: target.to_owned(),
        peer_id: peer.to_owned(),
        mode: mode.clone(),
        created_at: now_secs(),
    };
    if let Ok(mut requests) = state.control_requests.lock() {
        let now = now_secs();
        // Drop stale pending requests (target never answered).
        requests.retain(|_, item| now.saturating_sub(item.created_at) < 600);
        requests.insert(request_id.clone(), record);
    }
    if tx.send(payload).is_err() {
        if let Ok(mut requests) = state.control_requests.lock() {
            requests.remove(&request_id);
        }
        unregister(&state, target, "client", &connection_id);
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "target_not_connected" })),
        ));
    }
    println!(
        "[control] request {request_id} from {from} targets {target} to control {peer} ({mode})"
    );
    Ok(Json(json!({
        "requestId": request_id,
        "delivered": true,
        "targetDevice": target,
    })))
}

async fn list_delegated(
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    State(state): State<Arc<AppState>>,
) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let from_filter = query
        .get("fromDevice")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let mut sessions: Vec<Value> = state
        .delegated_sessions
        .lock()
        .map(|sessions| {
            sessions
                .values()
                .filter(|record| {
                    from_filter
                        .map(|from| record.from_device == from)
                        .unwrap_or(true)
                })
                .map(|record| {
                    json!({
                        "requestId": record.request_id,
                        "fromDevice": record.from_device,
                        "targetDevice": record.target_device,
                        "peerId": record.peer_id,
                        "mode": record.mode,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    sessions.sort_by(|a, b| {
        a.get("requestId")
            .and_then(Value::as_str)
            .cmp(&b.get("requestId").and_then(Value::as_str))
    });
    Ok(Json(json!({ "sessions": sessions })))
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
            });
        if !name.is_empty() {
            entry.name = name;
        }
        if role == "dsh" && entry.roles.contains_key("dsh") {
            // A newer DSH bridge replaces the previous connection; never keep advertising the old
            // connection's direct listener, agent status or host capabilities until the new
            // connection reports them.
            entry.direct = None;
            entry.agent = None;
            entry.host_capabilities = None;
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
                    Some(Ok(Message::Text(text))) => dispatch_agent_message(&state, &device_id, &role, &connection_id, &text),
                    Some(Ok(Message::Ping(payload))) => {
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Err(_)) => break,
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

fn control_record_from_value(request_id: &str, value: &Value) -> Option<ControlRecord> {
    let from = value
        .get("fromDevice")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let target = value
        .get("targetDevice")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let peer = value
        .get("peerId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if from.is_empty() || target.is_empty() || peer.is_empty() {
        return None;
    }
    Some(ControlRecord {
        request_id: request_id.to_owned(),
        from_device: from.to_owned(),
        target_device: target.to_owned(),
        peer_id: peer.to_owned(),
        mode: value
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("both")
            .to_owned(),
        created_at: now_secs(),
    })
}

fn lookup_control_record(state: &AppState, request_id: &str) -> Option<ControlRecord> {
    state
        .control_requests
        .lock()
        .ok()
        .and_then(|requests| requests.get(request_id).cloned())
        .or_else(|| {
            state
                .delegated_sessions
                .lock()
                .ok()
                .and_then(|sessions| sessions.get(request_id).cloned())
        })
}

fn notify_delegated_session(
    state: &AppState,
    record: &ControlRecord,
    status: &str,
    error: Option<&str>,
) {
    let mut message = json!({
        "type": "delegated_session",
        "requestId": record.request_id,
        "fromDevice": record.from_device,
        "targetDevice": record.target_device,
        "peerId": record.peer_id,
        "mode": record.mode,
        "status": status,
    });
    if let Some(error) = error {
        message["error"] = json!(error);
    }
    let delivered = send_to_role(state, &record.from_device, "client", message.to_string());
    println!(
        "[control] session {status} request={} source={} target={} coordinator={} notified={delivered}",
        record.request_id, record.peer_id, record.target_device, record.from_device
    );
}

fn handle_control_result(state: &AppState, device_id: &str, role: &str, value: &Value) {
    let request_id = value
        .get("requestId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let status = value.get("status").and_then(Value::as_str).unwrap_or("?");
    if request_id.is_empty() {
        println!("[control] {device_id}/{role} result without requestId");
        return;
    }
    let record = lookup_control_record(state, request_id)
        .or_else(|| control_record_from_value(request_id, value));
    let Some(record) = record else {
        println!("[control] {device_id}/{role} result for unknown request {request_id}: {status}");
        return;
    };
    if record.target_device != device_id {
        println!(
            "[control] ignoring result from {device_id}/{role} for target {} request {request_id}: {status}",
            record.target_device
        );
        return;
    }
    let error = value.get("error").and_then(Value::as_str);
    match status {
        "started" => {
            let already_started = state
                .delegated_sessions
                .lock()
                .map(|mut sessions| {
                    if sessions.contains_key(request_id) {
                        true
                    } else {
                        sessions.insert(request_id.to_owned(), record.clone());
                        false
                    }
                })
                .unwrap_or(false);
            if let Ok(mut requests) = state.control_requests.lock() {
                requests.remove(request_id);
            }
            if !already_started {
                notify_delegated_session(state, &record, "started", None);
            }
        }
        "ended" => {
            let existed = state
                .delegated_sessions
                .lock()
                .map(|mut sessions| sessions.remove(request_id).is_some())
                .unwrap_or(false);
            if let Ok(mut requests) = state.control_requests.lock() {
                requests.remove(request_id);
            }
            if existed {
                notify_delegated_session(state, &record, "ended", error);
            } else {
                println!(
                    "[control] {device_id}/{role} ended unknown/untracked session {request_id}"
                );
            }
        }
        "failed" | "unsupported" => {
            if let Ok(mut requests) = state.control_requests.lock() {
                requests.remove(request_id);
            }
            if let Ok(mut sessions) = state.delegated_sessions.lock() {
                sessions.remove(request_id);
            }
            notify_delegated_session(state, &record, status, error);
            println!("[control] {device_id}/{role} result for {request_id}: {status}");
        }
        other => println!("[control] {device_id}/{role} result for {request_id}: {other}"),
    }
}

fn cleanup_delegated_on_disconnect(state: &AppState, device_id: &str) {
    let mut notifications: Vec<(ControlRecord, &'static str, Option<String>)> = Vec::new();
    if let Ok(mut sessions) = state.delegated_sessions.lock() {
        let target_ids: Vec<String> = sessions
            .iter()
            .filter(|(_, record)| record.target_device == device_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in target_ids {
            if let Some(record) = sessions.remove(&id) {
                notifications.push((record, "ended", None));
            }
        }
        // The coordinator went away: drop its sessions silently (it cannot receive notifications).
        sessions.retain(|_, record| record.from_device != device_id);
    }
    if let Ok(mut requests) = state.control_requests.lock() {
        requests.retain(|_, record| record.from_device != device_id);
        let now = now_secs();
        let stale: Vec<String> = requests
            .iter()
            .filter(|(_, record)| {
                record.target_device == device_id || now.saturating_sub(record.created_at) >= 600
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            if let Some(record) = requests.remove(&id) {
                if record.target_device == device_id {
                    notifications.push((record, "failed", Some("target disconnected".to_owned())));
                }
            }
        }
    }
    for (record, status, error) in notifications {
        notify_delegated_session(state, &record, status, error.as_deref());
    }
}

fn dispatch_agent_message(
    state: &AppState,
    device_id: &str,
    role: &str,
    connection_id: &str,
    text: &str,
) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        println!("[agent] {device_id}/{role} sent non-JSON text");
        return;
    };
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "register" => handle_register(state, device_id, role, connection_id, &value),
        "agent_status" => handle_agent_status(state, device_id, role, connection_id, &value),
        "control_result" => handle_control_result(state, device_id, role, &value),
        "http_response" | "http_error" => {
            deliver_http_response(state, device_id, role, &value, kind)
        }
        "ws_opened" | "ws_error" | "ws_frame" | "ws_close" => {
            deliver_ws_message(state, &value);
        }
        other => println!("[agent] {device_id}/{role} message type {other}"),
    }
}

/// Handles a bridge's direct-listener advertisement. Only `role=dsh` connections owned by the
/// current registry entry may update it; an explicitly null `direct` clears a previous advertisement
/// (bridge started with direct disabled). Invalid advertisements are ignored and never logged with
/// the token or raw payload.
fn handle_register(
    state: &AppState,
    device_id: &str,
    role: &str,
    connection_id: &str,
    value: &Value,
) {
    if role != "dsh" {
        println!("[agent] {device_id}/{role} register ignored: only dsh may advertise direct access");
        return;
    }
    let direct = match value.get("direct") {
        Some(Value::Null) => None,
        Some(raw) => match parse_dsh_direct(raw) {
            Ok(direct) => Some(direct),
            Err(reason) => {
                println!(
                    "[agent] {device_id}/{role} ignoring invalid direct registration: {reason}"
                );
                return;
            }
        },
        None => {
            println!("[agent] {device_id}/{role} ignoring registration without direct field");
            return;
        }
    };
    let Ok(mut registry) = state.registry.lock() else {
        return;
    };
    let Some(entry) = registry.devices.get_mut(device_id) else {
        return;
    };
    let current = entry
        .roles
        .get("dsh")
        .map(|connection| connection.connection_id == connection_id)
        .unwrap_or(false);
    if !current {
        println!("[agent] {device_id}/{role} ignoring register from stale connection");
        return;
    }
    let registered = match direct {
        Some(direct) => {
            let summary = (direct.hosts.len(), direct.port);
            entry.direct = Some(direct);
            Some(summary)
        }
        None => {
            entry.direct = None;
            None
        }
    };
    drop(registry);
    match registered {
        Some((hosts, port)) => println!(
            "[agent] {device_id} direct listener registered hosts={hosts} port={port}"
        ),
        None => println!("[agent] {device_id} direct listener disabled"),
    }
}

fn parse_dsh_direct(value: &Value) -> Result<DshDirect, &'static str> {
    let Some(raw_hosts) = value.get("hosts").and_then(Value::as_array) else {
        return Err("hosts must be an array");
    };
    if raw_hosts.is_empty() || raw_hosts.len() > 8 {
        return Err("hosts must contain 1..8 entries");
    }
    let mut hosts = Vec::with_capacity(raw_hosts.len());
    for raw_host in raw_hosts {
        let Some(host) = raw_host.as_str() else {
            return Err("hosts entries must be strings");
        };
        if host.is_empty() || host.chars().count() > 255 {
            return Err("hosts entries must be 1..255 characters");
        }
        if host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
        {
            return Err("hosts entries must not contain whitespace, '/' or '\\'");
        }
        hosts.push(host.to_owned());
    }
    let Some(port) = value
        .get("port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=65535).contains(port))
    else {
        return Err("port must be an integer in 1..65535");
    };
    let Some(token) = value.get("token").and_then(Value::as_str) else {
        return Err("token must be a string");
    };
    let token_len = token.chars().count();
    if !(16..=256).contains(&token_len) {
        return Err("token must be 16..256 characters");
    }
    Ok(DshDirect {
        hosts,
        port: port as u16,
        token: token.to_owned(),
    })
}

fn sanitize_agent_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    let len = word.chars().count();
    let sensitive = lower.contains("://")
        || lower.contains("token=")
        || lower.contains("token:")
        || lower.contains("dsh-auth-")
        || lower.contains("bearer")
        || lower.starts_with("cookie")
        || lower.starts_with("password")
        || lower.starts_with("secret")
        || word.starts_with('/')
        || word.starts_with('\\')
        || word.starts_with("~/")
        || word.starts_with("./")
        || word.starts_with("../")
        || word.contains('\\')
        || word.matches('/').count() >= 2
        || word.contains('@')
        || len >= 32
        || (len >= 12 && word.contains('='))
        || (len >= 20
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '/' | '='))
            && word.chars().any(|c| c.is_ascii_digit())
            && word.chars().any(|c| c.is_ascii_alphabetic()));
    if sensitive {
        "[redacted]".to_owned()
    } else {
        word.to_owned()
    }
}

/// Defense-in-depth cleaning for `agent.lastError`: strips control characters, collapses
/// whitespace, replaces URL / path / token-like words with `[redacted]`, then bounds the result to
/// `MAX_LAST_ERROR_CHARS` characters. The raw text is never logged or exposed.
fn sanitize_last_error(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let words: Vec<String> = cleaned.split_whitespace().map(sanitize_agent_word).collect();
    let joined = words.join(" ");
    let truncated: String = joined.chars().take(MAX_LAST_ERROR_CHARS).collect();
    let text = truncated.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

/// Validates the non-sensitive supervisor status forwarded by the bridge's `agent_status`
/// message. Only the frozen shape is kept; unknown fields (including any token/URL a buggy or
/// malicious client might attach) are dropped. `lastError` is sanitized (bounded, no control
/// characters, no URL/path/token words); `version` must be a short printable identifier.
fn parse_dsh_agent(value: &Value) -> Result<DshAgentStatus, &'static str> {
    let Some(state) = value.get("state").and_then(Value::as_str) else {
        return Err("state must be a string");
    };
    if !AGENT_STATES.contains(&state) {
        return Err("state must be managed, starting, external_detected, dsh_missing or error");
    }
    let Some(mode) = value.get("mode").and_then(Value::as_str) else {
        return Err("mode must be a string");
    };
    if !AGENT_MODES.contains(&mode) {
        return Err("mode must be managed or external");
    }
    let Some(since) = value.get("since").and_then(Value::as_u64) else {
        return Err("since must be an integer epoch timestamp");
    };
    let last_error = match value.get("lastError") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => sanitize_last_error(text),
        Some(_) => return Err("lastError must be a string or null"),
    };
    let Some(version) = value.get("version").and_then(Value::as_str) else {
        return Err("version must be a string");
    };
    let version = version.trim();
    if version.is_empty()
        || version.chars().count() > MAX_VERSION_CHARS
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err("version must be 1..64 characters of [A-Za-z0-9._+-]");
    }
    let Some(external_detected) = value.get("externalDetected").and_then(Value::as_bool) else {
        return Err("externalDetected must be a boolean");
    };
    let dsh_port = match value.get("dshPort") {
        None | Some(Value::Null) => None,
        Some(raw) => match raw.as_u64().filter(|port| (1..=65535).contains(port)) {
            Some(port) => Some(port as u16),
            None => return Err("dshPort must be null or an integer in 1..65535"),
        },
    };
    Ok(DshAgentStatus {
        state: state.to_owned(),
        mode: mode.to_owned(),
        since,
        last_error,
        version: version.to_owned(),
        external_detected,
        dsh_port,
    })
}

fn exact_keys(object: &serde_json::Map<String, Value>, expected: &[&str]) -> bool {
    object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
}

/// All keys must be in `allowed`; presence of required keys is checked separately so
/// older documents (without newly added optional keys) stay valid.
fn keys_within(object: &serde_json::Map<String, Value>, allowed: &[&str]) -> bool {
    object.keys().all(|key| allowed.contains(&key.as_str()))
}

/// Short code-like token for the runtime supervisor snapshot: no paths, spaces or secrets.
fn code_token(value: &Value, max_chars: usize) -> bool {
    match value.as_str() {
        Some(text) => {
            !text.is_empty()
                && text.chars().count() <= max_chars
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '+'))
        }
        None => false,
    }
}

fn bounded_identifier(value: &Value, max_chars: usize) -> bool {
    match value.as_str() {
        Some(text) => {
            !text.is_empty()
                && text.chars().count() <= max_chars
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        }
        None => false,
    }
}

fn iso8601_utc(value: &Value) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let len = text.chars().count();
    (20..=32).contains(&len)
        && text.ends_with('Z')
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | 'T' | '.' | 'Z'))
}

fn bool_field(object: &serde_json::Map<String, Value>, key: &str) -> bool {
    matches!(object.get(key), Some(Value::Bool(_)))
}

fn reason_field(object: &serde_json::Map<String, Value>, key: &str, allowed: &[&str]) -> bool {
    match object.get(key) {
        Some(Value::Null) => true,
        Some(Value::String(text)) => allowed.contains(&text.as_str()),
        _ => false,
    }
}

/// Strict host capability validation (task-29 schema, schema 1): only known keys, fixed types,
/// documented enum values and bounded identifiers are accepted. Unknown keys or wrong types,
/// enums or ranges reject the whole document (the previous valid document is kept); the payload is
/// never logged. This keeps `/api/dsh` `host_capabilities` shaped exactly as the client expects.
fn parse_host_capabilities(value: &Value) -> Result<Value, &'static str> {
    let Some(object) = value.as_object() else {
        return Err("host capabilities must be a JSON object");
    };
    if value.to_string().len() > MAX_CAPABILITIES_BYTES {
        return Err("host capabilities payload is too large");
    }
    if !exact_keys(
        object,
        &["host", "schema", "sunshine", "updated_at", "virtual_display"],
    ) {
        return Err(
            "host capabilities must have exactly host, schema, sunshine, updated_at and virtual_display",
        );
    }
    if object.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("host capabilities schema must be 1");
    }
    if !matches!(object.get("updated_at"), Some(v) if iso8601_utc(v)) {
        return Err("host capabilities updated_at must be an ISO8601 UTC timestamp");
    }
    let Some(Value::Object(host)) = object.get("host") else {
        return Err("host capabilities host must be an object");
    };
    if !exact_keys(host, &["arch", "os"]) {
        return Err("host capabilities host must have exactly os and arch");
    }
    if !matches!(host.get("os").and_then(Value::as_str), Some(os) if CAPABILITY_OS.contains(&os)) {
        return Err("host capabilities host.os is not a known platform");
    }
    if !matches!(host.get("arch"), Some(v) if bounded_identifier(v, 32)) {
        return Err("host capabilities host.arch must be a short identifier");
    }
    let Some(Value::Object(sunshine)) = object.get("sunshine") else {
        return Err("host capabilities sunshine must be an object");
    };
    if !["enabled", "installed", "reason", "running", "version"]
        .iter()
        .all(|key| sunshine.contains_key(*key))
        || !keys_within(
            sunshine,
            &[
                "enabled",
                "engine",
                "installed",
                "managed",
                "reason",
                "running",
                "version",
                "whitelisted",
            ],
        )
    {
        return Err(
            "host capabilities sunshine must have installed, enabled, running, version and reason (optional managed, engine, whitelisted)",
        );
    }
    if !bool_field(sunshine, "installed")
        || !bool_field(sunshine, "enabled")
        || !bool_field(sunshine, "running")
    {
        return Err("host capabilities sunshine installed/enabled/running must be booleans");
    }
    if !matches!(sunshine.get("version"), Some(Value::Null))
        && !matches!(sunshine.get("version"), Some(v) if bounded_identifier(v, 32))
    {
        return Err("host capabilities sunshine.version must be null or a short version string");
    }
    if !reason_field(sunshine, "reason", &SUNSHINE_REASONS) {
        return Err("host capabilities sunshine.reason is not a known reason code");
    }
    match sunshine.get("engine") {
        None => {}
        Some(Value::String(engine))
            if matches!(engine.as_str(), "not_integrated" | "available" | "unknown") => {}
        _ => {
            return Err(
                "host capabilities sunshine.engine must be not_integrated, available or unknown",
            )
        }
    }
    match sunshine.get("whitelisted") {
        None | Some(Value::Bool(_)) => {}
        Some(_) => return Err("host capabilities sunshine.whitelisted must be a boolean"),
    }
    if let Some(managed) = sunshine.get("managed") {
        if !managed.is_null() {
            let Some(managed) = managed.as_object() else {
                return Err("host capabilities sunshine.managed must be an object or null");
            };
            if !["installed", "state"].iter().all(|key| managed.contains_key(*key))
                || !keys_within(
                    managed,
                    &["health_ok", "installed", "last_error", "state", "version"],
                )
            {
                return Err(
                    "host capabilities sunshine.managed must have state and installed (optional version, health_ok, last_error)",
                );
            }
            if !matches!(managed.get("state").and_then(Value::as_str), Some(state) if code_token(&Value::String(state.to_owned()), 32))
            {
                return Err("host capabilities sunshine.managed.state must be a short state identifier");
            }
            if !bool_field(managed, "installed") {
                return Err("host capabilities sunshine.managed.installed must be a boolean");
            }
            match managed.get("version") {
                None | Some(Value::Null) => {}
                Some(version) if bounded_identifier(version, 32) => {}
                Some(_) => {
                    return Err(
                        "host capabilities sunshine.managed.version must be null or a short version string",
                    )
                }
            }
            match managed.get("health_ok") {
                None | Some(Value::Null) | Some(Value::Bool(_)) => {}
                Some(_) => {
                    return Err("host capabilities sunshine.managed.health_ok must be null or a boolean")
                }
            }
            match managed.get("last_error") {
                None | Some(Value::Null) => {}
                Some(error) if code_token(error, 64) => {}
                Some(_) => {
                    return Err(
                        "host capabilities sunshine.managed.last_error must be null or a short code token",
                    )
                }
            }
        }
    }
    let Some(Value::Object(virtual_display)) = object.get("virtual_display") else {
        return Err("host capabilities virtual_display must be an object");
    };
    if !exact_keys(
        virtual_display,
        &["available", "backend", "installed", "reason"],
    ) {
        return Err(
            "host capabilities virtual_display must have exactly backend, available, installed and reason",
        );
    }
    if !matches!(virtual_display.get("backend").and_then(Value::as_str), Some(backend) if CAPABILITY_BACKENDS.contains(&backend))
    {
        return Err("host capabilities virtual_display.backend is not a known backend");
    }
    if !bool_field(virtual_display, "available") || !bool_field(virtual_display, "installed") {
        return Err("host capabilities virtual_display available/installed must be booleans");
    }
    if !reason_field(virtual_display, "reason", &VIRTUAL_DISPLAY_REASONS) {
        return Err("host capabilities virtual_display.reason is not a known reason code");
    }
    Ok(value.clone())
}

/// Records a rejected `agent_status` payload without logging its contents.
fn reject_agent_payload(state: &AppState, device_id: &str, role: &str, kind: &str, reason: &str) {
    let count = state.rejected_agent_payloads.fetch_add(1, Ordering::Relaxed) + 1;
    println!(
        "[agent] {device_id}/{role} ignoring invalid {kind}: {reason} (rejected_total={count})"
    );
}

/// Handles an optional `agent_status` message from a DSH bridge. Both fields are optional and
/// independent: `agent` (object or null) updates the frozen supervisor shape, `hostCapabilities`
/// (object or null) updates the host capability document exposed as `host_capabilities` on
/// `/api/dsh`. Only the current `role=dsh` connection may update them; invalid values are ignored
/// without logging their contents (only a sanitized reason and rejection counter).
fn handle_agent_status(
    state: &AppState,
    device_id: &str,
    role: &str,
    connection_id: &str,
    value: &Value,
) {
    if role != "dsh" {
        println!(
            "[agent] {device_id}/{role} agent_status ignored: only dsh may report agent status"
        );
        return;
    }
    let agent_update = match value.get("agent") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(raw) => match parse_dsh_agent(raw) {
            Ok(status) => Some(Some(status)),
            Err(reason) => {
                reject_agent_payload(state, device_id, role, "agent status", reason);
                None
            }
        },
    };
    let host_capabilities_update = match value.get("hostCapabilities") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(raw) => match parse_host_capabilities(raw) {
            Ok(document) => Some(Some(document)),
            Err(reason) => {
                reject_agent_payload(state, device_id, role, "host capabilities", reason);
                None
            }
        },
    };
    if agent_update.is_none() && host_capabilities_update.is_none() {
        if value.get("agent").is_none() && value.get("hostCapabilities").is_none() {
            reject_agent_payload(
                state,
                device_id,
                role,
                "agent_status",
                "missing agent and hostCapabilities fields",
            );
        }
        return;
    }

    let Ok(mut registry) = state.registry.lock() else {
        return;
    };
    let Some(entry) = registry.devices.get_mut(device_id) else {
        return;
    };
    let current = entry
        .roles
        .get("dsh")
        .map(|connection| connection.connection_id == connection_id)
        .unwrap_or(false);
    if !current {
        println!("[agent] {device_id}/{role} ignoring agent_status from stale connection");
        return;
    }
    let mut agent_log = None;
    if let Some(update) = agent_update {
        agent_log = Some(match &update {
            Some(status) => format!("state={} mode={}", status.state, status.mode),
            None => "cleared".to_owned(),
        });
        entry.agent = update;
    }
    let mut host_capabilities_log = None;
    if let Some(update) = host_capabilities_update {
        host_capabilities_log =
            Some(if update.is_some() { "updated" } else { "cleared" }.to_owned());
        entry.host_capabilities = update;
    }
    drop(registry);
    if let Some(summary) = agent_log {
        println!("[agent] {device_id} agent status {summary}");
    }
    if let Some(summary) = host_capabilities_log {
        println!("[agent] {device_id} host capabilities {summary}");
    }
}

fn deliver_http_response(state: &AppState, device_id: &str, role: &str, value: &Value, kind: &str) {
    let Some(request_id) = value.get("requestId").and_then(Value::as_str) else {
        println!("[relay] {device_id}/{role} {kind} without requestId");
        return;
    };
    let response = if kind == "http_response" {
        let status = value
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(502)
            .min(u16::MAX as u64) as u16;
        let headers = value
            .get("headers")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let pair = item.as_array()?;
                        let name = pair.first()?.as_str()?.to_owned();
                        let value = pair.get(1)?.as_str()?.to_owned();
                        Some((name, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = value
            .get("body")
            .and_then(Value::as_str)
            .and_then(|data| BASE64.decode(data).ok())
            .unwrap_or_default();
        RelayHttpResponse {
            status,
            headers,
            body,
        }
    } else {
        let error = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("DSH relay failed");
        RelayHttpResponse {
            status: StatusCode::BAD_GATEWAY.as_u16(),
            headers: vec![(
                "content-type".to_owned(),
                "text/plain; charset=utf-8".to_owned(),
            )],
            body: error.as_bytes().to_vec(),
        }
    };
    let sender = state
        .relay
        .pending_http
        .lock()
        .ok()
        .and_then(|mut pending| pending.remove(request_id));
    match sender {
        Some(sender) => {
            let _ = sender.send(response);
        }
        None => println!("[relay] {device_id}/{role} late response for {request_id}"),
    }
}

fn deliver_ws_message(state: &AppState, value: &Value) {
    let Some(request_id) = value.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let sender = state
        .relay
        .ws_sessions
        .lock()
        .ok()
        .and_then(|sessions| sessions.get(request_id).map(|(_, _, tx)| tx.clone()));
    if let Some(sender) = sender {
        let _ = sender.send(value.clone());
    }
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

/// Closes relay WebSocket sessions owned by `device_id`. When `keep_connection_id` is set, only
/// sessions belonging to other (older) DSH connections are closed, so a newly registered
/// connection's sessions are never touched; `None` closes every session of the device (used when
/// its dsh role is removed). Sessions of other devices are never touched. Returns the count closed.
fn close_relay_ws_sessions(
    state: &AppState,
    device_id: &str,
    keep_connection_id: Option<&str>,
    reason: &str,
) -> usize {
    let Ok(mut sessions) = state.relay.ws_sessions.lock() else {
        return 0;
    };
    let stale: Vec<String> = sessions
        .iter()
        .filter(|(_, (owner, connection, _))| {
            owner == device_id
                && match keep_connection_id {
                    Some(keep) => connection != keep,
                    None => true,
                }
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in &stale {
        if let Some((_, _, tx)) = sessions.remove(id) {
            let _ = tx.send(json!({
                "type": "ws_close",
                "requestId": id,
                "code": 1011,
                "reason": reason,
            }));
        }
    }
    stale.len()
}

fn unregister(state: &AppState, device_id: &str, role: &str, connection_id: &str) {
    let Ok(mut registry) = state.registry.lock() else {
        return;
    };
    let removed = {
        let Some(entry) = registry.devices.get_mut(device_id) else {
            return;
        };
        let matches = entry
            .roles
            .get(role)
            .map(|connection| connection.connection_id == connection_id)
            .unwrap_or(false);
        if matches {
            entry.roles.remove(role);
            if role == "dsh" {
                // The bridge's direct listener, supervisor status and host capabilities die with
                // its hub connection; never advertise data from a disconnected bridge.
                entry.direct = None;
                entry.agent = None;
                entry.host_capabilities = None;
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

/// Like `device_summaries`, restricted to DSH bridges and augmented with their optional direct
/// listener. This is the only API that exposes the direct token (behind normal Bearer auth).
fn dsh_device_summaries(state: &AppState) -> Vec<DshDeviceSummary> {
    let Ok(registry) = state.registry.lock() else {
        return Vec::new();
    };
    let mut devices: Vec<DshDeviceSummary> = registry
        .devices
        .iter()
        .filter(|(_, entry)| entry.roles.contains_key("dsh"))
        .map(|(device_id, entry)| {
            let roles = sorted_role_names(entry);
            let capabilities = capabilities_for_roles(&roles);
            DshDeviceSummary {
                device_id: device_id.clone(),
                name: entry.name.clone(),
                roles,
                capabilities,
                host_capabilities: entry.host_capabilities.clone(),
                direct: entry.direct.as_ref().map(dsh_direct_summary),
                agent: entry.agent.clone(),
            }
        })
        .collect();
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    devices
}

fn dsh_direct_summary(direct: &DshDirect) -> DshDirectSummary {
    DshDirectSummary {
        urls: direct
            .hosts
            .iter()
            .map(|host| {
                // Raw IPv6 hosts are bracketed in URLs; accept an already-bracketed host too.
                let shown =
                    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
                        format!("[{host}]")
                    } else {
                        host.clone()
                    };
                format!("http://{shown}:{}", direct.port)
            })
            .collect(),
        token: direct.token.clone(),
    }
}

// ---------------------------------------------------------------------------
// DSH web relay
// ---------------------------------------------------------------------------

async fn dsh_redirect(
    Path(device_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    State(state): State<Arc<AppState>>,
) -> Response {
    if !is_authorized(&state, bearer_token_from_uri_query(&uri)) {
        return dsh_unauthorized();
    }
    let mut target = format!("/dsh/{device_id}/");
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    Redirect::to(&target).into_response()
}

async fn dsh_proxy_root(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    proxy_dsh(state, device_id, uri, method, headers, query, body).await
}

async fn dsh_proxy(
    State(state): State<Arc<AppState>>,
    Path((device_id, _rest)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    proxy_dsh(state, device_id, uri, method, headers, query, body).await
}

fn dsh_subpath(uri: &axum::http::Uri, device_id: &str) -> String {
    let prefix = format!("/dsh/{device_id}");
    let path = uri.path();
    let rest = path.strip_prefix(&prefix).unwrap_or("/");
    let rest = if rest.is_empty() { "/" } else { rest };
    let Some(query) = uri.query().filter(|query| !query.is_empty()) else {
        return rest.to_owned();
    };
    // The hub token is consumed here; DSH must never see a `token` query (it treats that as its
    // own launch-token exchange and redirects instead of serving the app).
    let filtered: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| pair.split_once('=').map(|(key, _)| key) != Some("token"))
        .collect();
    if filtered.is_empty() {
        rest.to_owned()
    } else {
        format!("{rest}?{}", filtered.join("&"))
    }
}

fn is_public_dsh_asset(path: &str) -> bool {
    let bare = path.split('?').next().unwrap_or(path);
    matches!(
        bare,
        "/manifest.webmanifest"
            | "/favicon.ico"
            | "/favicon.svg"
            | "/favicon-dark.svg"
            | "/apple-touch-icon.png"
    )
}

async fn proxy_dsh(
    state: Arc<AppState>,
    device_id: String,
    uri: axum::http::Uri,
    method: Method,
    headers: HeaderMap,
    query: HashMap<String, String>,
    body: Bytes,
) -> Response {
    let subpath = dsh_subpath(&uri, &device_id);
    let set_cookie = match authorize_dsh(&state, &headers, &query) {
        Ok(cookie) => cookie,
        Err(response) => {
            // Browsers fetch the web manifest without credentials; DSH itself serves this
            // metadata publicly. Allow just that metadata so the relayed page has no 401 noise.
            if method == Method::GET && is_public_dsh_asset(&subpath) {
                None
            } else {
                return response;
            }
        }
    };
    if role_sender(&state, &device_id, "dsh").is_none() {
        return dsh_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DSH bridge is not connected for this device",
        );
    }
    // Defense-in-depth for the P3 upstream-path invariant: a `//host`-style or backslash path must
    // never reach the bridge's upstream fetch. Old clients still get a plain 404.
    if subpath.starts_with("//") || subpath.contains('\\') {
        return dsh_error(StatusCode::NOT_FOUND, "Not found");
    }

    if let Some(cookie) = set_cookie.as_deref() {
        if method == Method::GET || method == Method::HEAD {
            // Exchange the hub token for the relay cookie and redirect to a clean URL, mirroring
            // DSH's own launch-token exchange so the token does not stay in the address bar.
            let location = format!("/dsh/{device_id}{subpath}");
            let mut builder = Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::REFERRER_POLICY, "no-referrer")
                .header(
                    header::SET_COOKIE,
                    format!("{DSH_SESSION_COOKIE}={cookie}; Path=/dsh; HttpOnly; SameSite=Lax; Max-Age=43200"),
                );
            if method == Method::HEAD {
                builder = builder.header(header::CONTENT_LENGTH, "0");
            }
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::SEE_OTHER.into_response());
        }
    }

    let request_id = Uuid::new_v4().to_string();
    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if REQUEST_HEADERS_SKIPPED.contains(&lower.as_str()) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            forward_headers.push((lower, text.to_owned()));
        }
    }
    let message = json!({
        "type": "http_request",
        "requestId": request_id,
        "method": method.as_str(),
        "path": subpath,
        "headers": forward_headers,
        "body": BASE64.encode(&body),
    })
    .to_string();

    let (tx, rx) = oneshot::channel();
    {
        let Ok(mut pending) = state.relay.pending_http.lock() else {
            return dsh_error(StatusCode::INTERNAL_SERVER_ERROR, "relay state unavailable");
        };
        pending.insert(request_id.clone(), tx);
    }
    if !send_to_role(&state, &device_id, "dsh", message) {
        if let Ok(mut pending) = state.relay.pending_http.lock() {
            pending.remove(&request_id);
        }
        return dsh_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DSH bridge is not connected for this device",
        );
    }

    let result = tokio::time::timeout(RELAY_HTTP_TIMEOUT, rx).await;
    let result = match result {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => {
            return dsh_error(
                StatusCode::BAD_GATEWAY,
                "DSH bridge closed before responding",
            )
        }
        Err(_) => {
            if let Ok(mut pending) = state.relay.pending_http.lock() {
                pending.remove(&request_id);
            }
            return dsh_error(StatusCode::GATEWAY_TIMEOUT, "DSH bridge timed out");
        }
    };

    let status = StatusCode::from_u16(result.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (name, value) in result.headers.iter() {
        let lower = name.to_ascii_lowercase();
        if RESPONSE_HEADERS_SKIPPED.contains(&lower.as_str()) {
            continue;
        }
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(header_name, header_value);
        }
    }
    if let Some(cookie) = set_cookie {
        builder = builder.header(
            header::SET_COOKIE,
            format!(
                "{DSH_SESSION_COOKIE}={cookie}; Path=/dsh; HttpOnly; SameSite=Lax; Max-Age=43200"
            ),
        );
    }
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(result.body)
    };
    builder.body(body).unwrap_or_else(|_| {
        dsh_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build relay response",
        )
    })
}

fn authorize_dsh(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<Option<String>, Response> {
    let Some(expected) = state.token.as_deref() else {
        return Ok(None);
    };
    if let Some(token) = query.get("token") {
        if tokens_match(token, expected) {
            let session_id = Uuid::new_v4().to_string();
            if let Ok(mut sessions) = state.relay.sessions.lock() {
                let now = Instant::now();
                sessions.retain(|_, created| now.duration_since(*created) < DSH_SESSION_TTL);
                sessions.insert(session_id.clone(), now);
            }
            return Ok(Some(session_id));
        }
    }
    if let Some(cookie) = cookie_value(headers, DSH_SESSION_COOKIE) {
        if let Ok(mut sessions) = state.relay.sessions.lock() {
            let now = Instant::now();
            sessions.retain(|_, created| now.duration_since(*created) < DSH_SESSION_TTL);
            if sessions.contains_key(&cookie) {
                return Ok(None);
            }
        }
    }
    Err(dsh_unauthorized())
}

fn authorize_dsh_ws(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> bool {
    let Some(expected) = state.token.as_deref() else {
        return true;
    };
    if let Some(token) = query.get("token") {
        if tokens_match(token, expected) {
            return true;
        }
    }
    if let Some(cookie) = cookie_value(headers, DSH_SESSION_COOKIE) {
        if let Ok(mut sessions) = state.relay.sessions.lock() {
            let now = Instant::now();
            sessions.retain(|_, created| now.duration_since(*created) < DSH_SESSION_TTL);
            if sessions.contains_key(&cookie) {
                return true;
            }
        }
    }
    false
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        if key.trim() == name {
            return Some(value.trim().to_owned());
        }
    }
    None
}

fn bearer_token_from_uri_query(uri: &axum::http::Uri) -> Option<&str> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == "token" {
            return Some(value);
        }
    }
    None
}

async fn dsh_ws(
    ws: WebSocketUpgrade,
    Path(device_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if !authorize_dsh_ws(&state, &headers, &query) {
        return dsh_unauthorized();
    }
    if role_sender(&state, &device_id, "dsh").is_none() {
        return dsh_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DSH bridge is not connected for this device",
        );
    }
    let state2 = state.clone();
    ws.on_upgrade(move |socket| handle_dsh_ws(socket, state2, device_id, uri, headers))
}

async fn handle_dsh_ws(
    socket: WebSocket,
    state: Arc<AppState>,
    device_id: String,
    uri: axum::http::Uri,
    headers: HeaderMap,
) {
    let request_id = Uuid::new_v4().to_string();
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    // Bind the relay session to the DSH connection that is current right now; if that connection is
    // replaced mid-session, the stale session is closed (by connection id) instead of leaking.
    let Some((connection_id, bridge_tx)) = role_sender(&state, &device_id, "dsh") else {
        let _ = socket.close().await;
        return;
    };
    {
        let Ok(mut sessions) = state.relay.ws_sessions.lock() else {
            return;
        };
        sessions.insert(
            request_id.clone(),
            (device_id.clone(), connection_id, tx.clone()),
        );
    }

    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if REQUEST_HEADERS_SKIPPED.contains(&lower.as_str()) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            forward_headers.push((lower, text.to_owned()));
        }
    }
    let open_message = json!({
        "type": "ws_open",
        "requestId": request_id,
        "path": dsh_subpath(&uri, &device_id),
        "headers": forward_headers,
    })
    .to_string();
    if bridge_tx.send(open_message).is_err() {
        cleanup_ws_session(&state, &request_id);
        let _ = socket.close().await;
        return;
    }

    let (mut sink, mut stream) = socket.split();
    let opened = tokio::time::timeout(RELAY_WS_OPEN_TIMEOUT, rx.recv()).await;
    match opened {
        Ok(Some(value)) if value.get("type").and_then(Value::as_str) == Some("ws_opened") => {}
        Ok(Some(value)) => {
            let reason = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("DSH bridge could not open WebSocket");
            println!("[relay] {device_id} ws open failed: {reason}");
            cleanup_ws_session(&state, &request_id);
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
        _ => {
            cleanup_ws_session(&state, &request_id);
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
    }

    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let _ = bridge_tx.send(json!({
                            "type": "ws_frame",
                            "requestId": request_id,
                            "data": text,
                            "binary": false,
                        }).to_string());
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        let _ = bridge_tx.send(json!({
                            "type": "ws_frame",
                            "requestId": request_id,
                            "data": BASE64.encode(&bytes),
                            "binary": true,
                        }).to_string());
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Some(value) => {
                        match value.get("type").and_then(Value::as_str) {
                            Some("ws_frame") => {
                                let data = value.get("data").and_then(Value::as_str).unwrap_or("");
                                let binary = value.get("binary").and_then(Value::as_bool).unwrap_or(false);
                                let sent = if binary {
                                    match BASE64.decode(data) {
                                        Ok(bytes) => sink.send(Message::Binary(bytes)).await.is_ok(),
                                        Err(_) => false,
                                    }
                                } else {
                                    sink.send(Message::Text(data.to_owned())).await.is_ok()
                                };
                                if !sent {
                                    break;
                                }
                            }
                            Some("ws_close") => {
                                let _ = sink.send(Message::Close(None)).await;
                                break;
                            }
                            Some("ws_error") => {
                                let _ = sink.send(Message::Close(None)).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                    None => break,
                }
            }
        }
    }

    cleanup_ws_session(&state, &request_id);
    let _ = bridge_tx.send(
        json!({
            "type": "ws_close",
            "requestId": request_id,
            "code": 1000,
            "reason": "",
        })
        .to_string(),
    );
}

fn cleanup_ws_session(state: &AppState, request_id: &str) {
    if let Ok(mut sessions) = state.relay.ws_sessions.lock() {
        sessions.remove(request_id);
    }
}

fn dsh_unauthorized() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(
            "RustDevice DSH relay: authentication required; open through RustDevice or add ?token=<hub-token>",
        ))
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
}

fn dsh_error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(message.to_owned()))
        .unwrap_or_else(|_| status.into_response())
}

// ---------------------------------------------------------------------------
// Auth and config helpers
// ---------------------------------------------------------------------------

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value.strip_prefix("Bearer ")
}

fn is_authorized(state: &AppState, token: Option<&str>) -> bool {
    match &state.token {
        None => true,
        Some(expected) => token
            .map(|actual| tokens_match(actual, expected))
            .unwrap_or(false),
    }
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

fn parse_config() -> Result<Config, String> {
    let mut bind = std::env::var("RUSTDEVICE_AGENT_BIND").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let mut port = std::env::var("RUSTDEVICE_AGENT_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    let mut token = std::env::var("RUSTDEVICE_AGENT_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());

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
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let bind: IpAddr = if bind == "localhost" {
        "127.0.0.1"
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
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
    Ok(Config { bind, port, token })
}

fn print_help() {
    println!(
        "rustdevice-agent-server {}\n\n\
RustDevice device-agent hub on port {DEFAULT_PORT}.\n\n\
USAGE:\n  rustdevice-agent-server [--bind <ip>] [--port <port>] [--token <secret>]\n\n\
OPTIONS:\n  --bind <ip>      Bind address (default 0.0.0.0 or RUSTDEVICE_AGENT_BIND)\n  --port <port>    Listen port (default 21122 or RUSTDEVICE_AGENT_PORT)\n  --token <secret> Shared agent token (required for non-loopback bind; also RUSTDEVICE_AGENT_TOKEN)\n  -h, --help       Show this help\n\n\
ENDPOINTS:\n  GET  /health\n  GET  /api/devices\n  GET  /api/dsh\n  POST /api/control\n  WS   /ws/agent?device_id=...&role=client|dsh&token=...&name=...\n  GET  /dsh/<device_id>/?token=<hub-token>   (DSH web UI relay; sets a DSH relay cookie)\n  WS   /dsh/<device_id>/api/remote.mux      (DSH WebSocket relay)\n",
        AGENT_SERVER_VERSION
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_json() -> Value {
        json!({
            "state": "managed",
            "mode": "managed",
            "since": 1_700_000_000u64,
            "lastError": null,
            "version": "0.5.0-agent",
            "externalDetected": true,
            "dshPort": 45678,
        })
    }

    #[test]
    fn parses_agent_status_and_serializes_frozen_shape() {
        let parsed = parse_dsh_agent(&agent_json()).expect("valid agent status");
        let value = serde_json::to_value(&parsed).expect("serialize");
        let object = value.as_object().expect("object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "dshPort",
                "externalDetected",
                "lastError",
                "mode",
                "since",
                "state",
                "version"
            ]
        );
        assert_eq!(object["state"], json!("managed"));
        assert_eq!(object["mode"], json!("managed"));
        assert_eq!(object["since"], json!(1_700_000_000u64));
        assert_eq!(object["dshPort"], json!(45678));
        assert_eq!(object["externalDetected"], json!(true));
        assert!(object["lastError"].is_null());
    }

    #[test]
    fn agent_status_accepts_every_documented_state_and_mode() {
        for state in ["managed", "starting", "external_detected", "dsh_missing", "error"] {
            let mut value = agent_json();
            value["state"] = json!(state);
            value["dshPort"] = Value::Null;
            value["lastError"] = json!("DSH exited code=1");
            value["externalDetected"] = json!(false);
            assert!(parse_dsh_agent(&value).is_ok(), "state {state}");
        }
        for mode in ["managed", "external"] {
            let mut value = agent_json();
            value["mode"] = json!(mode);
            assert!(parse_dsh_agent(&value).is_ok(), "mode {mode}");
        }
    }

    #[test]
    fn rejects_invalid_agent_status_shapes() {
        let cases: Vec<(&str, Value)> = vec![
            ("unknown state", json!({"state":"running","mode":"managed","since":1,"lastError":null,"version":"v","externalDetected":false,"dshPort":null})),
            ("unknown mode", json!({"state":"managed","mode":"attach","since":1,"lastError":null,"version":"v","externalDetected":false,"dshPort":null})),
            ("string since", json!({"state":"managed","mode":"managed","since":"1","lastError":null,"version":"v","externalDetected":false,"dshPort":null})),
            ("mising version", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"externalDetected":false,"dshPort":null})),
            ("numeric externalDetected", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"version":"v","externalDetected":1,"dshPort":null})),
            ("port zero", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"version":"v","externalDetected":false,"dshPort":0})),
            ("port too big", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"version":"v","externalDetected":false,"dshPort":70000})),
            ("lastError object", json!({"state":"managed","mode":"managed","since":1,"lastError":{"x":1},"version":"v","externalDetected":false,"dshPort":null})),
            ("overlong version", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"version":"v".repeat(65),"externalDetected":false,"dshPort":null})),
            ("version with URL", json!({"state":"managed","mode":"managed","since":1,"lastError":null,"version":"0.4.3+http://x","externalDetected":false,"dshPort":null})),
        ];
        for (label, value) in cases {
            assert!(parse_dsh_agent(&value).is_err(), "{label} should be rejected");
        }
    }

    #[test]
    fn sanitizes_last_error_bounds_length_and_keeps_normal_messages() {
        let mut value = agent_json();
        value["lastError"] = json!(
            "failed token=abc123 at http://10.0.0.5:3080/?token=xyz path /home/user/secret cookie=dsh-auth-abc=def\u{7} tail"
        );
        let parsed = parse_dsh_agent(&value).expect("sensitive lastError is sanitized, not stored raw");
        let text = parsed.last_error.as_deref().unwrap_or("");
        assert!(text.contains("[redacted]"), "sanitized text: {text}");
        for leaked in ["token=abc123", "abc123", "http://", "10.0.0.5", "/home/user", "dsh-auth-abc", "cookie=", "xyz"] {
            assert!(!text.contains(leaked), "{leaked} leaked into lastError: {text}");
        }
        assert!(!text.chars().any(|c| c.is_control()), "controls remain: {text:?}");
        assert!(!text.contains('\n'));

        let mut long = agent_json();
        long["lastError"] = json!("x".repeat(2000));
        let parsed = parse_dsh_agent(&long).expect("long lastError truncated");
        let bounded = parsed.last_error.as_deref().unwrap_or("");
        assert!(!bounded.is_empty());
        assert!(bounded.chars().count() <= MAX_LAST_ERROR_CHARS);

        for normal in [
            "managed DSH exited (code 1); restarting in 1000ms",
            "managed DSH exited (code null, signal SIGKILL); restarting in 2000ms",
            "DSH failed 3 consecutive times; giving up after 3 consecutive DSH failures",
        ] {
            let mut value = agent_json();
            value["lastError"] = json!(normal);
            let parsed = parse_dsh_agent(&value).expect("normal lastError");
            assert_eq!(parsed.last_error.as_deref(), Some(normal));
        }
    }

    #[test]
    fn drops_unknown_fields_and_sanitizes_sensitive_agent_text() {
        for text in [
            "failed token=abc123",
            "POST http://127.0.0.1/x?token=zzz",
            "Authorization: Bearer xyz",
            "token:abc",
            "path /home/alice/.dsh/secret",
        ] {
            let mut value = agent_json();
            value["lastError"] = json!(text);
            let parsed = parse_dsh_agent(&value).expect("accepted and sanitized");
            let stored = parsed.last_error.as_deref().unwrap_or("");
            for leaked in ["abc123", "http://", "127.0.0.1", "zzz", "Bearer xyz", "token:abc", "/home/alice", ".dsh"] {
                assert!(!stored.contains(leaked), "{leaked} leaked from {text}: {stored}");
            }
        }
        let mut with_secrets = agent_json();
        with_secrets["hubToken"] = json!("hub-secret-value");
        with_secrets["dshUrl"] = json!("http://127.0.0.1:3080/?token=dshtok");
        with_secrets["token"] = json!("direct-token-value");
        let parsed = parse_dsh_agent(&with_secrets).expect("unknown fields ignored");
        let text = serde_json::to_string(&parsed).expect("serialize");
        assert!(!text.contains("hub-secret-value"));
        assert!(!text.contains("dshtok"));
        assert!(!text.contains("direct-token-value"));
        assert!(!text.contains("hubToken"));
        assert!(!text.contains("dshUrl"));
    }

    fn valid_capabilities() -> Value {
        json!({
            "schema": 1,
            "updated_at": "2026-12-27T00:00:00Z",
            "host": {"os": "linux", "arch": "x86_64"},
            "sunshine": {"installed": false, "enabled": false, "running": false, "version": null, "reason": "sunshine_not_installed"},
            "virtual_display": {"backend": "gnome-portal", "available": false, "installed": false, "reason": "gnome_portal_virtual_source_type_advertised_not_implemented"}
        })
    }

    #[test]
    fn capabilities_accept_valid_documents_and_reject_non_objects_or_oversize() {
        let document = valid_capabilities();
        let parsed = parse_host_capabilities(&document).expect("valid capabilities");
        assert_eq!(parsed, document);
        // Other documented enum values also pass.
        let mut alternate = valid_capabilities();
        alternate["sunshine"] = json!({"installed": true, "enabled": false, "running": false, "version": "0.23.1", "reason": "sunshine_not_enabled"});
        alternate["virtual_display"] = json!({"backend": "none", "available": false, "installed": false, "reason": "portal_unavailable"});
        assert!(parse_host_capabilities(&alternate).is_ok());
        let mut windows = valid_capabilities();
        windows["host"] = json!({"os": "windows", "arch": "x86_64"});
        windows["sunshine"] = json!({"installed": false, "enabled": false, "running": false, "version": null, "reason": "sunshine_not_installed"});
        windows["virtual_display"] = json!({"backend": "windows-idd", "available": false, "installed": false, "reason": "vdd_driver_missing"});
        assert!(parse_host_capabilities(&windows).is_ok());
        // 0.5.1 runtime fields are optional and accepted when well-formed.
        let mut runtime = valid_capabilities();
        runtime["sunshine"]["managed"] = json!({
            "state": "running",
            "installed": true,
            "version": "2026.914.233613",
            "health_ok": true,
            "last_error": null
        });
        runtime["sunshine"]["engine"] = json!("not_integrated");
        runtime["sunshine"]["whitelisted"] = json!(true);
        assert!(parse_host_capabilities(&runtime).is_ok());
        let mut null_managed = valid_capabilities();
        null_managed["sunshine"]["managed"] = json!(null);
        null_managed["sunshine"]["engine"] = json!("unknown");
        assert!(parse_host_capabilities(&null_managed).is_ok());
        assert!(parse_host_capabilities(&json!(null)).is_err());
        assert!(parse_host_capabilities(&json!(["dsh"])).is_err());
        assert!(parse_host_capabilities(&json!("dsh")).is_err());
        let big = json!({"blob": "x".repeat(MAX_CAPABILITIES_BYTES + 16)});
        assert!(parse_host_capabilities(&big).is_err());
    }

    #[test]
    fn capabilities_reject_unknown_keys_bad_types_enums_and_ranges() {
        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut extra_top = valid_capabilities();
        extra_top["extra"] = json!(true);
        cases.push(("extra top-level key", extra_top));
        let mut missing_top = valid_capabilities();
        missing_top.as_object_mut().expect("object").remove("updated_at");
        cases.push(("missing top-level key", missing_top));
        let mut bad_schema = valid_capabilities();
        bad_schema["schema"] = json!(2);
        cases.push(("schema != 1", bad_schema));
        let mut bad_time = valid_capabilities();
        bad_time["updated_at"] = json!("yesterday");
        cases.push(("bad updated_at", bad_time));
        let mut bad_os = valid_capabilities();
        bad_os["host"]["os"] = json!("plan9");
        cases.push(("unknown os", bad_os));
        let mut bad_arch = valid_capabilities();
        bad_arch["host"]["arch"] = json!("x86_64/../../secret");
        cases.push(("bad arch", bad_arch));
        let mut extra_host = valid_capabilities();
        extra_host["host"]["extra"] = json!("x");
        cases.push(("extra host key", extra_host));
        let mut bad_bool = valid_capabilities();
        bad_bool["sunshine"]["installed"] = json!(1);
        cases.push(("numeric installed", bad_bool));
        let mut bad_version = valid_capabilities();
        bad_version["sunshine"]["version"] = json!("v".repeat(33));
        cases.push(("overlong version", bad_version));
        let mut bad_reason = valid_capabilities();
        bad_reason["sunshine"]["reason"] = json!("token=abc");
        cases.push(("unknown sunshine reason", bad_reason));
        let mut extra_sun = valid_capabilities();
        extra_sun["sunshine"]["extra"] = json!(true);
        cases.push(("extra sunshine key", extra_sun));
        let mut bad_engine = valid_capabilities();
        bad_engine["sunshine"]["engine"] = json!("beta");
        cases.push(("unknown engine", bad_engine));
        let mut bad_whitelist = valid_capabilities();
        bad_whitelist["sunshine"]["whitelisted"] = json!("yes");
        cases.push(("string whitelisted", bad_whitelist));
        let mut bad_managed_type = valid_capabilities();
        bad_managed_type["sunshine"]["managed"] = json!("running");
        cases.push(("string managed", bad_managed_type));
        let mut bad_managed_missing = valid_capabilities();
        bad_managed_missing["sunshine"]["managed"] = json!({"state": "running"});
        cases.push(("managed missing installed", bad_managed_missing));
        let mut bad_managed_extra = valid_capabilities();
        bad_managed_extra["sunshine"]["managed"] =
            json!({"state": "running", "installed": true, "extra": 1});
        cases.push(("managed extra key", bad_managed_extra));
        let mut bad_managed_state = valid_capabilities();
        bad_managed_state["sunshine"]["managed"] =
            json!({"state": "running/../../x", "installed": true});
        cases.push(("bad managed state", bad_managed_state));
        let mut bad_managed_error = valid_capabilities();
        bad_managed_error["sunshine"]["managed"] =
            json!({"state": "failed", "installed": true, "last_error": "token=abc"});
        cases.push(("bad managed last_error", bad_managed_error));
        let mut bad_managed_health = valid_capabilities();
        bad_managed_health["sunshine"]["managed"] =
            json!({"state": "running", "installed": true, "health_ok": "yes"});
        cases.push(("bad managed health_ok", bad_managed_health));
        let mut bad_managed_version = valid_capabilities();
        bad_managed_version["sunshine"]["managed"] =
            json!({"state": "running", "installed": true, "version": "v".repeat(33)});
        cases.push(("overlong managed version", bad_managed_version));
        let mut bad_backend = valid_capabilities();
        bad_backend["virtual_display"]["backend"] = json!("x11");
        cases.push(("unknown backend", bad_backend));
        let mut bad_vd_bool = valid_capabilities();
        bad_vd_bool["virtual_display"]["available"] = json!("false");
        cases.push(("string available", bad_vd_bool));
        let mut bad_vd_reason = valid_capabilities();
        bad_vd_reason["virtual_display"]["reason"] = json!("linux_virtual_display_not_implemented");
        cases.push(("legacy/unknown virtual reason", bad_vd_reason));
        let mut extra_vd = valid_capabilities();
        extra_vd["virtual_display"]["extra"] = json!(1);
        cases.push(("extra virtual_display key", extra_vd));
        for (label, value) in cases {
            assert!(parse_host_capabilities(&value).is_err(), "{label} should be rejected");
        }
    }

    fn test_state() -> AppState {
        AppState {
            token: None,
            registry: Mutex::new(Registry::default()),
            relay: RelayState::default(),
            control_requests: Mutex::new(HashMap::new()),
            delegated_sessions: Mutex::new(HashMap::new()),
            rejected_agent_payloads: AtomicU64::new(0),
        }
    }

    fn add_relay_session(
        state: &AppState,
        request_id: &str,
        device_id: &str,
        connection_id: &str,
    ) -> mpsc::UnboundedReceiver<Value> {
        let (tx, rx) = mpsc::unbounded_channel::<Value>();
        state
            .relay
            .ws_sessions
            .lock()
            .expect("ws_sessions lock")
            .insert(
                request_id.to_owned(),
                (device_id.to_owned(), connection_id.to_owned(), tx),
            );
        rx
    }

    #[test]
    fn relay_ws_cleanup_closes_only_stale_connection_and_other_devices() {
        let state = test_state();
        let mut old1 = add_relay_session(&state, "req-old-1", "dev-a", "conn-old");
        let mut old2 = add_relay_session(&state, "req-old-2", "dev-a", "conn-old");
        let mut current = add_relay_session(&state, "req-cur", "dev-a", "conn-new");
        let mut other = add_relay_session(&state, "req-other", "dev-b", "conn-b");
        let closed = close_relay_ws_sessions(&state, "dev-a", Some("conn-new"), "DSH bridge replaced");
        assert_eq!(closed, 2, "only the two old-connection sessions close");
        for rx in [&mut old1, &mut old2] {
            let message = rx.try_recv().expect("stale session receives ws_close");
            assert_eq!(message["type"], json!("ws_close"));
            assert!(message["requestId"].is_string());
        }
        assert!(current.try_recv().is_err(), "new connection's session must not be closed");
        assert!(other.try_recv().is_err(), "other device's session must not be closed");
        {
            let sessions = state.relay.ws_sessions.lock().expect("ws_sessions lock");
            assert!(sessions.contains_key("req-cur"));
            assert!(sessions.contains_key("req-other"));
            assert!(!sessions.contains_key("req-old-1"));
            assert!(!sessions.contains_key("req-old-2"));
        }
        // Disconnect-style cleanup (keep None) closes the current connection too, never other devices.
        let closed = close_relay_ws_sessions(&state, "dev-a", None, "DSH bridge disconnected");
        assert_eq!(closed, 1);
        assert!(current.try_recv().is_ok());
        assert!(other.try_recv().is_err());
        {
            let sessions = state.relay.ws_sessions.lock().expect("ws_sessions lock");
            assert!(!sessions.contains_key("req-cur"));
            assert!(sessions.contains_key("req-other"));
        }
    }

    #[test]
    fn unregister_dsh_clears_device_and_owned_sessions_without_touching_others() {
        let state = test_state();
        let (tx_a, _rx_a) = mpsc::unbounded_channel::<String>();
        let (tx_b, _rx_b) = mpsc::unbounded_channel::<String>();
        {
            let mut registry = state.registry.lock().expect("registry lock");
            registry.devices.insert(
                "dev-a".to_owned(),
                DeviceEntry {
                    name: "A".to_owned(),
                    roles: HashMap::from([(
                        "dsh".to_owned(),
                        RoleConnection { connection_id: "conn-a".to_owned(), tx: tx_a },
                    )]),
                    direct: None,
                    agent: Some(parse_dsh_agent(&agent_json()).expect("agent")),
                    host_capabilities: Some(valid_capabilities()),
                },
            );
            registry.devices.insert(
                "dev-b".to_owned(),
                DeviceEntry {
                    name: "B".to_owned(),
                    roles: HashMap::from([(
                        "dsh".to_owned(),
                        RoleConnection { connection_id: "conn-b".to_owned(), tx: tx_b },
                    )]),
                    direct: None,
                    agent: None,
                    host_capabilities: None,
                },
            );
        }
        let mut session_a = add_relay_session(&state, "req-a", "dev-a", "conn-a");
        let mut session_b = add_relay_session(&state, "req-b", "dev-b", "conn-b");
        // A stale unregister for a different connection id is ignored entirely.
        unregister(&state, "dev-a", "dsh", "conn-old");
        assert!(session_a.try_recv().is_err());
        assert!(state.registry.lock().expect("registry lock").devices.contains_key("dev-a"));
        assert_eq!(state.rejected_agent_payloads.load(Ordering::Relaxed), 0);
        // The owning disconnect removes the device and its relay session, leaving dev-b alone.
        unregister(&state, "dev-a", "dsh", "conn-a");
        let message = session_a.try_recv().expect("dev-a session closed");
        assert_eq!(message["type"], json!("ws_close"));
        assert!(session_b.try_recv().is_err());
        let registry = state.registry.lock().expect("registry lock");
        assert!(!registry.devices.contains_key("dev-a"));
        assert!(registry.devices.contains_key("dev-b"));
        drop(registry);
        let sessions = state.relay.ws_sessions.lock().expect("ws_sessions lock");
        assert!(!sessions.contains_key("req-a"));
        assert!(sessions.contains_key("req-b"));
    }

    #[test]
    fn dsh_device_summary_keeps_role_capabilities_and_adds_host_capabilities() {
        let summary = DshDeviceSummary {
            device_id: "dev-1".to_owned(),
            name: "Host".to_owned(),
            roles: vec!["dsh".to_owned()],
            capabilities: vec!["dsh".to_owned()],
            host_capabilities: Some(json!({"schema": 1, "sunshine": {"installed": false}})),
            direct: None,
            agent: Some(parse_dsh_agent(&agent_json()).expect("valid agent status")),
        };
        let value = serde_json::to_value(&summary).expect("serialize");
        let object = value.as_object().expect("object");
        // Existing role list stays intact (old clients / e2e depend on `["dsh"]`).
        assert_eq!(object["capabilities"], json!(["dsh"]));
        assert_eq!(object["host_capabilities"]["schema"], json!(1));
        assert_eq!(object["agent"]["state"], json!("managed"));
        assert_eq!(object["agent"]["dshPort"], json!(45678));
        assert!(object.get("direct").is_none());
        assert!(object.get("hubToken").is_none());
        let text = value.to_string();
        assert!(!text.contains("token"));
    }

    #[test]
    fn unreported_agent_is_omitted_and_host_capabilities_is_null() {
        let summary = DshDeviceSummary {
            device_id: "dev-2".to_owned(),
            name: "Host".to_owned(),
            roles: vec!["dsh".to_owned()],
            capabilities: vec!["dsh".to_owned()],
            host_capabilities: None,
            direct: None,
            agent: None,
        };
        let value = serde_json::to_value(&summary).expect("serialize");
        let object = value.as_object().expect("object");
        assert!(object.contains_key("host_capabilities"));
        assert!(object["host_capabilities"].is_null());
        assert!(!object.contains_key("agent"));
        assert!(!object.contains_key("direct"));
    }
}

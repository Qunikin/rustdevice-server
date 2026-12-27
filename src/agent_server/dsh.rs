// DSH bridge registration and relay for the hub: direct-listener advertisements, the `/api/dsh`
// listing, the `/dsh/<device-id>/...` HTTP relay and the `/dsh/<device-id>/api/remote.mux`
// WebSocket relay.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        OriginalUri, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Json, Redirect, Response},
};
use base64v22::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::{
    bearer_token, capabilities_for_roles, is_authorized, role_sender, send_to_role,
    sorted_role_names, tokens_match, unauthorized, ApiResult, AppState, RelayHttpResponse,
};
use crate::agent::DshAgentStatus;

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

/// A bridge's optional direct HTTP/WebSocket listener, advertised over the hub connection.
pub(crate) struct DshDirect {
    hosts: Vec<String>,
    port: u16,
    token: String,
}

/// `/api/dsh` device entry; unlike `/api/devices` it also exposes the optional direct listener,
/// the supervisor `agent` status and the host `host_capabilities` document (task-29 schema or
/// null). `capabilities` remains the existing role-capability list (e.g. `["dsh"]`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DshDeviceSummary {
    pub(crate) device_id: String,
    pub(crate) name: String,
    pub(crate) roles: Vec<String>,
    pub(crate) capabilities: Vec<String>,
    #[serde(rename = "host_capabilities")]
    pub(crate) host_capabilities: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) direct: Option<DshDirectSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) agent: Option<DshAgentStatus>,
}

#[derive(Serialize)]
pub(crate) struct DshDirectSummary {
    urls: Vec<String>,
    token: String,
}

pub(crate) async fn list_dsh(headers: HeaderMap, State(state): State<Arc<AppState>>) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let devices = dsh_device_summaries(&state);
    Ok(Json(json!({ "devices": devices })))
}

/// Handles a bridge's direct-listener advertisement. Only `role=dsh` connections owned by the
/// current registry entry may update it; an explicitly null `direct` clears a previous advertisement
/// (bridge started with direct disabled). Invalid advertisements are ignored and never logged with
/// the token or raw payload.
pub(crate) fn handle_register(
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
    if !entry.owns_connection("dsh", connection_id) {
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

pub(crate) fn deliver_http_response(state: &AppState, device_id: &str, role: &str, value: &Value, kind: &str) {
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

pub(crate) fn deliver_ws_message(state: &AppState, value: &Value) {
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

/// Closes relay WebSocket sessions owned by `device_id`. When `keep_connection_id` is set, only
/// sessions belonging to other (older) DSH connections are closed, so a newly registered
/// connection's sessions are never touched; `None` closes every session of the device (used when
/// its dsh role is removed). Sessions of other devices are never touched. Returns the count closed.
pub(crate) fn close_relay_ws_sessions(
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

fn cleanup_ws_session(state: &AppState, request_id: &str) {
    if let Ok(mut sessions) = state.relay.ws_sessions.lock() {
        sessions.remove(request_id);
    }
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

pub(crate) async fn dsh_redirect(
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

pub(crate) async fn dsh_proxy_root(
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

pub(crate) async fn dsh_proxy(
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

fn forward_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut forwarded = Vec::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if REQUEST_HEADERS_SKIPPED.contains(&lower.as_str()) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            forwarded.push((lower, text.to_owned()));
        }
    }
    forwarded
}

/// Builds the relay session cookie header; `Max-Age` follows `DSH_SESSION_TTL`.
fn dsh_session_cookie_header(cookie: &str) -> String {
    format!(
        "{DSH_SESSION_COOKIE}={cookie}; Path=/dsh; HttpOnly; SameSite=Lax; Max-Age={}",
        DSH_SESSION_TTL.as_secs()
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
                .header(header::SET_COOKIE, dsh_session_cookie_header(cookie));
            if method == Method::HEAD {
                builder = builder.header(header::CONTENT_LENGTH, "0");
            }
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::SEE_OTHER.into_response());
        }
    }

    let request_id = Uuid::new_v4().to_string();
    let message = json!({
        "type": "http_request",
        "requestId": request_id,
        "method": method.as_str(),
        "path": subpath,
        "headers": forward_headers(&headers),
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
        builder = builder.header(header::SET_COOKIE, dsh_session_cookie_header(&cookie));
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

fn prune_dsh_sessions(sessions: &mut HashMap<String, Instant>) {
    let now = Instant::now();
    sessions.retain(|_, created| now.duration_since(*created) < DSH_SESSION_TTL);
}

fn create_dsh_session(state: &AppState) -> String {
    let session_id = Uuid::new_v4().to_string();
    if let Ok(mut sessions) = state.relay.sessions.lock() {
        prune_dsh_sessions(&mut sessions);
        sessions.insert(session_id.clone(), Instant::now());
    }
    session_id
}

fn has_valid_session_cookie(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(cookie) = cookie_value(headers, DSH_SESSION_COOKIE) else {
        return false;
    };
    let Ok(mut sessions) = state.relay.sessions.lock() else {
        return false;
    };
    prune_dsh_sessions(&mut sessions);
    sessions.contains_key(&cookie)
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
            return Ok(Some(create_dsh_session(state)));
        }
    }
    if has_valid_session_cookie(state, headers) {
        return Ok(None);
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
    has_valid_session_cookie(state, headers)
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

pub(crate) async fn dsh_ws(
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

    let open_message = json!({
        "type": "ws_open",
        "requestId": request_id,
        "path": dsh_subpath(&uri, &device_id),
        "headers": forward_headers(&headers),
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

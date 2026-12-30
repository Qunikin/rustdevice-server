// Supervisor status and delegated-control handling for the hub: validates and sanitizes the
// bridge's `agent_status` message, tracks delegated-control requests/sessions, and dispatches
// agent WebSocket messages (`register` and relay frames are handled in `dsh`).

use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    bad_request, bearer_token, is_authorized, now_secs, role_sender, send_to_role, unauthorized,
    unregister, ApiResult, AppState,
};
use crate::caps::{bounded_identifier_text, parse_host_capabilities};
use crate::dsh::{deliver_http_response, deliver_ws_message, handle_register};

const AGENT_STATES: [&str; 5] = ["managed", "starting", "external_detected", "dsh_missing", "error"];
const AGENT_MODES: [&str; 2] = ["managed", "external"];
pub(crate) const MAX_LAST_ERROR_CHARS: usize = 512;
const MAX_VERSION_CHARS: usize = 64;

/// Frozen `/api/dsh` `agent` shape: state, mode, since, lastError, version, externalDetected,
/// dshPort. Deliberately contains no token, URL or path, and unknown input fields are dropped.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DshAgentStatus {
    pub(crate) state: String,
    pub(crate) mode: String,
    pub(crate) since: u64,
    pub(crate) last_error: Option<String>,
    pub(crate) version: String,
    pub(crate) external_detected: bool,
    pub(crate) dsh_port: Option<u16>,
}

/// A delegated-control request, tracked from the coordinator POST to the target's started session.
#[derive(Clone)]
pub(crate) struct ControlRecord {
    request_id: String,
    from_device: String,
    target_device: String,
    peer_id: String,
    mode: String,
    created_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlRequest {
    from_device: String,
    target_device: String,
    peer_id: String,
    mode: Option<String>,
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
pub(crate) fn parse_dsh_agent(value: &Value) -> Result<DshAgentStatus, &'static str> {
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
    if !bounded_identifier_text(version, MAX_VERSION_CHARS) {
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
    if !entry.owns_connection("dsh", connection_id) {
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

pub(crate) async fn send_control(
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HostActionRequest {
    pub(crate) device_id: String,
    pub(crate) action: String,
}

/// `POST /api/host-action`: remote host actions triggered from a controller's device bubble.
/// Forwarded to the target device's bridge (`dsh` role), which runs the local action
/// (screen off/on via the extended-display helper, mute/unmute via PipeWire).
pub(crate) async fn send_host_action(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(request): Json<HostActionRequest>,
) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    let device_id = request.device_id.trim();
    let action = request.action.trim();
    if device_id.is_empty() {
        return Err(bad_request("deviceId is required"));
    }
    if !matches!(
        action,
        "screen-off" | "screen-on" | "mute" | "unmute" | "sunshine-pair"
    ) {
        return Err(bad_request(
            "action must be screen-off, screen-on, mute, unmute or sunshine-pair",
        ));
    }
    let payload = json!({ "type": "host_action", "action": action }).to_string();
    let sender = role_sender(&state, device_id, "dsh");
    let Some((connection_id, tx)) = sender else {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "target_not_connected" })),
        ));
    };
    if tx.send(payload).is_err() {
        unregister(&state, device_id, "dsh", &connection_id);
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "target_not_connected" })),
        ));
    }
    println!("[host-action] {action} -> {device_id}");
    Ok(Json(json!({
        "delivered": true,
        "deviceId": device_id,
        "action": action,
    })))
}

pub(crate) async fn list_delegated(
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

pub(crate) fn cleanup_delegated_on_disconnect(state: &AppState, device_id: &str) {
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

pub(crate) fn dispatch_agent_message(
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

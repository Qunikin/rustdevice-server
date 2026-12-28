use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use axum::{
    body::{to_bytes, Bytes},
    extract::{OriginalUri, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
};
use base64v22::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::{
    clear_dsh_state, list_agents, list_dsh, unregister, AppState, DeviceEntry, Registry,
    RelayState, RoleConnection,
};
use crate::agent::{parse_dsh_agent, MAX_LAST_ERROR_CHARS};
use crate::caps::{parse_host_capabilities, MAX_CAPABILITIES_BYTES};
use crate::dsh::{
    close_relay_ws_sessions, deliver_http_response, dsh_proxy, dsh_subpath, handle_register,
    parse_dsh_agents, DshAgent, DshDeviceSummary,
};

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
    // 0.5.3: the Linux Xvfb virtual display exposes optional runtime fields; old 4-key
    // documents must keep passing, unknown keys and bad types/ranges must fail.
    let mut xvfb = valid_capabilities();
    xvfb["virtual_display"] = json!({
        "backend": "xvfb",
        "available": true,
        "installed": true,
        "reason": null,
        "running": true,
        "display": ":99",
        "width": 1920,
        "height": 1080,
        "sunshine_running": true,
        "sunshine_ports": [47984, 47989, 47990, 48010]
    });
    assert!(parse_host_capabilities(&xvfb).is_ok());
    let mut xvfb_stopped = valid_capabilities();
    xvfb_stopped["virtual_display"] = json!({
        "backend": "xvfb",
        "available": true,
        "installed": true,
        "reason": "portal_unavailable",
        "running": false,
        "display": ":99",
        "width": 1280,
        "height": 720,
        "sunshine_running": false,
        "sunshine_ports": []
    });
    assert!(parse_host_capabilities(&xvfb_stopped).is_ok());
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
    let mut bad_vd_running = valid_capabilities();
    bad_vd_running["virtual_display"]["running"] = json!("yes");
    cases.push(("non-bool vd running", bad_vd_running));
    let mut bad_vd_display = valid_capabilities();
    bad_vd_display["virtual_display"]["display"] = json!(":abcdef");
    cases.push(("bad vd display", bad_vd_display));
    let mut bad_vd_display_long = valid_capabilities();
    bad_vd_display_long["virtual_display"]["display"] = json!(":123456789");
    cases.push(("overlong vd display", bad_vd_display_long));
    let mut bad_vd_width = valid_capabilities();
    bad_vd_width["virtual_display"]["width"] = json!(0);
    cases.push(("zero vd width", bad_vd_width));
    let mut bad_vd_height = valid_capabilities();
    bad_vd_height["virtual_display"]["height"] = json!(20000);
    cases.push(("overlarge vd height", bad_vd_height));
    let mut bad_vd_ports = valid_capabilities();
    bad_vd_ports["virtual_display"]["sunshine_ports"] = json!([47984, 70000]);
    cases.push(("bad vd sunshine_ports", bad_vd_ports));
    let mut bad_vd_ports_type = valid_capabilities();
    bad_vd_ports_type["virtual_display"]["sunshine_ports"] = json!("47984");
    cases.push(("non-array vd sunshine_ports", bad_vd_ports_type));
    let mut bad_vd_missing = valid_capabilities();
    bad_vd_missing["virtual_display"] = json!({"backend": "xvfb", "available": true, "installed": true});
    cases.push(("vd missing reason", bad_vd_missing));
    for (label, value) in cases {
        assert!(parse_host_capabilities(&value).is_err(), "{label} should be rejected");
    }
}

fn test_state() -> AppState {
    test_state_with_token(None)
}

fn test_state_with_token(token: Option<&str>) -> AppState {
    AppState {
        token: token.map(str::to_owned),
        registry: Mutex::new(Registry::default()),
        relay: RelayState::default(),
        control_requests: Mutex::new(HashMap::new()),
        delegated_sessions: Mutex::new(HashMap::new()),
        rejected_agent_payloads: AtomicU64::new(0),
    }
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_str(&format!("Bearer {token}")).expect("bearer header");
    headers.insert(header::AUTHORIZATION, value);
    headers
}

fn two_agents() -> Value {
    json!([
        {"id": "dsh", "name": "DeepSeek Harness", "kind": "dsh", "state": "managed", "path": ""},
        {"id": "codex", "name": "Codex", "kind": "codex", "state": "available", "path": "codex/"}
    ])
}

fn parsed_two_agents() -> Vec<DshAgent> {
    parse_dsh_agents(&two_agents()).expect("valid agents")
}

fn insert_dsh_device(
    state: &AppState,
    device_id: &str,
    connection_id: &str,
    agents: Vec<DshAgent>,
) -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel::<String>();
    let mut registry = state.registry.lock().expect("registry lock");
    registry.devices.insert(
        device_id.to_owned(),
        DeviceEntry {
            name: "Host".to_owned(),
            roles: HashMap::from([(
                "dsh".to_owned(),
                RoleConnection {
                    connection_id: connection_id.to_owned(),
                    tx,
                },
            )]),
            direct: None,
            agent: None,
            host_capabilities: None,
            agents,
        },
    );
    rx
}

fn insert_client_device(state: &AppState, device_id: &str, connection_id: &str) {
    let (tx, _rx) = mpsc::unbounded_channel::<String>();
    let mut registry = state.registry.lock().expect("registry lock");
    registry.devices.insert(
        device_id.to_owned(),
        DeviceEntry {
            name: "Controller".to_owned(),
            roles: HashMap::from([(
                "client".to_owned(),
                RoleConnection {
                    connection_id: connection_id.to_owned(),
                    tx,
                },
            )]),
            direct: None,
            agent: None,
            host_capabilities: None,
            agents: Vec::new(),
        },
    );
}

fn agents_of(state: &AppState, device_id: &str) -> Vec<DshAgent> {
    let registry = state.registry.lock().expect("registry lock");
    registry
        .devices
        .get(device_id)
        .map(|entry| entry.agents.clone())
        .unwrap_or_default()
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
                agents: Vec::new(),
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
                agents: Vec::new(),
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
        agents: Vec::new(),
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
    // 0.5.3: agents is always present, even before a bridge reports any.
    assert_eq!(object["agents"], json!([]));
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
        agents: Vec::new(),
    };
    let value = serde_json::to_value(&summary).expect("serialize");
    let object = value.as_object().expect("object");
    assert!(object.contains_key("host_capabilities"));
    assert!(object["host_capabilities"].is_null());
    assert!(!object.contains_key("agent"));
    assert!(!object.contains_key("direct"));
    assert_eq!(object["agents"], json!([]));
}

#[test]
fn parses_valid_agents_in_order_and_ignores_unknown_fields() {
    let raw = json!([
        {"id": "dsh", "name": "DeepSeek Harness", "kind": "dsh", "state": "managed", "path": "", "extra": "ignored"},
        {"id": "codex", "name": "Codex", "kind": "codex", "state": "available", "path": "codex/", "token": "never"}
    ]);
    let agents = parse_dsh_agents(&raw).expect("valid agents");
    assert_eq!(agents.len(), 2);
    assert_eq!(
        agents[0],
        DshAgent {
            id: "dsh".to_owned(),
            name: "DeepSeek Harness".to_owned(),
            kind: "dsh".to_owned(),
            state: "managed".to_owned(),
            path: String::new(),
        }
    );
    assert_eq!(agents[1].id, "codex");
    assert_eq!(agents[1].path, "codex/");
    let serialized = serde_json::to_value(&agents).expect("serialize");
    assert_eq!(serialized, two_agents());
    assert_eq!(
        parse_dsh_agents(&json!([])).expect("empty list"),
        Vec::<DshAgent>::new()
    );

    // Boundary values: 16-char tokens, a 32-char name and a 24-char path segment are accepted.
    let boundary = json!([{
        "id": "abcdefghijklmnop",
        "name": "abcdefghijklmnopqrstuvwxyzabcdef",
        "kind": "abcdefghijklmnop",
        "state": "abcdefghijklmnop",
        "path": "abcdefghijklmnopqrstuvwx/"
    }]);
    let parsed = parse_dsh_agents(&boundary).expect("boundary agents");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id.chars().count(), 16);
    assert_eq!(parsed[0].name.chars().count(), 32);
    assert_eq!(parsed[0].path, "abcdefghijklmnopqrstuvwx/");

    // Up to eight agents are accepted.
    let eight: Vec<Value> = (0..8)
        .map(|index| {
            json!({
                "id": format!("a{index}"),
                "name": "Agent",
                "kind": "dsh",
                "state": "managed",
                "path": ""
            })
        })
        .collect();
    assert_eq!(
        parse_dsh_agents(&Value::Array(eight))
            .expect("eight agents")
            .len(),
        8
    );
}

#[test]
fn rejects_invalid_agents_as_a_whole() {
    let base = || {
        json!({"id": "dsh", "name": "DeepSeek Harness", "kind": "dsh", "state": "managed", "path": ""})
    };
    let with = |key: &str, value: Value| {
        let mut agent = base();
        agent[key] = value;
        json!([agent])
    };
    let mut cases: Vec<(&str, Value)> = vec![
        ("string instead of array", json!("dsh")),
        ("object instead of array", json!({"id": "dsh"})),
        ("null instead of array", Value::Null),
        ("entry not an object", json!(["dsh"])),
    ];
    for key in ["id", "name", "kind", "state", "path"] {
        let mut agent = base();
        agent.as_object_mut().expect("object").remove(key);
        cases.push((key, json!([agent])));
    }
    cases.push(("uppercase id", with("id", json!("DSH"))));
    cases.push(("empty id", with("id", json!(""))));
    cases.push(("overlong id", with("id", json!("a".repeat(17)))));
    cases.push(("id with space", with("id", json!("bad id"))));
    cases.push(("id with dot", with("id", json!("bad.id"))));
    cases.push(("id with slash", with("id", json!("bad/id"))));
    cases.push(("numeric id", with("id", json!(1))));
    cases.push(("empty name", with("name", json!(""))));
    cases.push(("blank name", with("name", json!("   "))));
    cases.push(("overlong name", with("name", json!("x".repeat(33)))));
    cases.push(("name control char", with("name", json!("bad\u{7}name"))));
    cases.push(("name newline", with("name", json!("bad\nname"))));
    cases.push(("name slash", with("name", json!("bad/name"))));
    cases.push(("name backslash", with("name", json!("bad\\name"))));
    cases.push(("numeric name", with("name", json!(7))));
    cases.push(("uppercase kind", with("kind", json!("Codex"))));
    cases.push(("overlong kind", with("kind", json!("a".repeat(17)))));
    cases.push(("kind slash", with("kind", json!("codex/"))));
    cases.push(("empty kind", with("kind", json!(""))));
    cases.push(("uppercase state", with("state", json!("Available"))));
    cases.push(("overlong state", with("state", json!("a".repeat(17)))));
    cases.push(("state with space", with("state", json!("not available"))));
    cases.push(("numeric state", with("state", json!(1))));
    cases.push(("path without trailing slash", with("path", json!("codex"))));
    cases.push(("path with leading slash", with("path", json!("/codex/"))));
    cases.push(("path with double slash", with("path", json!("codex//"))));
    cases.push(("path uppercase", with("path", json!("Codex/"))));
    cases.push(("path with space", with("path", json!("codex /"))));
    cases.push((
        "path segment too long",
        with("path", json!(format!("{}/", "p".repeat(25)))),
    ));
    cases.push(("path nested", with("path", json!("codex/chat/"))));
    cases.push(("numeric path", with("path", json!(9))));
    cases.push((
        "duplicate id",
        json!([
            base(),
            {"id": "dsh", "name": "DSH Two", "kind": "dsh", "state": "offline", "path": ""}
        ]),
    ));
    cases.push((
        "duplicate id with different kind",
        json!([
            base(),
            {"id": "dsh", "name": "DSH Two", "kind": "codex", "state": "offline", "path": "codex/"}
        ]),
    ));
    cases.push((
        "valid plus invalid entry",
        json!([
            base(),
            {"id": "bad", "name": "Bad", "kind": "codex", "state": "managed", "path": "codex"}
        ]),
    ));
    let too_many: Vec<Value> = (0..9)
        .map(|index| {
            json!({
                "id": format!("a{index}"),
                "name": "Agent",
                "kind": "dsh",
                "state": "managed",
                "path": ""
            })
        })
        .collect();
    cases.push(("too many entries", Value::Array(too_many)));
    for (label, value) in &cases {
        assert!(
            parse_dsh_agents(value).is_err(),
            "{label} should reject the whole agents list"
        );
    }
}

#[test]
fn handle_register_applies_direct_and_agents_independently() {
    let state = test_state();
    let _rx = insert_dsh_device(&state, "dev-1", "conn-1", Vec::new());
    let register = |payload: Value| handle_register(&state, "dev-1", "dsh", "conn-1", &payload);
    let direct = json!({"hosts": ["192.168.1.20"], "port": 21123, "token": "0123456789abcdef"});

    // Old bridge: direct only; agents stay at the empty default.
    register(json!({"type": "register", "direct": direct}));
    assert!(state.registry.lock().expect("registry").devices["dev-1"]
        .direct
        .is_some());
    assert!(agents_of(&state, "dev-1").is_empty());

    // Valid agents are stored in report order.
    register(json!({"type": "register", "direct": direct, "agents": two_agents()}));
    let agents = agents_of(&state, "dev-1");
    assert_eq!(agents.len(), 2);
    assert_eq!(agents[0].id, "dsh");
    assert_eq!(agents[0].name, "DeepSeek Harness");
    assert_eq!(agents[1].id, "codex");
    assert_eq!(agents[1].path, "codex/");

    // Invalid agents (duplicate id) reject the whole list and keep the previous valid value.
    let duplicate = json!([
        {"id": "codex", "name": "Codex", "kind": "codex", "state": "available", "path": "codex/"},
        {"id": "codex", "name": "Codex Two", "kind": "codex", "state": "offline", "path": ""}
    ]);
    register(json!({"type": "register", "agents": duplicate}));
    assert_eq!(agents_of(&state, "dev-1"), agents);

    // Omitting agents keeps the list (old bridge); direct updates still apply.
    register(json!({"type": "register", "direct": null}));
    assert_eq!(agents_of(&state, "dev-1"), agents);
    assert!(state.registry.lock().expect("registry").devices["dev-1"]
        .direct
        .is_none());

    // Invalid direct is ignored without discarding a valid agents update.
    let offline = json!([
        {"id": "codex", "name": "Codex", "kind": "codex", "state": "offline", "path": ""}
    ]);
    register(json!({
        "type": "register",
        "direct": {"hosts": [], "port": 0, "token": "short"},
        "agents": offline
    }));
    assert!(state.registry.lock().expect("registry").devices["dev-1"]
        .direct
        .is_none());
    assert_eq!(agents_of(&state, "dev-1").len(), 1);
    assert_eq!(agents_of(&state, "dev-1")[0].state, "offline");

    // Clearing: [] or null empties the list; a register with neither field is a no-op.
    register(json!({"type": "register", "agents": []}));
    assert!(agents_of(&state, "dev-1").is_empty());
    register(json!({"type": "register", "agents": two_agents()}));
    assert_eq!(agents_of(&state, "dev-1").len(), 2);
    register(json!({"type": "register", "agents": null}));
    assert!(agents_of(&state, "dev-1").is_empty());
    register(json!({"type": "register"}));
    assert!(agents_of(&state, "dev-1").is_empty());
}

#[test]
fn handle_register_agents_rejects_non_dsh_stale_and_unknown_devices() {
    let state = test_state();
    let _rx = insert_dsh_device(&state, "dev-1", "conn-1", parsed_two_agents());

    // Only the role=dsh connection may update agents.
    handle_register(
        &state,
        "dev-1",
        "client",
        "conn-1",
        &json!({"type": "register", "agents": []}),
    );
    assert_eq!(agents_of(&state, "dev-1").len(), 2);

    // A stale connection id for the same device is ignored.
    handle_register(
        &state,
        "dev-1",
        "dsh",
        "conn-stale",
        &json!({"type": "register", "agents": []}),
    );
    assert_eq!(agents_of(&state, "dev-1").len(), 2);

    // Unknown devices (or a missing registry entry) are ignored without creating one.
    handle_register(
        &state,
        "dev-missing",
        "dsh",
        "conn-1",
        &json!({"type": "register", "agents": two_agents()}),
    );
    assert!(!state
        .registry
        .lock()
        .expect("registry")
        .devices
        .contains_key("dev-missing"));
}

#[test]
fn unregister_and_replacement_clear_advertised_agents() {
    // Replacing a DSH connection clears all bridge-reported state before the new one reports.
    let state = test_state();
    let _rx = insert_dsh_device(&state, "dev-1", "conn-1", parsed_two_agents());
    handle_register(
        &state,
        "dev-1",
        "dsh",
        "conn-1",
        &json!({
            "type": "register",
            "direct": {"hosts": ["192.168.1.20"], "port": 21123, "token": "0123456789abcdef"}
        }),
    );
    {
        let mut registry = state.registry.lock().expect("registry");
        let entry = registry.devices.get_mut("dev-1").expect("dev-1");
        entry.agent = Some(parse_dsh_agent(&agent_json()).expect("agent"));
        entry.host_capabilities = Some(valid_capabilities());
        clear_dsh_state(entry);
        assert!(entry.direct.is_none());
        assert!(entry.agent.is_none());
        assert!(entry.host_capabilities.is_none());
        assert!(entry.agents.is_empty());
        assert!(
            entry.roles.contains_key("dsh"),
            "replacement keeps the new connection, only reported state is cleared"
        );
    }

    // Disconnect cleanup: removing the dsh role clears bridge state but keeps a still-connected
    // client role and its device entry; removing the last role drops the device.
    let state = test_state();
    let _rx = insert_dsh_device(&state, "dev-2", "conn-2", parsed_two_agents());
    {
        let mut registry = state.registry.lock().expect("registry");
        let entry = registry.devices.get_mut("dev-2").expect("dev-2");
        let (tx, _client_rx) = mpsc::unbounded_channel::<String>();
        entry.roles.insert(
            "client".to_owned(),
            RoleConnection {
                connection_id: "client-2".to_owned(),
                tx,
            },
        );
        entry.agent = Some(parse_dsh_agent(&agent_json()).expect("agent"));
        entry.host_capabilities = Some(valid_capabilities());
    }
    unregister(&state, "dev-2", "dsh", "conn-2");
    {
        let registry = state.registry.lock().expect("registry");
        let entry = registry
            .devices
            .get("dev-2")
            .expect("client role keeps the device entry");
        assert!(!entry.roles.contains_key("dsh"));
        assert!(entry.direct.is_none());
        assert!(entry.agent.is_none());
        assert!(entry.host_capabilities.is_none());
        assert!(entry.agents.is_empty());
    }
    unregister(&state, "dev-2", "client", "client-2");
    assert!(!state
        .registry
        .lock()
        .expect("registry")
        .devices
        .contains_key("dev-2"));
}

#[test]
fn dsh_device_summary_serializes_agents_verbatim_and_keeps_other_fields() {
    let summary = DshDeviceSummary {
        device_id: "dev-1".to_owned(),
        name: "Host".to_owned(),
        roles: vec!["dsh".to_owned()],
        capabilities: vec!["dsh".to_owned()],
        host_capabilities: None,
        direct: None,
        agent: None,
        agents: parsed_two_agents(),
    };
    let value = serde_json::to_value(&summary).expect("serialize");
    assert_eq!(value["agents"], two_agents());
    assert_eq!(value["capabilities"], json!(["dsh"]));
    assert_eq!(value["host_capabilities"], Value::Null);
    let object = value.as_object().expect("object");
    assert!(!object.contains_key("direct"));
    assert!(!object.contains_key("agent"));
}

#[tokio::test]
async fn api_agents_lists_online_dsh_devices_with_bearer_auth() {
    let state = Arc::new(test_state_with_token(Some("hub-secret")));
    let _rx_b = insert_dsh_device(&state, "dev-b", "conn-b", parsed_two_agents());
    let _rx_a = insert_dsh_device(&state, "dev-a", "conn-a", Vec::new());
    insert_client_device(&state, "dev-c", "conn-c");

    // Missing or wrong Bearer token → 401 on both listings.
    for headers in [HeaderMap::new(), bearer_headers("wrong-secret")] {
        let (status, body) = list_agents(headers.clone(), State(state.clone()))
            .await
            .expect_err("agents listing requires auth");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body.0["error"], json!("unauthorized"));
        let (status, _) = list_dsh(headers, State(state.clone()))
            .await
            .expect_err("dsh listing requires auth");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    let response = list_agents(bearer_headers("hub-secret"), State(state.clone()))
        .await
        .expect("authorized");
    let devices = response.0["devices"].as_array().expect("devices");
    let ids: Vec<&str> = devices
        .iter()
        .filter_map(|device| device["deviceId"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["dev-a", "dev-b"],
        "online dsh devices sorted by device id; client-only devices omitted"
    );
    assert_eq!(devices[0]["online"], json!(true));
    assert_eq!(devices[0]["name"], json!("Host"));
    assert_eq!(devices[0]["agents"], json!([]));
    assert_eq!(devices[1]["online"], json!(true));
    assert_eq!(devices[1]["agents"], two_agents());
    let object = devices[1].as_object().expect("object");
    for key in ["deviceId", "name", "online", "agents"] {
        assert!(object.contains_key(key), "missing {key}");
    }
    assert_eq!(object.len(), 4);

    // With no token configured the endpoint is open, matching /api/dsh.
    let open_state = Arc::new(test_state());
    let _rx_open = insert_dsh_device(&open_state, "dev-open", "conn-open", Vec::new());
    let open = list_agents(HeaderMap::new(), State(open_state))
        .await
        .expect("open when no token is configured");
    assert_eq!(open.0["devices"][0]["deviceId"], json!("dev-open"));
}

#[tokio::test]
async fn api_dsh_exposes_agents_and_keeps_existing_fields() {
    let state = Arc::new(test_state_with_token(Some("hub-secret")));
    let _rx_a = insert_dsh_device(&state, "dev-a", "conn-a", parsed_two_agents());
    let _rx_b = insert_dsh_device(&state, "dev-b", "conn-b", Vec::new());

    let (status, _) = list_dsh(HeaderMap::new(), State(state.clone()))
        .await
        .expect_err("auth required");
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let response = list_dsh(bearer_headers("hub-secret"), State(state.clone()))
        .await
        .expect("authorized");
    let devices = response.0["devices"].as_array().expect("devices");
    assert_eq!(devices.len(), 2);
    let first = &devices[0];
    assert_eq!(first["deviceId"], json!("dev-a"));
    // Existing 0.4.x/0.5.x fields keep their shape/order semantics.
    assert_eq!(first["name"], json!("Host"));
    assert_eq!(first["roles"], json!(["dsh"]));
    assert_eq!(first["capabilities"], json!(["dsh"]));
    assert_eq!(first["host_capabilities"], Value::Null);
    assert!(first.get("direct").is_none());
    assert!(first.get("agent").is_none());
    // 0.5.3: validated agents in bridge order, always present (`[]` when unreported).
    assert_eq!(first["agents"], two_agents());
    assert_eq!(devices[1]["deviceId"], json!("dev-b"));
    assert_eq!(devices[1]["agents"], json!([]));
}

#[test]
fn dsh_subpath_forwards_agent_paths_and_strips_hub_token() {
    let cases = [
        ("/dsh/dev-1/codex/chat?token=hub-secret&x=1", "/codex/chat?x=1"),
        ("/dsh/dev-1/codex/", "/codex/"),
        ("/dsh/dev-1/codex", "/codex"),
        ("/dsh/dev-1/codex/chat?token=hub-secret", "/codex/chat"),
        ("/dsh/dev-1/?token=hub-secret", "/"),
        ("/dsh/dev-1/", "/"),
        ("/dsh/dev-1", "/"),
        ("/dsh/dev-1/codex/chat?token=one&token=two&y=2", "/codex/chat?y=2"),
        ("/dsh/dev-1/api/remote.mux?x=1", "/api/remote.mux?x=1"),
        ("/dsh/dev-1/", "/"),
    ];
    for (uri, expected) in cases {
        let uri: Uri = uri.parse().expect("uri");
        assert_eq!(dsh_subpath(&uri, "dev-1"), expected, "uri {uri}");
    }
}

#[tokio::test]
async fn dsh_proxy_forwards_codex_path_and_relays_response() {
    let state = Arc::new(test_state());
    let mut rx = insert_dsh_device(&state, "dev-1", "conn-1", Vec::new());
    let relay_state = state.clone();
    let bridge = tokio::spawn(async move {
        let text = rx.recv().await.expect("bridge receives http_request");
        let request: Value = serde_json::from_str(&text).expect("relay json");
        assert_eq!(request["type"], json!("http_request"));
        assert_eq!(request["method"], json!("GET"));
        assert_eq!(request["path"], json!("/codex/chat?x=1"));
        let headers = request["headers"].as_array().expect("forwarded headers");
        assert!(headers
            .iter()
            .any(|pair| pair == &json!(["x-test", "agent"])));
        let request_id = request["requestId"].as_str().expect("requestId").to_owned();
        deliver_http_response(
            &relay_state,
            "dev-1",
            "dsh",
            &json!({
                "type": "http_response",
                "requestId": request_id,
                "status": 200,
                "headers": [["content-type", "text/plain"]],
                "body": BASE64.encode("relay-ok"),
            }),
            "http_response",
        );
    });
    let mut request_headers = HeaderMap::new();
    request_headers.insert("x-test", HeaderValue::from_static("agent"));
    let response = dsh_proxy(
        State(state.clone()),
        Path(("dev-1".to_owned(), "codex/chat".to_owned())),
        OriginalUri(Uri::from_static("/dsh/dev-1/codex/chat?token=hub-secret&x=1")),
        Method::GET,
        request_headers,
        Query(HashMap::new()),
        Bytes::new(),
    )
    .await;
    bridge.await.expect("bridge task");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain")
    );
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("relay body");
    assert_eq!(&body[..], b"relay-ok");

    // The same wildcard path without a connected bridge reports 503 (not 404).
    let missing = dsh_proxy(
        State(state),
        Path(("dev-missing".to_owned(), "codex/chat".to_owned())),
        OriginalUri(Uri::from_static("/dsh/dev-missing/codex/chat")),
        Method::GET,
        HeaderMap::new(),
        Query(HashMap::new()),
        Bytes::new(),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn dsh_proxy_with_hub_token_redirects_before_forwarding_codex_path() {
    let state = Arc::new(test_state_with_token(Some("hub-secret")));
    let _rx = insert_dsh_device(&state, "dev-auth", "conn-auth", Vec::new());
    let response = dsh_proxy(
        State(state),
        Path(("dev-auth".to_owned(), "codex/".to_owned())),
        OriginalUri(Uri::from_static("/dsh/dev-auth/codex/?token=hub-secret")),
        Method::GET,
        HeaderMap::new(),
        Query(HashMap::from([(
            "token".to_owned(),
            "hub-secret".to_owned(),
        )])),
        Bytes::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/dsh/dev-auth/codex/"),
        "redirect keeps the agent subpath but drops the hub token"
    );
    assert!(response.headers().get(header::SET_COOKIE).is_some());
}

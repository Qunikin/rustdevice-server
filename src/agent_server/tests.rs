use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::{unregister, AppState, DeviceEntry, Registry, RelayState, RoleConnection};
use crate::agent::{parse_dsh_agent, MAX_LAST_ERROR_CHARS};
use crate::caps::{parse_host_capabilities, MAX_CAPABILITIES_BYTES};
use crate::dsh::{close_relay_ws_sessions, DshDeviceSummary};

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

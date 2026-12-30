// Strict host capability validation for the bridge's `agent_status.hostCapabilities` document
// (exposed as `host_capabilities` on `/api/dsh`, task-29 schema 1). Only known keys, fixed types,
// documented enum values and bounded identifiers are accepted; unknown keys or wrong types, enums
// or ranges reject the whole document (the previous valid document is kept) and the payload is
// never logged. This keeps `/api/dsh` shaped exactly as the client expects.

use std::collections::BTreeSet;

use serde_json::Value;

pub(crate) const MAX_CAPABILITIES_BYTES: usize = 16 * 1024;
/// Upper bound on `virtual_display.desktops` entries (one per physical monitor).
const MAX_DESKTOP_TARGETS: usize = 8;
const CAPABILITY_OS: [&str; 4] = ["linux", "windows", "macos", "android"];
const CAPABILITY_BACKENDS: [&str; 5] = [
    "windows-idd",
    "gnome-portal",
    "none",
    "xvfb",
    "gnome-mutter",
];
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

/// Short identifier made of `[A-Za-z0-9._+-]`; shared by host capability fields and the
/// supervisor `version` reported in `agent_status`.
pub(crate) fn bounded_identifier_text(text: &str, max_chars: usize) -> bool {
    !text.is_empty()
        && text.chars().count() <= max_chars
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn bounded_identifier(value: &Value, max_chars: usize) -> bool {
    value
        .as_str()
        .map(|text| bounded_identifier_text(text, max_chars))
        .unwrap_or(false)
}

/// Monitor connector identifier (`eDP-1`, `DP-3`, `Meta-0`, ...).
fn connector_identifier(value: &Value) -> bool {
    value
        .as_str()
        .map(|text| {
            !text.is_empty()
                && text.chars().count() <= 32
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
        .unwrap_or(false)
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

pub(crate) fn parse_host_capabilities(value: &Value) -> Result<Value, &'static str> {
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
    // 0.5.3: the four original keys stay required; a bounded set of optional runtime fields
    // (used by the Linux Xvfb virtual-display backend) is accepted when well-formed, while
    // unknown keys and bad types/ranges still reject the whole document.
    const VIRTUAL_DISPLAY_KEYS: [&str; 17] = [
        "available",
        "backend",
        "installed",
        "reason",
        "running",
        "display",
        "width",
        "height",
        "sunshine_running",
        "sunshine_ports",
        // 0.5.5 GNOME/Mutter extended display (real virtual monitor `Meta-0`).
        "mode",
        "connector",
        "scale",
        "logical_width",
        "logical_height",
        "controller_fit",
        // 0.5.6 physical-monitor Sunshine targets (display index -> port base).
        "desktops",
    ];
    let has_required = ["available", "backend", "installed", "reason"]
        .iter()
        .all(|key| virtual_display.contains_key(*key));
    if !has_required || !keys_within(virtual_display, &VIRTUAL_DISPLAY_KEYS) {
        return Err(
            "host capabilities virtual_display must have backend, available, installed and reason plus only known optional runtime keys",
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
    for key in ["running", "sunshine_running"] {
        if let Some(value) = virtual_display.get(key) {
            if !value.is_boolean() {
                return Err(
                    "host capabilities virtual_display.running/sunshine_running must be booleans",
                );
            }
        }
    }
    if let Some(value) = virtual_display.get("display") {
        let valid = value
            .as_str()
            .map(|text| {
                text.starts_with(':')
                    && text.len() > 1
                    && text.len() <= 8
                    && text[1..].chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or(false);
        if !valid {
            return Err(
                "host capabilities virtual_display.display must look like :N (1-8 chars)",
            );
        }
    }
    for key in ["width", "height"] {
        if let Some(value) = virtual_display.get(key) {
            let valid = value
                .as_u64()
                .map(|n| (1..=16384).contains(&n))
                .unwrap_or(false);
            if !valid {
                return Err(
                    "host capabilities virtual_display.width/height must be integers in 1..=16384",
                );
            }
        }
    }
    if let Some(value) = virtual_display.get("sunshine_ports") {
        let valid = value
            .as_array()
            .map(|ports| {
                ports.len() <= 8
                    && ports
                        .iter()
                        .all(|port| port.as_u64().map(|p| (1..=65535).contains(&p)).unwrap_or(false))
            })
            .unwrap_or(false);
        if !valid {
            return Err(
                "host capabilities virtual_display.sunshine_ports must be up to 8 TCP/UDP port numbers",
            );
        }
    }
    // 0.5.5: GNOME/Mutter extended display fields (optional; absent on xvfb/legacy).
    if let Some(value) = virtual_display.get("mode") {
        if value.as_str() != Some("extended") {
            return Err("host capabilities virtual_display.mode must be \"extended\"");
        }
    }
    if let Some(value) = virtual_display.get("connector") {
        if !connector_identifier(value) {
            return Err(
                "host capabilities virtual_display.connector must be a short connector identifier",
            );
        }
    }
    if let Some(value) = virtual_display.get("scale") {
        let valid = value
            .as_f64()
            .map(|n| n.is_finite() && (0.5..=8.0).contains(&n))
            .unwrap_or(false);
        if !valid {
            return Err("host capabilities virtual_display.scale must be a number in 0.5..=8.0");
        }
    }
    for key in ["logical_width", "logical_height"] {
        if let Some(value) = virtual_display.get(key) {
            let valid = value
                .as_u64()
                .map(|n| (1..=16384).contains(&n))
                .unwrap_or(false);
            if !valid {
                return Err(
                    "host capabilities virtual_display.logical_width/logical_height must be integers in 1..=16384",
                );
            }
        }
    }
    if let Some(value) = virtual_display.get("controller_fit") {
        if !value.is_boolean() {
            return Err("host capabilities virtual_display.controller_fit must be a boolean");
        }
    }
    // 0.5.6: physical-monitor Sunshine targets. Each entry maps one RustDesk
    // display index to the monitor connector and the Sunshine port base that
    // streams it, so the client can switch physical screens by port.
    if let Some(value) = virtual_display.get("desktops") {
        let Some(entries) = value.as_array() else {
            return Err("host capabilities virtual_display.desktops must be an array");
        };
        if entries.len() > MAX_DESKTOP_TARGETS {
            return Err("host capabilities virtual_display.desktops has too many entries");
        }
        let mut seen_indexes = BTreeSet::new();
        for entry in entries {
            let Some(desktop) = entry.as_object() else {
                return Err("host capabilities virtual_display.desktops entries must be objects");
            };
            if !["connector", "index", "port_base", "running"]
                .iter()
                .all(|key| desktop.contains_key(*key))
                || !keys_within(
                    desktop,
                    &["connector", "index", "pending", "port_base", "primary", "running"],
                )
            {
                return Err(
                    "host capabilities virtual_display.desktops entries must have index, connector, port_base and running (optional primary, pending)",
                );
            }
            let Some(index) = desktop.get("index").and_then(Value::as_u64) else {
                return Err(
                    "host capabilities virtual_display.desktops.index must be an integer in 0..=32",
                );
            };
            if index > 32 {
                return Err(
                    "host capabilities virtual_display.desktops.index must be an integer in 0..=32",
                );
            }
            if !seen_indexes.insert(index) {
                return Err(
                    "host capabilities virtual_display.desktops.index values must be unique",
                );
            }
            if !matches!(desktop.get("connector"), Some(connector) if connector_identifier(connector))
            {
                return Err(
                    "host capabilities virtual_display.desktops.connector must be a short connector identifier",
                );
            }
            if !matches!(
                desktop.get("port_base").and_then(Value::as_u64),
                Some(port) if (1..=65535).contains(&port)
            ) {
                return Err(
                    "host capabilities virtual_display.desktops.port_base must be a port number in 1..=65535",
                );
            }
            if !bool_field(desktop, "running") {
                return Err(
                    "host capabilities virtual_display.desktops.running must be a boolean",
                );
            }
            for key in ["primary", "pending"] {
                if let Some(flag) = desktop.get(key) {
                    if !flag.is_boolean() {
                        return Err(
                            "host capabilities virtual_display.desktops.primary/pending must be booleans",
                        );
                    }
                }
            }
        }
    }
    Ok(value.clone())
}

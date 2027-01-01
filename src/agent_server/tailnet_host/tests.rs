use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use serde_json::json;
use tempfile::tempdir;

use super::config::{
    self, Paths, DEFAULT_CONTROL_PORT, DEFAULT_SERVE_PORTS, ENV_BIN_DIR, ENV_CONTROL_PORT,
    ENV_RUNTIME, ENV_STATE,
};
use super::ops::{
    parse_headscale_user_id, parse_preauth_key_json, parse_prefs_control_url,
    parse_serve_ports_json, parse_tailscale_status, read_valid_key_file, start, validate_key_text,
    first_ipv4,
};
use super::state::{write_registry, Enrollment, TailnetRegistry, REGISTRY_SCHEMA};

fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_owned())
    }
}

fn temp_repo() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempdir().unwrap();
    let cwd = temp.path().join("rustdevice-server");
    let exe = cwd.join("target/release");
    fs::create_dir_all(&exe).unwrap();
    (temp, exe, cwd)
}

const LEGACY_CONFIG: &str = "\
server_url: http://10.0.0.5:8080
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9091
unix_socket: /tmp/rt/headscale.sock
noise:
  private_key_path: /tmp/rt/noise_private.key
derp:
  server:
    private_key_path: /tmp/rt/derp_server_private.key
  urls: []
  paths: []
database:
  type: sqlite
  sqlite:
    path: /tmp/rt/db.sqlite
    write_ahead_log: true
dns:
  magic_dns: false
";

#[test]
fn defaults_use_headscale_2111_and_current_serve_ports() {
    let (temp, exe, cwd) = temp_repo();
    let paths = Paths::resolve_with(&|_| None, &exe, &cwd);
    assert_eq!(paths.control_port, DEFAULT_CONTROL_PORT);
    assert_eq!(paths.control_port, 2111);
    assert!(paths.control_url.starts_with("http://"));
    assert!(paths.control_url.ends_with(":2111"));
    assert_eq!(paths.serve_ports, DEFAULT_SERVE_PORTS.to_vec());
    assert_eq!(
        paths.state_file,
        temp.path().join("debug/runtime/ts/tailnet.json")
    );
    assert_eq!(
        paths.runtime,
        temp.path().join("debug/runtime/ts")
    );
    assert_eq!(
        paths.state_file.parent(),
        Some(paths.runtime.as_path())
    );
}

#[test]
fn legacy_8080_config_is_migrated_to_2111_without_touching_db_or_keys() {
    let (temp, exe, cwd) = temp_repo();
    let runtime = temp.path().join("debug/runtime/ts");
    fs::create_dir_all(&runtime).unwrap();
    fs::write(runtime.join("headscale-config.yaml"), LEGACY_CONFIG).unwrap();

    let paths = Paths::resolve_with(&|_| None, &exe, &cwd);
    assert_eq!(paths.control_port, 2111);
    assert_eq!(paths.control_url, "http://10.0.0.5:2111");

    let rewritten =
        config::rewrite_headscale_config(LEGACY_CONFIG, &paths.control_url, paths.control_port);
    assert!(rewritten.contains("server_url: http://10.0.0.5:2111\n"));
    assert!(rewritten.contains("listen_addr: 0.0.0.0:2111\n"));
    assert!(rewritten.contains("  sqlite:\n    path: /tmp/rt/db.sqlite\n"));
    assert!(rewritten.contains("  private_key_path: /tmp/rt/noise_private.key\n"));
    assert!(rewritten.contains("    private_key_path: /tmp/rt/derp_server_private.key\n"));
    assert!(!rewritten.contains("8080"));
    assert_eq!(
        config::parse_headscale_server_url(&rewritten).as_deref(),
        Some("http://10.0.0.5:2111")
    );
    assert_eq!(config::parse_headscale_listen_port(&rewritten), Some(2111));
}

#[test]
fn rewrite_preserves_comments_and_appends_missing_control_keys() {
    let input = "# keep me\nmetrics_listen_addr: 127.0.0.1:9091\ndatabase:\n  type: sqlite\n";
    let rewritten =
        config::rewrite_headscale_config(input, "http://10.0.0.5:2111", 2111);
    assert!(rewritten.starts_with("# keep me\n"));
    assert!(rewritten.contains("metrics_listen_addr: 127.0.0.1:9091\n"));
    assert!(rewritten.contains("server_url: http://10.0.0.5:2111\n"));
    assert!(rewritten.contains("listen_addr: 0.0.0.0:2111\n"));
}

#[test]
fn custom_control_port_is_respected_and_env_can_override() {
    let (temp, exe, cwd) = temp_repo();
    let runtime = temp.path().join("debug/runtime/ts");
    fs::create_dir_all(&runtime).unwrap();
    fs::write(
        runtime.join("headscale-config.yaml"),
        "server_url: http://10.0.0.5:18080\nlisten_addr: 0.0.0.0:18080\ndatabase:\n  type: sqlite\n",
    )
    .unwrap();

    let paths = Paths::resolve_with(&|_| None, &exe, &cwd);
    assert_eq!(paths.control_port, 18080);
    assert_eq!(paths.control_url, "http://10.0.0.5:18080");

    let paths = Paths::resolve_with(
        &env_from(&[(ENV_CONTROL_PORT, "2111")]),
        &exe,
        &cwd,
    );
    assert_eq!(paths.control_port, 2111);
    assert_eq!(paths.control_url, "http://10.0.0.5:2111");

    // Explicitly asking for the legacy port keeps a legacy config on it (no migration).
    let legacy_runtime = temp.path().join("legacy");
    fs::create_dir_all(&legacy_runtime).unwrap();
    fs::write(
        legacy_runtime.join("headscale-config.yaml"),
        LEGACY_CONFIG,
    )
    .unwrap();
    let legacy = Paths::resolve_with(
        &env_from(&[
            (ENV_RUNTIME, legacy_runtime.to_str().unwrap()),
            (ENV_CONTROL_PORT, "8080"),
        ]),
        &exe,
        &cwd,
    );
    assert_eq!(legacy.control_port, 8080);
    assert_eq!(legacy.control_url, "http://10.0.0.5:8080");
}

#[test]
fn runtime_and_state_env_stay_isolated_and_bin_dir_is_overridable() {
    let (temp, exe, cwd) = temp_repo();
    let runtime = temp.path().join("isolated-runtime");
    let bin = temp.path().join("isolated-bin");
    fs::create_dir_all(&runtime).unwrap();
    fs::create_dir_all(&bin).unwrap();
    for name in ["headscale", "tailscale", "tailscaled"] {
        fs::write(bin.join(name), b"").unwrap();
    }

    let paths = Paths::resolve_with(
        &env_from(&[
            (ENV_RUNTIME, runtime.to_str().unwrap()),
            (ENV_BIN_DIR, bin.to_str().unwrap()),
        ]),
        &exe,
        &cwd,
    );
    assert_eq!(paths.runtime, runtime);
    assert_eq!(paths.state_file, runtime.join("tailnet.json"));
    assert_eq!(paths.headscale_bin, bin.join("headscale"));
    assert_eq!(paths.tailscale_bin, bin.join("tailscale"));
    assert_eq!(paths.tailscaled_bin, bin.join("tailscaled"));

    let state = temp.path().join("custom/state/tailnet.json");
    let with_state = Paths::resolve_with(
        &env_from(&[(ENV_STATE, state.to_str().unwrap())]),
        &exe,
        &cwd,
    );
    assert_eq!(with_state.state_file, state);
    assert_eq!(with_state.runtime, temp.path().join("custom/state"));
}

#[test]
fn headscale_parsers_handle_prefs_serve_keys_and_users() {
    assert_eq!(
        parse_prefs_control_url(r#"{"ControlURL":"http://10.0.0.5:2111"}"#).as_deref(),
        Some("http://10.0.0.5:2111")
    );
    assert_eq!(
        parse_prefs_control_url("ControlURL: \"http://10.0.0.5:2111\"\n").as_deref(),
        Some("http://10.0.0.5:2111")
    );
    assert_eq!(parse_prefs_control_url("not-a-pref"), None);

    let serve = json!({
        "TCP": {
            "2116": {"TCPForward": "127.0.0.1:2116"},
            "2117": {"TCPForward": "127.0.0.1:2118"},
            "2120": {"TCPForward": "127.0.0.1:2120"}
        }
    });
    assert_eq!(parse_serve_ports_json(&serve), vec![2116, 2120]);
    assert_eq!(parse_serve_ports_json(&json!({})), Vec::<u16>::new());
    assert_eq!(parse_serve_ports_json(&json!(null)), Vec::<u16>::new());

    let status = json!({
        "BackendState": "Running",
        "Health": ["Local Embedded DERP"],
        "Self": {"TailscaleIPs": ["100.64.0.1", "fd7a::1"]}
    });
    let info = parse_tailscale_status(&status);
    assert_eq!(info.backend_state, "Running");
    assert_eq!(info.ipv4.as_deref(), Some("100.64.0.1"));
    assert_eq!(info.health, vec!["Local Embedded DERP".to_owned()]);
    assert_eq!(first_ipv4("100.64.0.1\n"), Some("100.64.0.1".to_owned()));

    assert!(validate_key_text("hskey-auth-12345"));
    assert!(!validate_key_text("hskey-auth-1234"));
    assert!(!validate_key_text("tskey-auth_12345"));
    let key = parse_preauth_key_json(&json!([
        {"key": "bad"},
        {"key": "hskey-auth-1234567890"}
    ]));
    assert_eq!(key.as_deref(), Some("hskey-auth-1234567890"));
    assert_eq!(
        parse_headscale_user_id(&json!([{"name": "rustdevice", "id": 7}]), "rustdevice").as_deref(),
        Some("7")
    );

    let temp = tempdir().unwrap();
    let key_file = temp.path().join("authkey-host.txt");
    fs::write(&key_file, "hskey-auth-1234567890\n").unwrap();
    assert_eq!(
        read_valid_key_file(&key_file).as_deref(),
        Some("hskey-auth-1234567890")
    );
}

#[test]
fn registry_is_schema_one_0600_and_contains_no_key_material() {
    let temp = tempdir().unwrap();
    let state_path = temp.path().join("runtime/tailnet.json");
    let registry = TailnetRegistry {
        schema: REGISTRY_SCHEMA,
        control_url: "http://10.0.0.5:2111".to_owned(),
        host_tailnet_ip: "100.64.0.1".to_owned(),
        host_id: "100.64.0.1".to_owned(),
        enrollment: Enrollment {
            authkey_file: temp.path().join("runtime/authkey-tablet.txt").display().to_string(),
        },
        served_ports: DEFAULT_SERVE_PORTS.to_vec(),
        updated_at: "2027-01-01T00:00:00Z".to_owned(),
    };
    write_registry(&state_path, &registry).unwrap();
    let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = fs::read_to_string(&state_path).unwrap();
    assert!(!text.contains("hskey-auth-"));
    assert!(!text.contains("tskey-auth-"));
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["schema"], 1);
    assert_eq!(value["control_url"], "http://10.0.0.5:2111");
    assert_eq!(value["enrollment"]["authkey_file"], registry.enrollment.authkey_file);
    assert_eq!(value["served_ports"], json!(DEFAULT_SERVE_PORTS));
}

#[test]
fn missing_binaries_fail_start_with_a_clear_error_without_side_effects() {
    let (temp, exe, cwd) = temp_repo();
    let empty_bin = temp.path().join("empty-bin");
    fs::create_dir_all(&empty_bin).unwrap();
    let paths = Paths::resolve_with(
        &env_from(&[(ENV_BIN_DIR, empty_bin.to_str().unwrap())]),
        &exe,
        &cwd,
    );
    let error = start(&paths).expect_err("missing binaries must be reported");
    assert!(error.contains("missing headscale binary"), "{error}");
    assert!(!paths.runtime.exists());
}

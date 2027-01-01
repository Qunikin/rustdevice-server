//! Start for the managed host tailnet: Headscale + userspace Tailscale + `tailscale serve`.
//!
//! Every transition is idempotent: a healthy Headscale on the managed config, a matching
//! tailscaled socket, an already-joined host and already-published serve ports are reused.
//! Processes are only signalled when their `/proc/<pid>/cmdline` matches this runtime's config
//! path or tailscaled socket. No auth key contents are ever logged or passed through argv (the
//! CLI reads `--auth-key=file:<0600 file>`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::config::{self, Paths, ENV_BIN_DIR};
use super::state::{
    ensure_private_dir, iso8601_utc_now, write_private_atomic, write_registry, Enrollment,
    StartReport, TailnetRegistry, REGISTRY_SCHEMA,
};

/// Result of parsing `tailscale status --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleInfo {
    pub backend_state: String,
    pub ipv4: Option<String>,
    pub health: Vec<String>,
}

struct CmdOutput {
    ok: bool,
    stdout: String,
    stderr: String,
}

pub fn start(paths: &Paths) -> Result<StartReport, String> {
    let mut actions = Vec::new();
    validate_binaries(paths)?;
    ensure_private_dir(&paths.runtime)?;

    let control_changed = ensure_headscale_config(paths, &mut actions)?;
    ensure_headscale(paths, &mut actions)?;
    let user_id = ensure_headscale_user(paths)?;
    let host_key = ensure_key_file(paths, KeyKind::Host, &user_id, &mut actions)?;
    let tablet_key = ensure_key_file(paths, KeyKind::Tablet, &user_id, &mut actions)?;
    ensure_tailscaled(paths, &mut actions)?;
    let ip = ensure_up(paths, &host_key, &user_id, control_changed, &mut actions)?;
    let mut errors = Vec::new();
    let (served, missing) = ensure_serve(paths, &mut actions, &mut errors);

    let registry = TailnetRegistry {
        schema: REGISTRY_SCHEMA,
        control_url: paths.control_url.clone(),
        host_tailnet_ip: ip.clone(),
        host_id: ip.clone(),
        enrollment: Enrollment {
            authkey_file: canonical_or_absolute(&tablet_key),
        },
        served_ports: served.clone(),
        updated_at: iso8601_utc_now(),
    };
    write_registry(&paths.state_file, &registry)?;
    actions.push(format!(
        "wrote {} (0600, schema {REGISTRY_SCHEMA})",
        paths.state_file.display()
    ));
    if !missing.is_empty() {
        errors.push(format!("serve ports not published: {missing:?}"));
    }
    harden_runtime_files(paths);

    Ok(StartReport {
        control_url: paths.control_url.clone(),
        host_tailnet_ip: Some(ip),
        served_ports: served,
        actions,
        errors,
    })
}

fn harden_runtime_files(paths: &Paths) {
    for file in [
        &paths.headscale_config,
        &paths.noise_key,
        &paths.derp_key,
        &paths.headscale_log,
        &paths.tailscaled_log,
        &paths.state_file,
        &paths.host_key_file,
        &paths.tablet_key_file,
    ] {
        chmod_private(file);
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut db = paths.headscale_db.clone().into_os_string();
        db.push(suffix);
        chmod_private(&PathBuf::from(db));
    }
    chmod_private(&paths.tailscaled_state.join("tailscaled.state"));
}

fn chmod_private(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

pub fn read_valid_key_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let key = raw.trim();
    validate_key_text(key).then(|| key.to_owned())
}

// ---------------------------------------------------------------------------
// Pure parsers (unit tested without processes)
// ---------------------------------------------------------------------------

pub fn parse_tailscale_status(value: &Value) -> TailscaleInfo {
    let backend_state = value
        .get("BackendState")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let health = value
        .get("Health")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let self_obj = value.get("Self");
    let ipv4 = self_obj
        .and_then(|self_obj| self_obj.get("TailscaleIPs"))
        .and_then(Value::as_array)
        .and_then(|ips| {
            ips.iter()
                .filter_map(Value::as_str)
                .find(|ip| ip.parse::<Ipv4Addr>().is_ok())
                .map(str::to_owned)
        });
    TailscaleInfo {
        backend_state,
        ipv4,
        health,
    }
}

/// First IPv4 address in `tailscale ip -4` output.
pub fn first_ipv4(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| line.parse::<Ipv4Addr>().is_ok())
        .map(str::to_owned)
}

/// Ports whose `tailscale serve --tcp` forward targets `127.0.0.1:<same port>`, from
/// `tailscale serve status --json`.
pub fn parse_serve_ports_json(value: &Value) -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(tcp) = value.get("TCP").and_then(Value::as_object) {
        for (key, entry) in tcp {
            let port = match key.parse::<u16>() {
                Ok(port) => port,
                Err(_) => continue,
            };
            let forward = entry
                .get("TCPForward")
                .and_then(Value::as_str)
                .unwrap_or("");
            if forward == format!("127.0.0.1:{port}") {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// A preauth key is accepted only when it looks like a Headscale/Tailscale auth key:
/// `hskey-auth-…` or `tskey-auth-…`, 16..=256 bytes of `[A-Za-z0-9_-]`.
pub fn validate_key_text(key: &str) -> bool {
    let bytes = key.as_bytes();
    (16..=256).contains(&bytes.len())
        && (key.starts_with("hskey-auth-") || key.starts_with("tskey-auth-"))
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Extract the preauth key from `headscale preauthkeys create -o json` output.
pub fn parse_preauth_key_json(value: &Value) -> Option<String> {
    let candidates: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    candidates.into_iter().find_map(|item| {
        let key = item
            .get("key")
            .or_else(|| item.get("authKey"))
            .or_else(|| item.get("auth_key"))?
            .as_str()?
            .trim();
        validate_key_text(key).then(|| key.to_owned())
    })
}

/// Resolve a Headscale user id by name from `users list -o json`.
pub fn parse_headscale_user_id(value: &Value, name: &str) -> Option<String> {
    value
        .as_array()?
        .iter()
        .find(|user| user.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|user| user.get("id"))
        .and_then(|id| match id {
            Value::Number(number) => Some(number.to_string()),
            Value::String(text) => Some(text.clone()),
            _ => None,
        })
}

/// Control server URL from `tailscale debug prefs` output (JSON, or the older text form).
pub fn parse_prefs_control_url(text: &str) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        for key in ["ControlURL", "ControlUrl", "control_url"] {
            if let Some(url) = value
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|url| !url.is_empty())
            {
                return Some(url.to_owned());
            }
        }
    }
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("ControlURL:") {
            let value = rest.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn same_control_url(left: &str, right: &str) -> bool {
    left.trim().trim_end_matches('/') == right.trim().trim_end_matches('/')
}

// ---------------------------------------------------------------------------
// Headscale
// ---------------------------------------------------------------------------

fn ensure_headscale_config(paths: &Paths, actions: &mut Vec<String>) -> Result<bool, String> {
    match fs::read_to_string(&paths.headscale_config) {
        Ok(existing) => {
            let current_url = config::parse_headscale_server_url(&existing);
            let current_listen = config::parse_headscale_listen_port(&existing);
            let url_changed = current_url.as_deref() != Some(paths.control_url.as_str());
            let listen_changed = current_listen != Some(paths.control_port);
            if url_changed || listen_changed {
                let rewritten =
                    config::rewrite_headscale_config(&existing, &paths.control_url, paths.control_port);
                write_private_atomic(&paths.headscale_config, &rewritten)?;
                actions.push(format!(
                    "migrated headscale config {} to control {} (listen port {})",
                    paths.headscale_config.display(),
                    paths.control_url,
                    paths.control_port
                ));
            } else {
                chmod_private(&paths.headscale_config);
                actions.push(format!(
                    "headscale config already on control {}",
                    paths.control_url
                ));
            }
            Ok(url_changed)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let rendered = config::render_headscale_config(paths);
            write_private_atomic(&paths.headscale_config, &rendered)?;
            actions.push(format!(
                "generated headscale config {} (control {})",
                paths.headscale_config.display(),
                paths.control_url
            ));
            Ok(true)
        }
        Err(err) => Err(format!(
            "read {}: {err}",
            paths.headscale_config.display()
        )),
    }
}

fn headscale_cmd(paths: &Paths, args: &[&str]) -> Result<CmdOutput, String> {
    let mut full = vec![
        "-c".to_owned(),
        paths.headscale_config.display().to_string(),
    ];
    full.extend(args.iter().map(|arg| (*arg).to_owned()));
    run_capture(&paths.headscale_bin, &full)
}

fn ensure_headscale(paths: &Paths, actions: &mut Vec<String>) -> Result<(), String> {
    let needles_owned = headscale_needles(paths);
    let needles: Vec<&str> = needles_owned.iter().map(String::as_str).collect();
    if http_health(paths.control_port, 500) {
        match verified_pid(&paths.headscale_pid, &needles)
            .or_else(|| find_pid_by_cmdline(&needles))
        {
            Some(pid) => {
                actions.push(format!("headscale already healthy (pid {pid})"));
                return Ok(());
            }
            None => {
                return Err(format!(
                    "127.0.0.1:{} already answers /health but no headscale process matching {} was found; leaving it untouched",
                    paths.control_port,
                    paths.headscale_config.display()
                ));
            }
        }
    }
    if let Some(pid) =
        verified_pid(&paths.headscale_pid, &needles).or_else(|| find_pid_by_cmdline(&needles))
    {
        if wait_until(Duration::from_millis(8000), Duration::from_millis(250), || {
            http_health(paths.control_port, 500)
        }) {
            actions.push(format!("headscale healthy (existing pid {pid})"));
            return Ok(());
        }
        terminate_pid(pid, &needles)?;
        let _ = fs::remove_file(&paths.headscale_pid);
        let _ = fs::remove_file(&paths.headscale_socket);
        actions.push(format!(
            "restarted unresponsive headscale after control port change (pid {pid})"
        ));
    }
    let args = vec![
        "serve".to_owned(),
        "-c".to_owned(),
        paths.headscale_config.display().to_string(),
    ];
    let pid = spawn_daemon(&paths.headscale_bin, &args, &paths.headscale_log)?;
    write_private_atomic(&paths.headscale_pid, &format!("{pid}\n"))?;
    actions.push(format!("started headscale (pid {pid})"));
    if !wait_until(Duration::from_millis(20000), Duration::from_millis(250), || {
        http_health(paths.control_port, 500)
    }) {
        let log_tail = tail_file(&paths.headscale_log, config::OUTPUT_TAIL_BYTES);
        return Err(format!(
            "headscale did not become healthy at 127.0.0.1:{}/health within 20s{}",
            paths.control_port,
            suffix_log(&log_tail)
        ));
    }
    Ok(())
}

fn lookup_headscale_user(paths: &Paths) -> Result<Option<String>, String> {
    let out = headscale_cmd(paths, &["users", "list", "-o", "json"])?;
    if !out.ok {
        return Err(format!(
            "headscale users list failed: {}",
            truncate_tail(&out.stderr, 300)
        ));
    }
    let value: Value = serde_json::from_str(&out.stdout)
        .map_err(|err| format!("headscale users list JSON: {err}"))?;
    Ok(parse_headscale_user_id(&value, &paths.user))
}

fn ensure_headscale_user(paths: &Paths) -> Result<String, String> {
    if let Some(id) = lookup_headscale_user(paths)? {
        return Ok(id);
    }
    let out = headscale_cmd(paths, &["users", "create", &paths.user])?;
    if !out.ok {
        return Err(format!(
            "headscale users create {} failed: {}",
            paths.user,
            truncate_tail(&out.stderr, 300)
        ));
    }
    lookup_headscale_user(paths)?
        .ok_or_else(|| format!("headscale user {} was created but cannot be resolved", paths.user))
}

fn create_preauth_key(paths: &Paths, user_id: &str) -> Result<String, String> {
    let out = headscale_cmd(
        paths,
        &[
            "preauthkeys",
            "create",
            "--user",
            user_id,
            "--reusable",
            "--expiration",
            &paths.key_expiration,
            "-o",
            "json",
        ],
    )?;
    if !out.ok {
        return Err(format!(
            "headscale preauthkeys create failed: {}",
            truncate_tail(&out.stderr, 300)
        ));
    }
    let value: Value = serde_json::from_str(&out.stdout)
        .map_err(|_| "headscale preauthkeys create returned non-JSON output".to_owned())?;
    parse_preauth_key_json(&value)
        .ok_or_else(|| "headscale preauthkeys create returned no usable key".to_owned())
}

enum KeyKind {
    Host,
    Tablet,
}

impl KeyKind {
    fn label(self) -> &'static str {
        match self {
            KeyKind::Host => "host",
            KeyKind::Tablet => "tablet",
        }
    }
}

fn ensure_key_file(
    paths: &Paths,
    kind: KeyKind,
    user_id: &str,
    actions: &mut Vec<String>,
) -> Result<PathBuf, String> {
    let file = match kind {
        KeyKind::Host => paths.host_key_file.clone(),
        KeyKind::Tablet => paths.tablet_key_file.clone(),
    };
    if read_valid_key_file(&file).is_some() {
        chmod_private(&file);
        actions.push(format!(
            "reused {} preauth key file {}",
            kind.label(),
            file.display()
        ));
        return Ok(file);
    }
    let key = create_preauth_key(paths, user_id)?;
    write_private_atomic(&file, &format!("{key}\n"))?;
    actions.push(format!(
        "created {} preauth key file {}",
        kind.label(),
        file.display()
    ));
    Ok(file)
}

// ---------------------------------------------------------------------------
// Tailscaled and `tailscale up`
// ---------------------------------------------------------------------------

fn ensure_tailscaled(paths: &Paths, actions: &mut Vec<String>) -> Result<(), String> {
    ensure_private_dir(&paths.tailscaled_dir)?;
    ensure_private_dir(&paths.tailscaled_state)?;
    let needles_owned = tailscaled_needles(paths);
    let needles: Vec<&str> = needles_owned.iter().map(String::as_str).collect();
    if let Some(pid) =
        verified_pid(&paths.tailscaled_pid, &needles).or_else(|| find_pid_by_cmdline(&needles))
    {
        if wait_until(Duration::from_millis(10000), Duration::from_millis(200), || {
            paths.tailscaled_socket.exists()
        }) {
            actions.push(format!("tailscaled already running (pid {pid})"));
            return Ok(());
        }
        terminate_pid(pid, &needles)?;
        let _ = fs::remove_file(&paths.tailscaled_pid);
        let _ = fs::remove_file(&paths.tailscaled_socket);
        actions.push(format!("restarted tailscaled without socket (pid {pid})"));
    }
    // Remove leftovers from a crashed instance before starting a fresh one.
    let _ = fs::remove_file(&paths.tailscaled_socket);
    let _ = fs::remove_file(&paths.tailscaled_pid);
    let args = vec![
        "--tun=userspace-networking".to_owned(),
        format!("--socket={}", paths.tailscaled_socket.display()),
        format!("--statedir={}", paths.tailscaled_state.display()),
        format!("--port={}", paths.wg_port),
        "--no-logs-no-support".to_owned(),
    ];
    let pid = spawn_daemon(&paths.tailscaled_bin, &args, &paths.tailscaled_log)?;
    write_private_atomic(&paths.tailscaled_pid, &format!("{pid}\n"))?;
    actions.push(format!(
        "started tailscaled (pid {pid}, userspace-networking, port {})",
        paths.wg_port
    ));
    if !wait_until(Duration::from_millis(15000), Duration::from_millis(200), || {
        paths.tailscaled_socket.exists()
    }) {
        let log_tail = tail_file(&paths.tailscaled_log, config::OUTPUT_TAIL_BYTES);
        return Err(format!(
            "tailscaled socket {} did not appear within 15s{}",
            paths.tailscaled_socket.display(),
            suffix_log(&log_tail)
        ));
    }
    Ok(())
}

fn ensure_up(
    paths: &Paths,
    host_key_file: &Path,
    user_id: &str,
    control_changed: bool,
    actions: &mut Vec<String>,
) -> Result<String, String> {
    let current_url = current_control_url(paths);
    let mut needs_force_reauth = current_url
        .as_deref()
        .map(|current| !same_control_url(current, &paths.control_url))
        .unwrap_or(false);
    match current_info(paths) {
        Ok(info) if info.backend_state == "Running" => {
            if let Some(ip) = ts_ipv4(paths).or_else(|| info.ipv4.clone()) {
                let matches = match current_url.as_deref() {
                    Some(current) => same_control_url(current, &paths.control_url),
                    None => !control_changed,
                };
                if matches {
                    actions.push(format!(
                        "tailscale already up (backend Running, tailnet {ip})"
                    ));
                    return Ok(ip);
                }
                actions.push(format!(
                    "tailscale control server changed; rejoining {}",
                    paths.control_url
                ));
                if current_url.is_none() {
                    needs_force_reauth = control_changed;
                }
            }
        }
        Ok(_) => {}
        Err(_) => {}
    }
    let mut last_error = String::new();
    for attempt in 0..2 {
        if attempt == 1 {
            // A stale or expired host key is the likeliest cause of a rejected `up`; rotate once.
            let key = create_preauth_key(paths, user_id)?;
            write_private_atomic(host_key_file, &format!("{key}\n"))?;
            actions.push(format!(
                "rotated host preauth key file {}",
                host_key_file.display()
            ));
        }
        let auth_key = format!("--auth-key=file:{}", host_key_file.display());
        let login_server = format!("--login-server={}", paths.control_url);
        let hostname = format!("--hostname={}", paths.hostname);
        let mut up_args = vec![
            "up",
            login_server.as_str(),
            auth_key.as_str(),
            hostname.as_str(),
            "--accept-dns=false",
            "--reset",
        ];
        if needs_force_reauth {
            up_args.push("--force-reauth");
        }
        let out = ts_cmd(paths, &up_args)?;
        if out.ok {
            last_error.clear();
            break;
        }
        last_error = truncate_tail(&out.stderr, 400);
    }
    if !last_error.is_empty() {
        return Err(format!("tailscale up failed: {last_error}"));
    }
    if let Some(current) = current_control_url(paths) {
        if !same_control_url(&current, &paths.control_url) {
            return Err(format!(
                "tailscale up completed but the control server is still {current} instead of {}",
                paths.control_url
            ));
        }
    }
    actions.push(format!(
        "tailscale up (login-server {}, hostname {})",
        paths.control_url, paths.hostname
    ));
    match wait_for_tailnet_ip(paths, Duration::from_millis(20000)) {
        Some(ip) => {
            actions.push(format!("tailnet IPv4 {ip}"));
            Ok(ip)
        }
        None => {
            let health = current_info(paths)
                .map(|info| info.health.join("; "))
                .unwrap_or_default();
            Err(format!(
                "tailscale up returned but no tailnet IPv4 was assigned within 20s{}",
                if health.is_empty() {
                    String::new()
                } else {
                    format!("; health: {health}")
                }
            ))
        }
    }
}

fn wait_for_tailnet_ip(paths: &Paths, timeout: Duration) -> Option<String> {
    let start = Instant::now();
    loop {
        if let Ok(out) = ts_cmd(paths, &["ip", "-4"]) {
            if out.ok {
                if let Some(ip) = first_ipv4(&out.stdout) {
                    return Some(ip);
                }
            }
        }
        if start.elapsed() >= timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// Serve
// ---------------------------------------------------------------------------

fn ensure_serve(
    paths: &Paths,
    actions: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> (Vec<u16>, Vec<u16>) {
    let desired = &paths.serve_ports;
    let initial = ts_serve_published(paths);
    let initial_ports = match &initial {
        Ok(ports) => ports.clone(),
        Err(_) => Vec::new(),
    };
    let to_add: Vec<u16> = desired
        .iter()
        .copied()
        .filter(|port| !initial_ports.contains(port))
        .collect();
    for port in &to_add {
        let tcp = format!("--tcp={port}");
        let target = format!("tcp://127.0.0.1:{port}");
        match ts_cmd(paths, &["serve", "--bg", tcp.as_str(), target.as_str()]) {
            Ok(out) if out.ok => actions.push(format!("serve: tailnet:{port} -> 127.0.0.1:{port}")),
            Ok(out) => errors.push(format!(
                "serve add {port} failed: {}",
                truncate_tail(&out.stderr, 300)
            )),
            Err(err) => errors.push(format!("serve add {port}: {err}")),
        }
    }
    match ts_serve_published(paths) {
        Ok(published) => {
            let served: Vec<u16> = desired
                .iter()
                .copied()
                .filter(|port| published.contains(port))
                .collect();
            let missing: Vec<u16> = desired
                .iter()
                .copied()
                .filter(|port| !published.contains(port))
                .collect();
            (served, missing)
        }
        Err(err) => {
            errors.push(format!("cannot read tailscale serve status: {err}"));
            (Vec::new(), desired.clone())
        }
    }
}

// ---------------------------------------------------------------------------
// Process / command helpers
// ---------------------------------------------------------------------------

fn validate_binaries(paths: &Paths) -> Result<(), String> {
    for (label, path) in [
        ("headscale", &paths.headscale_bin),
        ("tailscaled", &paths.tailscaled_bin),
        ("tailscale", &paths.tailscale_bin),
    ] {
        let metadata = fs::metadata(path).map_err(|_| {
            format!(
                "missing {label} binary at {} (set {ENV_BIN_DIR} to the tailnet bin directory)",
                path.display()
            )
        })?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                "{label} binary at {} is not executable (set {ENV_BIN_DIR})",
                path.display()
            ));
        }
    }
    Ok(())
}

fn headscale_needles(paths: &Paths) -> Vec<String> {
    vec![
        "headscale".to_owned(),
        "serve".to_owned(),
        paths.headscale_config.display().to_string(),
    ]
}

fn tailscaled_needles(paths: &Paths) -> Vec<String> {
    vec![
        "tailscaled".to_owned(),
        "userspace-networking".to_owned(),
        paths.tailscaled_socket.display().to_string(),
    ]
}

fn pid_alive(pid: u32) -> bool {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(_) => return false,
    };
    match stat
        .rfind(')')
        .and_then(|index| stat[index + 1..].trim_start().chars().next())
    {
        Some('Z') | Some('X') | None => false,
        Some(_) => true,
    }
}

fn cmdline_of(pid: u32) -> String {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| String::from_utf8_lossy(&bytes).replace('\0', " "))
        .unwrap_or_default()
}

fn cmdline_matches(pid: u32, needles: &[&str]) -> bool {
    let cmdline = cmdline_of(pid);
    !cmdline.is_empty() && needles.iter().all(|needle| cmdline.contains(needle))
}

fn verified_pid(pid_file: &Path, needles: &[&str]) -> Option<u32> {
    let text = fs::read_to_string(pid_file).ok()?;
    let pid = text.trim().parse::<u32>().ok()?;
    (pid_alive(pid) && cmdline_matches(pid, needles)).then_some(pid)
}

fn find_pid_by_cmdline(needles: &[&str]) -> Option<u32> {
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
        })
        .filter(|pid| *pid != std::process::id())
        .collect();
    pids.sort_unstable();
    pids.into_iter()
        .find(|pid| pid_alive(*pid) && cmdline_matches(*pid, needles))
}

fn wait_gone(pid: u32, timeout_ms: u64) -> bool {
    let start = Instant::now();
    loop {
        if !pid_alive(pid) {
            return true;
        }
        if start.elapsed() >= Duration::from_millis(timeout_ms) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn terminate_pid(pid: u32, needles: &[&str]) -> Result<(), String> {
    if !pid_alive(pid) {
        return Ok(());
    }
    if !cmdline_matches(pid, needles) {
        return Err(format!(
            "refusing to signal pid {pid}: it is not the tailnet process for this runtime"
        ));
    }
    unsafe {
        hbb_common::libc::kill(pid as i32, hbb_common::libc::SIGTERM);
    }
    if wait_gone(pid, 5000) {
        return Ok(());
    }
    unsafe {
        hbb_common::libc::kill(pid as i32, hbb_common::libc::SIGKILL);
    }
    if wait_gone(pid, 2000) {
        return Ok(());
    }
    Err(format!("process {pid} did not exit after SIGTERM/SIGKILL"))
}

fn spawn_daemon(bin: &Path, args: &[String], log: &Path) -> Result<u32, String> {
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log)
        .map_err(|err| format!("open {}: {err}", log.display()))?;
    let log_err = log_file
        .try_clone()
        .map_err(|err| format!("clone log handle: {err}"))?;
    let mut command = Command::new(bin);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    // Detach from the hub session so the daemon survives the hub exiting.
    unsafe {
        command.pre_exec(|| {
            hbb_common::libc::setsid();
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|err| format!("spawn {}: {err}", bin.display()))?;
    let pid = child.id();
    // Reap the child so a crashed daemon does not stay a zombie for the hub's lifetime.
    let _ = std::thread::Builder::new()
        .name(format!("tailnet-reap-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(pid)
}

fn run_capture(bin: &Path, args: &[String]) -> Result<CmdOutput, String> {
    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("run {}: {err}", bin.display()))?;
    Ok(CmdOutput {
        ok: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn ts_cmd(paths: &Paths, args: &[&str]) -> Result<CmdOutput, String> {
    let mut full = vec![format!("--socket={}", paths.tailscaled_socket.display())];
    full.extend(args.iter().map(|arg| (*arg).to_owned()));
    run_capture(&paths.tailscale_bin, &full)
}

fn current_info(paths: &Paths) -> Result<TailscaleInfo, String> {
    let out = ts_cmd(paths, &["status", "--json"])?;
    if !out.ok {
        return Err(format!(
            "tailscale status failed: {}",
            truncate_tail(&out.stderr, 300)
        ));
    }
    let value: Value = serde_json::from_str(&out.stdout)
        .map_err(|err| format!("tailscale status JSON: {err}"))?;
    Ok(parse_tailscale_status(&value))
}

fn ts_ipv4(paths: &Paths) -> Option<String> {
    let out = ts_cmd(paths, &["ip", "-4"]).ok()?;
    out.ok.then(|| first_ipv4(&out.stdout)).flatten()
}

fn current_control_url(paths: &Paths) -> Option<String> {
    let out = ts_cmd(paths, &["debug", "prefs"]).ok()?;
    if !out.ok {
        return None;
    }
    parse_prefs_control_url(&out.stdout)
}

fn ts_serve_published(paths: &Paths) -> Result<Vec<u16>, String> {
    let out = ts_cmd(paths, &["serve", "status", "--json"])?;
    if !out.ok {
        let combined = format!("{} {}", out.stdout, out.stderr).to_lowercase();
        // A fresh tailscaled has no serve config; treat that as "nothing published".
        if combined.contains("no serve") || combined.contains("no config") {
            return Ok(Vec::new());
        }
        return Err(format!(
            "tailscale serve status failed: {}",
            truncate_tail(&out.stderr, 300)
        ));
    }
    let stdout = out.stdout.trim();
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(stdout)
        .map_err(|err| format!("tailscale serve status JSON: {err}"))?;
    if value.is_null() {
        return Ok(Vec::new());
    }
    Ok(parse_serve_ports_json(&value))
}

fn http_health(port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
        Ok(stream) => stream,
        Err(_) => return false,
    };
    let timeout = Some(Duration::from_millis(timeout_ms.max(300)));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let request = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buffer = [0u8; 256];
    match stream.read(&mut buffer) {
        Ok(0) | Err(_) => false,
        Ok(read) => {
            let head = String::from_utf8_lossy(&buffer[..read]);
            let first_line = head.lines().next().unwrap_or("");
            first_line.starts_with("HTTP/1.1 200") || first_line.starts_with("HTTP/1.0 200")
        }
    }
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, interval: Duration, mut check: F) -> bool {
    let start = Instant::now();
    loop {
        if check() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(interval);
    }
}

fn truncate_tail(text: &str, max_chars: usize) -> String {
    let flat = text.trim().replace('\n', " | ");
    let count = flat.chars().count();
    if count <= max_chars {
        flat
    } else {
        flat.chars().skip(count - max_chars).collect()
    }
}

fn suffix_log(log_tail: &str) -> String {
    if log_tail.is_empty() {
        String::new()
    } else {
        format!("; log tail: {log_tail}")
    }
}

fn tail_file(path: &Path, max_chars: usize) -> String {
    fs::read_to_string(path)
        .map(|text| truncate_tail(&text, max_chars))
        .unwrap_or_default()
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

fn canonical_or_absolute(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| absolute_path(path))
        .display()
        .to_string()
}

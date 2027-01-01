// Paths, defaults and environment overrides for the managed host tailnet.
//
// The runtime/state defaults follow the hub's `/api/tailnet` lookup exactly: an explicit
// `RUSTDEVICE_TAILNET_STATE`, then `RUSTDEVICE_TAILNET_RUNTIME/tailnet.json`, then
// `../debug/runtime/ts/tailnet.json` relative to the hub working directory. Binaries are found
// next to the hub (`tailnet/`), in the repository checkouts (`debug/tools/ts`, `tailscale/bin`),
// or through `RUSTDEVICE_TAILNET_DIR`.
//
// Existing Headscale configs created for the legacy control port 8080 are migrated to the new
// default port (2111) by rewriting only `server_url` and `listen_addr`; the database, keys and
// all other settings stay in place.

use std::fs;
use std::net::UdpSocket;
use std::path::{Component, Path, PathBuf};

use crate::tailnet::{DEFAULT_TAILNET_STATE_PATH, TAILNET_RUNTIME_ENV, TAILNET_STATE_ENV};

pub const DEFAULT_CONTROL_PORT: u16 = 2111;
/// Control port used by earlier deployments; configs on it are migrated to [`DEFAULT_CONTROL_PORT`].
pub const LEGACY_CONTROL_PORT: u16 = 8080;
pub const DEFAULT_METRICS_PORT: u16 = 9091;
pub const DEFAULT_STUN_PORT: u16 = 3478;
pub const DEFAULT_WG_PORT: u16 = 41641;
pub const DEFAULT_HOSTNAME: &str = "rustdevice-host";
pub const DEFAULT_USER: &str = "rustdevice";
pub const DEFAULT_KEY_EXPIRATION: &str = "72h";
pub const OUTPUT_TAIL_BYTES: usize = 600;
pub const DEFAULT_SERVE_PORTS: [u16; 9] = [
    2116, 2117, 2118, 2120, 21123, 47984, 47989, 47990, 48010,
];

pub const ENV_BIN_DIR: &str = "RUSTDEVICE_TAILNET_DIR";
pub const ENV_RUNTIME: &str = TAILNET_RUNTIME_ENV;
pub const ENV_STATE: &str = TAILNET_STATE_ENV;
pub const ENV_CONTROL_PORT: &str = "RUSTDEVICE_TAILNET_CONTROL_PORT";
pub const ENV_CONTROL_URL: &str = "RUSTDEVICE_TAILNET_CONTROL_URL";
pub const ENV_LAN_IP: &str = "RUSTDEVICE_TAILNET_LAN_IP";
pub const ENV_SERVE_PORTS: &str = "RUSTDEVICE_TAILNET_SERVE_PORTS";
pub const ENV_HOSTNAME: &str = "RUSTDEVICE_TAILNET_HOSTNAME";
pub const ENV_USER: &str = "RUSTDEVICE_TAILNET_USER";
pub const ENV_METRICS_PORT: &str = "RUSTDEVICE_TAILNET_METRICS_PORT";
pub const ENV_STUN_PORT: &str = "RUSTDEVICE_TAILNET_STUN_PORT";
pub const ENV_WG_PORT: &str = "RUSTDEVICE_TAILNET_WG_PORT";

/// Resolved configuration for one managed tailnet start.
#[derive(Clone, Debug)]
pub struct Paths {
    pub headscale_bin: PathBuf,
    pub tailscale_bin: PathBuf,
    pub tailscaled_bin: PathBuf,
    /// Runtime directory (`headscale-config.yaml`, sqlite, keys, tailscaled state, logs).
    pub runtime: PathBuf,
    /// Host registry consumed by the hub (`GET /api/tailnet`).
    pub state_file: PathBuf,
    pub headscale_config: PathBuf,
    pub headscale_pid: PathBuf,
    pub headscale_log: PathBuf,
    pub headscale_socket: PathBuf,
    pub headscale_db: PathBuf,
    pub noise_key: PathBuf,
    pub derp_key: PathBuf,
    pub tailscaled_dir: PathBuf,
    pub tailscaled_socket: PathBuf,
    pub tailscaled_state: PathBuf,
    pub tailscaled_pid: PathBuf,
    pub tailscaled_log: PathBuf,
    pub host_key_file: PathBuf,
    pub tablet_key_file: PathBuf,
    pub control_url: String,
    pub control_port: u16,
    pub metrics_port: u16,
    pub stun_port: u16,
    pub wg_port: u16,
    pub serve_ports: Vec<u16>,
    pub hostname: String,
    pub user: String,
    pub key_expiration: String,
}

impl Paths {
    pub fn from_env() -> Paths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Paths::resolve_with(&|key| std::env::var(key).ok(), &exe_dir, &cwd)
    }

    /// Pure resolver: `lookup` is the environment, `exe_dir`/`cwd` anchor binary discovery and
    /// the default state/runtime paths.
    pub fn resolve_with(
        lookup: &dyn Fn(&str) -> Option<String>,
        exe_dir: &Path,
        cwd: &Path,
    ) -> Paths {
        let state_env = env_nonempty(lookup, ENV_STATE);
        let runtime_env = env_nonempty(lookup, ENV_RUNTIME);
        let default_state = absolute_clean(Path::new(DEFAULT_TAILNET_STATE_PATH), cwd);
        let default_runtime = default_state
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cwd.to_path_buf());
        let state_file = if let Some(state) = state_env.as_deref() {
            absolute_clean(Path::new(state), cwd)
        } else if runtime_env.is_some() {
            // Filled in below once the runtime directory is known.
            default_state.clone()
        } else {
            default_state
        };
        let runtime = if let Some(runtime) = runtime_env.as_deref() {
            absolute_clean(Path::new(runtime), cwd)
        } else if let Some(state) = state_env.as_deref() {
            absolute_clean(Path::new(state), cwd)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_runtime.clone())
        } else {
            default_runtime
        };
        let state_file = if state_env.is_none() && runtime_env.is_some() {
            runtime.join("tailnet.json")
        } else {
            state_file
        };

        let headscale_config = runtime.join("headscale-config.yaml");
        let existing_text = fs::read_to_string(&headscale_config).ok();
        let existing_url =
            existing_text.as_deref().and_then(parse_headscale_server_url);
        let listen_port = existing_text.as_deref().and_then(parse_headscale_listen_port);
        let existing_url_port = existing_url.as_deref().and_then(|url| parse_url_host_port(url).1);
        let legacy_control = existing_url_port == Some(LEGACY_CONTROL_PORT)
            || listen_port == Some(LEGACY_CONTROL_PORT);

        let env_control_url = env_nonempty(lookup, ENV_CONTROL_URL);
        let env_control_port = parse_u16(lookup, ENV_CONTROL_PORT);
        let control_port = env_control_url
            .as_deref()
            .and_then(|url| parse_url_host_port(url).1)
            .or(env_control_port)
            .or_else(|| legacy_control.then_some(DEFAULT_CONTROL_PORT))
            .or(existing_url_port)
            .or(listen_port)
            .unwrap_or(DEFAULT_CONTROL_PORT);
        let control_url = env_control_url
            .or_else(|| {
                existing_url.as_ref().map(|url| {
                    if legacy_control || env_control_port.is_some() {
                        url_with_port(url, control_port)
                    } else {
                        url.clone()
                    }
                })
            })
            .unwrap_or_else(|| {
                let lan_ip = env_nonempty(lookup, ENV_LAN_IP)
                    .or_else(|| detect_lan_ip())
                    .unwrap_or_else(|| "127.0.0.1".to_owned());
                format!("http://{lan_ip}:{control_port}")
            });

        let serve_ports = env_nonempty(lookup, ENV_SERVE_PORTS)
            .map(|text| parse_ports_csv(&text))
            .filter(|ports| !ports.is_empty())
            .unwrap_or_else(|| DEFAULT_SERVE_PORTS.to_vec());
        let bin_dir = choose_bin_dir(lookup, exe_dir, cwd);

        let tailscaled_dir = runtime.join("tailscaled");
        Paths {
            headscale_bin: find_bin(&bin_dir, "headscale")
                .unwrap_or_else(|| bin_dir.join("headscale")),
            tailscale_bin: find_bin(&bin_dir, "tailscale")
                .unwrap_or_else(|| bin_dir.join("tailscale")),
            tailscaled_bin: find_bin(&bin_dir, "tailscaled")
                .unwrap_or_else(|| bin_dir.join("tailscaled")),
            runtime: runtime.clone(),
            state_file,
            headscale_config,
            headscale_pid: runtime.join("headscale.pid"),
            headscale_log: runtime.join("headscale.log"),
            headscale_socket: runtime.join("headscale.sock"),
            headscale_db: runtime.join("db.sqlite"),
            noise_key: runtime.join("noise_private.key"),
            derp_key: runtime.join("derp_server_private.key"),
            tailscaled_socket: tailscaled_dir.join("tailscaled.sock"),
            tailscaled_state: tailscaled_dir.join("state"),
            tailscaled_pid: tailscaled_dir.join("tailscaled.pid"),
            tailscaled_log: tailscaled_dir.join("tailscaled.log"),
            tailscaled_dir,
            host_key_file: runtime.join("authkey-host.txt"),
            tablet_key_file: runtime.join("authkey-tablet.txt"),
            control_url,
            control_port,
            metrics_port: parse_u16(lookup, ENV_METRICS_PORT).unwrap_or(DEFAULT_METRICS_PORT),
            stun_port: parse_u16(lookup, ENV_STUN_PORT).unwrap_or(DEFAULT_STUN_PORT),
            wg_port: parse_u16(lookup, ENV_WG_PORT).unwrap_or(DEFAULT_WG_PORT),
            serve_ports,
            hostname: env_nonempty(lookup, ENV_HOSTNAME).unwrap_or_else(|| DEFAULT_HOSTNAME.to_owned()),
            user: env_nonempty(lookup, ENV_USER).unwrap_or_else(|| DEFAULT_USER.to_owned()),
            key_expiration: DEFAULT_KEY_EXPIRATION.to_owned(),
        }
    }
}

fn env_nonempty(lookup: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    lookup(key)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_u16(lookup: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<u16> {
    env_nonempty(lookup, key)
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
}

/// Pick the directory holding the headscale/tailscale binaries. Explicit env wins; otherwise
/// prefer a complete-looking `tailnet/` next to the hub, then walk up from the executable and
/// working directory for the repository `debug/tools/ts` or `tailscale/bin` checkouts.
fn choose_bin_dir(
    lookup: &dyn Fn(&str) -> Option<String>,
    exe_dir: &Path,
    cwd: &Path,
) -> PathBuf {
    if let Some(dir) = env_nonempty(lookup, ENV_BIN_DIR) {
        return absolute_clean(Path::new(&dir), cwd);
    }
    let bundled = exe_dir.join("tailnet");
    if has_tailnet_binaries(&bundled) {
        return bundled;
    }
    for base in [exe_dir, cwd] {
        for ancestor in base.ancestors() {
            for candidate in [
                ancestor.join("tailscale/bin"),
                ancestor.join("debug/tools/ts"),
            ] {
                if has_tailnet_binaries(&candidate) {
                    return candidate;
                }
            }
        }
    }
    bundled
}

/// A directory qualifies when it holds at least one of the three managed binaries; validation
/// later reports a partially populated directory with the exact missing binary.
fn has_tailnet_binaries(dir: &Path) -> bool {
    ["headscale", "tailscale", "tailscaled"]
        .iter()
        .any(|name| find_bin(dir, name).is_some())
}

/// Locate a binary in a tailnet bin directory: flat, `bin/`, `tailscale/`, the versioned
/// `tailscale_*` subdirectories, or any other `tailscale*` subdirectory.
pub fn find_bin(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = [
        dir.join(name),
        dir.join("bin").join(name),
        dir.join("tailscale").join(name),
    ];
    if let Some(found) = direct.into_iter().find(|path| path.is_file()) {
        return Some(found);
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with("tailscale"))
                    .unwrap_or(false)
        })
        .collect();
    subdirs.sort();
    subdirs
        .into_iter()
        .map(|subdir| subdir.join(name))
        .find(|path| path.is_file())
}

/// Lexically make `path` absolute against `cwd`, collapsing `.` and `..` so process command
/// lines and the hub's state path refer to the same file without requiring it to exist.
fn absolute_clean(path: &Path, cwd: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut cleaned = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::RootDir => cleaned.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                // `pop` on the root leaves it in place, matching path resolution above `/`.
                let _ = cleaned.pop();
            }
            Component::Normal(part) => cleaned.push(part),
        }
    }
    cleaned
}

/// Best-effort LAN address of the default route. UDP `connect` only selects a local
/// source address; it sends no packets.
pub fn detect_lan_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

/// Parse the `server_url` of an existing headscale config (first match).
pub fn parse_headscale_server_url(config: &str) -> Option<String> {
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("server_url:") {
            let value = rest.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

/// Parse the port from the top-level `listen_addr` of an existing headscale config.
pub fn parse_headscale_listen_port(config: &str) -> Option<u16> {
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("listen_addr:") {
            let value = rest.trim().trim_matches('"').trim_matches('\'');
            if let Some((_, port)) = value.rsplit_once(':') {
                if let Ok(port) = port.parse::<u16>() {
                    return Some(port);
                }
            }
        }
    }
    None
}

/// Split a control URL into host and port. Returns `(None, Some(80|443))` when the
/// port is implicit.
pub fn parse_url_host_port(url: &str) -> (Option<String>, Option<u16>) {
    let (rest, default_port) = if let Some(rest) = url.strip_prefix("http://") {
        (rest, 80u16)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (rest, 443u16)
    } else {
        (url, 80u16)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return (None, None);
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        if let Some((host, tail)) = stripped.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|port| port.parse::<u16>().ok());
            return (Some(host.to_owned()), Some(port.unwrap_or(default_port)));
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse::<u16>() {
            Ok(port) => (Some(host.to_owned()), Some(port)),
            Err(_) => (Some(authority.to_owned()), Some(default_port)),
        },
        _ => (Some(authority.to_owned()), Some(default_port)),
    }
}

/// Replace the port in a control URL, preserving scheme, host and any path.
pub fn url_with_port(url: &str, port: u16) -> String {
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        ("https://", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http://", rest)
    } else {
        ("http://", url)
    };
    let (authority, tail) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped
            .split_once(']')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port_part))
                if !host.contains(':') && port_part.chars().all(|c| c.is_ascii_digit()) =>
            {
                host
            }
            _ => authority,
        }
    };
    let shown_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    format!("{scheme}{shown_host}:{port}{tail}")
}

/// Parse a comma/space separated port list, deduplicating and dropping invalid entries.
pub fn parse_ports_csv(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Ok(port) = part.parse::<u16>() {
            if port != 0 && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports
}

/// Headscale config generated on first start. Mirrors the runtime config used by the
/// `tailscale/scripts` setup; control URL/ports and runtime paths follow [`Paths`].
pub fn render_headscale_config(paths: &Paths) -> String {
    format!(
        "\
# Headscale runtime config managed by the RustDevice host tailnet integration. Generated on
# first start; kept as-is afterwards (edit or delete to regenerate). Local LAN control plane,
# no TLS, embedded LAN DERP. Secrets live next to this file in the runtime dir (0600).
server_url: {control_url}
listen_addr: 0.0.0.0:{control_port}
metrics_listen_addr: 127.0.0.1:{metrics_port}
unix_socket: {runtime}/headscale.sock
unix_socket_permission: \"0700\"
noise:
  private_key_path: {runtime}/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation_strategy: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: local
    region_name: Local Embedded DERP
    stun_listen_addr: 0.0.0.0:{stun_port}
    private_key_path: {runtime}/derp_server_private.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
  update_frequency: 24h
database:
  type: sqlite
  sqlite:
    path: {runtime}/db.sqlite
    write_ahead_log: true
dns:
  magic_dns: false
  override_local_dns: false
  base_domain: tailnet.local
  nameservers:
    global: []
  search_domains: []
  extra_records: []
log:
  level: info
  format: text
  output: stdout
policy:
  mode: database
",
        control_url = paths.control_url,
        control_port = paths.control_port,
        metrics_port = paths.metrics_port,
        stun_port = paths.stun_port,
        runtime = paths.runtime.display(),
    )
}

/// Migrate an existing headscale config to the managed control URL/port by rewriting only the
/// top-level `server_url` and `listen_addr` lines; database, keys, DERP and DNS settings are
/// preserved. Missing keys are appended so a partial config still ends up on the managed port.
pub fn rewrite_headscale_config(text: &str, control_url: &str, control_port: u16) -> String {
    let mut out = String::new();
    let mut saw_url = false;
    let mut saw_listen = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        if trimmed.starts_with("server_url:") {
            out.push_str(&format!("{indent}server_url: {control_url}\n"));
            saw_url = true;
        } else if trimmed.starts_with("listen_addr:") {
            let value = trimmed
                .strip_prefix("listen_addr:")
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            let host = value.rsplit_once(':').map(|(host, _)| host).unwrap_or(value);
            let host = if host.is_empty() { "0.0.0.0" } else { host };
            out.push_str(&format!("{indent}listen_addr: {host}:{control_port}\n"));
            saw_listen = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw_url {
        out.push_str(&format!("server_url: {control_url}\n"));
    }
    if !saw_listen {
        out.push_str(&format!("listen_addr: 0.0.0.0:{control_port}\n"));
    }
    out
}

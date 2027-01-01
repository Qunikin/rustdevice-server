// Tailnet enrollment advertisement for the hub (`GET /api/tailnet`): reads the host-written
// tailnet state file and optional authkey file so a controller can join the tailnet automatically.
// The state path is fixed by `RUSTDEVICE_TAILNET_STATE` (default
// `../debug/runtime/ts/tailnet.json` relative to the hub working directory); paths never come from
// the request. Both files are read on every request (no caching), bounded in size and never
// logged; responses expose only the validated enrollment document or a fixed `tailnet_unavailable`
// error.

use std::{
    fs::File,
    io::Read,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Json,
};
use serde_json::{json, Value};

use super::{bearer_token, is_authorized, unauthorized, ApiError, ApiResult, AppState};

pub(crate) const TAILNET_STATE_ENV: &str = "RUSTDEVICE_TAILNET_STATE";
pub(crate) const TAILNET_RUNTIME_ENV: &str = "RUSTDEVICE_TAILNET_RUNTIME";
pub(crate) const DEFAULT_TAILNET_STATE_PATH: &str = "../debug/runtime/ts/tailnet.json";
const MAX_TAILNET_STATE_BYTES: usize = 64 * 1024;
// The authkey itself is at most 256 bytes; allow surrounding whitespace/newline in the file.
const MAX_TAILNET_AUTHKEY_FILE_BYTES: usize = 1024;
const MAX_AUTHKEY_BYTES: usize = 256;
// Headscale 0.29.9 preauth keys are `hskey-auth-<12>-<64>`; legacy/Tailscale keys are
// `tskey-auth-...`. Both are accepted; anything else is treated as unavailable.
const AUTHKEY_PREFIXES: [&str; 2] = ["hskey-auth-", "tskey-auth-"];
const MAX_CONTROL_URL_CHARS: usize = 512;
const MAX_UPDATED_AT_CHARS: usize = 128;

/// `GET /api/tailnet` — Bearer-authenticated with the same hub token as `/api/dsh`. Returns the
/// validated host tailnet enrollment or `404 {"error":"tailnet_unavailable"}`. Error details, file
/// paths and file contents are never exposed or logged.
pub(crate) async fn tailnet(headers: HeaderMap, State(state): State<Arc<AppState>>) -> ApiResult {
    if !is_authorized(&state, bearer_token(&headers)) {
        return Err(unauthorized());
    }
    match read_tailnet_response(&tailnet_state_path()) {
        Ok(response) => Ok(Json(response)),
        Err(_) => Err(tailnet_unavailable()),
    }
}

fn tailnet_unavailable() -> ApiError {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "tailnet_unavailable" })),
    )
}

fn tailnet_state_path() -> PathBuf {
    let state = std::env::var(TAILNET_STATE_ENV).ok();
    let runtime = std::env::var(TAILNET_RUNTIME_ENV).ok();
    tailnet_state_path_from_env(state.as_deref(), runtime.as_deref())
}

/// Resolves the state path from the optional env override; the default is relative to the hub
/// working directory.
#[cfg(test)]
pub(crate) fn tailnet_state_path_from(env: Option<&str>) -> PathBuf {
    tailnet_state_path_from_env(env, None)
}

/// `RUSTDEVICE_TAILNET_STATE` wins; otherwise an explicit `RUSTDEVICE_TAILNET_RUNTIME` keeps the
/// managed host's state next to its runtime so isolated runtimes stay isolated.
pub(crate) fn tailnet_state_path_from_env(
    state_env: Option<&str>,
    runtime_env: Option<&str>,
) -> PathBuf {
    state_env
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            runtime_env
                .filter(|value| !value.trim().is_empty())
                .map(|runtime| PathBuf::from(runtime).join("tailnet.json"))
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_TAILNET_STATE_PATH))
}

/// Reads and validates the state file plus optional authkey file for one request. All failures are
/// reported as a fixed static reason (for tests only; the handler discards it for the `404` body).
pub(crate) fn read_tailnet_response(state_path: &Path) -> Result<Value, &'static str> {
    let raw = read_regular_file(state_path, MAX_TAILNET_STATE_BYTES)?;
    let value: Value = serde_json::from_str(&raw).map_err(|_| "invalid json")?;
    let object = value.as_object().ok_or("state must be an object")?;
    let schema = object
        .get("schema")
        .and_then(Value::as_u64)
        .filter(|schema| *schema == 1)
        .ok_or("schema must be 1")?;
    let control_url = object
        .get("control_url")
        .and_then(Value::as_str)
        .filter(|url| is_safe_control_url(url))
        .ok_or("invalid control_url")?;
    let host_tailnet_ip = object
        .get("host_tailnet_ip")
        .and_then(Value::as_str)
        .filter(|ip| ip.parse::<IpAddr>().is_ok())
        .ok_or("invalid host_tailnet_ip")?;
    let updated_at = object
        .get("updated_at")
        .and_then(Value::as_str)
        .filter(|text| is_safe_updated_at(text))
        .ok_or("invalid updated_at")?;
    let auth_key = enrollment_auth_key(object.get("enrollment"), state_path);
    Ok(json!({
        "schema": schema,
        "controlUrl": control_url,
        "hostTailnetIp": host_tailnet_ip,
        "enrollment": { "authKey": auth_key },
        "updatedAt": updated_at,
    }))
}

/// Reads the optional `enrollment.authkey_file` and returns the validated one-time authkey.
/// Relative paths are resolved against the state file's directory. `..` components, symlinks,
/// non-regular files, oversize files and invalid key text all produce `None` (the endpoint still
/// answers `200` with `authKey: null`); a bad key is never echoed or logged.
fn enrollment_auth_key(enrollment: Option<&Value>, state_path: &Path) -> Option<String> {
    let file = enrollment?.as_object()?.get("authkey_file")?.as_str()?;
    let path = resolve_authkey_path(file, state_path)?;
    let raw = read_regular_file(&path, MAX_TAILNET_AUTHKEY_FILE_BYTES).ok()?;
    let key = raw.trim();
    validate_authkey(key).then(|| key.to_owned())
}

fn resolve_authkey_path(authkey_file: &str, state_path: &Path) -> Option<PathBuf> {
    if authkey_file.is_empty() {
        return None;
    }
    let raw_path = Path::new(authkey_file);
    let mut has_normal = false;
    for component in raw_path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if !has_normal {
        return None;
    }
    if raw_path.is_absolute() {
        Some(raw_path.to_path_buf())
    } else {
        let base = state_path.parent().unwrap_or_else(|| Path::new("."));
        Some(base.join(raw_path))
    }
}

fn read_regular_file(path: &Path, max_bytes: usize) -> Result<String, &'static str> {
    // `symlink_metadata` keeps the check on the path itself: symlinks, directories, FIFOs and
    // devices are rejected before any open (so a FIFO can never block a request).
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "file unavailable")?;
    if !metadata.file_type().is_file() {
        return Err("not a regular file");
    }
    if metadata.len() > max_bytes as u64 {
        return Err("file too large");
    }
    let file = File::open(path).map_err(|_| "file unavailable")?;
    let opened = file.metadata().map_err(|_| "file unavailable")?;
    if !opened.is_file() || opened.len() > max_bytes as u64 {
        return Err("not a regular file");
    }
    let mut buffer = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut buffer)
        .map_err(|_| "file unavailable")?;
    if buffer.len() > max_bytes {
        return Err("file too large");
    }
    String::from_utf8(buffer).map_err(|_| "not utf-8 text")
}

fn is_safe_control_url(url: &str) -> bool {
    let count = url.chars().count();
    if !(1..=MAX_CONTROL_URL_CHARS).contains(&count) {
        return false;
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    match url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    {
        Some(rest) => !rest.is_empty(),
        None => false,
    }
}

fn is_safe_updated_at(text: &str) -> bool {
    let count = text.chars().count();
    (1..=MAX_UPDATED_AT_CHARS).contains(&count)
        && !text.trim().is_empty()
        && !text.chars().any(|c| c.is_control())
}

fn validate_authkey(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() <= MAX_AUTHKEY_BYTES
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && AUTHKEY_PREFIXES
            .iter()
            .any(|prefix| bytes.len() > prefix.len() && key.starts_with(prefix))
}

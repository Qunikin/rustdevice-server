// Persisted documents for the managed host tailnet.
//
// `tailnet.json` is the schema-1 registry read by `GET /api/tailnet`. It holds only the authkey
// file path, never key material, is written atomically and is always mode 0600.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const REGISTRY_SCHEMA: u32 = 1;

/// `enrollment` section of `tailnet.json`: the auth key file **path** only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Enrollment {
    pub authkey_file: String,
}

/// `tailnet.json` — the host registry consumed by the hub and the embedded controller tailnet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailnetRegistry {
    pub schema: u32,
    pub control_url: String,
    pub host_tailnet_ip: String,
    pub host_id: String,
    pub enrollment: Enrollment,
    pub served_ports: Vec<u16>,
    pub updated_at: String,
}

/// Result of one managed start, used for the hub's startup log.
#[derive(Clone, Debug)]
pub struct StartReport {
    pub control_url: String,
    pub host_tailnet_ip: Option<String>,
    pub served_ports: Vec<u16>,
    pub actions: Vec<String>,
    pub errors: Vec<String>,
}

/// Ensure a private (0700) directory exists.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("create {}: {err}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("chmod {}: {err}", dir.display()))
}

/// Write `content` to `path` as 0600 via a temp file in the same directory and rename.
pub fn write_private_atomic(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{} has no file name", path.display()))?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|err| format!("open {}: {err}", tmp.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|err| format!("write {}: {err}", tmp.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync {}: {err}", tmp.display()))?;
        drop(file);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod {}: {err}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|err| format!("rename {}: {err}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Serialize and write `tailnet.json` (0600, atomic).
pub fn write_registry(path: &Path, registry: &TailnetRegistry) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(registry)
        .map_err(|err| format!("serialize {}: {err}", path.display()))?;
    json.push('\n');
    write_private_atomic(path, &json)
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ` (no external time crate).
pub fn iso8601_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    iso8601_utc(secs)
}

pub fn iso8601_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

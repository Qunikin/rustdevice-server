// Managed host tailnet for `rustdevice-agent-server`.
//
// When the hub starts, it ensures a local Headscale control server, a userspace tailscaled
// joined to it, and `tailscale serve` forwards for the RustDevice/Sunshine TCP ports, then
// writes the schema-1 `tailnet.json` read by `GET /api/tailnet`. The work runs in a background
// thread so a slow or missing tailnet never delays or crashes the hub. `--no-tailnet` and
// `RUSTDEVICE_TAILNET_DISABLED=1` opt out.
//
// Layout and environment variables mirror the client's `rustdevice --tailnet` host manager so
// both implementations can share a runtime; the runtime/state defaults additionally follow the
// hub's `/api/tailnet` path rules (`RUSTDEVICE_TAILNET_STATE`, then
// `RUSTDEVICE_TAILNET_RUNTIME/tailnet.json`, then `../debug/runtime/ts/tailnet.json`).
//
// Linux-only: process discovery uses `/proc` and daemons are detached with `setsid`.

mod config;
mod ops;
mod state;

#[cfg(test)]
mod tests;

use config::Paths;

/// Starts the managed tailnet on a background thread. Never panics or stops the hub; failures are
/// reported as warnings.
pub(crate) fn spawn_autostart() {
    let spawned = std::thread::Builder::new()
        .name("tailnet-start".to_owned())
        .spawn(run_autostart);
    if let Err(err) = spawned {
        println!(
            "[tailnet] warning: could not start the tailnet manager thread: {err}; continuing without managed tailnet"
        );
    }
}

fn run_autostart() {
    let paths = Paths::from_env();
    println!(
        "[tailnet] starting managed host tailnet (runtime {}, state {})",
        paths.runtime.display(),
        paths.state_file.display()
    );
    match ops::start(&paths) {
        Ok(report) => {
            for action in &report.actions {
                println!("[tailnet] {action}");
            }
            for error in &report.errors {
                println!("[tailnet] error: {error}");
            }
            if !report.served_ports.is_empty() {
                println!("[tailnet] serve ports: {:?}", report.served_ports);
            }
            if report.errors.is_empty() {
                let ip = report.host_tailnet_ip.as_deref().unwrap_or("unknown");
                println!(
                    "[tailnet] ready: control {} host tailnet {}",
                    report.control_url, ip
                );
            } else {
                println!("[tailnet] managed tailnet started with errors; hub continues");
            }
        }
        Err(err) => println!(
            "[tailnet] warning: managed tailnet unavailable ({err}); hub continues without it"
        ),
    }
}

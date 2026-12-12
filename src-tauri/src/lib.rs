#![recursion_limit = "256"]

//! Minab Fum VPN — Tauri application crate.
//!
//! Phase 2: window + system-tray stub + a status command the UI polls,
//! a persisted settings store (`settings.json` in the app config dir,
//! schema mirroring the Android parity checklist §8) and an in-memory
//! app/core log buffer feeding the Logs screen. No tunnel is started
//! yet; the UI must never claim a connection that the core has not
//! verified (same rule as the Android app).
//!
//! Settings layout: one flat JSON object, like Android's
//! SharedPreferences. Global keys (`active_profile`, `app_language`,
//! `language_chosen`, `theme_mode`, `sections_open`, `log_wrap`) are
//! stored unprefixed. Per-profile keys are namespaced `p{n}_<key>` for
//! profiles B–D; profile A keeps the bare key (Android's Profiles.kt
//! reads an unprefixed key as Profile A, so this also keeps
//! `default_protocol` etc. readable at the top level).

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, State,
};

const MAX_LOG_ENTRIES: usize = 2000;

/// One line in the log buffer shown on the Logs screen. `source` is
/// "app" or "core" (the Android LogTab split); `level` is one of
/// error/warn/info/debug/trace.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

pub struct AppState {
    settings_path: Mutex<Option<PathBuf>>,
    config_dir: Mutex<Option<PathBuf>>,
    logs: Mutex<VecDeque<LogEntry>>,
}

impl AppState {
    fn new() -> Self {
        let state = AppState {
            settings_path: Mutex::new(None),
            config_dir: Mutex::new(None),
            logs: Mutex::new(VecDeque::new()),
        };
        state.push_log("info", "app", "Minab Fum VPN started");
        state.push_log(
            "info",
            "app",
            "Tunnel engine not started (not yet implemented in this build)",
        );
        state
    }

    fn push_log(&self, level: &str, source: &str, message: &str) {
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(LogEntry {
                time: clock_now(),
                level: level.to_string(),
                source: source.to_string(),
                message: message.to_string(),
            });
        }
    }

    fn settings_file(&self) -> Result<PathBuf, String> {
        self.settings_path
            .lock()
            .map_err(|_| "settings state poisoned".to_string())?
            .clone()
            .ok_or_else(|| "settings store not ready".to_string())
    }

    /// Raw stored object (no defaults merged), {} when absent/corrupt.
    fn read_stored(&self) -> Map<String, Value> {
        let Ok(path) = self.settings_file() else {
            return Map::new();
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Map::new();
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    }

    fn write_stored(&self, map: &Map<String, Value>) -> Result<(), String> {
        let path = self.settings_file()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(&Value::Object(map.clone()))
            .map_err(|e| e.to_string())?;
        // Write-then-rename so a crash mid-write cannot truncate settings.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// HH:MM:SS in UTC from the system clock (std only, no chrono).
fn clock_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}")
}

/// Defaults for global keys + profile A (bare) keys, mirroring parity
/// checklist §8 and the Android enums. Uncertain defaults are marked.
fn default_settings() -> Map<String, Value> {
    let value = json!({
        // Global (not profiled)
        "active_profile": 0,
        "app_language": "en",
        "language_chosen": false,
        "theme_mode": "dark",
        "sections_open": { "profile": true },
        "log_wrap": true,
        // Per-profile (profile A shown bare; B–D stored as p{n}_<key>)
        "default_protocol": "wireguard",
        "tunnel_mode": "vpn",
        "proxy_listen_port": 10808,
        "lan_sharing": false,
        "start_with_windows": false,
        "kill_switch": false,
        "auto_reconnect": true,
        "local_network_access": false,
        "iran_bypass": false,
        "perf_profile": "auto",
        "log_level": "info",
        "tun_engine": "legacy",
        "default_scan": "both",
        "default_scan_mode": "balanced",
        "endpoint_discovery": "cache",
        "default_masque_transport": "h2",
        "warp_scanner_mode": "ptech-ipv4",
        "obfuscation_profile": "balanced",
        "obfuscation_jc": 0,
        "obfuscation_jmin": 0,
        "obfuscation_jmax": 0,
        "obfuscation_i1": "",
        "obfuscation_i2": "",
        "retry_obfuscation_profiles": true,
        "manual_endpoint": "",
        "manual_inner_endpoint": "",
        "tls_curve_preset": "chrome",
        "wireguard_data_check": true,
        "h2_fragmentation": "on",
        "mixed_case_sni": false,
        "mtu_automatic_scan": true,
        "dns_servers": "",
        "chain_armed": false,
        "chain_outer_mode": "auto",
        "tor_chain_armed": true,
        "chain_outer_mode_tor": "auto",
        "mim_armed": false,
        "psiphon_connection_mode": "auto",
        "psiphon_cdn_edge_ips": "",
        "psiphon_cdn_sni_hostnames": "",
        "psiphon_egress_region": "auto",
        "tor_connection_mode": "auto",
        "tor_manual_bridges": "",
        "tor_exit_region": "auto",
        "shard_custom_cf_ip": "",
        "smart_split_enabled": false,
        "split_mode": "all",
        "dns_tunnel_method": "stormdns",
        "dns_tunnel_domain": "",
        "dns_tunnel_key": "",
        "dns_tunnel_resolvers": "",
        "dns_tunnel_transport": "udp",
        "dns_tunnel_encryption": 1,
        "dns_tunnel_qname": 0,
        "dns_tunnel_rate": 0,
        "dns_tunnel_record": "",
        "dns_tunnel_ssh_host": "",
        "dns_tunnel_ssh_port": 22,
        "dns_tunnel_ssh_user": "",
        "lantern_country": "auto",
        "lantern_pro": false,
        "lantern_smart": true
    });
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Connection state reported to the frontend. Mirrors the Android
/// `TunnelStatus` states. Phase 6: read from the privileged service
/// over the named pipe when it is running; when the service is
/// absent the honest disconnected state is reported with
/// `service_available: false` so the UI can offer install/repair
/// instead of pretending.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatus {
    pub state: String,
    pub protocol: String,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub latency_ms: Option<u32>,
    pub session_secs: u64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub session_down_bytes: u64,
    pub session_up_bytes: u64,
    pub kill_switch_desired: bool,
    pub kill_switch_enforced: bool,
    pub service_available: bool,
    pub message: Option<String>,
}

#[tauri::command]
fn tunnel_status(state: State<'_, AppState>) -> TunnelStatus {
    // Real status from the service when reachable.
    if let Ok(service_status) = minab_fum_ipc::client::status() {
        let state_name = match service_status.state {
            minab_fum_ipc::TunnelState::Disconnected => "disconnected",
            minab_fum_ipc::TunnelState::Connecting => "connecting",
            minab_fum_ipc::TunnelState::Connected => "connected",
            minab_fum_ipc::TunnelState::Degraded => "degraded",
            minab_fum_ipc::TunnelState::Failed => "failed",
        };
        return TunnelStatus {
            state: state_name.into(),
            protocol: service_status.protocol,
            exit_ip: service_status.exit_ip,
            exit_country: service_status.exit_country,
            latency_ms: service_status.latency_ms,
            session_secs: service_status.session_secs,
            down_bps: service_status.down_bps,
            up_bps: service_status.up_bps,
            session_down_bytes: service_status.session_down_bytes,
            session_up_bytes: service_status.session_up_bytes,
            kill_switch_desired: service_status.kill_switch_desired,
            kill_switch_enforced: service_status.kill_switch_enforced,
            service_available: true,
            message: service_status.message,
        };
    }
    // Service absent: honest disconnected, protocol from settings.
    let stored = state.read_stored();
    let profile = stored
        .get("active_profile")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let key = if profile == 0 {
        "default_protocol".to_string()
    } else {
        format!("p{profile}_default_protocol")
    };
    let protocol = stored
        .get(&key)
        .and_then(Value::as_str)
        .unwrap_or("wireguard")
        .to_string();
    TunnelStatus {
        state: "disconnected".into(),
        protocol,
        exit_ip: None,
        exit_country: None,
        latency_ms: None,
        session_secs: 0,
        down_bps: 0,
        up_bps: 0,
        session_down_bytes: 0,
        session_up_bytes: 0,
        kill_switch_desired: false,
        kill_switch_enforced: false,
        service_available: false,
        message: Some(
            "Minab Fum VPN service is not installed or not running".into(),
        ),
    }
}


/// Merged settings (defaults + stored) as the projection input.
fn merged_settings(state: &AppState) -> Map<String, Value> {
    let mut merged = default_settings();
    for (key, value) in state.read_stored() {
        merged.insert(key, value);
    }
    merged
}

/// Connect using the active profile's persisted settings. The
/// service proves the data plane before reporting Connected; an
/// absent service or engine is an honest error, never a fake state.
fn connect_from_settings(state: &AppState) -> Result<(), String> {
    let config = minab_fum_ipc::config_from_settings(&merged_settings(state));
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::Connect { config }) {
        Ok(minab_fum_ipc::Response::Ack) => {
            state.push_log("info", "app", "Connect requested");
            Ok(())
        }
        Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("unexpected service reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

fn disconnect_tunnel_inner(state: &AppState) -> Result<(), String> {
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::Disconnect) {
        Ok(minab_fum_ipc::Response::Ack) => {
            state.push_log("info", "app", "Disconnect requested");
            Ok(())
        }
        Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("unexpected service reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn connect_tunnel(state: State<'_, AppState>) -> Result<(), String> {
    connect_from_settings(&state)
}

#[tauri::command]
fn disconnect_tunnel(state: State<'_, AppState>) -> Result<(), String> {
    disconnect_tunnel_inner(&state)
}

/// Start-with-Windows via the per-user Run key (no elevation, no
/// extra dependency). Returns an honest error off Windows.
fn apply_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let status = if enabled {
            std::process::Command::new("reg")
                .args(["add", key, "/v", "MinabFumVPN", "/t", "REG_SZ", "/d",
                       &format!("\"{}\"", exe.display()), "/f"])
                .status()
        } else {
            std::process::Command::new("reg")
                .args(["delete", key, "/v", "MinabFumVPN", "/f"])
                .status()
        }
        .map_err(|e| e.to_string())?;
        if status.success() || !enabled {
            Ok(())
        } else {
            Err("could not update the Windows Run key".into())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("start with Windows is Windows-only".into())
    }
}


/// MTU auto-scan: ICMP echo with DF set via the system ping
/// (payload = mtu - 28 byte IP/ICMP headers). Returns the
/// recommended tunnel MTU, or an honest error when ICMP is
/// blocked / the path does not answer.
#[tauri::command]
fn mtu_scan() -> Result<u16, String> {
    let probe = |mtu: u16| -> bool {
        let payload = mtu.saturating_sub(28).to_string();
        #[cfg(windows)]
        let args = ["-n", "1", "-w", "1200", "-f", "-l", &payload, "1.1.1.1"];
        #[cfg(not(windows))]
        let args = ["-c", "1", "-W", "2", "-M", "do", "-s", &payload, "1.1.1.1"];
        std::process::Command::new("ping")
            .args(args)
            .output()
            .map(|o| {
                o.status.success()
                    && !String::from_utf8_lossy(&o.stdout)
                        .to_lowercase()
                        .contains("fragment")
            })
            .unwrap_or(false)
    };
    minab_fum_ipc::mtu_scan::scan_mtu(probe)
        .map(minab_fum_ipc::mtu_scan::recommended_tunnel_mtu)
        .ok_or_else(|| "MTU scan got no answer (ICMP may be blocked)".to_string())
}

/// Service presence/version for the repair flow: `Ping` over IPC.
/// Returns the service version, or an honest error when absent.

/// SHARD real-delay tester (TCP leg of Android ShardRealDelayTester):
/// times TCP connects to cached node endpoints, 16-wide, fastest
/// first. Honest empty result when no subscription cache exists.
#[tauri::command]
async fn shard_delay_test() -> Result<Vec<(String, i64)>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let base = std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        let cache = base.join("MinabFum").join("shard").join("shard-configs.txt");
        let body = std::fs::read_to_string(&cache)
            .map_err(|_| "no SHARD subscription cache yet — connect with SHARD once to fetch nodes".to_string())?;
        let nodes = minab_fum_core::shard::parse_batch(&body);
        let mut results: Vec<(String, i64)> = Vec::new();
        for batch in minab_fum_core::shard_fetch::delay_batches(nodes.len().min(64)) {
            let handles: Vec<_> = batch.iter().map(|(i, _)| {
                let node = nodes[*i].clone();
                std::thread::spawn(move || {
                    use std::net::ToSocketAddrs;
                    let started = std::time::Instant::now();
                    let addr = (node.address.as_str(), node.port)
                        .to_socket_addrs().ok().and_then(|mut a| a.next());
                    let delay = match addr {
                        Some(a) => std::net::TcpStream::connect_timeout(
                            &a, std::time::Duration::from_millis(
                                minab_fum_core::shard_fetch::TCP_TIMEOUT_MS))
                            .map(|_| started.elapsed().as_millis() as i64)
                            .unwrap_or(minab_fum_core::shard_fetch::UNTESTED),
                        None => minab_fum_core::shard_fetch::UNTESTED,
                    };
                    (node.display_name(), delay)
                })
            }).collect();
            for h in handles {
                if let Ok(r) = h.join() { results.push(r); }
            }
        }
        Ok(minab_fum_core::shard_fetch::sort_delays(results))
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn service_version() -> Result<String, String> {
    let (protocol_version, service_version) =
        minab_fum_ipc::client::ping().map_err(|e| e.to_string())?;
    if protocol_version != minab_fum_ipc::PROTOCOL_VERSION {
        return Err(format!(
            "service protocol v{protocol_version} does not match app              v{}; reinstall/repair the service",
            minab_fum_ipc::PROTOCOL_VERSION
        ));
    }
    Ok(service_version)
}

// ---------- Identity Vault (service-custodied) ----------
//
// The unelevated app never reads identity files. Every vault action
// is one IPC request to the privileged service, which owns the
// identity directory, runs registration through the engine sidecar,
// and holds the DPAPI-encrypted vault copy. Only the
// passphrase-encrypted export bundle (and the passphrase typed for
// that explicit action) crosses IPC. See docs/identity-packaging.md.

/// Per-method stored state for the vault cards, mirroring
/// `minab_fum_ipc::IdentityStatus` field names for the frontend.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct IdentityStatusDto {
    pub masque: bool,
    pub mim: bool,
    pub wireguard: bool,
    pub gool: bool,
    pub store_encrypted: bool,
    pub message: Option<String>,
}

impl From<minab_fum_ipc::IdentityStatus> for IdentityStatusDto {
    fn from(status: minab_fum_ipc::IdentityStatus) -> Self {
        IdentityStatusDto {
            masque: status.masque,
            mim: status.mim,
            wireguard: status.wireguard,
            gool: status.gool,
            store_encrypted: status.store_encrypted,
            message: status.message,
        }
    }
}

fn identity_request(
    action: minab_fum_ipc::IdentityAction,
) -> Result<minab_fum_ipc::Response, String> {
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::Identity { action })
        .map_err(|e| e.to_string())?
    {
        minab_fum_ipc::Response::Error { message, .. } => Err(message),
        response => Ok(response),
    }
}

fn identity_status_response(
    action: minab_fum_ipc::IdentityAction,
) -> Result<IdentityStatusDto, String> {
    match identity_request(action)? {
        minab_fum_ipc::Response::Identity { status } => Ok(status.into()),
        _ => Err("unexpected response from the identity service".to_string()),
    }
}

/// Which vault methods have a stored identity. Errors honestly when
/// the service is absent instead of reporting a remembered state.
#[tauri::command]
async fn identity_status() -> Result<IdentityStatusDto, String> {
    tauri::async_runtime::spawn_blocking(|| {
        identity_status_response(minab_fum_ipc::IdentityAction::Status)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Provision an identity for `method` ("masque" | "mim" |
/// "wireguard" | "gool") via `strategy` ("plain" | "ech" | "relay"
/// | "shard"). Registration can take minutes; runs off the UI
/// thread and resolves only with the service-verified result.
#[tauri::command]
async fn identity_provision(
    method: String,
    strategy: String,
    state: State<'_, AppState>,
) -> Result<IdentityStatusDto, String> {
    let method = minab_fum_ipc::IdentityMethod::from_wire_name(&method)
        .ok_or_else(|| format!("unknown identity method {method}"))?;
    let strategy = minab_fum_ipc::IdentityStrategy::from_wire_name(&strategy)
        .ok_or_else(|| format!("unknown identity strategy {strategy}"))?;
    state.push_log(
        "info",
        "app",
        &format!(
            "Identity provisioning requested: {} via {}",
            method.wire_name(),
            strategy.wire_name()
        ),
    );
    let result = tauri::async_runtime::spawn_blocking(move || {
        identity_status_response(minab_fum_ipc::IdentityAction::Provision {
            method,
            strategy,
        })
    })
    .await
    .map_err(|e| e.to_string())?;
    match &result {
        Ok(status) => state.push_log(
            "info",
            "app",
            status
                .message
                .as_deref()
                .unwrap_or("Identity provisioning finished"),
        ),
        Err(message) => state.push_log("error", "app", message),
    }
    result
}

/// Export all stored identities as a passphrase-encrypted bundle.
#[tauri::command]
async fn identity_export(passphrase: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match identity_request(minab_fum_ipc::IdentityAction::Export { passphrase })? {
            minab_fum_ipc::Response::IdentityExport { bundle } => Ok(bundle),
            _ => Err("unexpected response from the identity service".to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Import an export bundle, replacing same-named identity files.
#[tauri::command]
async fn identity_import(
    bundle: String,
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<IdentityStatusDto, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        identity_status_response(minab_fum_ipc::IdentityAction::Import {
            bundle,
            passphrase,
        })
    })
    .await
    .map_err(|e| e.to_string())?;
    match &result {
        Ok(_) => state.push_log("info", "app", "Identity imported from bundle"),
        Err(message) => state.push_log("error", "app", message),
    }
    result
}

/// Delete every stored identity (WARP + MASQUE accounts).
#[tauri::command]
async fn identity_reset(state: State<'_, AppState>) -> Result<IdentityStatusDto, String> {
    let result = tauri::async_runtime::spawn_blocking(|| {
        identity_status_response(minab_fum_ipc::IdentityAction::Reset)
    })
    .await
    .map_err(|e| e.to_string())?;
    match &result {
        Ok(_) => state.push_log("info", "app", "Identity reset"),
        Err(message) => state.push_log("error", "app", message),
    }
    result
}

/// Install/repair the Windows service via one UAC elevation: runs
/// `minab-fum-service.exe --install` (beside the app exe) with the
/// `runas` verb and waits for its exit code. The app itself never
/// elevates and never writes service registration directly.
#[tauri::command]
fn install_service_elevated() -> Result<String, String> {
    #[cfg(windows)]
    {
        win_elevate::run_service_elevated("--install")
    }
    #[cfg(not(windows))]
    {
        Err("service install is Windows-only".to_string())
    }
}

/// Remove the Windows service via one UAC elevation (`--uninstall`).
#[tauri::command]
fn uninstall_service_elevated() -> Result<String, String> {
    #[cfg(windows)]
    {
        win_elevate::run_service_elevated("--uninstall")
    }
    #[cfg(not(windows))]
    {
        Err("service uninstall is Windows-only".to_string())
    }
}

#[cfg(windows)]
mod win_elevate {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const INFINITE: u32 = 0xFFFF_FFFF;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn run_service_elevated(arg: &str) -> Result<String, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let dir = exe
            .parent()
            .ok_or_else(|| "app exe has no directory".to_string())?;
        let service_exe = dir.join("minab-fum-service.exe");
        if !service_exe.is_file() {
            return Err(format!(
                "{} not found beside the app; reinstall Minab Fum VPN",
                service_exe.display()
            ));
        }
        let verb = wide("runas");
        let file = wide(&service_exe.to_string_lossy());
        let params = wide(arg);
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = (verb.as_ptr());
        info.lpFile = (file.as_ptr());
        info.lpParameters = (params.as_ptr());
        info.nShow = SW_HIDE;
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == windows_sys::Win32::Foundation::ERROR_CANCELLED {
                return Err(
                    "Administrator approval was declined; the service                      was not changed"
                        .to_string(),
                );
            }
            return Err(format!(
                "could not start elevated service helper: Win32 error {code:?}"
            ));
        }
        if info.hProcess.is_null() {
            return Err("elevated helper started without a process handle".into());
        }
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
        }
        let mut exit_code: u32 = 1;
        let ok = unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) };
        unsafe {
            CloseHandle(info.hProcess);
        }
        if ok == 0 {
            return Err("could not read elevated helper exit code".into());
        }
        if exit_code != 0 {
            return Err(format!(
                "service helper {arg} failed with exit code {exit_code}"
            ));
        }
        Ok(format!("service helper {arg} completed"))
    }
}

/// Full settings object: stored values merged over the defaults.
#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Value {
    let mut merged = default_settings();
    for (key, value) in state.read_stored() {
        merged.insert(key, value);
    }
    Value::Object(merged)
}

/// Persist one key immediately (the frontend calls this on every
/// control change). Key namespacing is the frontend's job, matching
/// Android's `profiled()` translation layer.
#[tauri::command]
fn set_setting(
    key: String,
    value: Value,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut stored = state.read_stored();
    if key.ends_with("start_with_windows") {
        if let Some(enabled) = value.as_bool() {
            apply_autostart(enabled)?;
        }
    }
    stored.insert(key.clone(), value);
    state.write_stored(&stored)?;
    // UI-chrome keys would flood the log; everything else is recorded.
    if key != "sections_open" && key != "log_wrap" {
        state.push_log("info", "app", &format!("Setting saved: {key}"));
    }
    Ok(())
}

/// Replace the whole stored object (backup restore).
#[tauri::command]
fn save_settings(settings: Value, state: State<'_, AppState>) -> Result<(), String> {
    let map = match settings {
        Value::Object(map) => map,
        _ => return Err("settings must be a JSON object".to_string()),
    };
    state.write_stored(&map)?;
    state.push_log("info", "app", "Settings restored from backup");
    Ok(())
}

/// Clear every stored value; defaults apply from then on.
#[tauri::command]
fn reset_settings(state: State<'_, AppState>) -> Result<(), String> {
    state.write_stored(&Map::new())?;
    state.push_log("info", "app", "Settings reset to defaults");
    Ok(())
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>) -> Vec<LogEntry> {
    state
        .logs
        .lock()
        .map(|logs| logs.iter().cloned().collect())
        .unwrap_or_default()
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) {
    if let Ok(mut logs) = state.logs.lock() {
        logs.clear();
    }
}

/// Let the frontend record real UI events (navigation, profile or
/// language switches) into the same buffer the Logs screen reads.
#[tauri::command]
fn log_event(level: String, source: String, message: String, state: State<'_, AppState>) {
    let level = match level.as_str() {
        "error" | "warn" | "debug" | "trace" => level.as_str(),
        _ => "info",
    };
    let source = if source == "core" { "core" } else { "app" };
    state.push_log(level, source, &message);
}

/// Delete the saved gateway cache if one exists. Returns how many
/// cache files were removed (0 until the scanner phase writes one) so
/// the UI can report honestly instead of pretending.
#[tauri::command]
fn clear_gateway_cache(state: State<'_, AppState>) -> Result<u32, String> {
    let dir = state
        .config_dir
        .lock()
        .map_err(|_| "settings state poisoned".to_string())?
        .clone()
        .ok_or_else(|| "settings store not ready".to_string())?;
    let mut removed = 0u32;
    for name in ["gateway_cache.json", "gateways.json"] {
        let path = dir.join(name);
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            removed += 1;
        }
    }
    state.push_log(
        "info",
        "app",
        &format!("Gateway cache clear requested ({removed} file(s) removed)"),
    );
    Ok(removed)
}


// ---------- phase 3a: DNS probe + installed apps ----------

fn dns_query_packet() -> Vec<u8> {
    // A query for example.com, RD set (mirrors Android dnsProbeQuery).
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn split_host_port(body: &str, default_port: u16) -> (String, u16) {
    let body = body.trim().trim_end_matches('/');
    if let Some(rest) = body.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match body.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !host.contains(':') => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (body.to_string(), default_port),
    }
}

fn probe_udp(entry: &str) -> bool {
    use std::net::UdpSocket;
    use std::time::Duration;
    let (host, port) = split_host_port(entry, 53);
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(4)));
    if sock.connect((host.as_str(), port)).is_err() { return false; }
    if sock.send(&dns_query_packet()).is_err() { return false; }
    let mut buf = [0u8; 512];
    matches!(sock.recv(&mut buf), Ok(n) if n >= 12)
}

fn probe_dot(entry: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    let body = entry.trim()
        .trim_start_matches("tls://").trim_start_matches("dot://")
        .trim_start_matches("TLS://").trim_start_matches("DOT://");
    let (host, port) = split_host_port(body, 853);
    let Ok(addr) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
        .ok().and_then(|mut i| i.next()).ok_or(()) else { return false };
    let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else { return false };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(connector) = native_tls::TlsConnector::new() else { return false };
    let Ok(mut tls) = connector.connect(&host, stream) else { return false };
    let query = dns_query_packet();
    let mut framed = vec![(query.len() >> 8) as u8, query.len() as u8];
    framed.extend_from_slice(&query);
    if tls.write_all(&framed).is_err() { return false; }
    let mut buf = [0u8; 512];
    matches!(tls.read(&mut buf), Ok(n) if n >= 2)
}

fn probe_doh(entry: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    let raw = entry.trim();
    let url = if raw.to_lowercase().starts_with("doh:") { raw[4..].trim() } else { raw };
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/dns-query".to_string()),
    };
    let (host, port) = split_host_port(authority, 443);
    // base64url of the query, no padding (RFC 8484 GET form).
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let q = dns_query_packet();
    let mut b64 = String::new();
    for chunk in q.chunks(3) {
        let n = chunk.len();
        let v = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        b64.push(B64[(v >> 18) as usize & 63] as char);
        b64.push(B64[(v >> 12) as usize & 63] as char);
        if n > 1 { b64.push(B64[(v >> 6) as usize & 63] as char); }
        if n > 2 { b64.push(B64[v as usize & 63] as char); }
    }
    let sep = if path.contains('?') { '&' } else { '?' };
    let Ok(addr) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
        .ok().and_then(|mut i| i.next()).ok_or(()) else { return false };
    let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else { return false };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(connector) = native_tls::TlsConnector::new() else { return false };
    let Ok(mut tls) = connector.connect(&host, stream) else { return false };
    let req = format!(
        "GET {path}{sep}dns={b64} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).is_err() { return false; }
    let mut buf = [0u8; 256];
    match tls.read(&mut buf) {
        Ok(n) if n > 12 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            head.starts_with("HTTP/1.1 2") || head.starts_with("HTTP/1.0 2")
        }
        _ => false,
    }
}

/// Probe each resolver entry the way Android testDnsServers does:
/// plain = UDP/53, tls:// = DoT/853, https://|doh: = DoH GET.
#[tauri::command]
async fn dns_probe(entries: Vec<String>) -> Vec<bool> {
    tauri::async_runtime::spawn_blocking(move || {
        entries
            .iter()
            .map(|entry| {
                let low = entry.to_lowercase();
                if low.starts_with("tls://") || low.starts_with("dot://") {
                    probe_dot(entry)
                } else if low.starts_with("https://") || low.starts_with("doh:") {
                    probe_doh(entry)
                } else {
                    probe_udp(entry)
                }
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

#[derive(serde::Serialize)]
struct InstalledApp {
    name: String,
    path: String,
}

/// Best-effort installed-program list for the split-tunnel picker:
/// Start Menu shortcuts (all users + current user) plus top-level
/// Program Files folders. The .exe browse dialog covers the rest.
#[tauri::command]
fn list_installed_apps() -> Vec<InstalledApp> {
    let mut apps: Vec<InstalledApp> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(pd) = std::env::var("ProgramData") {
        roots.push(std::path::PathBuf::from(pd).join("Microsoft\\Windows\\Start Menu\\Programs"));
    }
    if let Ok(ad) = std::env::var("APPDATA") {
        roots.push(std::path::PathBuf::from(ad).join("Microsoft\\Windows\\Start Menu\\Programs"));
    }
    fn walk(dir: &std::path::Path, depth: u32, out: &mut Vec<(String, String)>) {
        if depth > 4 { return; }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, depth + 1, out);
            } else if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    out.push((stem.to_string(), path.to_string_lossy().into_owned()));
                }
            }
        }
    }
    let mut found: Vec<(String, String)> = Vec::new();
    for root in &roots {
        walk(root, 0, &mut found);
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(pf) = std::env::var(var) {
            if let Ok(entries) = std::fs::read_dir(&pf) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                            found.push((name.to_string(), path.to_string_lossy().into_owned()));
                        }
                    }
                }
            }
        }
    }
    for (name, path) in found {
        if seen.insert(path.to_lowercase()) {
            apps.push(InstalledApp { name, path });
        }
    }
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps.truncate(600);
    apps
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
// ---------------------------------------------------------------------
// Foxy FxA sign-in window (WebView2 + WebChannel hook). The remote
// FxA origin gets NO Tauri IPC capability: the injected hook forwards
// envelopes via a cancelled `minab-foxy://` iframe navigation, and
// replies are evaluated as script. Captured session token ->
// verified poll -> PKCE code -> OAuth tokens -> service DPAPI store.
// ---------------------------------------------------------------------

fn foxy_random_bytes(len: usize) -> Vec<u8> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let mut buf = vec![0u8; len];
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                len as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return buf;
        }
    }
    // Non-Windows/dev fallback only (never a Windows release path).
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        ^ (std::process::id() as u128) << 64;
    (0..len)
        .map(|i| ((seed >> ((i % 16) * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31))
        .collect()
}

fn foxy_curl(
    method: &str,
    url: &str,
    headers: &[String],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    use std::io::Write;
    let mut cmd = std::process::Command::new("curl.exe");
    cmd.args([
        "-sS",
        "-i",
        "--max-time",
        "30",
        "--connect-timeout",
        "12",
        "-X",
        method,
        "-H",
        "Accept: application/json",
        "-H",
        "Content-Type: application/json",
        "-H",
        "User-Agent: MozillaVPN/2.24.0 (sys:windows)",
    ]);
    for h in headers {
        cmd.args(["-H", h.as_str()]);
    }
    if body.is_some() {
        cmd.args(["--data-binary", "@-"]);
    }
    cmd.arg(url)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("curl: {e}"))?;
    if let (Some(stdin), Some(body)) = (child.stdin.as_mut(), body) {
        let _ = stdin.write_all(body.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl wait: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "curl: no HTTP response".to_string())?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "curl: bad status line".to_string())?;
    Ok((status, resp_body.to_string()))
}

fn foxy_hawk(
    session_token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let nonce = minab_fum_core::foxy::base64url_nopad(&foxy_random_bytes(6));
    minab_fum_core::foxy::hawk_header(
        session_token,
        method,
        "api.accounts.firefox.com",
        443,
        path,
        body,
        ts,
        &nonce,
    )
    .ok_or_else(|| "hawk signing failed".to_string())
}

/// Session token -> OAuth tokens -> service DPAPI store. Blocking;
/// run on a worker thread. Polls verified status like Android.
fn foxy_complete_login(session_token: &str) -> Result<(), String> {
    use minab_fum_core::foxy::*;
    let mut verified = false;
    for _ in 0..100 {
        let hawk = foxy_hawk(session_token, "GET", "/v1/recovery_email/status", None)?;
        let (status, body) = foxy_curl(
            "GET",
            &format!("{FXA_API_BASE}/recovery_email/status"),
            &[format!("Authorization: {hawk}")],
            None,
        )?;
        if status == 200 && parse_verified_status(&body) {
            verified = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    if !verified {
        return Err("Firefox account not verified yet; finish verification and retry".into());
    }
    let verifier = base64url_nopad(&foxy_random_bytes(32));
    let challenge = pkce_challenge(&verifier);
    let state = base64url_nopad(&foxy_random_bytes(16));
    let auth_body = oauth_authorization_body(&state, &challenge);
    let hawk = foxy_hawk(
        session_token,
        "POST",
        "/v1/oauth/authorization",
        Some(&auth_body),
    )?;
    let (status, body) = foxy_curl(
        "POST",
        &format!("{FXA_API_BASE}/oauth/authorization"),
        &[format!("Authorization: {hawk}")],
        Some(&auth_body),
    )?;
    if status != 200 {
        return Err(format!("FxA authorization failed (HTTP {status})"));
    }
    let code = parse_authorization_code(&body, &state)?;
    let token_body = oauth_token_body(&code, &verifier);
    let mut last_err = String::new();
    for url in [FXA_OAUTH_TOKEN_URL, FXA_OAUTH_TOKEN_FALLBACK] {
        match foxy_curl("POST", url, &[], Some(&token_body)) {
            Ok((200, body)) => {
                let tokens = parse_oauth_tokens(&body)?;
                let response = minab_fum_ipc::client::request(
                    minab_fum_ipc::Request::FoxyStoreTokens {
                        access_token: tokens.access_token,
                        refresh_token: tokens.refresh_token,
                        expires_in_secs: tokens.expires_in_secs,
                    },
                )
                .map_err(|e| format!("store Foxy tokens via service: {e}"))?;
                return match response {
                    minab_fum_ipc::Response::Ack => Ok(()),
                    minab_fum_ipc::Response::Error { message, .. } => Err(message),
                    _ => Err("unexpected service response storing Foxy tokens".into()),
                };
            }
            Ok((status, _)) => last_err = format!("FxA token exchange HTTP {status}"),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn foxy_b64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut s = input.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 {
        s.push('=');
    }
    // Small strict decoder (payloads are our own hook's output).
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            return None;
        }
        let n = (val(chunk[0])? << 18)
            | (val(chunk[1])? << 12)
            | (val(chunk[2])? << 6)
            | val(chunk[3])?;
        out.push((n >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[tauri::command]
fn foxy_sign_in(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    use minab_fum_core::foxy::*;
    if app.get_webview_window("foxy-login").is_some() {
        return Ok("already-open".to_string());
    }
    let replies: std::sync::Arc<Mutex<Vec<String>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let replies_nav = replies.clone();
    let app_nav = app.clone();
    let url: tauri::Url = FXA_LOGIN_URL
        .parse()
        .map_err(|e| format!("login url: {e}"))?;
    let window = tauri::WebviewWindowBuilder::new(
        &app,
        "foxy-login",
        tauri::WebviewUrl::External(url),
    )
    .title("Sign in to Firefox")
    .inner_size(480.0, 760.0)
    .user_agent(FXA_LOGIN_USER_AGENT)
    .initialization_script(FXA_WEBCHANNEL_HOOK_JS)
    .on_navigation(move |nav_url| {
        let text = nav_url.as_str();
        if let Some(payload) = text.strip_prefix("minab-foxy://webchannel/") {
            if let Some(bytes) = foxy_b64url_decode(payload) {
                if let Ok(json) = String::from_utf8(bytes) {
                    if let Some(msg) = parse_webchannel(&json) {
                        match &msg.action {
                            WebChannelAction::Reply(data) => {
                                if let Ok(mut q) = replies_nav.lock() {
                                    q.push(webchannel_reply_js(&msg, data));
                                }
                            }
                            WebChannelAction::SessionToken { token, verified } => {
                                if let Ok(mut q) = replies_nav.lock() {
                                    q.push(webchannel_reply_js(
                                        &msg,
                                        &serde_json::json!({ "ok": true }),
                                    ));
                                }
                                if *verified {
                                    let token = token.clone();
                                    let app2 = app_nav.clone();
                                    std::thread::spawn(move || {
                                        let result = foxy_complete_login(&token);
                                        if let Some(state) =
                                            app2.try_state::<AppState>()
                                        {
                                            state.push_log(
                                                if result.is_ok() { "info" } else { "error" },
                                                "app",
                                                &match &result {
                                                    Ok(()) => {
                                                        "Foxy sign-in complete".to_string()
                                                    }
                                                    Err(e) => {
                                                        format!("Foxy sign-in failed: {e}")
                                                    }
                                                },
                                            );
                                        }
                                        if result.is_ok() {
                                            if let Some(w) =
                                                app2.get_webview_window("foxy-login")
                                            {
                                                let _ = w.close();
                                            }
                                        }
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            return false; // cancel bridge navigation
        }
        // Navigation allowlist: FxA/Mozilla hosts only.
        nav_url
            .host_str()
            .map(fxa_host_allowed)
            .unwrap_or(false)
    })
    .build()
    .map_err(|e| format!("open Foxy sign-in window: {e}"))?;
    // Reply pump: evaluate queued WebChannel replies in the page.
    std::thread::spawn(move || loop {
        if window.is_visible().map(|v| !v).unwrap_or(true)
            && app.get_webview_window("foxy-login").is_none()
        {
            break;
        }
        let queued: Vec<String> = replies
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default();
        for js in queued {
            let _ = window.eval(&js);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    state.push_log("info", "app", "Foxy sign-in window opened");
    Ok("opened".to_string())
}

#[tauri::command]
fn foxy_sign_out() -> Result<(), String> {
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::FoxySignOut) {
        Ok(minab_fum_ipc::Response::Ack) => Ok(()),
        Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
        Ok(_) => Err("unexpected service response".into()),
        Err(e) => Err(format!("service unavailable: {e}")),
    }
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            tunnel_status,
            connect_tunnel,
            disconnect_tunnel,
            mtu_scan,
            shard_delay_test,
            service_version,
            install_service_elevated,
            uninstall_service_elevated,
            identity_status,
            identity_provision,
            identity_export,
            identity_import,
            identity_reset,
            get_settings,
            set_setting,
            save_settings,
            reset_settings,
            get_logs,
            clear_logs,
            log_event,
            clear_gateway_cache,
            dns_probe,
            list_installed_apps,
            foxy_sign_in,
            foxy_sign_out
        ])
        .setup(|app| {
            // Settings store: <app config dir>/settings.json.
            let state = app.state::<AppState>();
            match app.path().app_config_dir() {
                Ok(dir) => {
                    let _ = std::fs::create_dir_all(&dir);
                    let file = dir.join("settings.json");
                    let existed = file.exists();
                    if let Ok(mut slot) = state.settings_path.lock() {
                        *slot = Some(file);
                    }
                    if let Ok(mut slot) = state.config_dir.lock() {
                        *slot = Some(dir);
                    }
                    state.push_log(
                        "info",
                        "app",
                        if existed {
                            "Settings loaded from settings.json"
                        } else {
                            "No settings file yet; defaults apply until first change"
                        },
                    );
                }
                Err(e) => {
                    state.push_log(
                        "error",
                        "app",
                        &format!("Could not resolve app config dir: {e}"),
                    );
                }
            }

            // System tray: the Windows equivalent of the Android Quick
            // Settings tile. Stub (Open / Quit); connect and disconnect
            // actions land with the tunnel service.
            let open = MenuItem::with_id(app, "open", "Open Minab Fum VPN", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
            let disconnect =
                MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &connect, &disconnect, &quit])?;

            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("Minab Fum VPN — Not connected")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "connect" => {
                        let state = app.state::<AppState>();
                        let _ = connect_from_settings(&state);
                    }
                    "disconnect" => {
                        let state = app.state::<AppState>();
                        let _ = disconnect_tunnel_inner(&state);
                    }
                    "quit" => app.exit(0),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            tray.build(app)?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Minab Fum VPN");
}

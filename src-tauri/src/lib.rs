#![recursion_limit = "256"]

//! Minab Fum VPN — Tauri application crate.
//!
//! Window + system tray (live status, connect/disconnect, autostart
//! toggle, update check, quit-disconnects), single-instance,
//! close-to-tray, toast notifications on tunnel state transitions,
//! a persisted settings store (`settings.json` in the app config dir,
//! schema mirroring the Android parity checklist §8) and an in-memory
//! app/core log buffer feeding the Logs screen. The tunnel itself is
//! owned by the privileged service; the UI must never claim a
//! connection that the service has not verified (same rule as the
//! Android app).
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
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{
    menu::{CheckMenuItem, CheckMenuItemBuilder, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, State,
};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_notification::NotificationExt;

const MAX_LOG_ENTRIES: usize = 2000;

/// One line in the log buffer shown on the Logs screen. `source` is
/// "app" or "core" (the Android LogTab split); `level` is one of
/// error/warn/info/debug/trace.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub time: String,
    /// Epoch ms, for merging app lines with the service ring in order.
    pub unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

/// Live tray handles, kept so the status watcher can update the
/// tooltip / status line / item enablement in place.
struct TrayHandles {
    tray: TrayIcon,
    status: MenuItem<tauri::Wry>,
    connect: MenuItem<tauri::Wry>,
    disconnect: MenuItem<tauri::Wry>,
    autostart: CheckMenuItem<tauri::Wry>,
}

pub struct AppState {
    settings_path: Mutex<Option<PathBuf>>,
    logs: Mutex<VecDeque<LogEntry>>,
    tray: Mutex<Option<TrayHandles>>,
    /// True only after the tray icon actually built; close-to-tray
    /// must never hide the window into an unreachable app.
    tray_ready: AtomicBool,
    close_notice_shown: AtomicBool,
    update_check_running: AtomicBool,
}

impl AppState {
    fn new() -> Self {
        let state = AppState {
            settings_path: Mutex::new(None),
            logs: Mutex::new(VecDeque::new()),
            tray: Mutex::new(None),
            tray_ready: AtomicBool::new(false),
            close_notice_shown: AtomicBool::new(false),
            update_check_running: AtomicBool::new(false),
        };
        state.push_log("info", "app", "Minab Fum VPN started");
        state
    }

    fn push_log(&self, level: &str, source: &str, message: &str) {
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            let unix_ms = unix_ms_now();
            logs.push_back(LogEntry {
                time: clock_hms(unix_ms),
                unix_ms,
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

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// HH:MM:SS in UTC for an epoch-ms instant (std only, no chrono).
fn clock_hms(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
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
        // Global shell behaviour: closing the main window hides it to
        // the tray instead of quitting (tray Quit disconnects + exits).
        // No settings-screen toggle yet; backup-editable.
        "close_to_tray": true,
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
        "tun_engine": "rust",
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
    /// Calendar-month total from the service accumulator (the single
    /// source; the app no longer keeps its own month counter).
    pub traffic_month_bytes: u64,
    pub traffic_month_key: String,
    pub kill_switch_desired: bool,
    pub kill_switch_enforced: bool,
    pub service_available: bool,
    pub message: Option<String>,
}

fn no_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[tauri::command]
async fn tunnel_status(state: State<'_, AppState>) -> Result<TunnelStatus, String> {
    let svc = tauri::async_runtime::spawn_blocking(minab_fum_ipc::client::status)
        .await
        .map_err(|e| e.to_string())?;
    Ok(match svc {
        Ok(service_status) => status_from_service(service_status),
        Err(_) => status_when_unavailable(&state),
    })
}

fn status_from_service(service_status: minab_fum_ipc::TunnelStatus) -> TunnelStatus {
    let state_name = match service_status.state {
        minab_fum_ipc::TunnelState::Disconnected => "disconnected",
        minab_fum_ipc::TunnelState::Connecting => "connecting",
        minab_fum_ipc::TunnelState::Connected => "connected",
        minab_fum_ipc::TunnelState::Degraded => "degraded",
        minab_fum_ipc::TunnelState::Failed => "failed",
    };
    TunnelStatus {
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
        traffic_month_bytes: service_status.traffic_month_bytes,
        traffic_month_key: service_status.traffic_month_key,
        kill_switch_desired: service_status.kill_switch_desired,
        kill_switch_enforced: service_status.kill_switch_enforced,
        service_available: true,
        message: service_status.message,
    }
}

fn status_when_unavailable(state: &AppState) -> TunnelStatus {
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
        traffic_month_bytes: 0,
        traffic_month_key: String::new(),
        kill_switch_desired: false,
        kill_switch_enforced: false,
        service_available: false,
        message: Some(
            "Minab Fum VPN service is not installed or not running".into(),
        ),
    }
}

/// Status snapshot shared by the tray watcher.
fn current_status(state: &AppState) -> TunnelStatus {
    // Real status from the service when reachable.
    if let Ok(service_status) = minab_fum_ipc::client::status() {
        return status_from_service(service_status);
    }
    status_when_unavailable(state)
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
fn connect_with_config(config: minab_fum_ipc::CoreConfig) -> Result<(), String> {
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::Connect { config }) {
        Ok(minab_fum_ipc::Response::Ack | minab_fum_ipc::Response::Status { .. }) => Ok(()),
        Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("unexpected service reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

fn connect_from_settings(state: &AppState) -> Result<(), String> {
    let config = minab_fum_ipc::config_from_settings(&merged_settings(state));
    connect_with_config(config)?;
    state.push_log("info", "app", "Connect requested");
    Ok(())
}

fn disconnect_tunnel_ipc() -> Result<(), String> {
    match minab_fum_ipc::client::request(minab_fum_ipc::Request::Disconnect) {
        Ok(minab_fum_ipc::Response::Ack | minab_fum_ipc::Response::Status { .. }) => Ok(()),
        Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("unexpected service reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

fn disconnect_tunnel_inner(state: &AppState) -> Result<(), String> {
    disconnect_tunnel_ipc()?;
    state.push_log("info", "app", "Disconnect requested");
    Ok(())
}

#[tauri::command]
async fn connect_tunnel(state: State<'_, AppState>) -> Result<(), String> {
    let config = minab_fum_ipc::config_from_settings(&merged_settings(&state));
    tauri::async_runtime::spawn_blocking(move || connect_with_config(config))
        .await
        .map_err(|e| e.to_string())??;
    state.push_log("info", "app", "Connect requested");
    Ok(())
}

#[tauri::command]
async fn disconnect_tunnel(state: State<'_, AppState>) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(disconnect_tunnel_ipc)
        .await
        .map_err(|e| e.to_string())??;
    state.push_log("info", "app", "Disconnect requested");
    Ok(())
}

// ---------- Start with Windows (autostart) ----------
//
// Per-user Run key, no elevation, no extra dependency. The stored
// command carries `--autostart` so a sign-in launch starts hidden in
// the tray instead of opening the window. `reg.exe` is run with
// CREATE_NO_WINDOW so toggling never flashes a console, and every
// failure is reported honestly: a delete that fails for a reason
// other than "value already absent" is an error, not a silent Ok.

const AUTOSTART_VALUE: &str = "MinabFumVPN";
const AUTOSTART_ARG: &str = "--autostart";
#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// Physical settings key for `key` under `profile` (A = bare).
fn profile_key(profile: u64, key: &str) -> String {
    if profile == 0 {
        key.to_string()
    } else {
        format!("p{profile}_{key}")
    }
}

fn active_profile_of(map: &Map<String, Value>) -> u64 {
    map.get("active_profile")
        .and_then(Value::as_u64)
        .filter(|p| *p <= 3)
        .unwrap_or(0)
}

/// Bool setting for a profile, falling back to the shipped default.
fn profile_bool(map: &Map<String, Value>, profile: u64, key: &str) -> bool {
    map.get(&profile_key(profile, key))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            default_settings()
                .get(key)
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
}

/// Whether the active profile wants start-with-Windows.
fn autostart_desired(state: &AppState) -> bool {
    let stored = state.read_stored();
    profile_bool(&stored, active_profile_of(&stored), "start_with_windows")
}

fn close_to_tray_desired(state: &AppState) -> bool {
    state
        .read_stored()
        .get("close_to_tray")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

#[cfg(windows)]
fn reg_output(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("could not run reg.exe: {e}"))
}

/// The command currently registered in the Run key, if any.
fn autostart_registered_command() -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        let out = reg_output(&["query", RUN_KEY, "/v", AUTOSTART_VALUE])?;
        if !out.status.success() {
            // reg.exe exits non-zero when the value (or key) is absent.
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some((_, rest)) = line.split_once("REG_SZ") {
                let value = rest.trim();
                if !value.is_empty() {
                    return Ok(Some(value.to_string()));
                }
            }
        }
        Ok(None)
    }
    #[cfg(not(windows))]
    {
        Err("start with Windows is Windows-only".into())
    }
}

/// Apply start-with-Windows. Idempotent; also self-heals a stale
/// command (exe moved by an update) because the exact desired
/// command is compared, not just presence.
fn apply_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let desired = format!("\"{}\" {AUTOSTART_ARG}", exe.display());
            if autostart_registered_command()?.as_deref() == Some(desired.as_str()) {
                return Ok(());
            }
            let out = reg_output(&[
                "add", RUN_KEY, "/v", AUTOSTART_VALUE, "/t", "REG_SZ", "/d",
                &desired, "/f",
            ])?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "could not write the Windows Run key: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        } else {
            if autostart_registered_command()?.is_none() {
                return Ok(());
            }
            let out = reg_output(&["delete", RUN_KEY, "/v", AUTOSTART_VALUE, "/f"])?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "could not remove the Windows Run key entry: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("start with Windows is Windows-only".into())
    }
}

/// Make the Run key match the active profile's setting. Used at
/// startup (self-heal after update/restore), on profile switch, and
/// after backup restore / reset, which previously never touched the
/// Run key at all. Errors are logged, never swallowed silently.
fn reconcile_autostart(state: &AppState) {
    let desired = autostart_desired(state);
    match apply_autostart(desired) {
        Ok(()) => state.push_log(
            "info",
            "app",
            if desired {
                "Start with Windows: on (Run key verified)"
            } else {
                "Start with Windows: off (Run key verified)"
            },
        ),
        Err(e) => state.push_log("error", "app", &format!("Start with Windows: {e}")),
    }
}

/// Whether a Run-key entry exists right now (ground truth for the
/// UI, as opposed to the stored setting).
#[tauri::command]
async fn autostart_registered() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(|| Ok(autostart_registered_command()?.is_some()))
        .await
        .map_err(|e| e.to_string())?
}

/// Set start-with-Windows for the active profile: apply first, and
/// only persist when the Run key really changed.
#[tauri::command]
async fn set_autostart(enabled: bool, state: State<'_, AppState>) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || apply_autostart(enabled))
        .await
        .map_err(|e| e.to_string())??;
    let mut stored = state.read_stored();
    let profile = active_profile_of(&stored);
    stored.insert(
        profile_key(profile, "start_with_windows"),
        Value::Bool(enabled),
    );
    state.write_stored(&stored)?;
    state.push_log(
        "info",
        "app",
        if enabled {
            "Start with Windows enabled"
        } else {
            "Start with Windows disabled"
        },
    );
    Ok(())
}


/// MTU auto-scan: ICMP echo with DF set via the system ping
/// (payload = mtu - 28 byte IP/ICMP headers). Returns the
/// recommended tunnel MTU, or an honest error when ICMP is
/// blocked / the path does not answer.
#[tauri::command]
async fn mtu_scan() -> Result<u16, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let probe = |mtu: u16| -> bool {
            let payload = mtu.saturating_sub(28).to_string();
            #[cfg(windows)]
            let args = ["-n", "1", "-w", "600", "-f", "-l", &payload, "1.1.1.1"];
            #[cfg(not(windows))]
            let args = ["-c", "1", "-W", "2", "-M", "do", "-s", &payload, "1.1.1.1"];
            let mut cmd = std::process::Command::new("ping");
            no_window(&mut cmd);
            cmd.args(args)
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
    })
    .await
    .map_err(|e| e.to_string())?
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
async fn service_version() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (protocol_version, service_version) =
            minab_fum_ipc::client::ping().map_err(|e| e.to_string())?;
        if protocol_version != minab_fum_ipc::PROTOCOL_VERSION {
            return Err(format!(
                "service protocol v{protocol_version} does not match app v{}; reinstall/repair the service",
                minab_fum_ipc::PROTOCOL_VERSION
            ));
        }
        Ok(service_version)
    })
    .await
    .map_err(|e| e.to_string())?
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
async fn install_service_elevated() -> Result<String, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| win_elevate::run_service_elevated("--install"))
            .await
            .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        Err("service install is Windows-only".to_string())
    }
}

/// Remove the Windows service via one UAC elevation (`--uninstall`).
#[tauri::command]
async fn uninstall_service_elevated() -> Result<String, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| win_elevate::run_service_elevated("--uninstall"))
            .await
            .map_err(|e| e.to_string())?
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
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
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
    if key == "active_profile" {
        // Autostart is per-profile in settings but global in Windows:
        // switching profile must re-apply that profile's choice.
        if let Some(profile) = value.as_u64().filter(|p| *p <= 3) {
            apply_autostart(profile_bool(&stored, profile, "start_with_windows"))?;
        }
    } else if let Some(enabled) = value.as_bool() {
        // Only the active profile's toggle touches the Run key; a
        // background profile's value is stored and applied when that
        // profile becomes active.
        let owner = if key == "start_with_windows" {
            Some(0)
        } else {
            key.strip_prefix('p')
                .and_then(|rest| rest.strip_suffix("_start_with_windows"))
                .and_then(|n| n.parse::<u64>().ok())
        };
        if owner == Some(active_profile_of(&stored)) {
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

/// Keys that must never enter/leave via a settings backup: secrets
/// (DNS-tunnel key, custom-exit configs carry credentials, manual
/// bridges can carry passwords) and transient/learned state (the
/// service owns the monthly traffic total). Checked on the base key,
/// so every profile's copy (`p1_…` etc.) is covered.
fn is_backup_excluded_key(key: &str) -> bool {
    let base = match key.strip_prefix('p') {
        Some(rest) if rest.len() > 2 && rest.as_bytes()[1] == b'_' => &rest[2..],
        _ => key,
    };
    matches!(
        base,
        "identity_stored"
            | "sections_open"
            | "auto_scan_done"
            | "traffic_month_bytes"
            | "traffic_month_key"
            | "dns_tunnel_key"
            | "tor_manual_bridges"
    ) || base.starts_with("warp_exit_custom_")
        || ["password", "secret", "token", "credential", "private_key"]
            .iter()
            .any(|word| base.contains(word))
}

/// Validate a restored backup before it touches disk: known keys
/// only (defaults + frontend-only keys, each optionally profiled),
/// value type matching the default, sane scalars. Secret/transient
/// keys are stripped, not imported. Returns the clean map.
fn validate_restore(settings: Value) -> Result<Map<String, Value>, String> {
    let map = match settings {
        Value::Object(map) => map,
        _ => return Err("settings must be a JSON object".to_string()),
    };
    // Frontend-only defaults (src/settings.ts) absent from Rust defaults.
    let extra: &[(&str, &str)] = &[
        ("split_apps", "string"), ("mtu_masque", "number"),
        ("mtu_wireguard", "number"), ("mtu_wow", "number"),
        ("mtu_psiphon", "number"), ("mtu_tor", "number"),
        ("mtu_foxy", "number"), ("mtu_shard", "number"),
        ("mtu_lantern", "number"),
        ("foxy_mtu", "number"),
        ("warp_exit_mode_masque", "string"),
        ("warp_exit_mode_wireguard", "string"),
        ("warp_exit_mode_wow", "string"),
        ("identity_method", "string"), ("identity_strategy", "string"),
        ("foxy_selected_country", "string"),
        ("foxy_tls_split_mode", "string"),
        ("foxy_multiplex_streams", "number"),
        ("foxy_upstream_proxy_enabled", "boolean"),
        ("close_to_tray", "boolean"),
        ("warp_exit_chain_mode", "string"),
        ("warp_exit_chain_mode_masque", "string"),
        ("warp_exit_chain_mode_wireguard", "string"),
        ("warp_exit_chain_mode_wow", "string"),
    ];
    let defaults = default_settings();
    let type_of = |key: &str| -> Option<&'static str> {
        if let Some(v) = defaults.get(key) {
            return Some(match v {
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::Object(_) => "object",
                _ => "string",
            });
        }
        extra.iter().find(|(k, _)| *k == key).map(|(_, t)| *t)
    };
    let mut clean = Map::new();
    for (key, value) in map {
        if is_backup_excluded_key(&key) {
            continue;
        }
        let base = match key.strip_prefix('p') {
            Some(rest)
                if rest.len() > 2
                    && matches!(rest.as_bytes()[0], b'1'..=b'3')
                    && rest.as_bytes()[1] == b'_' =>
            {
                &rest[2..]
            }
            _ => key.as_str(),
        };
        let Some(expected) = type_of(base) else {
            return Err(format!("unknown settings key: {key}"));
        };
        let ok = match expected {
            "boolean" => value.is_boolean(),
            "number" => value.as_f64().is_some_and(|n| n.is_finite()),
            "string" => value.as_str().is_some_and(|v| v.len() <= 65_536),
            _ => value.as_object().is_some_and(|o| {
                o.values().all(Value::is_boolean)
            }),
        };
        if !ok {
            return Err(format!("invalid value for settings key: {key}"));
        }
        if key == "active_profile"
            && !value.as_u64().is_some_and(|n| n <= 3)
        {
            return Err("invalid active_profile".to_string());
        }
        clean.insert(key, value);
    }
    if clean.is_empty() {
        return Err("not a settings backup".to_string());
    }
    Ok(clean)
}

/// Replace the whole stored object (backup restore).
#[tauri::command]
fn save_settings(settings: Value, state: State<'_, AppState>) -> Result<(), String> {
    let mut map = validate_restore(settings)?;
    // Backups never carry secrets, so restore must not wipe the
    // ones already stored on this machine.
    for (key, value) in state.read_stored() {
        let base = key
            .strip_prefix('p')
            .filter(|r| r.len() > 2 && r.as_bytes()[1] == b'_')
            .map(|r| &r[2..])
            .unwrap_or(&key);
        let secret = matches!(base, "dns_tunnel_key" | "tor_manual_bridges")
            || base.starts_with("warp_exit_custom_");
        if secret {
            map.entry(key).or_insert(value);
        }
    }
    state.write_stored(&map)?;
    // A restored backup may flip start-with-Windows; the Run key
    // must follow or the toggle would lie.
    reconcile_autostart(&state);
    state.push_log("info", "app", "Settings restored from backup");
    Ok(())
}

/// Clear every stored value; defaults apply from then on.
#[tauri::command]
fn reset_settings(state: State<'_, AppState>) -> Result<(), String> {
    state.write_stored(&Map::new())?;
    // Defaults have start-with-Windows off: remove any Run entry.
    reconcile_autostart(&state);
    state.push_log("info", "app", "Settings reset to defaults");
    Ok(())
}

/// App buffer merged with the service ring (Core tab): service/core
/// lines live only in the service, so without this the Core tab was
/// empty. Service absent = app lines only, honestly.
#[tauri::command]
async fn get_logs(state: State<'_, AppState>) -> Result<Vec<LogEntry>, String> {
    let mut entries: Vec<LogEntry> = state
        .logs
        .lock()
        .map(|logs| logs.iter().cloned().collect())
        .unwrap_or_default();
    let svc_logs = tauri::async_runtime::spawn_blocking(|| {
        minab_fum_ipc::client::logs_filtered(0, None, None, None, 0)
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Ok((service, _, _, _)) = svc_logs {
        entries.extend(service.into_iter().map(|e| LogEntry {
            time: clock_hms(e.unix_ms),
            unix_ms: e.unix_ms,
            level: e.level,
            source: e.source,
            message: e.message,
        }));
        entries.sort_by_key(|e| e.unix_ms);
    }
    Ok(entries)
}

#[tauri::command]
async fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(mut logs) = state.logs.lock() {
        logs.clear();
    }
    // Clear the service ring too, or Core lines reappear next poll.
    let _ = tauri::async_runtime::spawn_blocking(|| {
        minab_fum_ipc::client::request(minab_fum_ipc::Request::ClearLogs)
    })
    .await;
    Ok(())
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

/// Clear saved gateways via the service: the real cache is the
/// engine's `*-lastconn.toml` beside the identity in the service
/// data dir, not files in the app config dir. The service refuses
/// while connected; that error (and service-absent) is surfaced.
#[tauri::command]
async fn clear_gateway_cache(state: State<'_, AppState>) -> Result<u32, String> {
    let removed = tauri::async_runtime::spawn_blocking(|| {
        minab_fum_ipc::client::clear_gateway_cache().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    state.push_log(
        "info",
        "app",
        &format!("Saved gateways cleared ({removed} file(s) removed)"),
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
async fn list_installed_apps() -> Vec<InstalledApp> {
    tauri::async_runtime::spawn_blocking(list_installed_apps_blocking)
        .await
        .unwrap_or_default()
}

fn list_installed_apps_blocking() -> Vec<InstalledApp> {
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
    no_window(&mut cmd);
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

/// Foxy screen state from the service (sign-in / quota /
/// country ping). Blocking network work in the service, so it
/// runs on a blocking thread here.
#[tauri::command]
async fn foxy_status() -> Result<minab_fum_ipc::FoxyStatus, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match minab_fum_ipc::client::request(minab_fum_ipc::Request::FoxyStatus) {
            Ok(minab_fum_ipc::Response::Foxy { status }) => Ok(status),
            Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
            Ok(_) => Err("unexpected service response".into()),
            Err(e) => Err(format!("service unavailable: {e}")),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn shard_nodes_request(
    action: minab_fum_ipc::ShardNodesAction,
) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match minab_fum_ipc::client::request(minab_fum_ipc::Request::ShardNodes { action }) {
            Ok(minab_fum_ipc::Response::ShardNodes { status }) => Ok(status),
            Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
            Ok(_) => Err("unexpected service response".into()),
            Err(e) => Err(format!("service unavailable: {e}")),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn shard_nodes_status() -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    shard_nodes_request(minab_fum_ipc::ShardNodesAction::Status).await
}

#[tauri::command]
async fn shard_import_nodes(text: String) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    // One IPC frame is capped at 1 MiB; refuse here with a clear
    // message instead of a framing error.
    if text.len() > 900_000 {
        return Err("import text is too large (over ~900 KB); split the node list".into());
    }
    shard_nodes_request(minab_fum_ipc::ShardNodesAction::Import { text }).await
}

#[tauri::command]
async fn shard_clear_import() -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    shard_nodes_request(minab_fum_ipc::ShardNodesAction::ClearImport).await
}

#[tauri::command]
async fn shard_set_subscription(
    url: Option<String>,
) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    shard_nodes_request(minab_fum_ipc::ShardNodesAction::SetSubscription { url }).await
}

#[tauri::command]
async fn shard_update_nodes() -> Result<minab_fum_ipc::ShardNodesStatus, String> {
    shard_nodes_request(minab_fum_ipc::ShardNodesAction::Update).await
}

/// Psiphon picker regions (bundled merged with the live list
/// the service persisted from `AvailableEgressRegions`).
#[tauri::command]
async fn psiphon_regions() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match minab_fum_ipc::client::request(minab_fum_ipc::Request::PsiphonRegions) {
            Ok(minab_fum_ipc::Response::PsiphonRegions { regions, .. }) => Ok(regions),
            Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
            Ok(_) => Err("unexpected service response".into()),
            Err(e) => Err(format!("service unavailable: {e}")),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn foxy_sign_out() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| {
        match minab_fum_ipc::client::request(minab_fum_ipc::Request::FoxySignOut) {
            Ok(minab_fum_ipc::Response::Ack) => Ok(()),
            Ok(minab_fum_ipc::Response::Error { message, .. }) => Err(message),
            Ok(_) => Err("unexpected service response".into()),
            Err(e) => Err(format!("service unavailable: {e}")),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------- Shell: tray, notifications, window behaviour, updates ----------

/// Toast notification; failures are logged, never fatal. On Windows
/// an unpackaged/dev build may land in Action Center without a
/// banner (the installed build's Start Menu shortcut is what makes
/// toasts reliable) — the log line keeps that honest.
fn notify(app: &AppHandle, title: &str, body: &str) {
    if let Err(e) = app.notification().builder().title(title).body(body).show() {
        if let Some(state) = app.try_state::<AppState>() {
            state.push_log("warn", "app", &format!("Notification failed: {e}"));
        }
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or(false);
        let minimized = window.is_minimized().unwrap_or(false);
        if visible && !minimized {
            let _ = window.hide();
        } else {
            show_main_window(app);
        }
    }
}

/// One-line human status for the tray menu / tooltip.
fn status_label(status: &TunnelStatus) -> String {
    if !status.service_available {
        return "Service not running".to_string();
    }
    match status.state.as_str() {
        "connected" => {
            let mut label = format!("Connected — {}", status.protocol);
            if let Some(country) = &status.exit_country {
                label.push_str(&format!(" ({country})"));
            } else if let Some(ip) = &status.exit_ip {
                label.push_str(&format!(" ({ip})"));
            }
            label
        }
        "connecting" => format!("Connecting — {}…", status.protocol),
        "degraded" => format!("Connection degraded — {}", status.protocol),
        "failed" => "Connection failed".to_string(),
        _ => "Not connected".to_string(),
    }
}

/// Push the current status into the tray (tooltip, status line,
/// Connect/Disconnect enablement, autostart check) and return it.
fn refresh_tray(app: &AppHandle) -> TunnelStatus {
    let state = app.state::<AppState>();
    let status = current_status(&state);
    if let Ok(guard) = state.tray.lock() {
        if let Some(handles) = guard.as_ref() {
            let label = status_label(&status);
            let _ = handles.status.set_text(&label);
            let _ = handles
                .tray
                .set_tooltip(Some(format!("Minab Fum VPN — {label}")));
            let _ = handles.connect.set_enabled(
                status.service_available
                    && matches!(status.state.as_str(), "disconnected" | "failed"),
            );
            let _ = handles.disconnect.set_enabled(matches!(
                status.state.as_str(),
                "connected" | "connecting" | "degraded"
            ));
            // Keeps the tray check in sync with the settings screen.
            let _ = handles.autostart.set_checked(autostart_desired(&state));
        }
    }
    status
}

/// Background watcher: refreshes the tray every few seconds and
/// toasts on tunnel state transitions (not on the first observation,
/// so launching while already connected stays quiet). The IPC call
/// is the same blocking one the UI polls with; it runs here, off the
/// UI thread.
fn spawn_status_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let mut previous: Option<String> = None;
        loop {
            let status = refresh_tray(&app);
            if let Some(prev) = &previous {
                if *prev != status.state {
                    match status.state.as_str() {
                        "connected" => {
                            notify(&app, "Minab Fum VPN connected", &status_label(&status))
                        }
                        "failed" => notify(
                            &app,
                            "Minab Fum VPN connection failed",
                            status
                                .message
                                .as_deref()
                                .unwrap_or("The tunnel could not be established."),
                        ),
                        "degraded" if prev == "connected" || prev == "connecting" => notify(
                            &app,
                            "Minab Fum VPN connection degraded",
                            "The tunnel is up but the data plane is unhealthy.",
                        ),
                        "disconnected"
                            if matches!(
                                prev.as_str(),
                                "connected" | "connecting" | "degraded"
                            ) =>
                        {
                            notify(&app, "Minab Fum VPN disconnected", "The tunnel is down.")
                        }
                        _ => {}
                    }
                }
            }
            previous = Some(status.state.clone());
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
    });
}

fn set_autostart_inner(state: &AppState, enabled: bool) -> Result<(), String> {
    apply_autostart(enabled)?;
    let mut stored = state.read_stored();
    let profile = active_profile_of(&stored);
    stored.insert(
        profile_key(profile, "start_with_windows"),
        Value::Bool(enabled),
    );
    state.write_stored(&stored)?;
    state.push_log(
        "info",
        "app",
        if enabled {
            "Start with Windows enabled"
        } else {
            "Start with Windows disabled"
        },
    );
    Ok(())
}

/// Tray actions run on worker threads: IPC and reg.exe block, and
/// the menu handler runs on the UI thread. Errors toast + log
/// instead of vanishing (the old handlers discarded them).
fn tray_connect(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        if let Err(e) = connect_from_settings(&state) {
            state.push_log("error", "app", &format!("Tray connect failed: {e}"));
            notify(&app, "Connect failed", &e);
        }
        refresh_tray(&app);
    });
}

fn tray_disconnect(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        if let Err(e) = disconnect_tunnel_inner(&state) {
            state.push_log("error", "app", &format!("Tray disconnect failed: {e}"));
            notify(&app, "Disconnect failed", &e);
        }
        refresh_tray(&app);
    });
}

fn tray_toggle_autostart(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let enabled = !autostart_desired(&state);
        if let Err(e) = set_autostart_inner(&state, enabled) {
            state.push_log("error", "app", &format!("Autostart toggle failed: {e}"));
            notify(&app, "Start with Windows failed", &e);
        }
        // Reverts the native check mark too if the toggle failed.
        refresh_tray(&app);
    });
}

fn dialog_info(app: &AppHandle, title: &str, body: &str, kind: MessageDialogKind) {
    // Worker-thread only: blocking_show on the UI thread would freeze it.
    app.dialog()
        .message(body)
        .title(title)
        .kind(kind)
        .buttons(MessageDialogButtons::Ok)
        .blocking_show();
}

fn dialog_ask(app: &AppHandle, title: &str, body: &str, ok: &str, cancel: &str) -> bool {
    app.dialog()
        .message(body)
        .title(title)
        .buttons(MessageDialogButtons::OkCancelCustom(
            ok.to_string(),
            cancel.to_string(),
        ))
        .blocking_show()
}

/// Tray Quit means quit: disconnect first (closing the window is
/// the "keep running in the background" gesture). If disconnect
/// fails the user decides, with the failure stated plainly.
fn tray_quit(app: AppHandle) {
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let status = current_status(&state);
        if matches!(
            status.state.as_str(),
            "connected" | "connecting" | "degraded"
        ) {
            if let Err(e) = disconnect_tunnel_inner(&state) {
                state.push_log("error", "app", &format!("Quit disconnect failed: {e}"));
                let quit_anyway = dialog_ask(
                    &app,
                    "Disconnect failed",
                    &format!(
                        "Disconnecting failed: {e}\n\nQuit anyway? The service \
                         and any kill switch keep running without the app window."
                    ),
                    "Quit anyway",
                    "Stay",
                );
                if !quit_anyway {
                    return;
                }
            }
        }
        state.push_log("info", "app", "Quitting from tray");
        app.exit(0);
    });
}

// ---------- Updates (GitHub releases) ----------
//
// The check runs in Rust (the webview fetch + window.open flow could
// not reliably open a browser). Install is deliberately narrow: the
// frontend/tray can only ask for "the latest release of this repo" —
// no caller-supplied URL is ever downloaded or executed, asset and
// release URLs must carry this repo's prefix, and the downloaded
// size must match the release metadata. There is no published
// checksum/signature to verify against yet (unsigned builds), so
// the confirmation dialog says so instead of implying otherwise.

const UPDATE_REPO: &str = "meiyou313/Minab-Fum-VPN";

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
}

fn parse_version(version: &str) -> Vec<u64> {
    version
        .trim()
        .trim_start_matches('v')
        .split('.')
        .map(|part| {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().unwrap_or(0)
        })
        .collect()
}

fn is_newer_version(remote: &str, current: &str) -> bool {
    let a = parse_version(remote);
    let b = parse_version(current);
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

fn curl_program() -> &'static str {
    if cfg!(windows) {
        "curl.exe"
    } else {
        "curl"
    }
}

fn http_get(url: &str) -> Result<(u16, String), String> {
    let mut cmd = std::process::Command::new(curl_program());
    no_window(&mut cmd);
    let out = cmd
        .args([
            "-sS",
            "-i",
            "--max-time",
            "30",
            "--connect-timeout",
            "12",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            concat!("User-Agent: MinabFumVPN/", env!("CARGO_PKG_VERSION")),
            url,
        ])
        .output()
        .map_err(|e| format!("could not run curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| {
            let err = String::from_utf8_lossy(&out.stderr);
            format!("update check got no HTTP response ({})", err.trim())
        })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "update check got a bad HTTP status line".to_string())?;
    Ok((status, body.to_string()))
}

/// Pick the Windows installer asset: NSIS setup .exe first, then any
/// .exe, then .msi. URLs outside this repo's release downloads are
/// refused outright.
fn pick_installer_asset(release: &Value) -> Option<(String, String, Option<u64>)> {
    let prefix = format!("https://github.com/{UPDATE_REPO}/releases/download/");
    let assets = release.get("assets")?.as_array()?;
    let mut candidates: Vec<(u8, String, String, Option<u64>)> = Vec::new();
    for asset in assets {
        let (Some(name), Some(url)) = (
            asset.get("name").and_then(Value::as_str),
            asset.get("browser_download_url").and_then(Value::as_str),
        ) else {
            continue;
        };
        let (name, url) = (name.to_string(), url.to_string());
        if !url.starts_with(prefix.as_str()) {
            continue;
        }
        let lower = name.to_lowercase();
        let rank = if lower.ends_with(".exe") && lower.contains("setup") {
            0
        } else if lower.ends_with(".exe") {
            1
        } else if lower.ends_with(".msi") {
            2
        } else {
            continue;
        };
        candidates.push((rank, name, url, asset.get("size").and_then(Value::as_u64)));
    }
    candidates.sort_by_key(|c| c.0);
    candidates
        .into_iter()
        .next()
        .map(|(_, name, url, size)| (name, url, size))
}

fn fetch_update_info() -> Result<UpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let (status, body) = http_get(&format!(
        "https://api.github.com/repos/{UPDATE_REPO}/releases/latest"
    ))?;
    if status == 404 {
        return Err("No published release found yet for Minab Fum VPN.".to_string());
    }
    if status == 403 {
        return Err(
            "GitHub rate-limited the update check; try again in a few minutes.".to_string(),
        );
    }
    if status != 200 {
        return Err(format!("Update check failed (GitHub HTTP {status})."));
    }
    let release: Value =
        serde_json::from_str(&body).map_err(|e| format!("bad release data: {e}"))?;
    let tag = release
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "latest release has no version tag".to_string())?;
    let latest = tag.trim_start_matches('v').to_string();
    let repo_prefix = format!("https://github.com/{UPDATE_REPO}/");
    let release_url = release
        .get("html_url")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with(repo_prefix.as_str()))
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{UPDATE_REPO}/releases"));
    let (asset_name, asset_url, asset_size) = match pick_installer_asset(&release) {
        Some((name, url, size)) => (Some(name), Some(url), size),
        None => (None, None, None),
    };
    Ok(UpdateInfo {
        update_available: is_newer_version(&latest, &current),
        current_version: current,
        latest_version: latest,
        release_url,
        asset_name,
        asset_url,
        asset_size,
    })
}

fn sanitize_asset_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("update.exe");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "update.exe".to_string()
    } else {
        cleaned
    }
}

fn open_url(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("could not open browser: {e}"))
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("only https URLs may be opened".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || open_url(&url))
        .await
        .map_err(|e| e.to_string())?
}

/// Download the installer, verify its size, disconnect (after the
/// download, so a filtered network can use the tunnel to fetch it),
/// then launch the installer. The caller exits the app right after
/// so the installer can replace the running exe.
fn download_and_launch_installer(app: &AppHandle, info: &UpdateInfo) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = (app, info);
        Err("in-app update install is Windows-only; use the release page".into())
    }
    #[cfg(windows)]
    {
        let url = info
            .asset_url
            .as_deref()
            .ok_or_else(|| "the latest release has no Windows installer asset".to_string())?;
        let name = sanitize_asset_name(info.asset_name.as_deref().unwrap_or("update.exe"));
        let dir = std::env::temp_dir().join("MinabFumVPN-update");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(&name);
        let state = app.state::<AppState>();
        state.push_log(
            "info",
            "app",
            &format!("Downloading update {} ({name})", info.latest_version),
        );
        let mut cmd = std::process::Command::new(curl_program());
        no_window(&mut cmd);
        let out = cmd
            .args([
                "-L",
                "--fail",
                "-sS",
                "--max-time",
                "900",
                "--connect-timeout",
                "20",
                "-o",
            ])
            .arg(&path)
            .arg(url)
            .output()
            .map_err(|e| format!("could not run curl: {e}"))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&path);
            return Err(format!(
                "update download failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size < 1_000_000 {
            let _ = std::fs::remove_file(&path);
            return Err(format!(
                "downloaded installer is suspiciously small ({size} bytes); not running it"
            ));
        }
        if let Some(expected) = info.asset_size {
            if size != expected {
                let _ = std::fs::remove_file(&path);
                return Err(format!(
                    "downloaded installer size {size} does not match the release \
                     ({expected} bytes); not running it"
                ));
            }
        }
        // Best-effort disconnect so the installer can replace the
        // service; a failure here is logged, the installer's own
        // hooks are the backstop.
        let status = current_status(&state);
        if matches!(
            status.state.as_str(),
            "connected" | "connecting" | "degraded"
        ) {
            if let Err(e) = disconnect_tunnel_inner(&state) {
                state.push_log(
                    "warn",
                    "app",
                    &format!("Pre-update disconnect failed: {e}"),
                );
            }
        }
        std::process::Command::new(&path)
            .spawn()
            .map_err(|e| format!("could not launch the installer: {e}"))?;
        state.push_log("info", "app", "Update installer launched; exiting");
        // Give the installer a head start (UAC/welcome) so this
        // process has exited and unlocked its exe before the
        // installer tries to replace it; the caller exits next.
        std::thread::sleep(std::time::Duration::from_millis(800));
        Ok(())
    }
}

/// Full tray update flow (worker thread): check, confirm with the
/// unsigned-installer caveat stated, download + install or open the
/// release page. Every outcome is surfaced; nothing fails silently.
fn tray_check_updates(app: AppHandle) {
    let state = app.state::<AppState>();
    if state.update_check_running.swap(true, Ordering::SeqCst) {
        notify(&app, "Update check", "An update check is already running.");
        return;
    }
    std::thread::spawn(move || {
        let result = (|| -> Result<(), String> {
            let info = fetch_update_info()?;
            if !info.update_available {
                dialog_info(
                    &app,
                    "Minab Fum VPN is up to date",
                    &format!("You are on version {}.", info.current_version),
                    MessageDialogKind::Info,
                );
                return Ok(());
            }
            if info.asset_url.is_some() {
                let install = dialog_ask(
                    &app,
                    "Update available",
                    &format!(
                        "Minab Fum VPN {} has been released. You are on {}.\n\n\
                         Download and install it now? The installer is not \
                         code-signed yet, so Windows SmartScreen may warn; \
                         the download size is checked against the release.",
                        info.latest_version, info.current_version
                    ),
                    "Download and install",
                    "Later",
                );
                if install {
                    download_and_launch_installer(&app, &info)?;
                    app.exit(0);
                }
            } else {
                let open = dialog_ask(
                    &app,
                    "Update available",
                    &format!(
                        "Minab Fum VPN {} has been released. You are on {}.\n\n\
                         This release has no Windows installer asset; open \
                         the release page instead?",
                        info.latest_version, info.current_version
                    ),
                    "Open release page",
                    "Later",
                );
                if open {
                    open_url(&info.release_url)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let state = app.state::<AppState>();
            state.push_log("error", "app", &format!("Update check failed: {e}"));
            dialog_info(&app, "Update check failed", &e, MessageDialogKind::Error);
        }
        app.state::<AppState>()
            .update_check_running
            .store(false, Ordering::SeqCst);
    });
}

/// Latest-release info for the settings screen (replaces the
/// webview fetch; the frontend still needs wiring to this command).
#[tauri::command]
async fn check_for_updates() -> Result<UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(fetch_update_info)
        .await
        .map_err(|e| e.to_string())?
}

/// Download + launch the latest installer, then exit so it can
/// replace the running exe. Takes no URL: it re-fetches the latest
/// release itself, so the webview cannot point it elsewhere.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let info = fetch_update_info()?;
        if !info.update_available {
            return Err(format!(
                "already up to date (version {})",
                info.current_version
            ));
        }
        if info.asset_url.is_none() {
            return Err(format!(
                "the latest release has no Windows installer; see {}",
                info.release_url
            ));
        }
        download_and_launch_installer(&app2, &info)
    })
    .await
    .map_err(|e| e.to_string())??;
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod shell_tests {
    use super::*;

    #[test]
    fn version_comparison() {
        assert!(is_newer_version("v0.2.0", "0.1.0"));
        assert!(is_newer_version("0.1.1", "0.1.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
        assert!(is_newer_version("1.0", "0.9.9"));
        assert!(!is_newer_version("0.1.0-beta", "0.1.0"));
    }

    #[test]
    fn asset_pick_prefers_setup_exe_and_rejects_foreign_urls() {
        let release = json!({"assets": [
            {"name": "x.msi", "browser_download_url": "https://github.com/meiyou313/Minab-Fum-VPN/releases/download/v1/x.msi", "size": 3},
            {"name": "evil-setup.exe", "browser_download_url": "https://example.com/evil-setup.exe", "size": 3},
            {"name": "Minab-setup.exe", "browser_download_url": "https://github.com/meiyou313/Minab-Fum-VPN/releases/download/v1/Minab-setup.exe", "size": 42}
        ]});
        let (name, _, size) = pick_installer_asset(&release).unwrap();
        assert_eq!(name, "Minab-setup.exe");
        assert_eq!(size, Some(42));
    }

    #[test]
    fn asset_name_sanitized() {
        assert_eq!(sanitize_asset_name("../../evil.exe"), "evil.exe");
        assert_eq!(sanitize_asset_name("a b.exe"), "a_b.exe");
        assert_eq!(sanitize_asset_name(".."), "update.exe");
    }
}

pub fn run() {
    tauri::Builder::default()
        // Single-instance first (plugin order matters): a second
        // launch focuses the running window instead of opening a
        // second tray icon / racing the settings file. An
        // `--autostart` second launch stays hidden, as intended.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if args.iter().any(|a| a.as_str() == AUTOSTART_ARG || a.as_str() == "--minimized") {
                if let Some(state) = app.try_state::<AppState>() {
                    state.push_log(
                        "info",
                        "app",
                        "Second (autostart) launch ignored; already running",
                    );
                }
            } else {
                show_main_window(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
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
            foxy_sign_out,
            foxy_status,
            shard_nodes_status,
            shard_import_nodes,
            shard_clear_import,
            shard_set_subscription,
            shard_update_nodes,
            psiphon_regions,
            autostart_registered,
            set_autostart,
            check_for_updates,
            install_update,
            open_external_url
        ])
        .on_window_event(|window, event| {
            // Close hides to the tray (background running); tray Quit
            // is the real exit and disconnects. Only when the tray
            // actually built and the setting allows it — otherwise
            // the close proceeds and the app exits normally.
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let Some(state) = app.try_state::<AppState>() else {
                    return;
                };
                if state.tray_ready.load(Ordering::SeqCst) && close_to_tray_desired(&state) {
                    api.prevent_close();
                    let _ = window.hide();
                    state.push_log(
                        "info",
                        "app",
                        "Window closed to tray (tunnel keeps running; \
                         tray Quit disconnects and exits)",
                    );
                    if !state.close_notice_shown.swap(true, Ordering::SeqCst) {
                        notify(
                            app,
                            "Minab Fum VPN is still running",
                            "It stays in the system tray. Use tray Quit to \
                             disconnect and exit.",
                        );
                    }
                }
            }
        })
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

            // Self-heal the Run key (exe moved by an update, backup
            // restored by hand, entry deleted in Task Manager...).
            reconcile_autostart(&state);

            // System tray: the Windows equivalent of the Android Quick
            // Settings tile. Live status line, state-aware
            // Connect/Disconnect, autostart check, update check, and
            // Quit (which disconnects). Left-click toggles the
            // window; right-click opens the menu.
            let status_item =
                MenuItem::with_id(app, "status", "Not connected", false, None::<&str>)?;
            let open = MenuItem::with_id(app, "open", "Open Minab Fum VPN", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "Connect", false, None::<&str>)?;
            let disconnect =
                MenuItem::with_id(app, "disconnect", "Disconnect", false, None::<&str>)?;
            let autostart_item = CheckMenuItemBuilder::with_id(
                "autostart",
                "Start with Windows",
            )
            .checked(autostart_desired(&state))
            .build(app)?;
            let updates =
                MenuItem::with_id(app, "updates", "Check for updates…", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_item,
                    &sep1,
                    &open,
                    &connect,
                    &disconnect,
                    &sep2,
                    &autostart_item,
                    &updates,
                    &quit,
                ],
            )?;

            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Minab Fum VPN — Not connected")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "connect" => tray_connect(app.clone()),
                    "disconnect" => tray_disconnect(app.clone()),
                    "autostart" => tray_toggle_autostart(app.clone()),
                    "updates" => tray_check_updates(app.clone()),
                    "quit" => tray_quit(app.clone()),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            match tray.build(app) {
                Ok(tray_icon) => {
                    if let Ok(mut slot) = state.tray.lock() {
                        *slot = Some(TrayHandles {
                            tray: tray_icon,
                            status: status_item,
                            connect,
                            disconnect,
                            autostart: autostart_item,
                        });
                    }
                    state.tray_ready.store(true, Ordering::SeqCst);
                    spawn_status_watcher(app.handle().clone());
                }
                Err(e) => {
                    // No tray: close-to-tray stays disabled (see
                    // on_window_event) so the app remains reachable
                    // and closable; the failure is on the record.
                    state.push_log("error", "app", &format!("Tray icon failed: {e}"));
                }
            }

            // The window starts hidden (tauri.conf `visible: false`)
            // so a sign-in launch never flashes it; a normal launch
            // shows it now.
            let hidden_launch = std::env::args()
                .any(|a| a == AUTOSTART_ARG || a == "--minimized");
            if hidden_launch {
                state.push_log(
                    "info",
                    "app",
                    "Started hidden in the tray (autostart launch)",
                );
            } else {
                show_main_window(app.handle());
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Minab Fum VPN");
}

#[cfg(test)]
mod restore_tests {
    use super::*;

    #[test]
    fn restore_strips_secrets_and_transient_keys() {
        let clean = validate_restore(json!({
            "default_protocol": "masque",
            "dns_tunnel_key": "sekret",
            "p2_dns_tunnel_key": "sekret2",
            "warp_exit_custom_wireguard": "vless://uuid@host",
            "tor_manual_bridges": "obfs4 1.2.3.4 cert=x",
            "traffic_month_bytes": 123,
            "identity_stored": {"masque": true},
            "p1_mtu_tor": 1400,
        }))
        .unwrap();
        assert_eq!(clean.len(), 2);
        assert!(clean.contains_key("default_protocol"));
        assert!(clean.contains_key("p1_mtu_tor"));
    }

    #[test]
    fn restore_rejects_garbage() {
        assert!(validate_restore(json!({"nope": 1})).is_err());
        assert!(validate_restore(json!({"kill_switch": "yes"})).is_err());
        assert!(validate_restore(json!({"active_profile": 9})).is_err());
        assert!(validate_restore(json!({"dns_tunnel_key": "only-secret"})).is_err());
        assert!(validate_restore(json!([1, 2])).is_err());
    }
}

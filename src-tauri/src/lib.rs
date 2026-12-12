//! Minab Fum VPN — Tauri application crate.
//!
//! Phase 1 scaffold: window + system-tray stub + a status command the UI
//! polls. No tunnel is started yet; the UI must never claim a connection
//! that the core has not verified (same rule as the Android app).

use serde::Serialize;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager,
};

/// Connection state reported to the frontend. Mirrors the Android
/// `TunnelStatus` states; phase 1 only ever reports `Disconnected`.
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
}

#[tauri::command]
fn tunnel_status() -> TunnelStatus {
    TunnelStatus {
        state: "disconnected".into(),
        protocol: "wireguard".into(),
        exit_ip: None,
        exit_country: None,
        latency_ms: None,
        session_secs: 0,
        down_bps: 0,
        up_bps: 0,
        session_down_bytes: 0,
        session_up_bytes: 0,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![tunnel_status])
        .setup(|app| {
            // System tray: the Windows equivalent of the Android Quick
            // Settings tile. Phase 1 is a stub (Open / Quit); connect and
            // disconnect actions land with the tunnel service.
            let open = MenuItem::with_id(app, "open", "Open Minab Fum VPN", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;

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

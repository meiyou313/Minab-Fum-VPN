//! Minab Fum VPN privileged service (stub).
//!
//! On Windows this process will run elevated (installed as a Windows
//! service) and own everything that needs Administrator rights:
//! the Wintun adapter, route table changes, DNS enforcement, the
//! kill switch (WFP/firewall rules) and per-executable split tunneling.
//! The Tauri UI talks to it over a local named pipe; it never elevates
//! the UI itself.
//!
//! Phase 1: placeholder binary so the workspace and CI cover it.

fn main() {
    println!(
        "minab-fum-service {} — stub, tunnel service not implemented yet",
        env!("CARGO_PKG_VERSION")
    );
}

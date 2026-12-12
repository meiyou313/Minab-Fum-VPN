//! Minab Fum VPN privileged service.
//!
//! On Windows this process will run elevated (installed as a Windows
//! service) and own everything that needs Administrator rights:
//! the Wintun adapter, route table changes, DNS enforcement, the
//! kill switch (WFP filters) and per-executable split tunneling.
//! The Tauri UI talks to it over a local named pipe; it never elevates
//! the UI itself.
//!
//! Phase 7 status — implemented: named-pipe IPC server with
//! same-user ACL, Wintun dynamic loader + session PacketIo, IP
//! Helper route/DNS executor with crash-recovery persistence, WFP
//! kill-switch session + watchdog + intent re-arm, SCM
//! install/uninstall + service dispatcher, smoltcp TUN bridge,
//! and the full connect orchestration wiring them together
//! (transport proof -> adapter -> routes/DNS -> bridge -> WFP,
//! reverse rollback, bridge counters in status, network-change
//! recovery, split-tunnel WFP rules; docs/connect-orchestration.md).
//! Still pending (honest errors, no fake success): every engine
//! gap recorded in PARITY.md and real Windows verification.
//! Nothing has run on a real Windows machine yet.

mod chain;
mod routes_win;
mod service_install;
mod win_util;
mod dns_tunnel_transport;
mod lantern_transport;
mod foxy_h2;
mod foxy_transport;
mod shard_transport;
mod identity;
mod netwatch;
mod orchestration;
mod ipc_server;
mod psiphon_transport;
mod supervisor;
mod tor_transport;
mod tun_bridge;
mod killswitch;
mod lan_share;
mod routes;
mod split_tunnel;
mod state;
mod wintun;

use std::io;
use std::process::ExitCode;

use state::ServiceState;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    /// Production: serve the named pipe (Windows service context).
    Service,
    /// Development: serve the same IPC protocol over stdin/stdout.
    Console,
    Install,
    Uninstall,
    Help,
    Version,
    Unknown(String),
}

fn parse_args(args: &[String]) -> Mode {
    // First recognised flag wins; no flag defaults to service mode,
    // which is how the Windows Service Control Manager launches us.
    for arg in args {
        match arg.as_str() {
            "--service" => return Mode::Service,
            "--console" => return Mode::Console,
            "--install" => return Mode::Install,
            "--uninstall" => return Mode::Uninstall,
            "--help" | "-h" => return Mode::Help,
            "--version" | "-V" => return Mode::Version,
            other => return Mode::Unknown(other.to_string()),
        }
    }
    Mode::Service
}

const USAGE: &str = "\
minab-fum-service — privileged service for Minab Fum VPN

USAGE:
    minab-fum-service [--service|--console|--install|--uninstall]

MODES:
    --service     Serve the named-pipe IPC endpoint (default; run by
                  the Windows Service Control Manager, or directly
                  from an elevated console).
    --console     Serve the same IPC protocol (newline-delimited
                  JSON) over stdin/stdout, for development/testing.
    --install     Install as a Windows service (needs Administrator).
    --uninstall   Remove the Windows service (needs Administrator).
    --help        Show this text.
    --version     Show the version.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Mode::Help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Mode::Version => {
            println!("minab-fum-service {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Mode::Unknown(arg) => {
            eprintln!("minab-fum-service: unknown argument {arg:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Mode::Install => match service_install::install() {
            Ok(message) => {
                println!("minab-fum-service: {message}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("minab-fum-service: install failed: {message}");
                ExitCode::FAILURE
            }
        },
        Mode::Uninstall => match service_install::uninstall() {
            Ok(message) => {
                println!("minab-fum-service: {message}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("minab-fum-service: uninstall failed: {message}");
                ExitCode::FAILURE
            }
        },
        Mode::Service => {
            // Crash recovery before accepting connects: roll back a
            // leftover route/DNS plan, re-arm kill-switch intent.
            let state = std::sync::Arc::new(std::sync::Mutex::new(
                ServiceState::new(),
            ));
            {
                let mut executor = routes_win::platform_executor();
                match routes_win::recover_persisted_plan(executor.as_mut()) {
                    Ok(Some(note)) => {
                        if let Ok(mut guard) = state.lock() {
                            guard.log("warn", note);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!(
                        "minab-fum-service: route-plan recovery failed: {e}"
                    ),
                }
            }
            if let Ok(mut guard) = state.lock() {
                guard.recover_kill_switch();
            }
            let serve_state = std::sync::Arc::clone(&state);
            match service_install::run_service_mode(move || {
                ipc_server::run_named_pipe_server(serve_state)
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("minab-fum-service: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Mode::Console => {
            eprintln!(
                "minab-fum-service {} — console IPC mode (newline JSON on stdin/stdout); \
                 WARP-family methods run the vendored core sidecar when present; other methods return NotImplemented",
                env!("CARGO_PKG_VERSION")
            );
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = io::BufReader::new(stdin.lock());
            let mut writer = io::BufWriter::new(stdout.lock());
            let mut state = ServiceState::new();
            match ipc_server::serve_lines(&mut reader, &mut writer, &mut state) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("minab-fum-service: console IPC failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn arg_parsing() {
        assert_eq!(parse_args(&args(&[])), Mode::Service);
        assert_eq!(parse_args(&args(&["--service"])), Mode::Service);
        assert_eq!(parse_args(&args(&["--console"])), Mode::Console);
        assert_eq!(parse_args(&args(&["--install"])), Mode::Install);
        assert_eq!(parse_args(&args(&["--uninstall"])), Mode::Uninstall);
        assert_eq!(parse_args(&args(&["--help"])), Mode::Help);
        assert_eq!(
            parse_args(&args(&["--bogus"])),
            Mode::Unknown("--bogus".to_string())
        );
    }
}

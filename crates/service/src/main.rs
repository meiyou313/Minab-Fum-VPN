//! Minab Fum VPN privileged service.
//!
//! On Windows this process will run elevated (installed as a Windows
//! service) and own everything that needs Administrator rights:
//! the Wintun adapter, route table changes, DNS enforcement, the
//! kill switch (WFP filters) and per-executable split tunneling.
//! The Tauri UI talks to it over a local named pipe; it never elevates
//! the UI itself.
//!
//! Phase 2 status — implemented: IPC protocol handling and the service
//! state machine (exercisable via `--console`), route/DNS transaction
//! logic, kill-switch and split-tunnel filter-spec generation, Wintun
//! adapter state machine. Not yet implemented (honest errors, no fake
//! success): the named-pipe server transport, Wintun DLL loading,
//! route/DNS/WFP OS executors, Windows service install/uninstall, and
//! every tunnel engine (Connect returns `NotImplemented`).

mod chain;
mod dns_tunnel_transport;
mod foxy_transport;
mod shard_transport;
mod identity;
mod ipc_server;
mod psiphon_transport;
mod supervisor;
mod tor_transport;
#[allow(dead_code)]
mod tun_bridge;
// Phase 2: these modules are implemented logic awaiting their OS
// executors; nothing calls them yet, hence allow(dead_code) until the
// connect path wires them in. Their unit tests exercise them.
#[allow(dead_code)]
mod killswitch;
#[allow(dead_code)]
mod routes;
#[allow(dead_code)]
mod split_tunnel;
mod state;
#[allow(dead_code)]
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
                  the Windows Service Control Manager). Not yet
                  implemented: exits with an explanatory error.
    --console     Serve the same IPC protocol (newline-delimited
                  JSON) over stdin/stdout, for development/testing.
    --install     Install as a Windows service. Not yet implemented.
    --uninstall   Remove the Windows service. Not yet implemented.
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
        Mode::Install => {
            eprintln!(
                "minab-fum-service: --install is not implemented yet; \
                 no Windows service was registered. \
                 (Design: docs/service-design.md)"
            );
            ExitCode::from(2)
        }
        Mode::Uninstall => {
            eprintln!(
                "minab-fum-service: --uninstall is not implemented yet; \
                 nothing was removed. (Design: docs/service-design.md)"
            );
            ExitCode::from(2)
        }
        Mode::Service => match ipc_server::run_named_pipe_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("minab-fum-service: {message}");
                ExitCode::FAILURE
            }
        },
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

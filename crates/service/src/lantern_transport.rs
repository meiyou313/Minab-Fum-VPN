//! Lantern service transport (radiance daemon + IPC CLI, or the
//! legacy headless client), split out of dns_tunnel_transport.rs so
//! the Lantern supervision contract can evolve without touching the
//! DNS-tunnel transports. `dns_tunnel_transport` re-exports
//! [`LanternTransport`] for existing callers.
//!
//! Opt-in / permission gate (docs/dns-tunnels.md §Lantern): default
//! installers stage no Lantern binaries, and a missing or partial
//! engine is reported honestly (core `LanternSettings::start_gate`)
//! — never faked, never silently downgraded. Connected requires
//! the shared data-plane probe on the SOCKS port, same as every
//! transport.
//!
//! Fixed-pipe hazard: radiance IPC is `\\.\pipe\Lantern\lantern`
//! with no name option at the pin, so an official Lantern daemon
//! owns the same pipe. If we spawned our daemon anyway it would
//! exit, and a racing CLI call could set/connect/disconnect the
//! *official* daemon. Defences, in order: preflight the pipe
//! directory and refuse to start while the pipe exists; verify our
//! daemon child is alive before and after every CLI step; only run
//! the IPC disconnect on stop when our own radiance daemon is the
//! engine that started and is still alive (never for the legacy
//! headless client, never after our daemon already died).

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use minab_fum_core::lantern::{
    summarize_cli_output, LanternEngine, LanternEnginePresence, LANTERN_CLI_EXE,
    LANTERN_HEADLESS_EXE, LANTERN_SOCKS_PORT, LANTERND_EXE, RADIANCE_ENV_REMOVE,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

use crate::dns_tunnel_transport::{await_data_plane, data_base};

/// Does a `\\.\pipe\` directory entry name denote the radiance IPC
/// pipe? Pipe names may contain backslashes, so the listing shows
/// `Lantern\lantern`; match that exactly (case-insensitive), never
/// a suffix another app could own.
#[cfg(any(windows, test))]
fn pipe_name_matches(name: &str) -> bool {
    name.eq_ignore_ascii_case(r"Lantern\lantern")
}

/// Is the fixed radiance IPC pipe already owned (official Lantern
/// install, or an orphaned daemon of ours)? Listing the pipe
/// directory is non-invasive: opening the pipe would consume an
/// instance of someone else's daemon. Any listing failure returns
/// false — the daemon-alive checks around CLI calls still apply.
fn ipc_pipe_in_use() -> bool {
    #[cfg(windows)]
    {
        match std::fs::read_dir(r"\\.\pipe\") {
            Ok(entries) => entries
                .flatten()
                .any(|entry| pipe_name_matches(&entry.file_name().to_string_lossy())),
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub struct LanternTransport {
    bin_dir: PathBuf,
    data_dir: PathBuf,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
    child: Option<Child>,
    /// Engine that actually started; gates the IPC disconnect on
    /// stop. `None` whenever no engine is running.
    engine: Option<LanternEngine>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
}

impl LanternTransport {
    pub fn new() -> LanternTransport {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        LanternTransport {
            bin_dir: exe_dir.join("engines"),
            // Isolated from any official Lantern install
            // (%ProgramData%\Lantern): our daemon's account/config
            // state lives under MinabFum like every other engine.
            data_dir: data_base().join("lantern"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
            child: None,
            engine: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }

    fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    fn presence(&self) -> LanternEnginePresence {
        LanternEnginePresence {
            daemon: self.bin_dir.join(LANTERND_EXE).is_file(),
            cli: self.bin_dir.join(LANTERN_CLI_EXE).is_file(),
            headless: self.bin_dir.join(LANTERN_HEADLESS_EXE).is_file(),
        }
    }

    /// Run the radiance CLI once with a hard timeout; Ok on exit 0.
    /// Output is captured to `lantern-cli.log` in the data dir (not
    /// discarded) and a bounded summary rides the error, so a failed
    /// set/connect is diagnosable instead of a bare exit code. No
    /// account material is ever passed on CLI argv.
    fn run_cli(&self, cli: &PathBuf, args: &[String], budget: Duration) -> Result<(), String> {
        let log_path = self.data_dir.join("lantern-cli.log");
        let stdout = std::fs::File::create(&log_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());
        let stderr = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());
        let mut child = Command::new(cli)
            .args(args)
            .current_dir(&self.data_dir)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|e| format!("spawn lantern cli: {e}"))?;
        let deadline = Instant::now() + budget;
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break Ok(()),
                Ok(Some(status)) => {
                    break Err(format!("lantern {} exited {status}", args.join(" ")))
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!("lantern {} timed out", args.join(" ")));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(250)),
                Err(e) => break Err(format!("lantern cli wait: {e}")),
            }
        };
        match outcome {
            Ok(()) => Ok(()),
            Err(message) => {
                let summary = std::fs::read_to_string(&log_path)
                    .map(|text| summarize_cli_output(&text))
                    .unwrap_or_default();
                if summary.is_empty() {
                    Err(message)
                } else {
                    Err(format!("{message}: {summary}"))
                }
            }
        }
    }

    fn ensure_daemon_alive(daemon: &mut Child) -> Result<(), String> {
        match daemon.try_wait() {
            Ok(Some(status)) => Err(format!(
                "lanternd exited early ({status}); if official Lantern \
                 is installed its daemon owns the fixed IPC pipe"
            )),
            Ok(None) => Ok(()),
            Err(e) => Err(format!("lanternd wait: {e}")),
        }
    }

    /// Drive daemon IPC until connected: apply smart-routing, then
    /// connect. The daemon needs time to fetch config first, so
    /// retry while our daemon child is alive. Aliveness is checked
    /// before *and after* each CLI call: if our daemon died during
    /// a call, that call may have reached a foreign daemon owning
    /// the fixed pipe, and its success must not be trusted.
    fn cli_connect(
        &self,
        cli: &PathBuf,
        daemon: &mut Child,
        config: &CoreConfig,
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(150);
        // Assigned on every non-returning path below.
        let mut last: String;
        loop {
            Self::ensure_daemon_alive(daemon)?;
            match self.run_cli(cli, &config.lantern.cli_set_argv(), Duration::from_secs(20)) {
                Ok(()) => {
                    Self::ensure_daemon_alive(daemon)?;
                    match self.run_cli(
                        cli,
                        &config.lantern.cli_connect_argv(),
                        Duration::from_secs(90),
                    ) {
                        Ok(()) => {
                            Self::ensure_daemon_alive(daemon)?;
                            return Ok(());
                        }
                        Err(e) => last = e,
                    }
                }
                Err(e) => last = e,
            }
            if Instant::now() >= deadline {
                return Err(last);
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    }
}

impl Default for LanternTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for LanternTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Lantern
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        if self.child.is_some() {
            return Err(TransportError::Failed(
                "Lantern engine already running; stop it before starting again"
                    .to_string(),
            ));
        }
        config.validate().map_err(TransportError::InvalidConfig)?;
        // Opt-in gate: Pro refusal, missing engine (default
        // installers stage none) and partial radiance installs are
        // all honest NotImplemented, classified in core.
        let engine = match config.lantern.start_gate(self.presence()) {
            Ok(engine) => engine,
            Err(gate) => {
                self.state = TransportState::Disconnected;
                return Err(TransportError::NotImplemented(gate.message()));
            }
        };
        self.state = TransportState::Connecting;
        self.message = None;
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        // Refuse a false-positive probe for either engine: the
        // SOCKS port must be free before our engine claims it, or
        // the data-plane probe could prove someone else's proxy.
        if std::net::TcpListener::bind(("127.0.0.1", LANTERN_SOCKS_PORT)).is_err() {
            self.state = TransportState::Failed;
            return Err(TransportError::Failed(format!(
                "Lantern SOCKS port {LANTERN_SOCKS_PORT} already in use"
            )));
        }
        let mut child = match engine {
            LanternEngine::Radiance => {
                if ipc_pipe_in_use() {
                    self.state = TransportState::Failed;
                    return Err(TransportError::Failed(
                        "another Lantern daemon already owns the fixed IPC \
                         pipe (official Lantern install or an orphaned \
                         daemon); close it and retry — Minab Fum will not \
                         drive someone else's Lantern"
                            .to_string(),
                    ));
                }
                let log_dir = self.log_dir();
                for dir in [&self.data_dir, &log_dir] {
                    std::fs::create_dir_all(dir).map_err(|e| {
                        TransportError::Failed(format!(
                            "create lantern dir {}: {e}",
                            dir.display()
                        ))
                    })?;
                }
                let data = self.data_dir.to_string_lossy().to_string();
                let logs = log_dir.to_string_lossy().to_string();
                let mut cmd = Command::new(self.bin_dir.join(LANTERND_EXE));
                cmd.args(config.lantern.daemon_argv(&data, &logs))
                    .current_dir(&self.data_dir);
                for key in RADIANCE_ENV_REMOVE {
                    cmd.env_remove(key);
                }
                for (k, v) in config.lantern.radiance_env(&data, &logs) {
                    cmd.env(k, v);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let mut daemon = cmd.spawn().map_err(|e| {
                    self.state = TransportState::Failed;
                    TransportError::Failed(format!("spawn lanternd: {e}"))
                })?;
                let cli = self.bin_dir.join(LANTERN_CLI_EXE);
                if let Err(e) = self.cli_connect(&cli, &mut daemon, config) {
                    let _ = daemon.kill();
                    let _ = daemon.wait();
                    self.state = TransportState::Failed;
                    return Err(TransportError::Failed(format!("Lantern: {e}")));
                }
                daemon
            }
            LanternEngine::LegacyHeadless => {
                // Legacy flashlight headless client (unverified
                // against today's network; test candidate only).
                let mut cmd = Command::new(self.bin_dir.join(LANTERN_HEADLESS_EXE));
                cmd.args(config.lantern.headless_argv());
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd.spawn().map_err(|e| {
                    self.state = TransportState::Failed;
                    TransportError::Failed(format!("spawn lantern: {e}"))
                })?
            }
        };
        match await_data_plane(&mut child, LANTERN_SOCKS_PORT, Duration::from_secs(180)) {
            Ok((ip, country, latency)) => {
                self.child = Some(child);
                self.engine = Some(engine);
                self.exit_ip = ip;
                self.exit_country = country;
                self.latency_ms = Some(latency);
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                self.engine = None;
                self.state = TransportState::Failed;
                Err(TransportError::Failed(format!("Lantern: {e}")))
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        // Best-effort graceful disconnect over IPC — only when our
        // own radiance daemon started this session and is still
        // alive. For the legacy client, or after our daemon died,
        // a CLI disconnect could reach a foreign daemon owning the
        // fixed pipe; killing our child is the whole stop then.
        let ipc_disconnect = matches!(self.engine, Some(engine) if engine.uses_ipc())
            && self
                .child
                .as_mut()
                .map(|c| matches!(c.try_wait(), Ok(None)))
                .unwrap_or(false);
        if ipc_disconnect {
            let cli = self.bin_dir.join(LANTERN_CLI_EXE);
            if cli.is_file() && self.data_dir.is_dir() {
                let _ = self.run_cli(
                    &cli,
                    &minab_fum_core::lantern::LanternSettings::default()
                        .cli_disconnect_argv(),
                    Duration::from_secs(10),
                );
            }
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.engine = None;
        self.state = TransportState::Disconnected;
        self.message = None;
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        if self.state == TransportState::Connected {
            let dead = self
                .child
                .as_mut()
                .map(|c| matches!(c.try_wait(), Ok(Some(_))))
                .unwrap_or(true);
            if dead {
                self.state = TransportState::Degraded;
                self.message = Some("Lantern daemon exited".to_string());
            }
        }
        TransportStatus {
            state: self.state,
            message: self.message.clone(),
            exit_ip: self.exit_ip.clone(),
            exit_country: self.exit_country.clone(),
            latency_ms: self.latency_ms,
            session_secs: self
                .connected_at
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0),
            ..Default::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transport() -> LanternTransport {
        LanternTransport {
            bin_dir: PathBuf::from("nonexistent-test-dir"),
            data_dir: PathBuf::from("nonexistent-test-dir"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
            child: None,
            engine: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }

    fn lantern_config() -> CoreConfig {
        CoreConfig {
            protocol: Protocol::Lantern,
            ..CoreConfig::default()
        }
    }

    #[test]
    fn lantern_without_engine_is_honest() {
        let mut t = transport();
        match t.start(&lantern_config()) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("opt-in only"), "{msg}");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
        assert_eq!(t.poll_status().state, TransportState::Disconnected);
        assert_eq!(t.engine, None);
    }

    #[test]
    fn lantern_pro_gate_is_honest() {
        let mut t = transport();
        let mut config = lantern_config();
        config.lantern.use_pro_account = true;
        match t.start(&config) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("Pro sign-in is not wired"), "{msg}");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
    }

    #[test]
    fn pipe_name_matching_is_exact() {
        assert!(pipe_name_matches(r"Lantern\lantern"));
        assert!(pipe_name_matches(r"lantern\LANTERN"));
        assert!(!pipe_name_matches("lantern"));
        assert!(!pipe_name_matches(r"Other\Lantern\lantern"));
        assert!(!pipe_name_matches(r"Lantern\lantern2"));
    }

    #[test]
    fn double_start_is_refused_and_stop_clears_engine() {
        let mut t = transport();
        // Any child proves the guard; the test binary with --list
        // exits immediately and is never driven as an engine.
        t.child = Some(
            Command::new(std::env::current_exe().expect("test exe"))
                .arg("--list")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn placeholder child"),
        );
        t.engine = Some(LanternEngine::LegacyHeadless);
        t.state = TransportState::Connected;
        match t.start(&lantern_config()) {
            Err(TransportError::Failed(msg)) => {
                assert!(msg.contains("already running"), "{msg}");
            }
            other => panic!("expected already-running refusal, got {other:?}"),
        }
        // Legacy engine: stop is kill-only, no IPC disconnect, and
        // session state is cleared.
        t.stop().expect("stop");
        assert_eq!(t.engine, None);
        assert_eq!(t.poll_status().state, TransportState::Disconnected);
        assert_eq!(t.poll_status().session_secs, 0);
    }
}

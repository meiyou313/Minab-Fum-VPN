//! Tor transport: supervises `tor.exe` (+ `lyrebird.exe` for
//! pluggable transports) from the official Tor Expert Bundle.
//!
//! Phase 4a. Mirrors upstream Android `TorManager`:
//! - AUTO ladder Direct -> Meek -> obfs4 -> Snowflake (chained over
//!   WARP: Direct -> Meek only), pinned mode = one attempt.
//! - lyrebird is launched manually (managed PT env + CMETHOD parsing),
//!   never via torrc `exec`, preserving `TOR_PT_PROXY` chain behaviour
//!   and avoiding the snowflake/proxy interaction.
//! - Success evidence is `Bootstrapped 100%` **and** a real data-plane
//!   probe through tor's SOCKS port; anything less escalates/fails.
//! - Stall detector: 90 s at the same bootstrap % escalates; absolute
//!   ceilings 150 s (direct) / 300 s (bridge rungs).
//!
//! Honest gaps: the Android SOCKS front (UDP ASSOCIATE + udpgw + DNS
//! interception on 1821) is not implemented yet — the TUN bridge will
//! dial tor's SOCKS 1822 / DNSPort 1823 directly until the front
//! lands, so UDP/QUIC through Tor is not claimed. Binaries are
//! fetched and hash-verified at CI packaging (docs/tor-psiphon.md);
//! absent binaries report `NotImplemented`, never a fake tunnel.
//! Nothing here has run on Windows yet.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minab_fum_core::tor::{
    ladder_for, parse_bootstrap_percent, render_torrc, required_pt_transports, TorMode,
    TorrcParams, BOOTSTRAP_STALL_SECS, PT_HANDSHAKE_SECS, TOR_PROBE_SECS, TOR_SOCKS_PORT,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

use crate::supervisor::{
    classify_log_line, probe_data_plane, spawn_log_reader, LogQueue, ProbeOutcome,
    SYSTEM_ENV_ALLOWLIST,
};

pub const TOR_EXE_NAME: &str = "tor.exe";
pub const LYREBIRD_EXE_NAME: &str = "lyrebird.exe";

/// Where tor/lyrebird and tor state live. Service-resolved only.
#[derive(Debug, Clone)]
pub struct TorPaths {
    pub tor_exe: PathBuf,
    pub lyrebird_exe: PathBuf,
    pub data_dir: PathBuf,
    pub geoip_file: Option<PathBuf>,
    pub geoip6_file: Option<PathBuf>,
}

impl TorPaths {
    pub fn resolve() -> TorPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let tor_dir = exe_dir.join("tor");
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("tor_data"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("tor_data")
            });
        let geoip = tor_dir.join("geoip");
        let geoip6 = tor_dir.join("geoip6");
        TorPaths {
            tor_exe: std::env::var_os("MINAB_FUM_TOR_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| tor_dir.join(TOR_EXE_NAME)),
            lyrebird_exe: std::env::var_os("MINAB_FUM_LYREBIRD_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| tor_dir.join("pluggable_transports").join(LYREBIRD_EXE_NAME)),
            data_dir,
            geoip_file: geoip.is_file().then_some(geoip),
            geoip6_file: geoip6.is_file().then_some(geoip6),
        }
    }
}

/// Parse one lyrebird CMETHOD line:
/// `CMETHOD obfs4 socks5 127.0.0.1:49152`. Pure, tested.
pub fn parse_cmethod(line: &str) -> Option<(String, String)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 4 && fields[0] == "CMETHOD" && fields[2] == "socks5" {
        Some((fields[1].to_string(), fields[3].to_string()))
    } else {
        None
    }
}

pub struct TorTransport {
    paths: TorPaths,
    /// `127.0.0.1:1820` when chained over WARP.
    upstream_socks: Option<String>,
    config: Option<CoreConfig>,
    rungs: VecDeque<TorMode>,
    current_rung: Option<TorMode>,
    tor_child: Option<Child>,
    pt_child: Option<Child>,
    state: TransportState,
    message: Option<String>,
    bootstrap_percent: u32,
    bootstrap_changed_at: Option<Instant>,
    rung_started_at: Option<Instant>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
    last_probe: Option<Instant>,
    logs: LogQueue,
    events: Vec<StatusEvent>,
}

impl TorTransport {
    pub fn new(paths: TorPaths, upstream_socks: Option<String>) -> TorTransport {
        TorTransport {
            paths,
            upstream_socks,
            config: None,
            rungs: VecDeque::new(),
            current_rung: None,
            tor_child: None,
            pt_child: None,
            state: TransportState::Disconnected,
            message: None,
            bootstrap_percent: 0,
            bootstrap_changed_at: None,
            rung_started_at: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
            last_probe: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            events: Vec::new(),
        }
    }

    fn set_state(&mut self, state: TransportState, message: Option<String>) {
        if self.state != state {
            self.state = state;
            self.events.push(StatusEvent::StateChanged { state });
        }
        if message.is_some() {
            self.message = message;
        }
    }

    fn log(&mut self, level: &str, message: String) {
        self.events.push(StatusEvent::Log {
            level: level.to_string(),
            message,
        });
    }

    fn kill_children(&mut self) {
        if let Some(mut child) = self.tor_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = self.pt_child.take() {
            // lyrebird exits on stdin close; kill is the backstop.
            drop(child.stdin.take());
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Launch lyrebird for the transports this rung needs and wait
    /// (bounded) for every CMETHOD registration.
    fn start_pt(&mut self, transports: &[String]) -> TransportResult<Vec<(String, String)>> {
        if transports.is_empty() {
            return Ok(Vec::new());
        }
        if !self.paths.lyrebird_exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "lyrebird {} is not present in this build; no tunnel was started",
                self.paths.lyrebird_exe.display()
            )));
        }
        let pt_state = self.paths.data_dir.join("pt_state");
        std::fs::create_dir_all(&pt_state).map_err(|e| {
            TransportError::Failed(format!("could not create PT state dir: {e}"))
        })?;
        let mut command = Command::new(&self.paths.lyrebird_exe);
        command
            .current_dir(&self.paths.data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            .env("TOR_PT_CLIENT_TRANSPORTS", transports.join(","))
            .env("TOR_PT_STATE_LOCATION", &pt_state)
            .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
            .env("HOME", &self.paths.data_dir);
        if let Some(upstream) = &self.upstream_socks {
            command.env("TOR_PT_PROXY", format!("socks5://{upstream}"));
        }
        for key in SYSTEM_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().map_err(|e| {
            TransportError::Failed(format!("could not start lyrebird: {e}"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TransportError::Failed("lyrebird stdout unavailable".to_string())
        })?;
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "lyrebird");
        }
        // Read CMETHOD lines on a thread; bounded wait below.
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(PT_HANDSHAKE_SECS);
        let mut listeners: Vec<(String, String)> = Vec::new();
        let mut done = false;
        while Instant::now() < deadline && !done {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(line) => {
                    if let Some(pair) = parse_cmethod(&line) {
                        listeners.push(pair);
                    } else if line.starts_with("CMETHODS DONE") {
                        done = true;
                    } else if line.starts_with("CMETHOD-ERROR") || line.starts_with("VERSION-ERROR") {
                        let _ = child.kill();
                        return Err(TransportError::Failed(format!(
                            "lyrebird registration failed: {line}"
                        )));
                    }
                    self.log(classify_log_line(&line), format!("[tor:lyrebird] {line}"));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let missing: Vec<&String> = transports
            .iter()
            .filter(|t| !listeners.iter().any(|(name, _)| name == *t))
            .collect();
        if !done || !missing.is_empty() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportError::Failed(format!(
                "lyrebird did not register all transports {transports:?} within {PT_HANDSHAKE_SECS}s"
            )));
        }
        self.pt_child = Some(child);
        Ok(listeners)
    }

    fn start_rung(&mut self, rung: TorMode) -> TransportResult<()> {
        let config = self
            .config
            .clone()
            .ok_or_else(|| TransportError::Failed("no config recorded".to_string()))?;
        std::fs::create_dir_all(&self.paths.data_dir).map_err(|e| {
            TransportError::Failed(format!("could not create tor data dir: {e}"))
        })?;
        // Stale lock from a crashed tor blocks bootstrap (Android).
        let _ = std::fs::remove_file(self.paths.data_dir.join("lock"));
        if rung == TorMode::Direct {
            // Fresh guard draw for Direct; caches stay warm.
            let state_file = self.paths.data_dir.join("state");
            if let Ok(text) = std::fs::read_to_string(&state_file) {
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.starts_with("Guard "))
                    .collect();
                let _ = std::fs::write(&state_file, kept.join("\n"));
            }
        }
        let transports = required_pt_transports(rung, &config.tor)
            .map_err(TransportError::InvalidConfig)?;
        let listeners = self.start_pt(&transports)?;
        let params = TorrcParams {
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            geoip_file: self
                .paths
                .geoip_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            geoip6_file: self
                .paths
                .geoip6_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            lan_sharing: config.lan_sharing,
            upstream_socks: self.upstream_socks.clone(),
        };
        let torrc = render_torrc(rung, &config.tor, &params, &listeners)
            .map_err(TransportError::InvalidConfig)?;
        let torrc_path = self.paths.data_dir.join("torrc");
        std::fs::write(&torrc_path, torrc).map_err(|e| {
            TransportError::Failed(format!("could not write torrc: {e}"))
        })?;
        let mut command = Command::new(&self.paths.tor_exe);
        command
            .arg("-f")
            .arg(&torrc_path)
            .current_dir(&self.paths.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        for key in SYSTEM_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().map_err(|e| {
            TransportError::Failed(format!(
                "could not start tor {}: {e}",
                self.paths.tor_exe.display()
            ))
        })?;
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, Arc::clone(&self.logs), "tor");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "tor");
        }
        self.tor_child = Some(child);
        self.current_rung = Some(rung);
        self.bootstrap_percent = 0;
        self.bootstrap_changed_at = Some(Instant::now());
        self.rung_started_at = Some(Instant::now());
        self.last_probe = None;
        self.log(
            "info",
            format!("tor rung {} started", rung.wire_name()),
        );
        Ok(())
    }

    /// Current rung failed: escalate or fail honestly.
    fn escalate(&mut self, reason: String) {
        self.kill_children();
        self.connected_at = None;
        match self.rungs.pop_front() {
            Some(next) => {
                self.log(
                    "warn",
                    format!("tor rung failed ({reason}); trying {}", next.wire_name()),
                );
                self.set_state(TransportState::Connecting, Some(reason));
                if let Err(error) = self.start_rung(next) {
                    self.escalate(error.to_string());
                }
            }
            None => {
                self.events.push(StatusEvent::Failed {
                    reason: reason.clone(),
                });
                self.set_state(TransportState::Failed, Some(reason));
            }
        }
    }

    fn supervise(&mut self) {
        if matches!(
            self.state,
            TransportState::Disconnected | TransportState::Failed
        ) {
            return;
        }
        // Drain engine logs, watching for bootstrap evidence.
        let lines: Vec<(String, String)> = match self.logs.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        for (level, message) in lines {
            if let Some(percent) = parse_bootstrap_percent(&message) {
                if percent != self.bootstrap_percent {
                    self.bootstrap_percent = percent;
                    self.bootstrap_changed_at = Some(Instant::now());
                }
            }
            self.events.push(StatusEvent::Log { level, message });
        }

        let exited = match self.tor_child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(error) => Some(format!("wait failed: {error}")),
            },
            None => None,
        };
        if let Some(status) = exited {
            self.escalate(format!("tor exited ({status})"));
            return;
        }

        if self.state == TransportState::Connecting {
            let rung = self.current_rung.unwrap_or(TorMode::Direct);
            if let Some(started) = self.rung_started_at {
                if started.elapsed() > Duration::from_secs(rung.ceiling_secs()) {
                    self.escalate(format!(
                        "tor {} did not bootstrap within {}s",
                        rung.wire_name(),
                        rung.ceiling_secs()
                    ));
                    return;
                }
            }
            if self.bootstrap_percent < 100 {
                if let Some(changed) = self.bootstrap_changed_at {
                    if changed.elapsed() > Duration::from_secs(BOOTSTRAP_STALL_SECS) {
                        self.escalate(format!(
                            "tor {} bootstrap stalled at {}%",
                            rung.wire_name(),
                            self.bootstrap_percent
                        ));
                        return;
                    }
                }
                return; // still bootstrapping; no probe yet
            }
            // Bootstrapped 100%: still need data-plane evidence.
        }

        let due = self
            .last_probe
            .map(|at| at.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_probe = Some(Instant::now());
        let addr = SocketAddr::from(([127, 0, 0, 1], TOR_SOCKS_PORT));
        match probe_data_plane(addr, Duration::from_secs(TOR_PROBE_SECS)) {
            ProbeOutcome::DataPlaneOk {
                exit_ip,
                exit_country,
                latency_ms,
            } => {
                self.latency_ms = Some(latency_ms);
                if exit_ip != self.exit_ip {
                    if let Some(ip) = &exit_ip {
                        self.events.push(StatusEvent::ExitInfo {
                            ip: ip.clone(),
                            country: exit_country.clone(),
                        });
                    }
                }
                self.exit_ip = exit_ip;
                self.exit_country = exit_country;
                if self.connected_at.is_none() {
                    self.connected_at = Some(Instant::now());
                }
                self.set_state(TransportState::Connected, None);
            }
            ProbeOutcome::ListenerOnly | ProbeOutcome::Unreachable(_) => {
                if self.state == TransportState::Connected {
                    self.set_state(
                        TransportState::Degraded,
                        Some(
                            "tor stopped answering data-plane probes; \
                             traffic may not be flowing"
                                .to_string(),
                        ),
                    );
                }
                // Connecting + bootstrapped but unproven: ceiling in
                // the Connecting branch above bounds the attempt.
            }
        }
    }
}

impl Transport for TorTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Tor
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        if !self.paths.tor_exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "tor binary {} is not present in this build; no tunnel was started",
                self.paths.tor_exe.display()
            )));
        }
        self.stop()?;
        self.config = Some(config.clone());
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        self.message = None;
        let chained = self.upstream_socks.is_some();
        // Remembered AUTO winner persistence lands with the learned-
        // state store; ladder order is upstream's until then.
        let mut rungs: VecDeque<TorMode> =
            ladder_for(config.tor.mode, chained, None).into();
        let first = rungs
            .pop_front()
            .ok_or_else(|| TransportError::Failed("empty tor ladder".to_string()))?;
        self.rungs = rungs;
        self.set_state(TransportState::Connecting, None);
        if let Err(error) = self.start_rung(first) {
            // First-rung spawn failure escalates like a rung failure,
            // unless nothing can run at all (missing lyrebird).
            if matches!(error, TransportError::NotImplemented(_)) {
                self.set_state(TransportState::Disconnected, None);
                return Err(error);
            }
            self.escalate(error.to_string());
        }
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.kill_children();
        self.rungs.clear();
        self.current_rung = None;
        self.connected_at = None;
        self.set_state(TransportState::Disconnected, None);
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        self.supervise();
        TransportStatus {
            state: self.state,
            exit_ip: self.exit_ip.clone(),
            exit_country: self.exit_country.clone(),
            latency_ms: self.latency_ms,
            session_secs: self
                .connected_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(0),
            down_bps: 0,
            up_bps: 0,
            session_down_bytes: 0,
            session_up_bytes: 0,
            message: self.message.clone(),
            endpoint_ip: None,
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        // supervise() already folds engine logs into events.
        std::mem::take(&mut self.events)
    }
}

impl Drop for TorTransport {
    fn drop(&mut self) {
        self.kill_children();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmethod_parsing() {
        assert_eq!(
            parse_cmethod("CMETHOD obfs4 socks5 127.0.0.1:49152"),
            Some(("obfs4".to_string(), "127.0.0.1:49152".to_string()))
        );
        assert_eq!(parse_cmethod("CMETHODS DONE"), None);
    }

    #[test]
    fn missing_tor_is_honest_not_implemented() {
        let paths = TorPaths {
            tor_exe: PathBuf::from("definitely-not-present-tor.exe"),
            lyrebird_exe: PathBuf::from("lyrebird.exe"),
            data_dir: PathBuf::from("unused"),
            geoip_file: None,
            geoip6_file: None,
        };
        let mut transport = TorTransport::new(paths, None);
        let config = CoreConfig {
            protocol: Protocol::Tor,
            ..CoreConfig::default()
        };
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
        assert_eq!(
            transport.poll_status().state,
            TransportState::Disconnected
        );
    }
}

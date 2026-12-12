//! Psiphon transport: supervises `psiphon-tunnel-core.exe`
//! (ConsoleClient built from the Shirokhorshid fork — stock builds
//! silently ignore the CDN-fronting config keys).
//!
//! Phase 4a. Mirrors upstream Android: Auto ladder A (fronted, 60 s)
//! -> D (direct, 45 s) -> C (in-proxy, 75 s; dropped when chained),
//! CDN Fronting mode hard-limits to the CDN family, preferred-region
//! attempt (25 s) in front of the ladder, chain narrowing to
//! TCP-only protocols with `UpstreamProxyURL` at the WARP leg.
//!
//! Evidence rule: a `Tunnels: {"count":>=1}` notice is necessary but
//! not sufficient — `Connected` requires a real data-plane probe
//! through the local SOCKS port, same as every other transport.
//!
//! Honest gates (docs/tor-psiphon.md): the binary is built in CI from
//! the pinned fork and strings-verified; network material (server
//! entries + keys) is NOT bundled in this repo and must be supplied
//! as service-owned files. Missing binary/material reports
//! `NotImplemented`; no tunnel is faked. The exact ConsoleClient
//! flag for the embedded-entries file must be verified against the
//! fork in CI (`--help` smoke step) before first release.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use minab_fum_core::psiphon::{
    ladder, merge_regions, notice_available_regions, notice_tunnel_count, parse_notice,
    render_config, wants_region_attempt, PsiphonConfigParams, PsiphonNetworkMaterial,
    PsiphonRung,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus, INTERNAL_SOCKS_PORT,
};

use crate::supervisor::{
    probe_data_plane, spawn_log_reader, LogQueue, ProbeOutcome, SYSTEM_ENV_ALLOWLIST,
};

pub const PSIPHON_EXE_NAME: &str = "psiphon-tunnel-core.exe";
/// Service-owned network material file (JSON, PsiphonNetworkMaterial).
pub const MATERIAL_FILE_NAME: &str = "psiphon-material.json";
/// Embedded server entries file (hex, one per line, upstream shape).
pub const ENTRIES_FILE_NAME: &str = "server_entries.txt";

#[derive(Debug, Clone)]
pub struct PsiphonPaths {
    pub exe: PathBuf,
    pub data_dir: PathBuf,
    pub material_file: PathBuf,
    pub entries_file: PathBuf,
}

impl PsiphonPaths {
    pub fn resolve() -> PsiphonPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("psiphon"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("psiphon")
            });
        PsiphonPaths {
            exe: std::env::var_os("MINAB_FUM_PSIPHON_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_dir.join(PSIPHON_EXE_NAME)),
            material_file: data_dir.join(MATERIAL_FILE_NAME),
            entries_file: data_dir.join(ENTRIES_FILE_NAME),
            data_dir,
        }
    }

    fn regions_file(&self) -> PathBuf {
        self.data_dir.join("psiphon-regions.json")
    }

    /// Live regions last reported by the core
    /// (`AvailableEgressRegions`), persisted across restarts so
    /// the picker can merge them over the bundled list before
    /// the next connect.
    pub fn live_regions(&self) -> Vec<String> {
        std::fs::read_to_string(self.regions_file())
            .ok()
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .unwrap_or_default()
    }

    fn store_live_regions(&self, regions: &[String]) {
        if regions.is_empty() {
            return; // a partial/empty notice never wipes the list
        }
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Ok(text) = serde_json::to_string(regions) {
            let tmp = self.regions_file().with_extension("json.tmp");
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, self.regions_file());
            }
        }
    }

    /// (merged picker list, live-only list).
    pub fn merged_regions(&self) -> (Vec<String>, Vec<String>) {
        let live = self.live_regions();
        (merge_regions(&live), live)
    }

    fn load_material(&self) -> Result<PsiphonNetworkMaterial, TransportError> {
        let text = std::fs::read_to_string(&self.material_file).map_err(|_| {
            TransportError::NotImplemented(format!(
                "Psiphon network material {} is not present in this build; \
                 no tunnel was started (see docs/tor-psiphon.md)",
                self.material_file.display()
            ))
        })?;
        serde_json::from_str(&text).map_err(|e| {
            TransportError::Failed(format!("Psiphon material file is invalid: {e}"))
        })
    }
}

struct Attempt {
    rung: PsiphonRung,
    region: bool,
}

pub struct PsiphonTransport {
    paths: PsiphonPaths,
    upstream_proxy_url: Option<String>,
    /// Chain outer legs listen on CHAIN_SOCKS_PORT so the bridge
    /// port (1819) stays free for the inner transport; `None`
    /// keeps the config-derived front port.
    socks_port_override: Option<u16>,
    config: Option<CoreConfig>,
    material: Option<PsiphonNetworkMaterial>,
    attempts: VecDeque<Attempt>,
    current: Option<Attempt>,
    child: Option<Child>,
    state: TransportState,
    message: Option<String>,
    tunnel_count: u64,
    attempt_started_at: Option<Instant>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
    last_probe: Option<Instant>,
    logs: LogQueue,
    events: Vec<StatusEvent>,
}

impl PsiphonTransport {
    pub fn new(paths: PsiphonPaths, upstream_proxy_url: Option<String>) -> PsiphonTransport {
        PsiphonTransport {
            paths,
            upstream_proxy_url,
            socks_port_override: None,
            config: None,
            material: None,
            attempts: VecDeque::new(),
            current: None,
            child: None,
            state: TransportState::Disconnected,
            message: None,
            tunnel_count: 0,
            attempt_started_at: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
            last_probe: None,
            logs: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            events: Vec::new(),
        }
    }

    /// Listen on a specific loopback SOCKS port (chain outer leg).
    pub fn with_socks_port(mut self, port: u16) -> PsiphonTransport {
        self.socks_port_override = Some(port);
        self
    }

    fn socks_port(&self) -> u16 {
        if let Some(port) = self.socks_port_override {
            return port;
        }
        match self.config.as_ref() {
            Some(config) if config.tunnel_mode == minab_fum_core::TunnelMode::Socks => {
                config.socks_port
            }
            _ => INTERNAL_SOCKS_PORT,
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

    fn kill_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn start_attempt(&mut self, attempt: Attempt) -> TransportResult<()> {
        let config = self
            .config
            .clone()
            .ok_or_else(|| TransportError::Failed("no config recorded".to_string()))?;
        let material = self
            .material
            .clone()
            .ok_or_else(|| TransportError::Failed("no material loaded".to_string()))?;
        std::fs::create_dir_all(&self.paths.data_dir).map_err(|e| {
            TransportError::Failed(format!("could not create Psiphon data dir: {e}"))
        })?;
        let params = PsiphonConfigParams {
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            socks_port: self.socks_port(),
            lan_sharing: config.lan_sharing,
            upstream_proxy_url: self.upstream_proxy_url.clone(),
            material,
        };
        let rendered = render_config(&config.psiphon, &params, attempt.rung, attempt.region);
        let config_path = self.paths.data_dir.join("client.config");
        std::fs::write(
            &config_path,
            serde_json::to_string_pretty(&rendered).unwrap_or_default(),
        )
        .map_err(|e| TransportError::Failed(format!("could not write Psiphon config: {e}")))?;

        let mut command = Command::new(&self.paths.exe);
        command
            .arg("-config")
            .arg(&config_path)
            // Fork ConsoleClient flags (verified at pin 520f37c):
            // -serverList is the embedded-entries file;
            // -dataRootDirectory is the current spelling.
            .arg("-serverList")
            .arg(&self.paths.entries_file)
            .arg("-dataRootDirectory")
            .arg(&self.paths.data_dir)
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
                "could not start Psiphon core {}: {e}",
                self.paths.exe.display()
            ))
        })?;
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, Arc::clone(&self.logs), "psiphon");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "psiphon");
        }
        self.child = Some(child);
        self.tunnel_count = 0;
        self.attempt_started_at = Some(Instant::now());
        self.last_probe = None;
        self.log(
            "info",
            format!(
                "psiphon attempt rung {} ({}){} started",
                attempt.rung.name,
                attempt.rung.label,
                if attempt.region { " [region]" } else { "" }
            ),
        );
        self.current = Some(attempt);
        Ok(())
    }

    fn escalate(&mut self, reason: String) {
        self.kill_child();
        self.connected_at = None;
        match self.attempts.pop_front() {
            Some(next) => {
                self.log(
                    "warn",
                    format!("psiphon attempt failed ({reason}); trying rung {}", next.rung.name),
                );
                self.set_state(TransportState::Connecting, Some(reason));
                if let Err(error) = self.start_attempt(next) {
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
        let lines: Vec<(String, String)> = match self.logs.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        for (level, message) in lines {
            // Log lines carry a "[core:psiphon] " prefix from the reader.
            let raw = message
                .strip_prefix("[core:psiphon] ")
                .unwrap_or(&message);
            if let Some((kind, data)) = parse_notice(raw) {
                if let Some(count) = notice_tunnel_count(&kind, &data) {
                    self.tunnel_count = count;
                }
                if let Some(regions) = notice_available_regions(&kind, &data) {
                    self.paths.store_live_regions(&regions);
                }
            }
            self.events.push(StatusEvent::Log { level, message });
        }

        let exited = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(error) => Some(format!("wait failed: {error}")),
            },
            None => None,
        };
        if let Some(status) = exited {
            self.escalate(format!("psiphon core exited ({status})"));
            return;
        }

        if self.state == TransportState::Connecting {
            if let (Some(attempt), Some(started)) = (&self.current, self.attempt_started_at) {
                let budget = if attempt.region {
                    minab_fum_core::psiphon::REGION_ATTEMPT_SECS
                } else {
                    attempt.rung.timeout_secs
                };
                if started.elapsed() > Duration::from_secs(budget) {
                    let name = attempt.rung.name;
                    self.escalate(format!(
                        "psiphon rung {name} did not connect within {budget}s"
                    ));
                    return;
                }
            }
            if self.tunnel_count == 0 {
                return; // no tunnel yet; budget above bounds it
            }
        }

        let due = self
            .last_probe
            .map(|at| at.elapsed() >= Duration::from_secs(3))
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_probe = Some(Instant::now());
        let addr = SocketAddr::from(([127, 0, 0, 1], self.socks_port()));
        match probe_data_plane(addr, Duration::from_secs(5)) {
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
                            "psiphon stopped answering data-plane probes; \
                             traffic may not be flowing"
                                .to_string(),
                        ),
                    );
                }
            }
        }
    }
}

impl Transport for PsiphonTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Psiphon
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        if !self.paths.exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "Psiphon core {} is not present in this build; no tunnel was started",
                self.paths.exe.display()
            )));
        }
        if !self.paths.entries_file.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "Psiphon server entries {} are not present in this build; \
                 no tunnel was started (see docs/tor-psiphon.md)",
                self.paths.entries_file.display()
            )));
        }
        let material = self.paths.load_material()?;
        self.stop()?;
        self.config = Some(config.clone());
        self.material = Some(material);
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        self.message = None;
        let chained = self.upstream_proxy_url.is_some();
        let mut attempts: VecDeque<Attempt> = VecDeque::new();
        if wants_region_attempt(&config.psiphon) {
            attempts.push_back(Attempt {
                rung: ladder(chained)[0],
                region: true,
            });
        }
        for rung in ladder(chained) {
            attempts.push_back(Attempt {
                rung,
                region: false,
            });
        }
        let first = attempts
            .pop_front()
            .ok_or_else(|| TransportError::Failed("empty psiphon ladder".to_string()))?;
        self.attempts = attempts;
        self.set_state(TransportState::Connecting, None);
        if let Err(error) = self.start_attempt(first) {
            self.escalate(error.to_string());
        }
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.kill_child();
        self.attempts.clear();
        self.current = None;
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
        std::mem::take(&mut self.events)
    }
}

impl Drop for PsiphonTransport {
    fn drop(&mut self) {
        self.kill_child();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_binary_is_honest_not_implemented() {
        let paths = PsiphonPaths {
            exe: PathBuf::from("definitely-not-present-psiphon.exe"),
            data_dir: PathBuf::from("unused"),
            material_file: PathBuf::from("unused.json"),
            entries_file: PathBuf::from("unused.txt"),
        };
        let mut transport = PsiphonTransport::new(paths, None);
        let config = CoreConfig {
            protocol: Protocol::Psiphon,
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

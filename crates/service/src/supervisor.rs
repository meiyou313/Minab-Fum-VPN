//! Sidecar supervisor for the vendored aether engine (`aether.exe`).
//!
//! Phase 3b. Implements `minab_fum_core::Transport` for the WARP-family
//! methods (WireGuard / MASQUE / WoW) by spawning the engine as a child
//! process, per the decision in `docs/core-integration.md`:
//!
//! - Configuration is passed **only** through `AETHER_*` environment
//!   variables built by `CoreConfig::to_aether_env`, plus the extra keys
//!   below that guarantee the engine never waits on an interactive
//!   prompt. The child's stdin is `Stdio::null()`; upstream
//!   `prompt_line` also returns `None` when stdin is not a terminal, so
//!   no prompt can block the service either way.
//! - The child environment is scrubbed: `env_clear()` plus a small
//!   allowlist of Windows system variables, so a stray `AETHER_*` in the
//!   service environment can never leak into the engine.
//! - stdout/stderr are captured on reader threads into a bounded log
//!   queue that the service drains into its log ring. Log lines are
//!   hints for display only — never proof of connection.
//! - State mapping is evidence-based (Android fake-connected lesson):
//!   `Connecting` while the process runs but the data plane is
//!   unproven; `Connected` only after a SOCKS5 handshake **and** a real
//!   HTTP fetch through the tunnel return bytes (exit IP parsed from
//!   the response); `Failed` when the process exits or the readiness
//!   deadline passes without evidence; `Degraded` when a previously
//!   proven tunnel stops answering probes while the process lives.
//! - Crash restart: bounded restarts with backoff while the session is
//!   desired; exhausting the budget reports `Failed` honestly.
//!
//! Byte counters come from the engine's `[=] up … down … uptime …`
//! stats line (requested every 5 s via `AETHER_STATS_SECS`, parsed
//! by `minab_fum_core::traffic`, kept out of the log ring so it
//! cannot evict real events). The engine formats counters with one
//! decimal, so SOCKS-mode totals are approximate above 1 KiB; VPN
//! mode reports exact TUN-bridge counters instead.
//!
//! Not yet done (honest gaps): Windows job object (kill-on-close) so
//! an orphaned sidecar cannot outlive a crashed service, and
//! graceful-stop signalling (the engine has no documented stop
//! signal on Windows; `stop()` terminates the child). Nothing here
//! has been run on Windows yet; CI compilation is the first gate,
//! runtime verification needs a real machine.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

/// Default sidecar file name shipped next to the service executable.
/// The binary is the vendored aether engine; the name is kept factual
/// (process listings), never used as product branding (TRADEMARK.md).
pub const SIDECAR_EXE_NAME: &str = "aether.exe";

/// How long a connect attempt may take before it is declared failed.
/// Endpoint scanning on restricted networks is slow; Android allows
/// minutes. The deadline only bounds *unproven* connecting.
pub const READINESS_DEADLINE: Duration = Duration::from_secs(180);
/// Interval between data-plane probes while connecting/degraded.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(3);
/// Consecutive failed probes (after having been connected) before the
/// session is reported `Degraded`.
pub const DEGRADED_AFTER_FAILURES: u32 = 3;
/// Bounded sidecar log queue (lines) between reader threads and the
/// service log ring.
pub const MAX_QUEUED_LOG_LINES: usize = 500;

/// Crash-restart budget for one desired session.
#[derive(Debug, Clone, Copy)]
pub struct RestartPolicy {
    pub max_restarts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        RestartPolicy {
            max_restarts: 3,
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl RestartPolicy {
    /// Backoff before restart number `attempt` (1-based), doubling up
    /// to the cap. Pure function, unit-tested.
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        let mut backoff = self.initial_backoff;
        for _ in 1..attempt.max(1) {
            backoff = backoff.saturating_mul(2).min(self.max_backoff);
        }
        backoff.min(self.max_backoff)
    }
}

/// Where the sidecar and its state live. Resolved by the service, never
/// taken from IPC input (see docs/service-design.md, IPC security).
#[derive(Debug, Clone)]
pub struct SidecarPaths {
    pub exe: PathBuf,
    /// Working directory + identity home (`aether.toml` and siblings).
    /// Must be ACL-restricted; see `identity::ensure_identity_dir`.
    pub data_dir: PathBuf,
}

impl SidecarPaths {
    pub fn identity_path(&self) -> PathBuf {
        self.data_dir.join("aether.toml")
    }

    /// Production layout: sidecar next to the service executable,
    /// identity under `%ProgramData%\MinabFum\identity`. Environment
    /// overrides exist for development/CI smoke tests only.
    pub fn resolve() -> SidecarPaths {
        let exe = std::env::var_os("MINAB_FUM_SIDECAR_EXE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join(SIDECAR_EXE_NAME)))
                    .unwrap_or_else(|| PathBuf::from(SIDECAR_EXE_NAME))
            });
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("identity")
            });
        SidecarPaths { exe, data_dir }
    }
}

/// Build the complete child environment: the `AETHER_*` projection plus
/// the keys that make the engine fully non-interactive, on top of a
/// minimal Windows system allowlist. Pure function, unit-tested.
pub fn build_child_env(
    config: &CoreConfig,
    identity_path: &Path,
) -> Vec<(String, String)> {
    let mut env = config.to_aether_env(&identity_path.to_string_lossy());
    let mut set = |key: &str, value: &str| {
        if let Some(slot) = env.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value.to_string();
        } else {
            env.push((key.to_string(), value.to_string()));
        }
    };
    // AETHER_QUICK_RECONNECT comes from the config projection
    // (endpoint_discovery: cache=1 / fresh=0) and is always set, so
    // the engine never prompts and the gateway-cache setting is
    // honoured. Do not override it here.
    // Stats counters are unconditional upstream since 2.3.15, but set
    // the key explicitly so older/future engines behave the same,
    // and ask for a 5 s cadence (default 60 s is too slow for the
    // Traffic monitor; the lines are parsed, not logged).
    set("AETHER_STATS", "1");
    set("AETHER_STATS_SECS", "5");
    // The TUN bridge dials UDP ASSOCIATE from a separate loopback
    // socket (same accommodation Android enables for Hev/Zeptun).
    set("AETHER_LOCAL_UDP_ASSOCIATE", "1");
    env
}

/// Windows system variables the engine/BoringSSL may need. Everything
/// else is scrubbed via `env_clear`.
pub(crate) const SYSTEM_ENV_ALLOWLIST: [&str; 6] = [
    "SystemRoot",
    "SystemDrive",
    "windir",
    "TEMP",
    "TMP",
    "PATH",
];

/// Result of one data-plane probe through the sidecar SOCKS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// SOCKS handshake + HTTP fetch returned real bytes.
    DataPlaneOk {
        exit_ip: Option<String>,
        exit_country: Option<String>,
        latency_ms: u32,
    },
    /// Listener answered the greeting but no data came back: the
    /// tunnel is not proven. Never reported as connected.
    ListenerOnly,
    /// Nothing useful answered.
    Unreachable(String),
}

/// Probe the SOCKS5 listener and, if it answers, fetch
/// `http://www.cloudflare.com/cdn-cgi/trace` through it. Plain HTTP on
/// purpose: the response (`ip=`, `loc=`, `warp=`) is the evidence, and
/// no TLS stack is needed in the service for a health check. The
/// domain is resolved by the engine inside the tunnel (SOCKS domain
/// address type), so a leaked local DNS answer cannot fake success.
pub fn probe_data_plane(socks_addr: SocketAddr, timeout: Duration) -> ProbeOutcome {
    let started = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&socks_addr, timeout) {
        Ok(stream) => stream,
        Err(error) => return ProbeOutcome::Unreachable(format!("connect: {error}")),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // SOCKS5 greeting: version 5, one method, no-auth.
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return ProbeOutcome::Unreachable("greeting write failed".to_string());
    }
    let mut greeting = [0u8; 2];
    if stream.read_exact(&mut greeting).is_err() || greeting != [0x05, 0x00] {
        return ProbeOutcome::Unreachable("bad SOCKS greeting reply".to_string());
    }

    // CONNECT www.cloudflare.com:80 (domain address type).
    let host = b"www.cloudflare.com";
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&80u16.to_be_bytes());
    if stream.write_all(&request).is_err() {
        return ProbeOutcome::ListenerOnly;
    }
    let mut head = [0u8; 4];
    if stream.read_exact(&mut head).is_err() || head[0] != 0x05 || head[1] != 0x00 {
        return ProbeOutcome::ListenerOnly;
    }
    // Consume the bound address per its type.
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).is_err() {
                return ProbeOutcome::ListenerOnly;
            }
            len[0] as usize
        }
        _ => return ProbeOutcome::ListenerOnly,
    };
    let mut bound = vec![0u8; addr_len + 2];
    if stream.read_exact(&mut bound).is_err() {
        return ProbeOutcome::ListenerOnly;
    }

    let http = b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: www.cloudflare.com\r\n\r\n";
    if stream.write_all(http).is_err() {
        return ProbeOutcome::ListenerOnly;
    }
    let mut body = String::new();
    let mut buf = [0u8; 2048];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                body.push_str(&String::from_utf8_lossy(&buf[..n]));
                if body.len() > 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let (exit_ip, exit_country) = parse_trace(&body);
    if exit_ip.is_none() {
        return ProbeOutcome::ListenerOnly;
    }
    ProbeOutcome::DataPlaneOk {
        exit_ip,
        exit_country,
        latency_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
    }
}

/// Extract `ip=` / `loc=` from a `/cdn-cgi/trace` body. Pure, tested.
pub fn parse_trace(body: &str) -> (Option<String>, Option<String>) {
    let mut ip = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            let value = value.trim();
            if !value.is_empty() {
                ip = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("loc=") {
            let value = value.trim();
            if !value.is_empty() {
                loc = Some(value.to_string());
            }
        }
    }
    (ip, loc)
}

/// Classify one engine log line into a display level. Lines are shown
/// in the Logs screen; they never drive state by themselves.
pub fn classify_log_line(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains("error") || lower.contains("failed") || lower.contains("[-]") {
        "error"
    } else if lower.contains("warn") {
        "warn"
    } else if lower.contains("debug") || lower.contains("trace") {
        "debug"
    } else {
        "info"
    }
}

pub(crate) type LogQueue = Arc<Mutex<VecDeque<(String, String)>>>;

pub(crate) fn spawn_log_reader<R: Read + Send + 'static>(reader: R, queue: LogQueue, source: &'static str) {
    std::thread::spawn(move || {
        let mut lines = BufReader::new(reader).lines();
        while let Some(Ok(line)) = lines.next() {
            let line = line.trim_end().to_string();
            if line.is_empty() {
                continue;
            }
            if let Ok(mut guard) = queue.lock() {
                if guard.len() >= MAX_QUEUED_LOG_LINES {
                    guard.pop_front();
                }
                guard.push_back((
                    classify_log_line(&line).to_string(),
                    format!("[core:{source}] {line}"),
                ));
            }
        }
    });
}

/// The supervised sidecar transport (WARP-family methods).
pub struct SidecarTransport {
    protocol: Protocol,
    paths: SidecarPaths,
    /// Chain outer legs listen on CHAIN_SOCKS_PORT instead of the
    /// config's own SOCKS address.
    socks_override: Option<u16>,
    policy: RestartPolicy,
    child: Option<Child>,
    config: Option<CoreConfig>,
    state: TransportState,
    message: Option<String>,
    exit_ip: Option<String>,
    /// Engine endpoint IP parsed from engine logs (see
    /// `parse_engine_endpoint`); reported via `TransportStatus` for
    /// the TUN bypass host route.
    endpoint_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
    started_at: Option<Instant>,
    connected_at: Option<Instant>,
    last_probe: Option<Instant>,
    probe_failures: u32,
    restarts_used: u32,
    restart_at: Option<Instant>,
    logs: LogQueue,
    events: Vec<StatusEvent>,
    /// Latest engine stats counters (session totals, approximate).
    stats_up_bytes: u64,
    stats_down_bytes: u64,
    stats_down_bps: u64,
    stats_up_bps: u64,
    last_stats_at: Option<Instant>,
}

impl SidecarTransport {
    pub fn new(protocol: Protocol, paths: SidecarPaths) -> SidecarTransport {
        SidecarTransport {
            protocol,
            paths,
            socks_override: None,
            policy: RestartPolicy::default(),
            child: None,
            config: None,
            state: TransportState::Disconnected,
            message: None,
            exit_ip: None,
            endpoint_ip: None,
            exit_country: None,
            latency_ms: None,
            started_at: None,
            connected_at: None,
            last_probe: None,
            probe_failures: 0,
            restarts_used: 0,
            restart_at: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            events: Vec::new(),
            stats_up_bytes: 0,
            stats_down_bytes: 0,
            stats_down_bps: 0,
            stats_up_bps: 0,
            last_stats_at: None,
        }
    }

    /// Listen on a specific loopback SOCKS port (chain outer leg).
    pub fn with_socks_port(mut self, port: u16) -> SidecarTransport {
        self.socks_override = Some(port);
        self
    }

    /// Fold one engine stats sample into counters + rates. A
    /// counter going backwards (engine restart) resets the rate
    /// baseline instead of reporting a negative/huge rate.
    fn record_stats(&mut self, up_bytes: u64, down_bytes: u64) {
        let now = Instant::now();
        if let Some(previous) = self.last_stats_at {
            let secs = now.duration_since(previous).as_secs_f64();
            if secs > 0.0 {
                let delta = |current: u64, last: u64| {
                    current.saturating_sub(last)
                };
                self.stats_down_bps =
                    (delta(down_bytes, self.stats_down_bytes) as f64 * 8.0 / secs) as u64;
                self.stats_up_bps =
                    (delta(up_bytes, self.stats_up_bytes) as f64 * 8.0 / secs) as u64;
            }
        }
        self.stats_up_bytes = up_bytes;
        self.stats_down_bytes = down_bytes;
        self.last_stats_at = Some(now);
    }

    fn socks_addr(&self) -> Option<SocketAddr> {
        if let Some(port) = self.socks_override {
            return Some(SocketAddr::from(([127, 0, 0, 1], port)));
        }
        self.config
            .as_ref()
            .and_then(|c| c.socks_listen_addr().parse::<SocketAddr>().ok())
    }

    fn spawn_child(&mut self) -> TransportResult<()> {
        let config = self
            .config
            .clone()
            .ok_or_else(|| TransportError::Failed("no config recorded".to_string()))?;
        crate::identity::ensure_identity_dir(&self.paths.data_dir)
            .map_err(TransportError::Failed)?;
        let mut env = build_child_env(&config, &self.paths.identity_path());
        if let Some(port) = self.socks_override {
            for slot in env.iter_mut() {
                if slot.0 == "AETHER_SOCKS" {
                    slot.1 = format!("127.0.0.1:{port}");
                }
            }
        }
        let mut command = Command::new(&self.paths.exe);
        command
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
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().map_err(|error| {
            TransportError::Failed(format!(
                "could not start core sidecar {}: {error}",
                self.paths.exe.display()
            ))
        })?;
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, Arc::clone(&self.logs), "stdout");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "stderr");
        }
        self.child = Some(child);
        // New engine process = new counter baseline.
        self.stats_up_bytes = 0;
        self.stats_down_bytes = 0;
        self.stats_down_bps = 0;
        self.stats_up_bps = 0;
        self.last_stats_at = None;
        self.started_at = Some(Instant::now());
        self.last_probe = None;
        Ok(())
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

    fn fail(&mut self, reason: String) {
        self.events.push(StatusEvent::Failed {
            reason: reason.clone(),
        });
        self.set_state(TransportState::Failed, Some(reason));
    }

    /// One supervision step: reap/restart the child, probe the data
    /// plane when due, fold evidence into state. Called from
    /// `poll_status`, so the service's existing poll drives it.
    fn supervise(&mut self) {
        if matches!(
            self.state,
            TransportState::Disconnected | TransportState::Failed
        ) {
            return;
        }

        // Restart backoff elapsed?
        if self.child.is_none() {
            if let Some(at) = self.restart_at {
                if Instant::now() >= at {
                    self.restart_at = None;
                    match self.spawn_child() {
                        Ok(()) => {
                            self.set_state(TransportState::Connecting, None);
                        }
                        Err(error) => self.fail(error.to_string()),
                    }
                }
            }
            return;
        }

        // Child exited?
        let exited = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(error) => Some(format!("wait failed: {error}")),
            },
            None => None,
        };
        if let Some(status) = exited {
            self.child = None;
            self.connected_at = None;
            if self.restarts_used < self.policy.max_restarts {
                self.restarts_used += 1;
                let backoff = self.policy.backoff_for(self.restarts_used);
                self.restart_at = Some(Instant::now() + backoff);
                let message = format!(
                    "core sidecar exited ({status}); restart {}/{} in {}s",
                    self.restarts_used,
                    self.policy.max_restarts,
                    backoff.as_secs()
                );
                self.events.push(StatusEvent::Log {
                    level: "warn".to_string(),
                    message: message.clone(),
                });
                self.set_state(TransportState::Connecting, Some(message));
            } else {
                self.fail(format!(
                    "core sidecar exited ({status}) and the restart budget is exhausted"
                ));
            }
            return;
        }

        // Readiness deadline for an unproven attempt.
        if self.state == TransportState::Connecting {
            if let Some(started) = self.started_at {
                if started.elapsed() > READINESS_DEADLINE {
                    self.kill_child();
                    self.fail(
                        "core sidecar did not prove a working tunnel before the \
                         readiness deadline; no connection is claimed"
                            .to_string(),
                    );
                    return;
                }
            }
        }

        // Data-plane probe when due.
        let due = self
            .last_probe
            .map(|at| at.elapsed() >= PROBE_INTERVAL)
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_probe = Some(Instant::now());
        let Some(addr) = self.socks_addr() else {
            return;
        };
        match probe_data_plane(addr, Duration::from_secs(5)) {
            ProbeOutcome::DataPlaneOk {
                exit_ip,
                exit_country,
                latency_ms,
            } => {
                self.probe_failures = 0;
                self.latency_ms = Some(latency_ms);
                if exit_ip != self.exit_ip || exit_country != self.exit_country {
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
                self.probe_failures += 1;
                if self.state == TransportState::Connected
                    && self.probe_failures >= DEGRADED_AFTER_FAILURES
                {
                    self.set_state(
                        TransportState::Degraded,
                        Some(
                            "tunnel stopped answering data-plane probes; \
                             still trying, traffic may not be flowing"
                                .to_string(),
                        ),
                    );
                }
                // While Connecting, failed probes are expected during
                // scanning; the deadline above bounds the attempt.
            }
        }
    }

    fn kill_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Transport for SidecarTransport {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        if !self.protocol.is_warp_family() {
            return Err(TransportError::NotImplemented(format!(
                "{} engine is not integrated in this build; no tunnel was started",
                self.protocol.wire_name()
            )));
        }
        if !self.paths.exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "core sidecar {} is not present in this build; no tunnel was started",
                self.paths.exe.display()
            )));
        }
        self.stop()?;
        self.config = Some(config.clone());
        self.restarts_used = 0;
        self.probe_failures = 0;
        self.exit_ip = None;
        self.endpoint_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        self.message = None;
        self.spawn_child()?;
        self.set_state(TransportState::Connecting, None);
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.kill_child();
        self.restart_at = None;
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
            down_bps: self.stats_down_bps,
            up_bps: self.stats_up_bps,
            session_down_bytes: self.stats_down_bytes,
            session_up_bytes: self.stats_up_bytes,
            message: self.message.clone(),
            endpoint_ip: self.endpoint_ip.clone(),
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        let mut events = std::mem::take(&mut self.events);
        let lines: Vec<(String, String)> = match self.logs.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        for (level, message) in lines {
            // Stats lines feed counters only; at a 5 s cadence they
            // would evict real events from the log ring.
            if let Some(stats) =
                minab_fum_core::traffic::parse_engine_stats_line(&message)
            {
                self.record_stats(stats.up_bytes, stats.down_bytes);
                continue;
            }
            if let Some(ip) = parse_engine_endpoint(&message) {
                self.endpoint_ip = Some(ip);
            }
            events.push(StatusEvent::Log { level, message });
        }
        events
    }
}

impl Drop for SidecarTransport {
    fn drop(&mut self) {
        self.kill_child();
    }
}


/// Delete saved gateway-cache files (`*-lastconn.toml`) from the
/// identity directory. Returns files removed. Only cache files are
/// touched — identity files never match the suffix.
pub fn clear_gateway_cache_in(dir: &Path) -> Result<u32, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // No identity dir yet = no saved gateways, honestly zero.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("cannot list {}: {e}", dir.display())),
    };
    let mut removed = 0u32;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if minab_fum_core::scanner::is_gateway_cache_file(&name) {
            std::fs::remove_file(entry.path())
                .map_err(|e| format!("cannot remove {name}: {e}"))?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Extract the engine endpoint IP from aether log lines such as
/// `[+] using cloudflare edge 162.159.192.1:2408`,
/// `[+] cached gateway 188.114.96.1:443 still works`,
/// `[+] using forced peer [2606:4700::1]:2408 (probe skipped)`.
/// This lets the service install a bypass host route for scanned
/// endpoints instead of letting TUN /1 routes capture the core.
pub fn parse_engine_endpoint(line: &str) -> Option<String> {
    const MARKERS: [&str; 6] = [
        "using cloudflare edge ",
        "cached gateway ",
        "using forced peer ",
        "assigned endpoint ",
        "last known-good gateway ",
        "MASQUE transport: HTTP/2 (TCP) to ",
    ];
    for marker in MARKERS {
        if let Some(rest) = line.split(marker).nth(1) {
            let token = rest.split_whitespace().next()?;
            let token = token.trim_end_matches(|c| c == ',' || c == ')');
            if let Ok(addr) = token.parse::<std::net::SocketAddr>() {
                return Some(addr.ip().to_string());
            }
            if let Ok(ip) = token.parse::<std::net::IpAddr>() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_endpoint_parsed_from_logs() {
        assert_eq!(
            parse_engine_endpoint("[+] using cloudflare edge 162.159.192.1:2408"),
            Some("162.159.192.1".to_string())
        );
        assert_eq!(
            parse_engine_endpoint("[+] cached gateway [2606:4700::1]:443 still works"),
            Some("2606:4700::1".to_string())
        );
        assert_eq!(parse_engine_endpoint("unrelated 1.2.3.4:80"), None);
    }

    #[test]
    fn child_env_is_non_interactive_and_complete() {
        let config = CoreConfig::default();
        let env = build_child_env(&config, Path::new(r"C:\ProgramData\MinabFum\identity\aether.toml"));
        let get = |key: &str| {
            env.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("AETHER_PROTOCOL"), Some("wireguard"));
        assert_eq!(get("AETHER_SCAN"), Some("balanced"));
        assert_eq!(get("AETHER_IP"), Some("both"));
        // Default endpoint_discovery=cache honours saved gateways;
        // fresh scan flips it. Stats cadence is requested.
        assert_eq!(get("AETHER_QUICK_RECONNECT"), Some("1"));
        assert_eq!(get("AETHER_PTECH_SCAN"), Some("1"));
        assert_eq!(get("AETHER_STATS_SECS"), Some("5"));
        assert_eq!(get("AETHER_SOCKS"), Some("127.0.0.1:1819"));
        assert!(get("AETHER_CONFIG").is_some());
        // No duplicate keys.
        let mut keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), env.len());
    }

    #[test]
    fn stats_lines_feed_counters_not_logs() {
        let paths = SidecarPaths {
            exe: PathBuf::from("aether.exe"),
            data_dir: PathBuf::from("unused"),
        };
        let mut transport = SidecarTransport::new(Protocol::WireGuard, paths);
        {
            let mut guard = transport.logs.lock().unwrap();
            guard.push_back((
                "info".to_string(),
                "[core:stdout] [=] up 1.0 KiB down 2.0 KiB uptime 00:00:05".to_string(),
            ));
            guard.push_back(("info".to_string(), "[+] ready".to_string()));
        }
        let events = transport.drain_events();
        assert_eq!(events.len(), 1);
        let status = transport.poll_status();
        assert_eq!(status.session_up_bytes, 1024);
        assert_eq!(status.session_down_bytes, 2048);
    }

    #[test]
    fn gateway_cache_clear_removes_only_cache_files() {
        let dir = std::env::temp_dir().join(format!(
            "minab-fum-gwcache-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "aether.toml",
            "aether-lastconn.toml",
            "aether-masque-lastconn.toml",
        ] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        assert_eq!(clear_gateway_cache_in(&dir).unwrap(), 2);
        assert!(dir.join("aether.toml").is_file());
        assert_eq!(clear_gateway_cache_in(&dir).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            clear_gateway_cache_in(Path::new("definitely-not-a-dir-xyz")).unwrap(),
            0
        );
    }

    #[test]
    fn restart_backoff_doubles_to_cap() {
        let policy = RestartPolicy::default();
        assert_eq!(policy.backoff_for(1), Duration::from_secs(2));
        assert_eq!(policy.backoff_for(2), Duration::from_secs(4));
        assert_eq!(policy.backoff_for(3), Duration::from_secs(8));
        assert_eq!(policy.backoff_for(10), Duration::from_secs(30));
    }

    #[test]
    fn trace_parsing() {
        let body = "fl=1\nip=104.28.246.167\nloc=DE\nwarp=on\n";
        assert_eq!(
            parse_trace(body),
            (Some("104.28.246.167".to_string()), Some("DE".to_string()))
        );
        assert_eq!(parse_trace("nope"), (None, None));
    }

    #[test]
    fn log_classification() {
        assert_eq!(classify_log_line("[+] socks5 server listening"), "info");
        assert_eq!(classify_log_line("[-] handshake failed"), "error");
        assert_eq!(classify_log_line("WARN retrying"), "warn");
    }

    #[test]
    fn missing_sidecar_is_honest_not_implemented() {
        let paths = SidecarPaths {
            exe: PathBuf::from("definitely-not-present-aether.exe"),
            data_dir: PathBuf::from("unused"),
        };
        let mut transport = SidecarTransport::new(Protocol::WireGuard, paths);
        let err = transport.start(&CoreConfig::default()).unwrap_err();
        assert!(matches!(err, TransportError::NotImplemented(_)));
        assert_eq!(
            transport.poll_status().state,
            TransportState::Disconnected
        );
    }

    #[test]
    fn non_warp_family_is_not_implemented() {
        let paths = SidecarPaths {
            exe: PathBuf::from("aether.exe"),
            data_dir: PathBuf::from("unused"),
        };
        let mut transport = SidecarTransport::new(Protocol::Psiphon, paths);
        let config = CoreConfig {
            protocol: Protocol::Psiphon,
            ..CoreConfig::default()
        };
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
    }
}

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

/// Fallback readiness bound when no config is recorded. The real
/// bound is per-connect (`scanner::readiness_budget_secs`): a flat
/// 180 s declared failure mid-scan for Thorough/Ironclad modes and
/// during WireGuard's obfuscation-profile retries, whose engine
/// hunts legitimately run longer. The deadline only bounds
/// *unproven* connecting.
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
fn set_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(slot) = env.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value.to_string();
    } else {
        env.push((key.to_string(), value.to_string()));
    }
}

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

    // --- Parity fixes the config projection does not yet emit ---
    // (crates/core/src/config.rs is owned by another batch; these
    // overrides are idempotent if/when it catches up.)
    drop(set);
    use minab_fum_core::scanner;
    use minab_fum_core::MasqueTransport;

    // TLS curve preset: the projection passes the preset *name*
    // ("chrome") as both group and cipher lists, which BoringSSL
    // rejects and the engine refuses to start. Map to real lists;
    // unknown names fall back to the engine's Chrome default.
    match scanner::tls_preset_env(&config.obfuscation_advanced.tls_curve_preset) {
        Some((groups, ciphers)) => {
            set_env(&mut env, "AETHER_TLS_GROUPS", &groups);
            set_env(&mut env, "AETHER_TLS_CIPHERS", &ciphers);
        }
        None => {
            env.retain(|(k, _)| k != "AETHER_TLS_GROUPS");
            env.retain(|(k, _)| k != "AETHER_TLS_CIPHERS");
        }
    }

    // MASQUE carrier, explicit both ways: H3 is "0", not unset
    // (unset prompts upstream and reads as accidental). With "0"
    // the engine's H3-scan-failure fallback to H2 still fires
    // (`masque_h2::enabled()` is false), which is the promised
    // H3/H2 fallback; H2 stays pinned to TCP.
    if config.protocol == Protocol::Masque {
        set_env(
            &mut env, "AETHER_MASQUE_HTTP2",
            if config.masque_transport == MasqueTransport::Http2 {
                "1"
            } else {
                "0"
            },
        );
        // TLS fragmentation of the H2 ClientHello, split inside
        // the SNI when fragmentation is on (engine fragment.rs).
        if config.obfuscation_advanced.h2_fragmentation
            && config.masque_transport == MasqueTransport::Http2
        {
            set_env(&mut env, "AETHER_MASQUE_H2_FRAGMENT_SNI", "1");
        }
        // Mixed-case SNI: only the TLS name changes.
        if config.obfuscation_advanced.mixed_case_sni {
            set_env(&mut env, "AETHER_MASQUE_SNI", scanner::mixed_case_sni());
        }
    }

    // Data-plane verification Strict/Fast applies to both engines:
    // the projection only emitted the WireGuard side, so "Fast"
    // on MASQUE/MiM silently stayed strict. Strict = neither key
    // (presence alone disables the check upstream).
    if config.obfuscation_advanced.wireguard_data_check {
        env.retain(|(k, _)| k != "AETHER_WG_NO_DATA_CHECK");
        env.retain(|(k, _)| k != "AETHER_MASQUE_NO_DATA_CHECK");
    } else {
        set_env(&mut env, "AETHER_WG_NO_DATA_CHECK", "1");
        set_env(&mut env, "AETHER_MASQUE_NO_DATA_CHECK", "1");
    }

    // Manual outer/inner pins, explicit per nested method. MiM
    // reads only AETHER_MIM_OUTER_PEER for its outer hop (the
    // generic AETHER_PEER pin was ignored there); WoW's outer pin
    // is named explicitly instead of relying on the WG fallback.
    // Inapplicable inner pins are stripped so the engine does not
    // warn/ignore them silently.
    let pin = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    match config.protocol {
        Protocol::Wow => {
            if let Some(outer) = pin(&config.manual_endpoint) {
                set_env(&mut env, "AETHER_WIW_OUTER_PEER", &outer);
            }
            if let Some(inner) = pin(&config.manual_inner_endpoint) {
                set_env(&mut env, "AETHER_WIW_INNER_PEER", &inner);
            }
            env.retain(|(k, _)| k != "AETHER_MIM_INNER_PEER");
            env.retain(|(k, _)| k != "AETHER_MIM_OUTER_PEER");
        }
        Protocol::Masque if config.mim => {
            if let Some(outer) = pin(&config.manual_endpoint) {
                set_env(&mut env, "AETHER_MIM_OUTER_PEER", &outer);
            }
            if let Some(inner) = pin(&config.manual_inner_endpoint) {
                set_env(&mut env, "AETHER_MIM_INNER_PEER", &inner);
            }
            env.retain(|(k, _)| k != "AETHER_WIW_INNER_PEER");
            env.retain(|(k, _)| k != "AETHER_WIW_OUTER_PEER");
        }
        _ => {
            env.retain(|(k, _)| k != "AETHER_WIW_INNER_PEER");
            env.retain(|(k, _)| k != "AETHER_WIW_OUTER_PEER");
            env.retain(|(k, _)| k != "AETHER_MIM_INNER_PEER");
            env.retain(|(k, _)| k != "AETHER_MIM_OUTER_PEER");
        }
    }

    // MTU: engine silently ignores values outside 576..=1500, and
    // WoW's outer leg must not squeeze the fixed 1200 inner leg.
    match config.protocol {
        Protocol::WireGuard => set_env(
            &mut env, "AETHER_WG_MTU",
            &scanner::engine_mtu(config.mtu.get(Protocol::WireGuard)).to_string(),
        ),
        Protocol::Masque => set_env(
            &mut env, "AETHER_MASQUE_MTU",
            &scanner::engine_mtu(config.mtu.get(Protocol::Masque)).to_string(),
        ),
        Protocol::Wow => {
            let outer = scanner::wow_outer_mtu(config.mtu.get(Protocol::Wow));
            set_env(&mut env, "AETHER_WG_MTU", &outer.to_string());
            set_env(&mut env, "AETHER_MASQUE_MTU", &outer.to_string());
        }
        _ => {}
    }
    env
}

/// Consecutive data-plane probe successes required before the
/// first `Connected` report. Ironclad means strict verification
/// end to end (engine deep CONNECT-IP scan + two independent
/// through-tunnel fetches here); every other mode needs one real
/// fetch — never zero, even in Fast mode, so a listening SOCKS
/// port alone can never read as connected.
pub fn required_probe_successes(config: &CoreConfig) -> u32 {
    if config.scan_mode == minab_fum_core::ScanMode::Ironclad {
        2
    } else {
        1
    }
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

/// Health-probe targets tried in order through the tunnel SOCKS.
/// Trace first (it also yields exit IP/country); `generate_204`
/// endpoints are the fallback for transports/exits where
/// cloudflare.com is blocked or challenged (Tor exits, Foxy,
/// DNS tunnels) — a bare HTTP 204 from inside the tunnel is still
/// real data-plane evidence, it just carries no exit info, so
/// callers must not overwrite a known exit IP with `None`.
/// Plain HTTP on purpose: no TLS stack is needed in the service
/// for a health check, and the domain is resolved by the engine
/// inside the tunnel (SOCKS domain address type), so a leaked
/// local DNS answer cannot fake success. Every transport that
/// proves itself through `probe_data_plane` (sidecar/WARP family,
/// Tor, Psiphon, Foxy, DNS tunnels, Lantern) gets the same ladder.
pub const HEALTH_PROBE_TARGETS: [(&str, &str, u16); 4] = [
    ("www.cloudflare.com", "/cdn-cgi/trace", 200),
    ("cp.cloudflare.com", "/generate_204", 204),
    ("www.gstatic.com", "/generate_204", 204),
    ("www.google.com", "/generate_204", 204),
];

/// Parse an HTTP status line; `Some(code)` only for a well-formed
/// `HTTP/x.y NNN` first line. Pure, tested.
pub fn parse_http_status(response: &str) -> Option<u16> {
    let mut parts = response.lines().next()?.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// One probe attempt against one target. `None` = not proven
/// (caller may try the next target).
fn probe_target(
    socks_addr: SocketAddr,
    timeout: Duration,
    host: &str,
    path: &str,
    expected_status: u16,
) -> Option<ProbeOutcome> {
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&socks_addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream.write_all(&[0x05, 0x01, 0x00]).ok()?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).ok()?;
    if greeting != [0x05, 0x00] {
        return None;
    }
    // CONNECT host:80 (domain address type: resolved in-tunnel).
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&80u16.to_be_bytes());
    stream.write_all(&request).ok()?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).ok()?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return None;
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).ok()?;
            len[0] as usize
        }
        _ => return None,
    };
    let mut bound = vec![0u8; addr_len + 2];
    stream.read_exact(&mut bound).ok()?;
    let http = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream.write_all(http.as_bytes()).ok()?;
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
    if parse_http_status(&body) != Some(expected_status) {
        return None;
    }
    let (exit_ip, exit_country) = parse_trace(&body);
    // The trace target must yield a real exit IP (a captive
    // portal 200 page must not pass); generate_204 has no body
    // by design, so its 204 status alone is the evidence.
    if expected_status == 200 && exit_ip.is_none() {
        return None;
    }
    Some(ProbeOutcome::DataPlaneOk {
        exit_ip,
        exit_country,
        latency_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
    })
}

/// Probe the SOCKS5 listener through the health-target ladder
/// above. The total budget is split across targets so a dead
/// first target cannot starve the generate_204 fallbacks, and a
/// listener that answers the greeting but proves nothing still
/// reports `ListenerOnly`, never Connected.
pub fn probe_data_plane(socks_addr: SocketAddr, timeout: Duration) -> ProbeOutcome {
    match TcpStream::connect_timeout(&socks_addr, timeout) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
                return ProbeOutcome::Unreachable("greeting write failed".to_string());
            }
            let mut greeting = [0u8; 2];
            if stream.read_exact(&mut greeting).is_err() || greeting != [0x05, 0x00] {
                return ProbeOutcome::Unreachable("bad SOCKS greeting reply".to_string());
            }
        }
        Err(error) => return ProbeOutcome::Unreachable(format!("connect: {error}")),
    }
    let per_target = (timeout / HEALTH_PROBE_TARGETS.len() as u32)
        .max(Duration::from_millis(750));
    for (host, path, expected) in HEALTH_PROBE_TARGETS {
        if let Some(ok) = probe_target(socks_addr, per_target, host, path, expected) {
            return ok;
        }
    }
    ProbeOutcome::ListenerOnly
}

/// Extract `ip=` / `loc=` from a `/cdn-cgi/trace` body. Pure, tested.
pub fn parse_trace(body: &str) -> (Option<String>, Option<String>) {
    let mut ip = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            // Only a real IP counts as data-plane evidence; a
            // captive-portal / error page echoing "ip=" must not.
            let value = value.trim();
            if value.parse::<std::net::IpAddr>().is_ok() {
                ip = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("loc=") {
            let value = value.trim();
            if value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()) {
                loc = Some(value.to_ascii_uppercase());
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
    /// Consecutive successful probes since (re)connecting; the
    /// first Connected report waits for `required_probe_successes`.
    probe_successes: u32,
    /// Per-connect readiness bound from the scan budget.
    readiness_deadline: Duration,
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
            probe_successes: 0,
            readiness_deadline: READINESS_DEADLINE,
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
                if started.elapsed() > self.readiness_deadline {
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
                self.probe_successes = self.probe_successes.saturating_add(1);
                self.latency_ms = Some(latency_ms);
                // generate_204 success carries no exit info:
                // keep the last trace-proven exit instead of
                // erasing it.
                if exit_ip.is_some() {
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
                }
                // Ironclad: a second independent fetch must also
                // succeed before Connected is claimed. Degraded
                // recovery needs one (it was proven before).
                let required = if self.state == TransportState::Connecting {
                    self.config
                        .as_ref()
                        .map(required_probe_successes)
                        .unwrap_or(1)
                } else {
                    1
                };
                if self.probe_successes >= required {
                    if self.connected_at.is_none() {
                        self.connected_at = Some(Instant::now());
                    }
                    self.set_state(TransportState::Connected, None);
                }
            }
            ProbeOutcome::ListenerOnly | ProbeOutcome::Unreachable(_) => {
                self.probe_failures += 1;
                self.probe_successes = 0;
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
        // Nested pins: same-edge outer/inner is an engine startup
        // error; surface it as InvalidConfig before spawning.
        let nested = config.protocol == Protocol::Wow
            || (config.protocol == Protocol::Masque && config.mim);
        if nested {
            minab_fum_core::scanner::validate_nested_endpoints(
                config.manual_endpoint.as_deref(),
                config.manual_inner_endpoint.as_deref(),
            )
            .map_err(TransportError::InvalidConfig)?;
        } else if config.protocol == self.protocol
            && config
                .manual_inner_endpoint
                .as_deref()
                .map(str::trim)
                .is_some_and(|v| !v.is_empty())
        {
            // Honest, not silent: the inner pin only applies to
            // WoW / MASQUE-in-MASQUE.
            self.events.push(StatusEvent::Log {
                level: "warn".to_string(),
                message: "inner endpoint pin ignored: it only applies to \
                          WoW / MASQUE-in-MASQUE"
                    .to_string(),
            });
        }
        self.stop()?;
        self.config = Some(config.clone());
        self.readiness_deadline = Duration::from_secs(
            minab_fum_core::scanner::readiness_budget_secs(config),
        );
        self.restarts_used = 0;
        self.probe_failures = 0;
        self.probe_successes = 0;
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
    const MARKERS: [&str; 10] = [
        "using cloudflare edge ",
        "cached gateway ",
        "using forced peer ",
        "assigned endpoint ",
        "last known-good gateway ",
        "MASQUE transport: HTTP/2 (TCP) to ",
        // Nested methods: the OUTER hop is dialled directly and
        // needs the bypass route; inner-hop lines are deliberately
        // not markers (that traffic rides inside the tunnel).
        "warp-in-warp endpoints given by hand: ",
        "outer warp-in-warp endpoint given by hand: ",
        "masque-in-masque endpoints given by hand: ",
        "outer masque-in-masque endpoint given by hand: ",
        // "using cloudflare edge X (outer) and Y (inner)" is
        // covered by the first marker.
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
    fn health_probe_ladder_and_status_parse() {
        assert_eq!(HEALTH_PROBE_TARGETS[0].1, "/cdn-cgi/trace");
        assert!(HEALTH_PROBE_TARGETS[1..]
            .iter()
            .all(|(_, path, status)| *path == "/generate_204" && *status == 204));
        assert_eq!(parse_http_status("HTTP/1.1 204 No Content\r\n\r\n"), Some(204));
        assert_eq!(parse_http_status("HTTP/1.0 200 OK\n"), Some(200));
        assert_eq!(parse_http_status("ip=1.2.3.4"), None);
        assert_eq!(parse_http_status(""), None);
    }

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

    fn env_get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn child_env_tls_preset_is_not_the_preset_name() {
        // Default preset "chrome" must become real BoringSSL
        // lists, or the engine refuses to start.
        let env = build_child_env(&CoreConfig::default(), Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_TLS_GROUPS"), Some("P-256:X25519:P-384"));
        assert!(env_get(&env, "AETHER_TLS_CIPHERS").unwrap().starts_with("ALL:"));
        let mut config = CoreConfig::default();
        config.obfuscation_advanced.tls_curve_preset = "compatibility".to_string();
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_TLS_GROUPS"), Some("P-256:X25519"));
        config.obfuscation_advanced.tls_curve_preset = "bogus".to_string();
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_TLS_GROUPS"), None);
    }

    #[test]
    fn child_env_masque_carrier_fragment_sni_and_fast() {
        use minab_fum_core::MasqueTransport;
        let mut config = CoreConfig {
            protocol: Protocol::Masque,
            ..CoreConfig::default()
        };
        // Default H2 + fragmentation on: explicit 1 + SNI split.
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_HTTP2"), Some("1"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_H2_FRAGMENT_SNI"), Some("1"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_SNI"), None);
        // Strict (default): neither data-check key present.
        assert_eq!(env_get(&env, "AETHER_WG_NO_DATA_CHECK"), None);
        assert_eq!(env_get(&env, "AETHER_MASQUE_NO_DATA_CHECK"), None);
        // H3 explicit 0 (fallback stays armed), mixed-case SNI,
        // Fast disables BOTH data checks.
        config.masque_transport = MasqueTransport::Http3;
        config.obfuscation_advanced.mixed_case_sni = true;
        config.obfuscation_advanced.wireguard_data_check = false;
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_HTTP2"), Some("0"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_H2_FRAGMENT_SNI"), None);
        assert_eq!(env_get(&env, "AETHER_MASQUE_SNI"), Some("WwW.ClOuDfLaRe.CoM"));
        assert_eq!(env_get(&env, "AETHER_WG_NO_DATA_CHECK"), Some("1"));
        assert_eq!(env_get(&env, "AETHER_MASQUE_NO_DATA_CHECK"), Some("1"));
    }

    #[test]
    fn child_env_nested_pins_and_mtu() {
        // MiM: manual outer must reach AETHER_MIM_OUTER_PEER.
        let mut config = CoreConfig {
            protocol: Protocol::Masque,
            mim: true,
            manual_endpoint: Some("162.159.192.1:443".to_string()),
            manual_inner_endpoint: Some("188.114.96.1:443".to_string()),
            ..CoreConfig::default()
        };
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_MIM_OUTER_PEER"), Some("162.159.192.1:443"));
        assert_eq!(env_get(&env, "AETHER_MIM_INNER_PEER"), Some("188.114.96.1:443"));
        // Plain MASQUE: inner pin stripped, not silently ignored
        // by the engine.
        config.mim = false;
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_MIM_INNER_PEER"), None);
        assert_eq!(env_get(&env, "AETHER_MIM_OUTER_PEER"), None);
        // WoW: explicit outer/inner; outer MTU floored at 1280.
        let mut config = CoreConfig {
            protocol: Protocol::Wow,
            manual_endpoint: Some("162.159.192.1:2408".to_string()),
            manual_inner_endpoint: Some("188.114.96.1:2408".to_string()),
            ..CoreConfig::default()
        };
        config.mtu.wow = Some(900);
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_WIW_OUTER_PEER"), Some("162.159.192.1:2408"));
        assert_eq!(env_get(&env, "AETHER_WIW_INNER_PEER"), Some("188.114.96.1:2408"));
        assert_eq!(env_get(&env, "AETHER_WG_MTU"), Some("1280"));
        // WG user MTU below the engine floor is clamped up.
        let mut config = CoreConfig::default();
        config.mtu.wireguard = Some(400);
        let env = build_child_env(&config, Path::new("aether.toml"));
        assert_eq!(env_get(&env, "AETHER_WG_MTU"), Some("576"));
    }

    #[test]
    fn ironclad_requires_two_probe_successes() {
        use minab_fum_core::ScanMode;
        let mut config = CoreConfig::default();
        assert_eq!(required_probe_successes(&config), 1);
        config.scan_mode = ScanMode::Ironclad;
        assert_eq!(required_probe_successes(&config), 2);
    }

    #[test]
    fn trace_requires_real_ip() {
        assert_eq!(parse_trace("ip=not-an-ip\nloc=DE\n"), (None, Some("DE".to_string())));
        assert_eq!(
            parse_trace("ip=104.28.246.167\nloc=de\n"),
            (Some("104.28.246.167".to_string()), Some("DE".to_string()))
        );
    }

    #[test]
    fn nested_outer_endpoint_parsed_inner_not() {
        assert_eq!(
            parse_engine_endpoint(
                "[+] warp-in-warp endpoints given by hand: 162.159.192.1:2408 (outer) and 188.114.96.1:2408 (inner); the scan is skipped"
            ),
            Some("162.159.192.1".to_string())
        );
        assert_eq!(
            parse_engine_endpoint(
                "[+] inner warp-in-warp endpoint given by hand: 188.114.96.1:2408; scanning for the outer one"
            ),
            None
        );
    }
}

//! SHARD transport: supervises an `xray.exe` sidecar over the
//! public node pool (Android `ShardManager`).
//!
//! Implemented here: subscription cache loading, health ranking,
//! diversification, probe-config generation, the hand-written
//! SOCKS5+HTTP probe, slice racing, winner tunnel launch and
//! health persistence. Honest gaps: the Xray sidecar binary is
//! not packaged yet (fork features `finalmask`/`fp=unsafe`/ECH
//! need the pinned fork — docs/foxy-shard.md), the subscription
//! fetcher and SmartSplit measurement are not wired, and nothing
//! has run on Windows. Absent binary or empty pool reports
//! `NotImplemented`/failure, never a fake tunnel.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use minab_fum_core::shard::{
    classify_probe, diversify, parse_batch, probe_config_json, rank_nodes,
    tunnel_config_json, Health, ProbeOutcome, ShardNode, PROBE_BASE_PORT,
    PROBE_TARGETS, PROBE_TIMEOUT_MS, RACE_BUDGET_MS, RACE_WIDTH, SHARD_SOCKS_PORT,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

pub const XRAY_EXE_NAME: &str = "xray.exe";

#[derive(Debug, Clone)]
pub struct ShardPaths {
    pub xray_exe: PathBuf,
    pub data_dir: PathBuf,
}

impl ShardPaths {
    pub fn resolve() -> ShardPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("shard"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("shard")
            });
        ShardPaths {
            xray_exe: std::env::var_os("MINAB_FUM_XRAY_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_dir.join("xray").join(XRAY_EXE_NAME)),
            data_dir,
        }
    }

    fn subscription_cache(&self) -> PathBuf {
        self.data_dir.join("shard-configs.txt")
    }

    fn health_file(&self) -> PathBuf {
        self.data_dir.join("shard-health.json")
    }
}

/// One SOCKS5+HTTP probe through a candidate inbound, mirroring
/// Android `ShardProbe`: hostname passed through (no local DNS),
/// target ladder, NODE_DEAD stops, ENDPOINT_BAD continues.
/// Returns elapsed ms on pass.
pub fn probe_through_socks(socks_port: u16, timeout_ms: u64) -> Result<u32, ProbeOutcome> {
    let started = Instant::now();
    for (host, path, expected) in PROBE_TARGETS {
        match probe_once(socks_port, host, path, timeout_ms) {
            Ok(status_line) => match classify_probe(Some(&status_line), expected) {
                ProbeOutcome::Pass => {
                    return Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
                }
                ProbeOutcome::EndpointBad => continue,
                ProbeOutcome::NodeDead => return Err(ProbeOutcome::NodeDead),
            },
            Err(_) => return Err(ProbeOutcome::NodeDead),
        }
    }
    Err(ProbeOutcome::EndpointBad)
}

fn probe_once(
    socks_port: u16,
    host: &str,
    path: &str,
    timeout_ms: u64,
) -> Result<String, std::io::Error> {
    let timeout = Duration::from_millis(timeout_ms);
    let addr = ("127.0.0.1", socks_port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "socks"))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    // Greeting: version 5, one method, no-auth.
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "socks greeting refused",
        ));
    }
    // CONNECT with ATYP=3 (domain), port 80.
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&80u16.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "socks connect refused",
        ));
    }
    // Skip BND.ADDR + BND.PORT by address type.
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            len[0] as usize + 2
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "socks reply address type",
            ))
        }
    };
    let mut rest = vec![0u8; skip];
    stream.read_exact(&mut rest)?;
    let http = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(http.as_bytes())?;
    let mut buffer = [0u8; 512];
    let read = stream.read(&mut buffer)?;
    if read == 0 {
        return Ok(String::new());
    }
    let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
    Ok(text.lines().next().unwrap_or("").to_string())
}

pub struct ShardTransport {
    paths: ShardPaths,
    child: Option<Child>,
    state: TransportState,
    message: Option<String>,
    active_node: Option<ShardNode>,
    connected_at: Option<Instant>,
    latency_ms: Option<u32>,
    events: Vec<StatusEvent>,
}

impl ShardTransport {
    pub fn new(paths: ShardPaths) -> ShardTransport {
        ShardTransport {
            paths,
            child: None,
            state: TransportState::Disconnected,
            message: None,
            active_node: None,
            connected_at: None,
            latency_ms: None,
            events: Vec::new(),
        }
    }

    fn load_health(&self) -> HashMap<String, Health> {
        std::fs::read_to_string(self.paths.health_file())
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save_health(&self, health: &HashMap<String, Health>) {
        if let Ok(text) = serde_json::to_string(health) {
            let _ = std::fs::create_dir_all(&self.paths.data_dir);
            let _ = std::fs::write(self.paths.health_file(), text);
        }
    }

    fn spawn_xray(&self, config_name: &str, config: &serde_json::Value) -> TransportResult<Child> {
        std::fs::create_dir_all(&self.paths.data_dir)
            .map_err(|e| TransportError::Failed(format!("shard data dir: {e}")))?;
        let config_path = self.paths.data_dir.join(config_name);
        std::fs::write(&config_path, config.to_string())
            .map_err(|e| TransportError::Failed(format!("write xray config: {e}")))?;
        Command::new(&self.paths.xray_exe)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .env("XRAY_LOCATION_ASSET", &self.paths.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TransportError::Failed(format!("spawn xray: {e}")))
    }

    fn race_slice(
        &mut self,
        slice: &[ShardNode],
        custom_cf_ip: &str,
        health: &mut HashMap<String, Health>,
    ) -> Option<(ShardNode, u32)> {
        let config = probe_config_json(slice, PROBE_BASE_PORT, custom_cf_ip);
        let mut probe_child = self.spawn_xray("probe.json", &config).ok()?;
        // Wait for the first probe inbound (Android: up to 4 s).
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", PROBE_BASE_PORT)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        let slice_started = Instant::now();
        let mut best: Option<(ShardNode, u32)> = None;
        // Sequential probing keeps this code simple; Android races
        // 24-wide. Parallelising is a follow-up, not a correctness
        // issue, and the slice budget still bounds the wait.
        for (index, node) in slice.iter().enumerate() {
            if slice_started.elapsed() > Duration::from_millis(RACE_BUDGET_MS) {
                break;
            }
            let port = PROBE_BASE_PORT + index as u16;
            let entry = health.entry(node.health_key()).or_default();
            match probe_through_socks(port, PROBE_TIMEOUT_MS) {
                Ok(latency) => {
                    entry.record_success(latency);
                    if best.as_ref().map(|(_, l)| latency < *l).unwrap_or(true) {
                        best = Some((node.clone(), latency));
                    }
                }
                Err(_) => entry.record_failure(),
            }
        }
        let _ = probe_child.kill();
        let _ = probe_child.wait();
        best
    }
}

impl Transport for ShardTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Shard
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        if !self.paths.xray_exe.is_file() {
            return Err(TransportError::NotImplemented(
                "SHARD xray sidecar is not packaged in this build; no tunnel was started"
                    .to_string(),
            ));
        }
        let body = std::fs::read_to_string(self.paths.subscription_cache()).map_err(|_| {
            TransportError::NotImplemented(
                "SHARD node subscription has not been fetched yet; no tunnel was started"
                    .to_string(),
            )
        })?;
        let pool = parse_batch(&body);
        if pool.is_empty() {
            return Err(TransportError::Failed(
                "no SHARD nodes available".to_string(),
            ));
        }
        self.state = TransportState::Connecting;
        let mut health = self.load_health();
        let ranked = diversify(rank_nodes(pool, &|node| {
            health.get(&node.health_key()).copied().unwrap_or_default()
        }));
        let custom_cf_ip = config.shard.custom_cf_ip.clone();
        let mut winner: Option<(ShardNode, u32)> = None;
        let mut tested = 0usize;
        for slice in ranked.chunks(RACE_WIDTH) {
            if let Some(found) = self.race_slice(slice, &custom_cf_ip, &mut health) {
                let better = winner
                    .as_ref()
                    .map(|(_, latency)| found.1 < *latency)
                    .unwrap_or(true);
                if better {
                    winner = Some(found);
                }
            }
            tested += slice.len();
            // Android stop rule: enough successes and enough tested.
            if winner.is_some() && tested >= 60 {
                break;
            }
        }
        self.save_health(&health);
        let (node, latency) = winner.ok_or_else(|| {
            self.state = TransportState::Failed;
            TransportError::Failed("no SHARD node passed the real-traffic probe".to_string())
        })?;
        let tunnel = tunnel_config_json(
            &node,
            SHARD_SOCKS_PORT,
            config.lan_sharing,
            &custom_cf_ip,
            config.log_level == "debug" || config.log_level == "trace",
        );
        let child = self.spawn_xray("tunnel.json", &tunnel)?;
        self.child = Some(child);
        self.active_node = Some(node);
        self.latency_ms = Some(latency);
        // Connected only after the live listener passes the same
        // real-traffic probe (handshake alone is not evidence).
        match probe_through_socks(SHARD_SOCKS_PORT, PROBE_TIMEOUT_MS) {
            Ok(_) => {
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                self.events.push(StatusEvent::StateChanged {
                    state: TransportState::Connected,
                });
                Ok(())
            }
            Err(_) => {
                let _ = self.stop();
                self.state = TransportState::Failed;
                Err(TransportError::Failed(
                    "SHARD winner listener failed verification probe".to_string(),
                ))
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        self.active_node = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        if self.state == TransportState::Connected {
            let alive = self
                .child
                .as_mut()
                .map(|child| matches!(child.try_wait(), Ok(None)))
                .unwrap_or(false);
            if !alive {
                self.state = TransportState::Failed;
                self.message = Some("xray sidecar exited".to_string());
            }
        }
        TransportStatus {
            state: self.state,
            latency_ms: self.latency_ms,
            session_secs: self
                .connected_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(0),
            message: self.message.clone(),
            ..TransportStatus::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}

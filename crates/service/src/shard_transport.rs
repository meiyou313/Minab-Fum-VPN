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
    smart_split_outbounds, tunnel_config_json, Health, ProbeOutcome, ShardNode,
    PROBE_BASE_PORT, PROBE_TARGETS, PROBE_TIMEOUT_MS, RACE_BUDGET_MS, RACE_WIDTH,
    SHARD_SOCKS_PORT,
};
use minab_fum_core::shard_fetch::{
    decide_measurement, parse_profiles, refresh_due, Measurement, PROBE_HOSTS,
    SMART_SPLIT_URL, SUBSCRIPTION_URL,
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

/// HTTPS GET via the OS curl (Windows ships curl.exe; no TLS stack
/// is vendored for two small text fetches). Returns (status, etag,
/// body). Fail-closed: any error is Err, cache stays untouched.
fn https_get(url: &str, etag: Option<&str>) -> Result<(u16, Option<String>, String), String> {
    let mut cmd = Command::new("curl.exe");
    cmd.args([
        "-sS", "-i", "--max-time", "32", "--connect-timeout", "12",
        "-A", "MinabFumVPN/0.1",
    ]);
    if let Some(e) = etag {
        cmd.args(["-H", &format!("If-None-Match: {e}")]);
    }
    let out = cmd.arg(url).output().map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "curl: no HTTP response".to_string())?;
    let status: u16 = head.lines().next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "curl: bad status line".to_string())?;
    let new_etag = head.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("etag:"))
        .map(|l| l[5..].trim().to_string());
    Ok((status, new_etag, body.to_string()))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ShardPaths {
    fn meta_file(&self, name: &str) -> PathBuf {
        self.data_dir.join(format!("{name}-meta.json"))
    }
    fn smart_split_cache(&self) -> PathBuf {
        self.data_dir.join("smart-split-profiles.json")
    }

    /// Refresh one cached body if due (Android refreshIfDue):
    /// ETag conditional GET, 304 keeps cache, 200 replaces it.
    /// Returns true when a usable cache exists afterwards.
    fn refresh_cache(&self, name: &str, url: &str, cache: &PathBuf, force: bool) -> bool {
        let meta: serde_json::Value = std::fs::read_to_string(self.meta_file(name))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(serde_json::Value::Null);
        let last = meta.get("last_check").and_then(|v| v.as_u64()).unwrap_or(0);
        if !refresh_due(last, now_ms(), force) {
            return cache.is_file();
        }
        let etag = meta.get("etag").and_then(|v| v.as_str());
        match https_get(url, etag) {
            Ok((304, _, _)) => {}
            Ok((200, new_etag, body)) if !body.trim().is_empty() => {
                let _ = std::fs::create_dir_all(&self.data_dir);
                if std::fs::write(cache, &body).is_err() {
                    return cache.is_file();
                }
                let meta = serde_json::json!({
                    "last_check": now_ms(), "etag": new_etag,
                });
                let _ = std::fs::write(self.meta_file(name), meta.to_string());
            }
            _ => return cache.is_file(),
        }
        let meta = serde_json::json!({
            "last_check": now_ms(),
            "etag": meta.get("etag").cloned().unwrap_or(serde_json::Value::Null),
        });
        let _ = std::fs::create_dir_all(&self.data_dir);
        let _ = std::fs::write(self.meta_file(name), meta.to_string());
        cache.is_file()
    }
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

    /// SmartSplit measurement (Android SmartSplit): fetch profiles,
    /// try each fragment profile as a direct leg, probe SNI-blocked
    /// hosts with real TLS via curl through a temporary xray socks
    /// inbound. Returns winning masks, or None (unavailable/off).
    fn measure_smart_split(&mut self) -> Option<serde_json::Value> {
        self.paths.refresh_cache(
            "smart-split", SMART_SPLIT_URL, &self.paths.smart_split_cache(), false,
        );
        let body = std::fs::read_to_string(self.paths.smart_split_cache()).ok()?;
        let profiles = parse_profiles(&body)?;
        let mut results: Vec<(String, Vec<Option<u16>>)> = Vec::new();
        for profile in &profiles {
            let port = 21_450u16;
            let config = serde_json::json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{"tag":"socks-in","listen":"127.0.0.1","port":port,
                    "protocol":"socks","settings":{"auth":"noauth","udp":false}}],
                "outbounds": smart_split_outbounds(&profile.masks),
            });
            let mut child = self.spawn_xray("smart-split-probe.json", &config).ok()?;
            std::thread::sleep(Duration::from_millis(600));
            let mut statuses = Vec::new();
            for host in PROBE_HOSTS {
                let out = Command::new("curl.exe")
                    .args(["-sS", "-o", "NUL", "-w", "%{http_code}",
                           "--max-time", "10",
                           "--socks5-hostname", &format!("127.0.0.1:{port}"),
                           &format!("https://{host}/")])
                    .output();
                let code = out.ok()
                    .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u16>().ok())
                    .filter(|c| *c != 0);
                statuses.push(code);
                if code.map(|c| c == 200 || c == 301).unwrap_or(false) {
                    break;
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            results.push((profile.key.clone(), statuses));
            if matches!(decide_measurement(&results), Measurement::Profile(_)) {
                break;
            }
        }
        match decide_measurement(&results) {
            Measurement::Profile(key) => profiles
                .iter()
                .find(|p| p.key == key)
                .map(|p| p.masks.clone()),
            Measurement::Unavailable => None,
        }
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
        // Subscription fetch (6 h floor, ETag) before reading cache.
        self.paths.refresh_cache(
            "shard", SUBSCRIPTION_URL, &self.paths.subscription_cache(), false,
        );
        let body = std::fs::read_to_string(self.paths.subscription_cache()).map_err(|_| {
            TransportError::NotImplemented(
                "SHARD node subscription could not be fetched and no cache exists; no tunnel was started"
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
        let smart_masks = if config.shard.smart_split_enabled {
            self.measure_smart_split()
        } else {
            None
        };
        let mut tunnel = tunnel_config_json(
            &node,
            SHARD_SOCKS_PORT,
            config.lan_sharing,
            &custom_cf_ip,
            config.log_level == "debug" || config.log_level == "trace",
        );
        if let Some(masks) = &smart_masks {
            if let Some(outbounds) = tunnel.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                outbounds.extend(smart_split_outbounds(masks));
            }
            if let Some(rules) = tunnel
                .get_mut("routing")
                .and_then(|r| r.get_mut("rules"))
                .and_then(|r| r.as_array_mut())
            {
                rules.insert(0, serde_json::json!({
                    "type": "field",
                    "domain": ["domain:instagram.com", "domain:youtube.com", "domain:twitter.com"],
                    "outboundTag": "direct-frag"
                }));
            }
        }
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

//! SHARD transport: supervises an `xray.exe` sidecar over the
//! public node pool (Android `ShardManager`).
//!
//! Implemented here: node-pool loading (user import file / user
//! subscription URL take precedence over the built-in third-party
//! pool and never silently fall back to it — node ownership is
//! still an open decision, docs/foxy-shard.md), bounded atomic
//! ETag cache refresh, health ranking, diversification,
//! probe-config generation, the hand-written SOCKS5+HTTP probe,
//! parallel slice racing, winner tunnel launch, health
//! persistence and a rotation watchdog (periodic re-probe of the
//! live winner; sustained failure fails the transport so the
//! supervisor reconnects onto a fresh race). Honest gaps: nothing
//! has run on Windows, and the full SmartSplit geosite/geoip
//! direct set is not ported. Absent binary or empty pool reports
//! `NotImplemented`/failure, never a fake tunnel.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use minab_fum_core::shard::{
    classify_probe, diversify, parse_batch, parse_import, probe_config_json,
    apply_smart_split, probe_timeout_for_budget, rank_nodes, select_node_source,
    smart_split_outbounds, tunnel_config_json, validate_subscription_url, Health,
    NodeSourceKind, ProbeOutcome, RotationWatchdog, ShardNode, MAX_IMPORT_BYTES,
    PROBE_BASE_PORT, PROBE_TARGETS, PROBE_TIMEOUT_MS, RACE_BUDGET_MS, RACE_WIDTH,
    ROTATION_PROBE_INTERVAL_SECS, SHARD_SOCKS_PORT,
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

#[cfg(windows)]
const CURL_EXE: &str = "curl.exe";
#[cfg(not(windows))]
const CURL_EXE: &str = "curl";
#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

#[derive(Debug, Clone)]
pub struct ShardPaths {
    pub xray_exe: PathBuf,
    pub data_dir: PathBuf,
    /// User import file: `MINAB_FUM_SHARD_NODES_FILE` override,
    /// else `<data_dir>/shard-user-nodes.txt` when present.
    pub user_nodes_file: PathBuf,
    pub user_nodes_file_explicit: bool,
    /// User subscription: `MINAB_FUM_SHARD_SUBSCRIPTION_URL`,
    /// else the URL saved from Settings
    /// (`shard-user-subscription-url.txt` in the data dir).
    pub user_subscription_url: Option<String>,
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
        let explicit_nodes = std::env::var_os("MINAB_FUM_SHARD_NODES_FILE").map(PathBuf::from);
        ShardPaths {
            xray_exe: std::env::var_os("MINAB_FUM_XRAY_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_dir.join("xray").join(XRAY_EXE_NAME)),
            user_nodes_file: explicit_nodes
                .clone()
                .unwrap_or_else(|| data_dir.join("shard-user-nodes.txt")),
            user_nodes_file_explicit: explicit_nodes.is_some(),
            user_subscription_url: std::env::var("MINAB_FUM_SHARD_SUBSCRIPTION_URL")
                .ok()
                .filter(|u| !u.trim().is_empty())
                .or_else(|| {
                    std::fs::read_to_string(
                        data_dir.join("shard-user-subscription-url.txt"),
                    )
                    .ok()
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                }),
            data_dir,
        }
    }

    fn subscription_cache(&self) -> PathBuf {
        self.data_dir.join("shard-configs.txt")
    }

    fn user_subscription_cache(&self) -> PathBuf {
        self.data_dir.join("shard-user-subscription.txt")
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
/// The URL and ETag travel in a curl config on stdin, never in
/// argv, so a user subscription token is not visible in the
/// process list. Redirects are followed only to HTTPS, and the
/// body is size-capped by curl itself.
fn https_get(url: &str, etag: Option<&str>) -> Result<(u16, Option<String>, String), String> {
    if url.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
        return Err("refusing URL with illegal characters".to_string());
    }
    let mut config = format!("url = \"{url}\"\nuser-agent = \"MinabFumVPN/0.1\"\n");
    if let Some(e) = etag {
        if !e.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
            config.push_str(&format!("header = \"If-None-Match: {e}\"\n"));
        }
    }
    let mut child = Command::new(CURL_EXE)
        .args([
            "-sS", "-i", "-L",
            "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
            "--max-time", "32", "--connect-timeout", "12",
            "--max-filesize", &MAX_IMPORT_BYTES.to_string(),
            "-K", "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "curl: no stdin".to_string())?
        .write_all(config.as_bytes())
        .map_err(|e| format!("curl: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if out.stdout.len() > MAX_IMPORT_BYTES + 64 * 1024 {
        return Err("curl: response too large".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // With redirects, -i emits one header block per hop; the last
    // block is the real response.
    let mut rest = text.as_str();
    loop {
        let (head, body) = rest
            .split_once("\r\n\r\n")
            .or_else(|| rest.split_once("\n\n"))
            .ok_or_else(|| "curl: no HTTP response".to_string())?;
        if body.starts_with("HTTP/") {
            rest = body;
            continue;
        }
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| "curl: bad status line".to_string())?;
        let new_etag = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("etag:"))
            .map(|l| l[5..].trim().to_string());
        return Ok((status, new_etag, body.to_string()));
    }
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
    /// ETag conditional GET, 304 keeps cache, 200 replaces it
    /// only when `validate` accepts the body (a captive-portal
    /// HTML page must never evict a working node list), written
    /// atomically via tmp+rename. Returns true when a usable
    /// cache exists afterwards.
    fn refresh_cache(
        &self,
        name: &str,
        url: &str,
        cache: &PathBuf,
        force: bool,
        validate: &dyn Fn(&str) -> bool,
    ) -> bool {
        let meta: serde_json::Value = std::fs::read_to_string(self.meta_file(name))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(serde_json::Value::Null);
        let last = meta.get("last_check").and_then(|v| v.as_u64()).unwrap_or(0);
        if !refresh_due(last, now_ms(), force) {
            return cache.is_file();
        }
        let etag = meta.get("etag").and_then(|v| v.as_str());
        let mut etag_to_store = meta.get("etag").cloned().unwrap_or(serde_json::Value::Null);
        match https_get(url, etag) {
            Ok((304, _, _)) => {}
            Ok((200, new_etag, body))
                if body.len() <= MAX_IMPORT_BYTES && validate(&body) =>
            {
                let _ = std::fs::create_dir_all(&self.data_dir);
                let tmp = cache.with_extension("tmp");
                if std::fs::write(&tmp, &body).is_err()
                    || std::fs::rename(&tmp, cache).is_err()
                {
                    let _ = std::fs::remove_file(&tmp);
                    return cache.is_file();
                }
                etag_to_store = new_etag
                    .map(serde_json::Value::String)
                    .unwrap_or(serde_json::Value::Null);
            }
            _ => return cache.is_file(),
        }
        let meta = serde_json::json!({
            "last_check": now_ms(), "etag": etag_to_store,
        });
        let _ = std::fs::create_dir_all(&self.data_dir);
        let _ = std::fs::write(self.meta_file(name), meta.to_string());
        cache.is_file()
    }

    /// Load the node pool by precedence: user import file, then
    /// user subscription URL, then the built-in third-party pool.
    /// A configured-but-broken user source is an error, never a
    /// silent fallback to strangers' nodes.
    fn load_pool(&self) -> TransportResult<(Vec<ShardNode>, NodeSourceKind)> {
        let user_file_present =
            self.user_nodes_file_explicit || self.user_nodes_file.is_file();
        match select_node_source(user_file_present, self.user_subscription_url.as_deref()) {
            NodeSourceKind::UserFile => {
                let meta = std::fs::metadata(&self.user_nodes_file).map_err(|e| {
                    TransportError::Failed(format!(
                        "SHARD user node file {} could not be read: {e}; no tunnel was started",
                        self.user_nodes_file.display()
                    ))
                })?;
                if meta.len() > MAX_IMPORT_BYTES as u64 {
                    return Err(TransportError::Failed(format!(
                        "SHARD user node file is larger than {} bytes; no tunnel was started",
                        MAX_IMPORT_BYTES
                    )));
                }
                let body = std::fs::read_to_string(&self.user_nodes_file).map_err(|e| {
                    TransportError::Failed(format!(
                        "SHARD user node file could not be read: {e}; no tunnel was started"
                    ))
                })?;
                let report = parse_import(&body);
                if report.nodes.is_empty() {
                    return Err(TransportError::Failed(format!(
                        "SHARD user node file has no usable nodes ({} lines, {} unsupported); \
                         fix the import instead of falling back to the public pool",
                        report.lines_seen, report.unsupported
                    )));
                }
                Ok((report.nodes, NodeSourceKind::UserFile))
            }
            NodeSourceKind::UserSubscription => {
                let url = self.user_subscription_url.clone().unwrap_or_default();
                validate_subscription_url(&url).map_err(|e| {
                    TransportError::InvalidConfig(format!("SHARD subscription: {e}"))
                })?;
                self.refresh_cache(
                    "shard-user",
                    &url,
                    &self.user_subscription_cache(),
                    false,
                    &|body| !parse_import(body).nodes.is_empty(),
                );
                let body =
                    std::fs::read_to_string(self.user_subscription_cache()).map_err(|_| {
                        TransportError::Failed(
                            "SHARD user subscription could not be fetched and no cache \
                             exists; not falling back to the public pool"
                                .to_string(),
                        )
                    })?;
                let report = parse_import(&body);
                if report.nodes.is_empty() {
                    return Err(TransportError::Failed(
                        "SHARD user subscription has no usable nodes; not falling back \
                         to the public pool"
                            .to_string(),
                    ));
                }
                Ok((report.nodes, NodeSourceKind::UserSubscription))
            }
            NodeSourceKind::DefaultPool => {
                self.refresh_cache(
                    "shard",
                    SUBSCRIPTION_URL,
                    &self.subscription_cache(),
                    false,
                    &|body| !parse_batch(body).is_empty(),
                );
                let body = std::fs::read_to_string(self.subscription_cache()).map_err(|_| {
                    TransportError::NotImplemented(
                        "SHARD node subscription could not be fetched and no cache exists; \
                         no tunnel was started"
                            .to_string(),
                    )
                })?;
                Ok((parse_batch(&body), NodeSourceKind::DefaultPool))
            }
        }
    }
}

impl ShardPaths {
    fn subscription_url_file(&self) -> PathBuf {
        self.data_dir.join("shard-user-subscription-url.txt")
    }

    fn source_kind(&self) -> NodeSourceKind {
        select_node_source(
            self.user_nodes_file_explicit || self.user_nodes_file.is_file(),
            self.user_subscription_url.as_deref(),
        )
    }

    /// Settings-UI state: active source + counts from parsing
    /// its stored body (no network fetch).
    pub fn user_nodes_status(&self) -> minab_fum_ipc::ShardNodesStatus {
        let kind = self.source_kind();
        let (source, body) = match kind {
            NodeSourceKind::UserFile => (
                "user_file",
                std::fs::read_to_string(&self.user_nodes_file).ok(),
            ),
            NodeSourceKind::UserSubscription => (
                "user_subscription",
                std::fs::read_to_string(self.user_subscription_cache()).ok(),
            ),
            NodeSourceKind::DefaultPool => (
                "default_pool",
                std::fs::read_to_string(self.subscription_cache()).ok(),
            ),
        };
        let report = body.as_deref().map(parse_import).unwrap_or_default();
        minab_fum_ipc::ShardNodesStatus {
            source: source.to_string(),
            node_count: report.nodes.len() as u32,
            unsupported: report.unsupported as u32,
            duplicates: report.duplicates as u32,
            subscription_url: self.user_subscription_url.clone(),
            message: if body.is_none() {
                Some("no stored node list yet".to_string())
            } else {
                None
            },
        }
    }

    /// Replace the user import file. Rejected (file untouched)
    /// when the text has no usable nodes.
    pub fn import_user_nodes(
        &self,
        text: &str,
    ) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
        if text.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "import is larger than {} bytes",
                MAX_IMPORT_BYTES
            ));
        }
        let report = parse_import(text);
        if report.nodes.is_empty() {
            return Err(format!(
                "no usable nodes in import ({} lines, {} unsupported)",
                report.lines_seen, report.unsupported
            ));
        }
        if let Some(dir) = self.user_nodes_file.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("create SHARD data dir: {e}"))?;
        }
        let tmp = self.user_nodes_file.with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("write import: {e}"))?;
        std::fs::rename(&tmp, &self.user_nodes_file)
            .map_err(|e| format!("store import: {e}"))?;
        let mut status = self.user_nodes_status();
        status.message = Some(format!(
            "imported {} node(s), {} unsupported, {} duplicate(s)",
            report.nodes.len(),
            report.unsupported,
            report.duplicates
        ));
        Ok(status)
    }

    pub fn clear_user_import(&self) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
        if self.user_nodes_file_explicit {
            return Err(
                "user node file is pinned by MINAB_FUM_SHARD_NODES_FILE;                  remove it there"
                    .to_string(),
            );
        }
        if self.user_nodes_file.is_file() {
            std::fs::remove_file(&self.user_nodes_file)
                .map_err(|e| format!("remove import: {e}"))?;
        }
        Ok(self.user_nodes_status())
    }

    /// Save/clear the user's subscription URL. Changing it drops
    /// the old cache so stale nodes from the previous URL are
    /// never used under the new one.
    pub fn set_user_subscription(
        &mut self,
        url: Option<String>,
    ) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
        let url = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        if let Some(url) = &url {
            validate_subscription_url(url)?;
        }
        std::fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("create SHARD data dir: {e}"))?;
        match &url {
            Some(url) => {
                let tmp = self.subscription_url_file().with_extension("tmp");
                std::fs::write(&tmp, url).map_err(|e| format!("save subscription: {e}"))?;
                std::fs::rename(&tmp, self.subscription_url_file())
                    .map_err(|e| format!("save subscription: {e}"))?;
            }
            None => {
                let _ = std::fs::remove_file(self.subscription_url_file());
            }
        }
        if self.user_subscription_url != url {
            let _ = std::fs::remove_file(self.user_subscription_cache());
            let _ = std::fs::remove_file(self.meta_file("shard-user"));
        }
        self.user_subscription_url = url;
        Ok(self.user_nodes_status())
    }

    /// Manual update (Settings): force-refresh the active
    /// subscription/default pool now. A user import file is
    /// simply re-parsed. Honest error when the fetch fails and
    /// no usable cache exists.
    pub fn manual_update(&self) -> Result<minab_fum_ipc::ShardNodesStatus, String> {
        match self.source_kind() {
            NodeSourceKind::UserFile => {
                let status = self.user_nodes_status();
                if status.node_count == 0 {
                    Err("user import file has no usable nodes".to_string())
                } else {
                    Ok(status)
                }
            }
            NodeSourceKind::UserSubscription => {
                let url = self.user_subscription_url.clone().unwrap_or_default();
                validate_subscription_url(&url)?;
                let usable = self.refresh_cache(
                    "shard-user",
                    &url,
                    &self.user_subscription_cache(),
                    true,
                    &|body| !parse_import(body).nodes.is_empty(),
                );
                let status = self.user_nodes_status();
                if !usable || status.node_count == 0 {
                    Err("subscription update failed and no usable cache exists"
                        .to_string())
                } else {
                    Ok(status)
                }
            }
            NodeSourceKind::DefaultPool => {
                let usable = self.refresh_cache(
                    "shard",
                    SUBSCRIPTION_URL,
                    &self.subscription_cache(),
                    true,
                    &|body| !parse_batch(body).is_empty(),
                );
                let status = self.user_nodes_status();
                if !usable || status.node_count == 0 {
                    Err("node update failed and no usable cache exists".to_string())
                } else {
                    Ok(status)
                }
            }
        }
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
    watchdog: RotationWatchdog,
    last_rotation_probe: Option<Instant>,
    rotation_rx: Option<Receiver<bool>>,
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
            watchdog: RotationWatchdog::default(),
            last_rotation_probe: None,
            rotation_rx: None,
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
            .env(
                "XRAY_LOCATION_ASSET",
                self.paths
                    .xray_exe
                    .parent()
                    .unwrap_or(&self.paths.data_dir),
            )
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
        // Wait for the first probe inbound (Android: up to 4 s);
        // bail early if xray died on a bad config.
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut listening = false;
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", PROBE_BASE_PORT)).is_ok() {
                listening = true;
                break;
            }
            if matches!(probe_child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if !listening {
            let _ = probe_child.kill();
            let _ = probe_child.wait();
            let _ = std::fs::remove_file(self.paths.data_dir.join("probe.json"));
            return None;
        }
        // Race the whole slice in parallel (Android is 24-wide);
        // each candidate's ladder is capped by the slice budget.
        let slice_started = Instant::now();
        let results: Vec<(usize, Result<u32, ProbeOutcome>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = slice
                .iter()
                .enumerate()
                .map(|(index, _)| {
                    scope.spawn(move || {
                        let remaining = RACE_BUDGET_MS
                            .saturating_sub(slice_started.elapsed().as_millis() as u64);
                        let port = PROBE_BASE_PORT + index as u16;
                        (index, probe_through_socks(port, probe_timeout_for_budget(remaining)))
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        let _ = probe_child.kill();
        let _ = probe_child.wait();
        // probe.json carries node credentials; do not leave it.
        let _ = std::fs::remove_file(self.paths.data_dir.join("probe.json"));
        let mut best: Option<(ShardNode, u32)> = None;
        for (index, result) in results {
            let node = &slice[index];
            let entry = health.entry(node.health_key()).or_default();
            match result {
                Ok(latency) => {
                    entry.record_success(latency);
                    if best.as_ref().map(|(_, l)| latency < *l).unwrap_or(true) {
                        best = Some((node.clone(), latency));
                    }
                }
                Err(_) => entry.record_failure(),
            }
        }
        best
    }

    /// SmartSplit measurement (Android SmartSplit): fetch profiles,
    /// try each fragment profile as a direct leg, probe SNI-blocked
    /// hosts with real TLS via curl through a temporary xray socks
    /// inbound. Returns winning masks, or None (unavailable/off).
    fn measure_smart_split(&mut self) -> Option<serde_json::Value> {
        self.paths.refresh_cache(
            "smart-split",
            SMART_SPLIT_URL,
            &self.paths.smart_split_cache(),
            false,
            &|body| parse_profiles(body).is_some(),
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
                let out = Command::new(CURL_EXE)
                    .args(["-sS", "-o", NULL_DEVICE, "-w", "%{http_code}",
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
            let _ = std::fs::remove_file(self.paths.data_dir.join("smart-split-probe.json"));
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

impl ShardTransport {
    /// Rotation watchdog tick, driven by poll_status: re-probe
    /// the live winner on a background thread every
    /// ROTATION_PROBE_INTERVAL_SECS; sustained failure kills the
    /// sidecar and fails the transport so the supervisor
    /// reconnects onto a fresh race (a new winner), instead of
    /// sitting Connected on a dead node forever.
    fn rotation_tick(&mut self) {
        if let Some(rx) = &self.rotation_rx {
            match rx.try_recv() {
                Ok(ok) => {
                    self.rotation_rx = None;
                    if self.watchdog.record_probe(ok) {
                        if let Some(mut child) = self.child.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                        self.state = TransportState::Failed;
                        self.connected_at = None;
                        self.message = Some(
                            "SHARD node stopped passing traffic; reconnect to rotate"
                                .to_string(),
                        );
                        self.events.push(StatusEvent::Failed {
                            reason: "SHARD node degraded; rotation due".to_string(),
                        });
                        return;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.rotation_rx = None;
                }
            }
        }
        let due = self
            .last_rotation_probe
            .map(|at| at.elapsed() >= Duration::from_secs(ROTATION_PROBE_INTERVAL_SECS))
            .unwrap_or(true);
        if due && self.rotation_rx.is_none() {
            self.last_rotation_probe = Some(Instant::now());
            let (tx, rx): (Sender<bool>, Receiver<bool>) = std::sync::mpsc::channel();
            self.rotation_rx = Some(rx);
            std::thread::spawn(move || {
                let ok = probe_through_socks(SHARD_SOCKS_PORT, PROBE_TIMEOUT_MS).is_ok();
                let _ = tx.send(ok);
            });
        }
    }
}

impl Transport for ShardTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Shard
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        if self.child.is_some() {
            let _ = self.stop();
        }
        if !self.paths.xray_exe.is_file() {
            return Err(TransportError::NotImplemented(
                "SHARD xray sidecar is not packaged in this build; no tunnel was started"
                    .to_string(),
            ));
        }
        // Decision 2026-12-12: never use strangers' public nodes
        // unless the user explicitly opted in (Settings > SHARD).
        let user_source = self.paths.user_nodes_file_explicit
            || self.paths.user_nodes_file.is_file()
            || self.paths.user_subscription_url.is_some();
        if !user_source && !config.shard.public_pool_opt_in {
            return Err(TransportError::InvalidConfig(
                "SHARD: import your own node list or subscription, or explicitly                  enable the public node pool in Settings (third-party servers,                  shared credentials)"
                    .to_string(),
            ));
        }
        let (pool, source) = self.paths.load_pool()?;
        if pool.is_empty() {
            return Err(TransportError::Failed(
                "no SHARD nodes available".to_string(),
            ));
        }
        self.events.push(StatusEvent::Log {
            level: "info".to_string(),
            message: format!(
                "SHARD pool: {} nodes from {}",
                pool.len(),
                match source {
                    NodeSourceKind::UserFile => "user import file",
                    NodeSourceKind::UserSubscription => "user subscription",
                    NodeSourceKind::DefaultPool => "built-in public pool",
                }
            ),
        });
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
            let geoblocked: Vec<String> = minab_fum_core::shard::BUILTIN_GEOBLOCKED_HOSTS
                .iter()
                .map(|h| h.to_string())
                .collect();
            apply_smart_split(&mut tunnel, masks, &[], &geoblocked);
        }
        let child = self.spawn_xray("tunnel.json", &tunnel)?;
        self.child = Some(child);
        self.active_node = Some(node);
        self.latency_ms = Some(latency);
        // Connected only after the live listener passes the same
        // real-traffic probe (handshake alone is not evidence).
        // Wait for xray to bind first; probing a not-yet-listening
        // port would fail a healthy winner.
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline
            && TcpStream::connect(("127.0.0.1", SHARD_SOCKS_PORT)).is_err()
        {
            std::thread::sleep(Duration::from_millis(120));
        }
        match probe_through_socks(SHARD_SOCKS_PORT, PROBE_TIMEOUT_MS) {
            Ok(_) => {
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                self.watchdog = RotationWatchdog::default();
                self.last_rotation_probe = Some(Instant::now());
                self.rotation_rx = None;
                self.message = None;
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
        self.latency_ms = None;
        self.rotation_rx = None;
        // tunnel.json carries the winner's credentials.
        let _ = std::fs::remove_file(self.paths.data_dir.join("tunnel.json"));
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
            } else {
                self.rotation_tick();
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

#[cfg(test)]
mod tests {
    use super::*;

    fn paths_in(dir: &std::path::Path) -> ShardPaths {
        ShardPaths {
            xray_exe: dir.join("xray.exe"),
            data_dir: dir.to_path_buf(),
            user_nodes_file: dir.join("shard-user-nodes.txt"),
            user_nodes_file_explicit: false,
            user_subscription_url: None,
        }
    }

    #[test]
    fn user_import_file_wins_and_broken_import_never_falls_back() {
        let dir = std::env::temp_dir().join(format!("shard-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let paths = paths_in(&dir);
        std::fs::write(
            &paths.user_nodes_file,
            "trojan://mine@203.0.113.9:443#mine\n",
        )
        .unwrap();
        let (pool, source) = paths.load_pool().unwrap();
        assert_eq!(source, NodeSourceKind::UserFile);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].credential, "mine");
        // Broken import: error, not the public pool.
        std::fs::write(&paths.user_nodes_file, "garbage\n").unwrap();
        assert!(paths.load_pool().is_err());
        // Explicit-but-missing file: error too.
        let mut explicit = paths_in(&dir);
        explicit.user_nodes_file = dir.join("missing.txt");
        explicit.user_nodes_file_explicit = true;
        assert!(explicit.load_pool().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_import_subscription_and_status() {
        let dir = std::env::temp_dir().join(format!("shard-ui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut paths = paths_in(&dir);
        assert_eq!(paths.user_nodes_status().source, "default_pool");
        // Garbage import is rejected and writes nothing.
        assert!(paths.import_user_nodes("garbage\n").is_err());
        assert!(!paths.user_nodes_file.is_file());
        let status = paths
            .import_user_nodes("anytls://pw@203.0.113.9:443#mine\nbad\n")
            .unwrap();
        assert_eq!(status.source, "user_file");
        assert_eq!(status.node_count, 1);
        assert_eq!(status.unsupported, 1);
        // Subscription saves service-side and survives re-resolve
        // shape (file content), but the import file still wins.
        let status = paths
            .set_user_subscription(Some("https://example.com/sub?t=1".to_string()))
            .unwrap();
        assert_eq!(status.source, "user_file");
        assert_eq!(
            std::fs::read_to_string(dir.join("shard-user-subscription-url.txt")).unwrap(),
            "https://example.com/sub?t=1"
        );
        assert!(paths
            .set_user_subscription(Some("http://example.com/sub".to_string()))
            .is_err());
        let status = paths.clear_user_import().unwrap();
        assert_eq!(status.source, "user_subscription");
        let status = paths.set_user_subscription(None).unwrap();
        assert_eq!(status.source, "default_pool");
        assert!(status.subscription_url.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Foxy transport: Mozilla Guardian/Fastly HTTP/2 CONNECT client
//! (Android `FoxyTunnel` + `H2UpstreamSession`).
//!
//! Implemented: prerequisite gating, control plane over OS curl
//! (server-list fetch+7d cache, country choice, DoH edge resolve,
//! Guardian pass mint with activate-retry using the DPAPI token),
//! and a SOCKS front listener that parses greeting/CONNECT and
//! refuses honestly until the rustls+h2 data plane lands. FxA
//! browser sign-in (WebView2 + WebChannel) is still missing, so
//! `start` never fakes a sign-in or a tunnel (docs/foxy-shard.md).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use minab_fum_core::foxy::{
    choose_country, is_fake_dns_address, is_local_destination, parse_proxy_pass,
    parse_server_list, GuardianError, ProxyPass, FOXY_SOCKS_PORT, GUARDIAN_BASE,
    SERVER_LIST_CACHE_SECS, SERVER_LIST_URL,
};

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

/// HTTPS via OS curl.exe. Returns (status, headers, body).
fn https(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    accept: &str,
) -> Result<(u16, Vec<(String, String)>, String), String> {
    let mut cmd = Command::new("curl.exe");
    cmd.args(["-sS", "-i", "--max-time", "30", "--connect-timeout", "12",
              "-X", method, "-H", &format!("Accept: {accept}")]);
    if let Some(t) = bearer {
        cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
    }
    let out = cmd.arg(url).output().map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "curl: no HTTP response".to_string())?;
    let status: u16 = head.lines().next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "curl: bad status line".to_string())?;
    let headers = head.lines().skip(1).filter_map(|l| {
        l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
    }).collect();
    Ok((status, headers, body.to_string()))
}

/// SOCKS front skeleton: real listener + greeting/CONNECT parse,
/// honest refusal (reply 0x01) until the h2 data plane can carry
/// the stream. Fake-DNS and local destinations refused per policy.
fn run_socks_front(stop: Arc<AtomicBool>) {
    let listener = match TcpListener::bind(("127.0.0.1", FOXY_SOCKS_PORT)) {
        Ok(l) => l,
        Err(_) => return,
    };
    let _ = listener.set_nonblocking(true);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 512];
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    // greeting
                    if stream.read(&mut buf).unwrap_or(0) < 2 || buf[0] != 5 {
                        return;
                    }
                    let _ = stream.write_all(&[5, 0]);
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n < 4 || buf[0] != 5 {
                        return;
                    }
                    // CONNECT target policy check (domain form).
                    let mut reply = [5u8, 1, 0, 1, 0, 0, 0, 0, 0, 0];
                    if buf[3] == 3 && n > 5 {
                        let len = buf[4] as usize;
                        if 5 + len <= n {
                            let host = String::from_utf8_lossy(&buf[5..5 + len]).into_owned();
                            if is_fake_dns_address(&host) || is_local_destination(&host) {
                                reply[1] = 2; // not allowed by ruleset
                            }
                        }
                    }
                    let _ = stream.write_all(&reply);
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FoxyPaths {
    pub data_dir: PathBuf,
}

impl FoxyPaths {
    pub fn resolve() -> FoxyPaths {
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("foxy"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("foxy")
            });
        FoxyPaths { data_dir }
    }

    /// DPAPI-protected token blob (written by the sign-in flow
    /// when it lands; plaintext tokens are never accepted).
    fn token_blob(&self) -> PathBuf {
        self.data_dir.join("tokens.dpapi")
    }
}

/// Sign-in state mirroring Android precedence: pending beats
/// active, active means any stored access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoxySignIn {
    SignedOut,
    Pending,
    Active,
}

pub struct FoxyTransport {
    paths: FoxyPaths,
    state: TransportState,
    message: Option<String>,
    connected_at: Option<Instant>,
    events: Vec<StatusEvent>,
    front_stop: Option<Arc<AtomicBool>>,
}

impl FoxyTransport {
    pub fn new(paths: FoxyPaths) -> FoxyTransport {
        FoxyTransport {
            paths,
            state: TransportState::Disconnected,
            message: None,
            connected_at: None,
            events: Vec::new(),
            front_stop: None,
        }
    }

    fn access_token(&self) -> Result<String, String> {
        let blob = std::fs::read(self.paths.token_blob())
            .map_err(|e| format!("read token blob: {e}"))?;
        let plain = crate::identity::win_crypto::dpapi_unprotect(&blob)?;
        let value: serde_json::Value = serde_json::from_slice(&plain)
            .map_err(|e| format!("token blob JSON: {e}"))?;
        value.get("access_token").and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "token blob has no access_token".to_string())
    }

    /// Server list with 7-day cache (Android ServerListClient).
    fn server_list(&self) -> Result<Vec<minab_fum_core::foxy::FoxyCountry>, String> {
        let cache = self.paths.data_dir.join("serverlist.json");
        let fresh = std::fs::metadata(&cache)
            .and_then(|m| m.modified())
            .map(|t| t.elapsed().map(|d| d.as_secs() < SERVER_LIST_CACHE_SECS).unwrap_or(false))
            .unwrap_or(false);
        if !fresh {
            let (status, _, body) = https("GET", SERVER_LIST_URL, None, "application/json")?;
            if status == 200 && parse_server_list(&body).is_ok() {
                let _ = std::fs::create_dir_all(&self.paths.data_dir);
                let _ = std::fs::write(&cache, &body);
            }
        }
        let body = std::fs::read_to_string(&cache)
            .map_err(|e| format!("server list unavailable: {e}"))?;
        parse_server_list(&body)
    }

    /// Guardian pass mint; 401/403 -> activate once -> retry
    /// (Android mintPass).
    fn mint_pass(&self, access_token: &str) -> Result<ProxyPass, String> {
        let token_url = format!("{GUARDIAN_BASE}/api/v1/fpn/token");
        let attempt = |t: &str| -> Result<ProxyPass, GuardianError> {
            let (status, headers, body) = https("POST", &token_url, Some(t), "application/json")
                .map_err(GuardianError::Malformed)?;
            parse_proxy_pass(status, &body, &|name| {
                headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            })
        };
        match attempt(access_token) {
            Ok(pass) => Ok(pass),
            Err(GuardianError::TokenInvalid) => {
                let _ = https("POST", &format!("{GUARDIAN_BASE}/api/v1/fpn/activate"),
                              Some(access_token), "application/json");
                attempt(access_token).map_err(|e| format!("guardian mint after activate: {e:?}"))
            }
            Err(e) => Err(format!("guardian mint: {e:?}")),
        }
    }

    /// DoH edge resolution (Android FoxyDohDnsClient): A records
    /// for the edge host via Cloudflare JSON DoH.
    fn doh_resolve(&self, host: &str) -> Vec<String> {
        let url = format!("https://cloudflare-dns.com/dns-query?name={host}&type=A");
        let Ok((200, _, body)) = https("GET", &url, None, "application/dns-json") else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
            return Vec::new();
        };
        value.get("Answer").and_then(|a| a.as_array())
            .map(|answers| answers.iter()
                .filter(|a| a.get("type").and_then(|t| t.as_u64()) == Some(1))
                .filter_map(|a| a.get("data").and_then(|d| d.as_str()).map(|s| s.to_string()))
                .collect())
            .unwrap_or_default()
    }

    pub fn sign_in_state(&self) -> FoxySignIn {
        if self.paths.data_dir.join("pending.dpapi").is_file() {
            FoxySignIn::Pending
        } else if self.paths.token_blob().is_file() {
            FoxySignIn::Active
        } else {
            FoxySignIn::SignedOut
        }
    }
}

impl Transport for FoxyTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Foxy
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        match self.sign_in_state() {
            FoxySignIn::SignedOut => Err(TransportError::NotImplemented(
                "Foxy needs a Firefox account sign-in first; no tunnel was started"
                    .to_string(),
            )),
            FoxySignIn::Pending => Err(TransportError::NotImplemented(
                "Foxy sign-in is pending verification; no tunnel was started".to_string(),
            )),
            FoxySignIn::Active => {
                // Control plane first: proves account + pass + edge
                // before naming the missing data plane honestly.
                let token = self.access_token().map_err(TransportError::Failed)?;
                let countries = self.server_list().map_err(TransportError::Failed)?;
                let pinned = config.foxy.country();
                let country = choose_country(
                    &countries, pinned.as_deref(), &std::collections::HashMap::new(),
                ).map_err(TransportError::Failed)?;
                let pass = self.mint_pass(&token).map_err(TransportError::Failed)?;
                let edge_host = country.candidates.first()
                    .map(|e| e.host.clone()).unwrap_or_default();
                let edge_ips = self.doh_resolve(&edge_host);
                // SOCKS front up (refuses streams until h2 lands).
                let stop = Arc::new(AtomicBool::new(false));
                let flag = stop.clone();
                std::thread::spawn(move || run_socks_front(flag));
                self.front_stop = Some(stop);
                self.message = Some(format!(
                    "Foxy control plane OK: {} via {} ({} edge IPs), pass expires {:?}; HTTP/2 data plane not integrated yet",
                    country.code, edge_host, edge_ips.len(), pass.expires_at
                ));
                Err(TransportError::NotImplemented(
                    "Foxy HTTP/2 data plane is not integrated in this build; control plane and SOCKS front are up, no tunnel was started"
                        .to_string(),
                ))
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(stop) = self.front_stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        TransportStatus {
            state: self.state,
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

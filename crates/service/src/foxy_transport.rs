//! Foxy transport: Mozilla Guardian/Fastly HTTP/2 CONNECT client
//! (Android `FoxyTunnel` + `H2UpstreamSession`).
//!
//! Implemented: FxA sign-in state from the DPAPI token blob (the
//! WebView2/WebChannel sign-in itself lives in the app), access
//! token refresh via the stored refresh token, control plane over
//! OS curl (server-list fetch + 7-day cache with stale fallback,
//! country TCP ping for Automatic, DoH edge resolution, Guardian
//! pass mint with activate-retry and timed re-mint before expiry),
//! the rustls+h2 data plane (foxy_h2.rs) with edge-candidate
//! fallback, and a SOCKS front whose reply reflects the real edge
//! CONNECT verdict. `start` never fakes a sign-in or a tunnel:
//! Connected is reported only after a data-plane probe through the
//! front succeeds. UDP ASSOCIATE is served for DNS only
//! (DNS-over-TCP through the edge CONNECT); non-DNS UDP has no
//! carrier over Guardian's TCP CONNECT and is dropped counted,
//! never direct. A redial watchdog re-mints and reconnects a
//! dead h2 session with bounded backoff. The Fastly
//! bot-challenge solver is deliberately not ported
//! (docs/foxy-shard.md).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minab_fum_core::foxy::{
    best_pings, choose_country, is_fake_dns_address, is_local_destination, oauth_refresh_body,
    parse_doh_answers, parse_oauth_tokens, parse_proxy_pass, parse_server_list,
    pass_refresh_delay_secs, quota_remaining_gib, token_needs_refresh, FoxyCountry, GuardianError,
    ProxyPass, COUNTRY_PING_TIMEOUT_MS, COUNTRY_PING_TRIES, FOXY_SOCKS_PORT,
    FXA_OAUTH_TOKEN_FALLBACK, FXA_OAUTH_TOKEN_URL, GUARDIAN_BASE, SERVER_LIST_CACHE_SECS,
    SERVER_LIST_URL,
};

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult, TransportState,
    TransportStatus,
};

/// DPAPI seal/open for the token blob. Windows-only by design:
/// off Windows this errors honestly instead of storing plaintext
/// (and lets the crate compile/test on Linux CI hosts).
#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    crate::identity::win_crypto::dpapi_protect(plain)
}
#[cfg(not(windows))]
fn dpapi_protect(_plain: &[u8]) -> Result<Vec<u8>, String> {
    Err("Foxy token storage needs Windows DPAPI".to_string())
}
#[cfg(windows)]
fn dpapi_unprotect(blob: &[u8]) -> Result<Vec<u8>, String> {
    crate::identity::win_crypto::dpapi_unprotect(blob)
}
#[cfg(not(windows))]
fn dpapi_unprotect(_blob: &[u8]) -> Result<Vec<u8>, String> {
    Err("Foxy token storage needs Windows DPAPI".to_string())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Escape one value for a curl `-K` config file (double-quoted).
fn curl_config_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Build the curl config fed on stdin. Secrets (Authorization
/// header, OAuth refresh body) live here, never in argv where any
/// local process could read them from the command line.
fn curl_config(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    accept: &str,
    json_body: Option<&str>,
) -> String {
    let mut cfg = String::new();
    cfg.push_str("silent\nshow-error\ninclude\n");
    cfg.push_str("max-time = 30\nconnect-timeout = 12\n");
    cfg.push_str("proto = \"=https\"\nmax-filesize = 4194304\n");
    cfg.push_str(&format!("request = \"{}\"\n", curl_config_escape(method)));
    cfg.push_str(&format!(
        "header = \"Accept: {}\"\n",
        curl_config_escape(accept)
    ));
    if let Some(token) = bearer {
        cfg.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            curl_config_escape(token)
        ));
    }
    if let Some(body) = json_body {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data = \"{}\"\n", curl_config_escape(body)));
    }
    cfg.push_str(&format!("url = \"{}\"\n", curl_config_escape(url)));
    cfg
}

/// Parse `curl -i` output: skip interim 1xx header blocks (e.g.
/// 100 Continue), return (status, headers, body) of the final one.
fn parse_curl_response(text: &str) -> Result<(u16, Vec<(String, String)>, String), String> {
    let mut rest = text;
    loop {
        let (head, body) = rest
            .split_once("\r\n\r\n")
            .or_else(|| rest.split_once("\n\n"))
            .ok_or_else(|| "curl: no HTTP response".to_string())?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| "curl: bad status line".to_string())?;
        if (100..200).contains(&status) && body.starts_with("HTTP/") {
            rest = body;
            continue;
        }
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        return Ok((status, headers, body.to_string()));
    }
}

/// HTTPS via OS curl.exe, config (and any secret) on stdin.
/// Returns (status, headers, body).
fn https(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    accept: &str,
    json_body: Option<&str>,
) -> Result<(u16, Vec<(String, String)>, String), String> {
    let mut child = Command::new("curl.exe")
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(
            curl_config(method, url, bearer, accept, json_body).as_bytes(),
        );
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() && out.stdout.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("curl: {}", err.trim().chars().take(300).collect::<String>()));
    }
    parse_curl_response(&String::from_utf8_lossy(&out.stdout))
}

/// Parse a SOCKS5 CONNECT request into `host:port` authority.
/// Returns (authority, host_for_policy). Strict: port 0, empty or
/// non-UTF8 domains and stray characters are refused.
fn parse_socks_connect(buf: &[u8]) -> Option<(String, String)> {
    if buf.len() < 4 || buf[0] != 5 || buf[1] != 1 {
        return None;
    }
    let (host, port, authority) = match buf[3] {
        1 if buf.len() >= 10 => {
            let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (ip.to_string(), port, format!("{ip}:{port}"))
        }
        3 if buf.len() > 5 => {
            let len = buf[4] as usize;
            if len == 0 || buf.len() < 5 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&buf[5..5 + len]).ok()?.to_string();
            if !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return None;
            }
            let port = u16::from_be_bytes([buf[5 + len], buf[6 + len]]);
            let authority = format!("{host}:{port}");
            (host, port, authority)
        }
        4 if buf.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            (ip.to_string(), port, format!("[{ip}]:{port}"))
        }
        _ => return None,
    };
    if port == 0 {
        return None;
    }
    Some((authority, host))
}

fn socks_reply(stream: &mut TcpStream, code: u8) {
    let _ = stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
}

/// Live h2 session, swappable by the redial watchdog without
/// restarting the SOCKS front (the TUN bridge keeps dialling
/// FOXY_SOCKS_PORT across a redial).
type SessionSlot = Arc<Mutex<Arc<crate::foxy_h2::H2Session>>>;

fn current_session(slot: &SessionSlot) -> Arc<crate::foxy_h2::H2Session> {
    slot.lock()
        .map(|guard| Arc::clone(&guard))
        .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
}

/// UDP ASSOCIATE counters (DNS relayed vs non-DNS dropped).
#[derive(Debug, Default)]
struct FoxyUdpStats {
    dns_relayed: AtomicU64,
    non_dns_dropped: AtomicU64,
}

/// Redial watchdog state shared with `poll_status`: a dead
/// session being redialled is Degraded, not Failed, until the
/// bounded attempts are exhausted.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchdogState {
    Idle,
    Redialing { attempt: u32 },
    Recovered(String),
    GaveUp(String),
}

/// Backoff before redial attempt N (1-based); 5 attempts max.
const REDIAL_BACKOFF_SECS: [u64; 5] = [5, 15, 30, 60, 120];

fn redial_backoff(attempt: u32) -> Option<Duration> {
    REDIAL_BACKOFF_SECS
        .get(attempt.saturating_sub(1) as usize)
        .map(|secs| Duration::from_secs(*secs))
}

/// Parse one SOCKS5 UDP datagram. Returns (authority, host,
/// port, payload, header_len). Fragmented datagrams refused.
fn parse_udp_datagram(buf: &[u8]) -> Option<(String, String, u16, usize)> {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
        return None;
    }
    // Reuse the CONNECT parser by synthesising its header.
    let mut synth = vec![5, 1, 0];
    synth.extend_from_slice(&buf[3..]);
    let (authority, host) = parse_socks_connect(&synth)?;
    let port: u16 = authority.rsplit(':').next()?.parse().ok()?;
    let addr_len = match buf[3] {
        1 => 4,
        4 => 16,
        3 => 1 + *buf.get(4)? as usize,
        _ => return None,
    };
    Some((authority, host, port, 3 + 1 + addr_len + 2))
}

/// UDP relay for one association: DNS (port 53) via
/// DNS-over-TCP through the edge; everything else dropped and
/// counted (Guardian CONNECT cannot carry UDP).
fn run_foxy_udp_relay(
    relay: UdpSocket,
    runtime: tokio::runtime::Handle,
    slot: SessionSlot,
    stats: Arc<FoxyUdpStats>,
    alive: Arc<AtomicBool>,
) {
    let _ = relay.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 65535];
    while alive.load(Ordering::Relaxed) {
        let (len, peer) = match relay.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(_) => break,
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Some((authority, host, port, header_len)) =
            parse_udp_datagram(&buf[..len])
        else {
            continue;
        };
        if port != 53 || header_len >= len {
            if port != 53 {
                stats.non_dns_dropped.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        if is_fake_dns_address(&host) || is_local_destination(&host) {
            continue;
        }
        let query = buf[header_len..len].to_vec();
        let header = buf[..header_len].to_vec();
        let Ok(relay_clone) = relay.try_clone() else {
            continue;
        };
        let slot2 = slot.clone();
        let stats2 = stats.clone();
        runtime.spawn(async move {
            let session = current_session(&slot2);
            let answer = match session.open_flow(&authority).await {
                Ok(flow) => session.exchange_dns(flow, &query).await,
                Err(e) => Err(e.message),
            };
            if let Ok(answer) = answer {
                stats2.dns_relayed.fetch_add(1, Ordering::Relaxed);
                let mut out = header;
                out.extend_from_slice(&answer);
                let _ = relay_clone.send_to(&out, peer);
            }
        });
    }
}

/// One SOCKS client: greeting, exact-length CONNECT request,
/// policy refusal, then open the edge flow *before* replying so
/// the reply code is the edge's real verdict.
fn handle_socks_client(
    mut stream: TcpStream,
    runtime: tokio::runtime::Handle,
    slot: SessionSlot,
    stats: Arc<FoxyUdpStats>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut greeting = [0u8; 2];
    if stream.read_exact(&mut greeting).is_err() || greeting[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if methods.is_empty() || stream.read_exact(&mut methods).is_err() {
        return;
    }
    if !methods.contains(&0) {
        // No acceptable methods (we only do no-auth on loopback).
        let _ = stream.write_all(&[5, 0xFF]);
        return;
    }
    if stream.write_all(&[5, 0]).is_err() {
        return;
    }
    let mut head = [0u8; 4];
    if stream.read_exact(&mut head).is_err() || head[0] != 5 {
        return;
    }
    if head[1] != 1 && head[1] != 3 {
        // CONNECT + UDP ASSOCIATE only; BIND is not offered.
        socks_reply(&mut stream, 0x07);
        return;
    }
    let cmd = head[1];
    let mut request = head.to_vec();
    let addr_len = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).is_err() {
                return;
            }
            request.push(len[0]);
            len[0] as usize + 2
        }
        _ => {
            socks_reply(&mut stream, 0x08);
            return;
        }
    };
    let mut addr = vec![0u8; addr_len];
    if stream.read_exact(&mut addr).is_err() {
        return;
    }
    request.extend_from_slice(&addr);
    request[1] = 1; // parser is shared with CONNECT
    let Some((authority, host)) = parse_socks_connect(&request) else {
        socks_reply(&mut stream, 0x01);
        return;
    };
    if cmd == 3 {
        // UDP ASSOCIATE: DNS relayed, non-DNS dropped counted
        // (see run_foxy_udp_relay). The association lives as
        // long as this TCP control connection.
        let Ok(relay) = UdpSocket::bind(("127.0.0.1", 0)) else {
            socks_reply(&mut stream, 0x01);
            return;
        };
        let Ok(bound) = relay.local_addr() else {
            socks_reply(&mut stream, 0x01);
            return;
        };
        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
        reply.extend_from_slice(&bound.port().to_be_bytes());
        if stream.write_all(&reply).is_err() {
            return;
        }
        let alive = Arc::new(AtomicBool::new(true));
        let relay_alive = alive.clone();
        std::thread::spawn(move || {
            run_foxy_udp_relay(relay, runtime, slot, stats, relay_alive)
        });
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let mut sink = [0u8; 64];
        loop {
            match stream.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(_) => break,
            }
        }
        alive.store(false, Ordering::Relaxed);
        return;
    }
    if is_fake_dns_address(&host) || is_local_destination(&host) {
        socks_reply(&mut stream, 0x02);
        return;
    }
    let session = current_session(&slot);
    // Open first, reply second: no fake SOCKS success.
    let flow = match runtime.block_on(session.open_flow(&authority)) {
        Ok(flow) => flow,
        Err(e) => {
            socks_reply(&mut stream, e.socks_reply());
            return;
        }
    };
    if stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .is_err()
    {
        return;
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_nonblocking(true);
    runtime.spawn(async move {
        if let Ok(client) = tokio::net::TcpStream::from_std(stream) {
            let _ = session.pump_opened(flow, client).await;
        }
    });
}

/// SOCKS front listener. Reports bind success/failure on `bound`
/// so `start` cannot mistake another process's listener (or a
/// stale front) for ours during the data-plane probe.
fn run_socks_front(
    stop: Arc<AtomicBool>,
    runtime: tokio::runtime::Handle,
    slot: SessionSlot,
    stats: Arc<FoxyUdpStats>,
    bound: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let listener = match TcpListener::bind(("127.0.0.1", FOXY_SOCKS_PORT)) {
        Ok(l) => {
            let _ = bound.send(Ok(()));
            l
        }
        Err(e) => {
            let _ = bound.send(Err(format!(
                "foxy SOCKS front bind 127.0.0.1:{FOXY_SOCKS_PORT}: {e}"
            )));
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let runtime = runtime.clone();
                let slot = slot.clone();
                let stats = stats.clone();
                std::thread::spawn(move || {
                    handle_socks_client(stream, runtime, slot, stats)
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn parse_socks_targets_strict() {
        let mut domain = vec![5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_socks_connect(&domain).unwrap().0, "example.com:443");
        let v4 = [5, 1, 0, 1, 1, 2, 3, 4, 0, 80];
        assert_eq!(parse_socks_connect(&v4).unwrap().0, "1.2.3.4:80");
        assert!(parse_socks_connect(&[5, 3, 0, 1]).is_none());
        // Port 0, empty domain, bad UTF-8, space in domain.
        assert!(parse_socks_connect(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 0]).is_none());
        assert!(parse_socks_connect(&[5, 1, 0, 3, 0, 0, 80]).is_none());
        assert!(parse_socks_connect(&[5, 1, 0, 3, 2, 0xFF, 0xFE, 0, 80]).is_none());
        assert!(parse_socks_connect(&[5, 1, 0, 3, 3, b'a', b' ', b'b', 0, 80]).is_none());
    }

    #[test]
    fn udp_datagram_parse_and_redial_backoff() {
        // DNS query to 8.8.8.8:53, 4-byte payload.
        let mut dg = vec![0, 0, 0, 1, 8, 8, 8, 8, 0, 53];
        dg.extend_from_slice(&[1, 2, 3, 4]);
        let (authority, host, port, header) = parse_udp_datagram(&dg).unwrap();
        assert_eq!(authority, "8.8.8.8:53");
        assert_eq!(host, "8.8.8.8");
        assert_eq!(port, 53);
        assert_eq!(&dg[header..], &[1, 2, 3, 4]);
        // Fragmented + truncated refused.
        dg[2] = 1;
        assert!(parse_udp_datagram(&dg).is_none());
        assert!(parse_udp_datagram(&[0, 0, 0, 1, 8]).is_none());
        assert_eq!(redial_backoff(1), Some(Duration::from_secs(5)));
        assert_eq!(redial_backoff(5), Some(Duration::from_secs(120)));
        assert_eq!(redial_backoff(6), None);
        assert_eq!(redial_backoff(0), Some(Duration::from_secs(5)));
    }

    #[test]
    fn curl_response_skips_interim_and_config_escapes() {
        let text = "HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nx-quota-remaining: 5\r\n\r\n{\"ok\":true}";
        let (status, headers, body) = parse_curl_response(text).unwrap();
        assert_eq!(status, 200);
        assert_eq!(headers[0].0, "x-quota-remaining");
        assert_eq!(body, "{\"ok\":true}");
        let cfg = curl_config(
            "POST",
            "https://example.com/token",
            Some("tok\"en"),
            "application/json",
            Some("{\"a\":\"b\\\\c\"}"),
        );
        assert!(cfg.contains("Authorization: Bearer tok\\\"en"));
        assert!(cfg.contains("proto = \"=https\""));
        assert!(cfg.contains("data = \"{\\\"a\\\":\\\"b\\\\\\\\c\\\"}\""));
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

    /// DPAPI-protected token blob; plaintext tokens never accepted.
    fn token_blob(&self) -> PathBuf {
        self.data_dir.join("tokens.dpapi")
    }

    fn read_token_blob(&self) -> Result<serde_json::Value, String> {
        let blob = std::fs::read(self.token_blob())
            .map_err(|e| format!("read token blob: {e}"))?;
        let plain = dpapi_unprotect(&blob)?;
        serde_json::from_slice(&plain).map_err(|e| format!("token blob JSON: {e}"))
    }

    pub fn store_tokens(
        &self,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_in_secs: u64,
    ) -> Result<(), String> {
        if access_token.trim().is_empty() {
            return Err("empty Foxy access token".to_string());
        }
        let plain = serde_json::json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in_secs": expires_in_secs,
            "stored_at_unix": now_unix(),
        })
        .to_string();
        let sealed = dpapi_protect(plain.as_bytes())?;
        std::fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("foxy data dir: {e}"))?;
        std::fs::write(self.token_blob(), sealed)
            .map_err(|e| format!("write foxy token blob: {e}"))?;
        let _ = std::fs::remove_file(self.data_dir.join("pending.dpapi"));
        Ok(())
    }

    /// Stored access token, refreshed via the OAuth refresh token
    /// when expired/near expiry (primary + fallback token endpoint).
    /// A failed refresh only fails the call if the old token is
    /// actually expired; otherwise the old token is used.
    fn access_token(&self) -> Result<String, String> {
        let value = self.read_token_blob()?;
        let access = value
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "token blob has no access_token".to_string())?
            .to_string();
        let stored_at = value.get("stored_at_unix").and_then(|v| v.as_i64()).unwrap_or(0);
        let expires_in = value
            .get("expires_in_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let refresh = value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        if !token_needs_refresh(stored_at, expires_in, now_unix()) {
            return Ok(access);
        }
        let Some(refresh) = refresh else {
            return Err(
                "Foxy access token expired and no refresh token stored; sign in again"
                    .to_string(),
            );
        };
        let body = oauth_refresh_body(&refresh);
        let mut last_err = String::new();
        for url in [FXA_OAUTH_TOKEN_URL, FXA_OAUTH_TOKEN_FALLBACK] {
            match https("POST", url, None, "application/json", Some(&body)) {
                Ok((200, _, resp)) => match parse_oauth_tokens(&resp) {
                    Ok(tokens) => {
                        let keep_refresh =
                            tokens.refresh_token.as_deref().or(Some(refresh.as_str()));
                        self.store_tokens(
                            &tokens.access_token,
                            keep_refresh,
                            tokens.expires_in_secs,
                        )?;
                        return Ok(tokens.access_token);
                    }
                    Err(e) => last_err = e,
                },
                Ok((status, _, _)) => last_err = format!("token refresh HTTP {status}"),
                Err(e) => last_err = e,
            }
        }
        if now_unix() >= stored_at + expires_in as i64 {
            Err(format!(
                "Foxy access token expired and refresh failed ({last_err}); sign in again"
            ))
        } else {
            Ok(access)
        }
    }

    /// Server list with 7-day cache (Android ServerListClient).
    /// A failed refresh falls back to the stale cache instead of
    /// failing the connect; writes are atomic (tmp + rename).
    fn server_list(&self) -> Result<Vec<FoxyCountry>, String> {
        let cache = self.data_dir.join("serverlist.json");
        let fresh = std::fs::metadata(&cache)
            .and_then(|m| m.modified())
            .map(|t| {
                t.elapsed()
                    .map(|d| d.as_secs() < SERVER_LIST_CACHE_SECS)
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if !fresh {
            if let Ok((200, _, body)) =
                https("GET", SERVER_LIST_URL, None, "application/json", None)
            {
                if parse_server_list(&body).is_ok() {
                    let _ = std::fs::create_dir_all(&self.data_dir);
                    let tmp = self.data_dir.join("serverlist.json.tmp");
                    if std::fs::write(&tmp, &body).is_ok() {
                        let _ = std::fs::rename(&tmp, &cache);
                    }
                }
            }
        }
        let body = std::fs::read_to_string(&cache)
            .map_err(|e| format!("server list unavailable: {e}"))?;
        parse_server_list(&body)
    }

    /// Guardian pass mint; 401/403 -> activate once -> retry
    /// (Android mintPass). A failed activation is reported, not
    /// silently retried into the same 401.
    fn mint_pass(&self, access_token: &str) -> Result<ProxyPass, String> {
        let token_url = format!("{GUARDIAN_BASE}/api/v1/fpn/token");
        let attempt = |t: &str| -> Result<ProxyPass, GuardianError> {
            let (status, headers, body) =
                https("POST", &token_url, Some(t), "application/json", None)
                    .map_err(GuardianError::Malformed)?;
            parse_proxy_pass(status, &body, &|name| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            })
        };
        match attempt(access_token) {
            Ok(pass) => Ok(pass),
            Err(GuardianError::TokenInvalid) => {
                let (status, _, _) = https(
                    "POST",
                    &format!("{GUARDIAN_BASE}/api/v1/fpn/activate"),
                    Some(access_token),
                    "application/json",
                    None,
                )
                .map_err(|e| format!("guardian activate: {e}"))?;
                if !(200..300).contains(&status) {
                    return Err(format!(
                        "guardian activate HTTP {status}; account may need \
                         Mozilla VPN activation or a fresh sign-in"
                    ));
                }
                attempt(access_token)
                    .map_err(|e| format!("guardian mint after activate: {e:?}"))
            }
            Err(GuardianError::QuotaExceeded) => {
                Err("guardian quota exceeded (HTTP 429)".to_string())
            }
            Err(e) => Err(format!("guardian mint: {e:?}")),
        }
    }

    /// DoH edge resolution (Android FoxyDohDnsClient): validated
    /// A+AAAA answers via Cloudflare JSON DoH.
    fn doh_resolve(&self, host: &str) -> Vec<IpAddr> {
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Vec::new();
        }
        let mut out: Vec<IpAddr> = Vec::new();
        for rtype in ["A", "AAAA"] {
            let url =
                format!("https://cloudflare-dns.com/dns-query?name={host}&type={rtype}");
            if let Ok((200, _, body)) =
                https("GET", &url, None, "application/dns-json", None)
            {
                for ip in parse_doh_answers(&body) {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        out
    }
}

/// TCP-connect ping per country for Automatic selection: up to
/// `COUNTRY_PING_TRIES` candidates per country, countries measured
/// in parallel. Edge hostnames resolve via the system resolver
/// here (the chosen edge itself is then DoH-resolved); a country
/// that never answers simply has no ping and cannot be picked.
fn measure_country_pings(countries: &[FoxyCountry]) -> HashMap<String, i64> {
    let attempts: Vec<(String, Option<i64>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = countries
            .iter()
            .take(64)
            .map(|country| {
                scope.spawn(move || {
                    let mut results = Vec::new();
                    for candidate in country.candidates.iter().take(COUNTRY_PING_TRIES) {
                        let port = if candidate.port == 0 { 443 } else { candidate.port };
                        let started = Instant::now();
                        let ping = (candidate.host.as_str(), port)
                            .to_socket_addrs()
                            .ok()
                            .and_then(|mut addrs| addrs.next())
                            .and_then(|addr| {
                                TcpStream::connect_timeout(
                                    &addr,
                                    Duration::from_millis(COUNTRY_PING_TIMEOUT_MS),
                                )
                                .ok()
                            })
                            .map(|_| started.elapsed().as_millis() as i64);
                        results.push((country.code.clone(), ping));
                        if ping.is_some() {
                            break;
                        }
                    }
                    results
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    best_pings(&attempts)
}

/// Try every candidate (and its DoH addresses) until one
/// completes TLS+h2. Shared by initial connect and redial.
async fn establish_session(
    paths: &FoxyPaths,
    country: &FoxyCountry,
    settings: &minab_fum_core::foxy::FoxySettings,
    pass_token: String,
) -> Result<(Arc<crate::foxy_h2::H2Session>, String), String> {
    let mut last_err = String::new();
    for candidate in &country.candidates {
        let port = if candidate.port == 0 { 443 } else { candidate.port };
        let paths2 = paths.clone();
        let host2 = candidate.host.clone();
        let mut addrs: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
            paths2
                .doh_resolve(&host2)
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        if addrs.is_empty() {
            if let Ok(resolved) = (candidate.host.as_str(), port).to_socket_addrs() {
                addrs = resolved.collect();
            }
        }
        if addrs.is_empty() {
            last_err = format!("could not resolve Foxy edge {}", candidate.host);
            continue;
        }
        for addr in addrs.into_iter().take(4) {
            match crate::foxy_h2::connect_session(
                addr,
                &candidate.host,
                pass_token.clone(),
                settings.tls_split_mode,
                settings.multiplex_streams,
            )
            .await
            {
                Ok(session) => return Ok((Arc::new(session), candidate.host.clone())),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

/// Redial watchdog: when the h2 session dies (edge GOAWAY,
/// keepalive unanswered, health latch), re-mint a pass and
/// reconnect to the same country with bounded backoff, swapping
/// the session slot only after the front proves the data plane
/// again. Exhaustion is reported, not hidden.
#[allow(clippy::too_many_arguments)]
async fn redial_watchdog(
    paths: FoxyPaths,
    slot: SessionSlot,
    stop: Arc<AtomicBool>,
    country: FoxyCountry,
    settings: minab_fum_core::foxy::FoxySettings,
    watchdog: Arc<Mutex<WatchdogState>>,
) {
    let set = |state: WatchdogState| {
        if let Ok(mut guard) = watchdog.lock() {
            *guard = state;
        }
    };
    let mut attempt = 0u32;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if current_session(&slot).is_alive() {
            attempt = 0;
            continue;
        }
        attempt += 1;
        let Some(backoff) = redial_backoff(attempt) else {
            set(WatchdogState::GaveUp(format!(
                "Foxy redial gave up after {} attempts; reconnect required",
                REDIAL_BACKOFF_SECS.len()
            )));
            return;
        };
        set(WatchdogState::Redialing { attempt });
        let mut waited = Duration::ZERO;
        while waited < backoff && !stop.load(Ordering::Relaxed) {
            let chunk = (backoff - waited).min(Duration::from_secs(5));
            tokio::time::sleep(chunk).await;
            waited += chunk;
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let paths2 = paths.clone();
        let minted = tokio::task::spawn_blocking(move || {
            let token = paths2.access_token()?;
            paths2.mint_pass(&token)
        })
        .await;
        let pass = match minted {
            Ok(Ok(pass)) => pass,
            _ => continue,
        };
        let Ok((session, edge_host)) =
            establish_session(&paths, &country, &settings, pass.token).await
        else {
            continue;
        };
        // Swap, then prove through the front; a session that
        // cannot prove itself is marked dead and retried.
        if let Ok(mut guard) = slot.lock() {
            *guard = session.clone();
        }
        let proven = tokio::task::spawn_blocking(|| {
            matches!(
                crate::supervisor::probe_data_plane(
                    SocketAddr::from(([127, 0, 0, 1], FOXY_SOCKS_PORT)),
                    Duration::from_secs(20),
                ),
                crate::supervisor::ProbeOutcome::DataPlaneOk { .. }
            )
        })
        .await
        .unwrap_or(false);
        if proven {
            set(WatchdogState::Recovered(format!(
                "Foxy redialled via {edge_host} (attempt {attempt})"
            )));
            attempt = 0;
        } else {
            session.mark_dead();
        }
    }
}

/// Re-mint the Guardian pass before expiry (and immediately when
/// the session latches 401/403/407), updating the bearer on the
/// live session. Repeated mint failure marks the session dead so
/// status stops claiming Connected.
async fn pass_refresh_loop(
    paths: FoxyPaths,
    slot: SessionSlot,
    stop: Arc<AtomicBool>,
    mut expires_at: Option<i64>,
) {
    let mut failures = 0u32;
    loop {
        let delay = pass_refresh_delay_secs(expires_at, now_unix()).unwrap_or(3600);
        // Sleep in short chunks so stop/latch are noticed promptly.
        let mut waited = 0u64;
        while waited < delay && !stop.load(Ordering::Relaxed) && !current_session(&slot).is_latched() {
            let chunk = (delay - waited).min(30);
            tokio::time::sleep(Duration::from_secs(chunk)).await;
            waited += chunk;
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let paths2 = paths.clone();
        let minted = tokio::task::spawn_blocking(move || {
            let token = paths2.access_token()?;
            paths2.mint_pass(&token)
        })
        .await;
        match minted {
            Ok(Ok(pass)) => {
                failures = 0;
                expires_at = pass.expires_at;
                let session = current_session(&slot);
                session.update_bearer(pass.token);
                session.clear_latch();
            }
            _ => {
                failures += 1;
                if failures >= 5 {
                    // Dead session triggers the redial watchdog.
                    current_session(&slot).mark_dead();
                    return;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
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
    runtime: Option<tokio::runtime::Runtime>,
    session: Option<SessionSlot>,
    udp_stats: Arc<FoxyUdpStats>,
    watchdog: Arc<Mutex<WatchdogState>>,
    udp_drop_notified: bool,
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
            runtime: None,
            session: None,
            udp_stats: Arc::new(FoxyUdpStats::default()),
            watchdog: Arc::new(Mutex::new(WatchdogState::Idle)),
            udp_drop_notified: false,
        }
    }

    /// Store OAuth tokens from the app sign-in flow, DPAPI-sealed
    /// under the service account.
    pub fn store_tokens(
        &self,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_in_secs: u64,
    ) -> Result<(), String> {
        self.paths
            .store_tokens(access_token, refresh_token, expires_in_secs)
    }

    pub fn sign_out(&self) -> Result<(), String> {
        for name in ["tokens.dpapi", "pending.dpapi"] {
            let path = self.paths.data_dir.join(name);
            if path.is_file() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("remove foxy {name}: {e}"))?;
            }
        }
        Ok(())
    }

    /// Foxy screen state: sign-in from the token blob, quota
    /// from a Guardian mint (Android `fetchFoxyQuota` — the mint
    /// is also how the quota headers are obtained), countries
    /// with measured TCP pings. Failures land in `message`;
    /// nothing is guessed. Blocks on network — call off the
    /// status-poll path.
    pub fn account_status(&self) -> minab_fum_ipc::FoxyStatus {
        let state = self.sign_in_state();
        let mut status = minab_fum_ipc::FoxyStatus {
            signed_in: state == FoxySignIn::Active,
            pending: state == FoxySignIn::Pending,
            ..Default::default()
        };
        let mut problems: Vec<String> = Vec::new();
        match self.paths.server_list() {
            Ok(countries) => {
                let pings = measure_country_pings(&countries);
                let mut rows: Vec<minab_fum_ipc::FoxyCountryPing> = countries
                    .iter()
                    .map(|c| minab_fum_ipc::FoxyCountryPing {
                        code: c.code.to_ascii_lowercase(),
                        name: c.name.clone(),
                        ping_ms: pings.get(&c.code).copied(),
                    })
                    .collect();
                // Fastest first; unanswered countries last, by name.
                rows.sort_by(|a, b| match (a.ping_ms, b.ping_ms) {
                    (Some(x), Some(y)) => x.cmp(&y).then(a.name.cmp(&b.name)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.name.cmp(&b.name),
                });
                status.countries = rows;
            }
            Err(e) => problems.push(format!("server list: {e}")),
        }
        if status.signed_in {
            match self
                .paths
                .access_token()
                .and_then(|token| self.paths.mint_pass(&token))
            {
                Ok(pass) => {
                    status.quota_remaining_gib = quota_remaining_gib(&pass.quota);
                    status.quota_limit_bytes = pass.quota.limit;
                    status.quota_remaining_bytes = pass.quota.remaining;
                    status.quota_reset_unix = pass.quota.reset;
                }
                Err(e) => problems.push(format!("quota: {e}")),
            }
        }
        if !problems.is_empty() {
            status.message = Some(problems.join("; "));
        }
        status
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
                // A restart must not leave the old front/session
                // answering the probe for the new attempt.
                let _ = self.stop();
                let token = self.paths.access_token().map_err(TransportError::Failed)?;
                let countries = self.paths.server_list().map_err(TransportError::Failed)?;
                let pinned = config.foxy.country();
                let pings = if pinned.is_none() {
                    measure_country_pings(&countries)
                } else {
                    HashMap::new()
                };
                let country = choose_country(&countries, pinned.as_deref(), &pings)
                    .map_err(TransportError::Failed)?
                    .clone();
                let pass = self.paths.mint_pass(&token).map_err(TransportError::Failed)?;
                if country.candidates.is_empty() {
                    return Err(TransportError::Failed(
                        "Foxy country has no edge candidate".into(),
                    ));
                }
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| TransportError::Failed(format!("foxy runtime: {e}")))?;
                let settings = config.foxy.normalised();
                let (session, edge_host) = match runtime.block_on(establish_session(
                    &self.paths,
                    &country,
                    &settings,
                    pass.token.clone(),
                )) {
                    Ok(pair) => pair,
                    Err(last_err) => {
                        return Err(TransportError::Failed(format!(
                            "Foxy edge connect failed for {}: {last_err}",
                            country.code
                        )))
                    }
                };
                let slot: SessionSlot = Arc::new(Mutex::new(session));
                self.udp_stats = Arc::new(FoxyUdpStats::default());
                self.udp_drop_notified = false;
                if let Ok(mut guard) = self.watchdog.lock() {
                    *guard = WatchdogState::Idle;
                }
                let stop = Arc::new(AtomicBool::new(false));
                let (bound_tx, bound_rx) = std::sync::mpsc::channel();
                {
                    let flag = stop.clone();
                    let handle = runtime.handle().clone();
                    let front_slot = slot.clone();
                    let front_stats = self.udp_stats.clone();
                    std::thread::spawn(move || {
                        run_socks_front(flag, handle, front_slot, front_stats, bound_tx)
                    });
                }
                match bound_rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(TransportError::Failed(e)),
                    Err(_) => {
                        stop.store(true, Ordering::Relaxed);
                        return Err(TransportError::Failed(
                            "foxy SOCKS front did not start".to_string(),
                        ));
                    }
                }
                runtime.spawn(pass_refresh_loop(
                    self.paths.clone(),
                    slot.clone(),
                    stop.clone(),
                    pass.expires_at,
                ));
                runtime.spawn(redial_watchdog(
                    self.paths.clone(),
                    slot.clone(),
                    stop.clone(),
                    country.clone(),
                    settings.clone(),
                    self.watchdog.clone(),
                ));
                self.front_stop = Some(stop);
                self.session = Some(slot);
                self.runtime = Some(runtime);
                // Connected only after real bytes through the front.
                match crate::supervisor::probe_data_plane(
                    SocketAddr::from(([127, 0, 0, 1], FOXY_SOCKS_PORT)),
                    Duration::from_secs(20),
                ) {
                    crate::supervisor::ProbeOutcome::DataPlaneOk { .. } => {
                        self.state = TransportState::Connected;
                        self.connected_at = Some(Instant::now());
                        let quota = match quota_remaining_gib(&pass.quota) {
                            Some(gib) => format!("{gib:.1} GiB quota left"),
                            None => "unlimited quota".to_string(),
                        };
                        let ping = pings
                            .get(&country.code)
                            .map(|p| format!(", ping {p} ms"))
                            .unwrap_or_default();
                        self.message = Some(format!(
                            "Foxy connected: {} via {edge_host}{ping}, {quota}",
                            country.code
                        ));
                        Ok(())
                    }
                    other => {
                        let _ = self.stop();
                        Err(TransportError::Failed(format!(
                            "Foxy data-plane probe failed: {other:?}; no tunnel claimed"
                        )))
                    }
                }
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(stop) = self.front_stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(slot) = self.session.take() {
            current_session(&slot).mark_dead();
        }
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        let watchdog = self
            .watchdog
            .lock()
            .map(|g| g.clone())
            .unwrap_or(WatchdogState::Idle);
        let session = self.session.as_ref().map(current_session);
        match (&watchdog, &session) {
            (WatchdogState::GaveUp(reason), _) => {
                if self.state != TransportState::Disconnected {
                    self.state = TransportState::Failed;
                    self.message = Some(reason.clone());
                }
            }
            (WatchdogState::Redialing { attempt }, _) => {
                if self.state == TransportState::Connected
                    || self.state == TransportState::Degraded
                {
                    self.state = TransportState::Degraded;
                    self.message = Some(format!(
                        "Foxy h2 session died; redial watchdog attempt \
                         {attempt}/{}",
                        REDIAL_BACKOFF_SECS.len()
                    ));
                }
            }
            (WatchdogState::Recovered(note), Some(session)) if session.is_alive() => {
                if self.state == TransportState::Degraded {
                    self.state = TransportState::Connected;
                    self.message = Some(note.clone());
                }
            }
            (_, Some(session)) if !session.is_alive() => {
                if self.state == TransportState::Connected
                    || self.state == TransportState::Degraded
                {
                    // Watchdog will pick this up within seconds;
                    // Degraded until it gives up.
                    self.state = TransportState::Degraded;
                    self.message = Some(
                        "Foxy h2 session died; redial watchdog starting"
                            .to_string(),
                    );
                }
            }
            (_, Some(session)) if session.is_latched() => {
                if self.state == TransportState::Connected {
                    self.state = TransportState::Degraded;
                    self.message = Some(
                        "Foxy pass rejected by edge; re-minting a fresh pass"
                            .to_string(),
                    );
                }
            }
            (_, Some(session)) if session.is_alive() && !session.is_latched() => {
                if self.state == TransportState::Degraded {
                    self.state = TransportState::Connected;
                }
            }
            _ => {}
        }
        let dropped = self.udp_stats.non_dns_dropped.load(Ordering::Relaxed);
        if dropped > 0 && !self.udp_drop_notified {
            self.udp_drop_notified = true;
            self.events.push(StatusEvent::Log {
                level: "warn".to_string(),
                message: format!(
                    "Foxy: non-DNS UDP dropped ({dropped} so far, {} DNS \
                     relayed); Guardian CONNECT is TCP-only",
                    self.udp_stats.dns_relayed.load(Ordering::Relaxed)
                ),
            });
        }
        let message = match (&self.message, dropped) {
            (Some(base), d) if d > 0 => {
                Some(format!("{base}; non-DNS UDP dropped: {d}"))
            }
            (base, _) => base.clone(),
        };
        TransportStatus {
            state: self.state,
            session_secs: self
                .connected_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(0),
            message,
            ..TransportStatus::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}

//! Foxy protocol logic, ported from upstream MSN-GUARD Android
//! (`foxy/*`, 26 Kotlin files @ bfb48bd).
//!
//! Foxy is not a standalone VPN protocol: it is a client for
//! Mozilla's Firefox proxy service (Guardian + Fastly edge).
//! Control plane: Firefox Accounts OAuth -> Guardian proxy pass
//! (JWT) -> server list from Mozilla Remote Settings. Data plane:
//! one TLS+ALPN-h2 connection to an edge host, per-flow HTTP/2
//! CONNECT with `proxy-authorization: Bearer <pass>`.
//!
//! This module is the pure part: settings, endpoint validation,
//! FxA crypto (authPW, Hawk, PKCE), Guardian/server-list parsing,
//! country selection, TLS ClientHello split points, SOCKS-front
//! policy and health tracking. The service owns sockets/processes.
//!
//! Honesty notes (docs/foxy-shard.md):
//! - A real Firefox account is required; there is no supported
//!   third-party API. The client_id and user-agent mirror upstream
//!   Android. Do not market this as Mozilla VPN.
//! - Tokens must be stored via DPAPI/Credential Manager on
//!   Windows, never plaintext JSON (Android uses encrypted prefs).
//! - The Fastly bot-challenge solver and third-party relayers from
//!   upstream are deliberately NOT ported here; see docs.

use std::collections::{HashMap, HashSet};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// SOCKS front port (Android `FoxyTunnel.SOCKS_PORT`).
pub const FOXY_SOCKS_PORT: u16 = 1830;
/// FxA public OAuth client id (upstream hard-coded constant).
pub const FXA_CLIENT_ID: &str = "5882386c6d801776";
/// OAuth scope requested from FxA.
pub const FXA_SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";
/// Default Guardian base.
pub const GUARDIAN_BASE: &str = "https://vpn.mozilla.org";
/// Default server-list endpoint (Mozilla Remote Settings).
pub const SERVER_LIST_URL: &str = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records";
/// Server-list body cap (Android: 2 MiB, hard fail above).
pub const SERVER_LIST_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Server-list cache lifetime (Android: 7 days).
pub const SERVER_LIST_CACHE_SECS: u64 = 7 * 24 * 60 * 60;
/// Country ping: candidates tried per country, timeout each.
pub const COUNTRY_PING_TRIES: usize = 3;
pub const COUNTRY_PING_TIMEOUT_MS: u64 = 1_500;
/// H2 session parameters (Android `H2UpstreamSession`).
pub const H2_INITIAL_WINDOW: u32 = 16 * 1024 * 1024;
pub const H2_MAX_FRAME: u32 = 256 * 1024;
pub const H2_CONNECT_TIMEOUT_SECS: u64 = 20;
/// Keepalive: ping after this much inbound silence, close if the
/// ping is unanswered for the second value.
pub const KEEPALIVE_SILENCE_SECS: u64 = 15;
pub const KEEPALIVE_ANSWER_SECS: u64 = 25;

/// TLS ClientHello fragmentation mode (`foxy_tls_split_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsSplitMode {
    #[default]
    Off,
    FirstByte,
    Sni,
}

impl TlsSplitMode {
    pub fn from_wire_name(name: &str) -> TlsSplitMode {
        match name.trim().to_ascii_uppercase().as_str() {
            "FIRST_BYTE" => TlsSplitMode::FirstByte,
            "SNI" => TlsSplitMode::Sni,
            _ => TlsSplitMode::Off,
        }
    }

    pub fn wire_name(self) -> &'static str {
        match self {
            TlsSplitMode::Off => "OFF",
            TlsSplitMode::FirstByte => "FIRST_BYTE",
            TlsSplitMode::Sni => "SNI",
        }
    }
}

/// Settings mirroring Android `foxy_*` keys / UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FoxySettings {
    /// `foxy_selected_country`; `auto`/empty = ping and pick.
    pub selected_country: String,
    pub tls_split_mode: TlsSplitMode,
    /// `foxy_multiplex_streams`, clamp 1..=64 (default 32).
    pub multiplex_streams: u32,
    /// `foxy_upstream_proxy_enabled` (dead upstream; kept for
    /// settings parity, honoured only if a proxy is configured).
    pub upstream_proxy_enabled: bool,
}

impl Default for FoxySettings {
    fn default() -> Self {
        FoxySettings {
            selected_country: "auto".to_string(),
            tls_split_mode: TlsSplitMode::Off,
            multiplex_streams: 32,
            upstream_proxy_enabled: false,
        }
    }
}

impl FoxySettings {
    pub fn normalised(&self) -> FoxySettings {
        FoxySettings {
            selected_country: self.selected_country.trim().to_ascii_lowercase(),
            tls_split_mode: self.tls_split_mode,
            multiplex_streams: self.multiplex_streams.clamp(1, 64),
            upstream_proxy_enabled: self.upstream_proxy_enabled,
        }
    }

    /// Selected country code, `None` for Automatic.
    pub fn country(&self) -> Option<String> {
        let code = self.selected_country.trim().to_ascii_uppercase();
        if code.is_empty() || code == "AUTO" {
            None
        } else {
            Some(code)
        }
    }
}

// ---------------------------------------------------------------------
// FxA crypto (Android FxaAuth)
// ---------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 expand with a 32-zero-byte salt when `salt` is None
/// (FxA convention), output `length` bytes.
pub fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], length: usize) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let prk = hmac_sha256(salt.unwrap_or(&zero_salt), ikm);
    let mut out = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut data = previous.clone();
        data.extend_from_slice(info);
        data.push(counter);
        previous = hmac_sha256(&prk, &data).to_vec();
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(length);
    out
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], rounds: u32, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut block: u32 = 1;
    while out.len() < length {
        let mut data = salt.to_vec();
        data.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha256(password, &data);
        let mut t = u;
        for _ in 1..rounds {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(length);
    out
}

/// Normalise an FxA email like Android: strip every space
/// separator / zero-width / BOM anywhere, trim, lowercase.
pub fn normalise_email(email: &str) -> String {
    email
        .chars()
        .filter(|c| {
            !c.is_whitespace()
                && !matches!(
                    c,
                    '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{00A0}' | '\u{202F}'
                )
        })
        .collect::<String>()
        .to_ascii_lowercase()
}

/// FxA `authPW` derivation ("onepw"). Password used as-is.
pub fn derive_auth_pw(email: &str, password: &str) -> String {
    let email = normalise_email(email);
    let salt = format!("identity.mozilla.com/picl/v1/quickStretch:{email}");
    let quick_stretch = pbkdf2_hmac_sha256(password.as_bytes(), salt.as_bytes(), 1000, 32);
    let auth_pw = hkdf_sha256(
        &quick_stretch,
        None,
        b"identity.mozilla.com/picl/v1/authPW",
        32,
    );
    hex_encode(&auth_pw)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// A browser-flow session token must be exactly 64 hex chars.
pub fn valid_session_token(token: &str) -> bool {
    let token = token.trim().trim_matches('"').to_ascii_lowercase();
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn base64_encode(data: &[u8], url_safe: bool, padding: bool) -> String {
    const STANDARD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_SAFE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alphabet = if url_safe { URL_SAFE } else { STANDARD };
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (index, byte) in chunk.iter().enumerate() {
            acc |= (*byte as u32) << (16 - 8 * index);
        }
        out.push(alphabet[(acc >> 18) as usize & 63] as char);
        out.push(alphabet[(acc >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(acc >> 6) as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[acc as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
    }
    out
}

/// PKCE S256 challenge for a verifier (Android exchange flow).
pub fn pkce_challenge(verifier: &str) -> String {
    base64_encode(&sha256(verifier.as_bytes()), true, false)
}

/// Build a Hawk Authorization header for a session-token request.
/// `nonce` is caller-supplied randomness (6 bytes, base64url).
pub fn hawk_header(
    session_token_hex: &str,
    method: &str,
    host: &str,
    port: u16,
    path_and_query: &str,
    body: Option<&str>,
    timestamp_secs: u64,
    nonce: &str,
) -> Option<String> {
    let token_bytes = hex_decode(session_token_hex)?;
    let expanded = hkdf_sha256(
        &token_bytes,
        None,
        b"identity.mozilla.com/picl/v1/sessionToken",
        64,
    );
    let id = hex_encode(&expanded[..32]);
    let key = &expanded[32..];
    let payload_hash = body.filter(|b| !b.is_empty()).map(|body| {
        base64_encode(
            &sha256(format!("hawk.1.payload\napplication/json\n{body}\n").as_bytes()),
            false,
            true,
        )
    });
    let normalised = format!(
        "hawk.1.header\n{timestamp_secs}\n{nonce}\n{}\n{path_and_query}\n{host}\n{port}\n{}\n\n",
        method.to_ascii_uppercase(),
        payload_hash.as_deref().unwrap_or("")
    );
    let mac = base64_encode(&hmac_sha256(key, normalised.as_bytes()), false, true);
    let mut header = format!(
        "Hawk id=\"{id}\", ts=\"{timestamp_secs}\", nonce=\"{nonce}\", mac=\"{mac}\""
    );
    if let Some(hash) = payload_hash {
        header.push_str(&format!(", hash=\"{hash}\""));
    }
    Some(header)
}

// ---------------------------------------------------------------------
// Guardian (Android GuardianClient)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quota {
    pub limit: Option<i64>,
    pub remaining: Option<i64>,
    pub reset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPass {
    pub token: String,
    pub expires_at: Option<i64>,
    pub quota: Quota,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardianError {
    /// 401/403: activate once, then retry (Android mintPass).
    TokenInvalid,
    /// 429.
    QuotaExceeded,
    Http(u16, String),
    Malformed(String),
}

/// JWT `exp` claim without signature verification — lifetime
/// bookkeeping only, exactly like Android. Never trust it for
/// authorisation.
pub fn jwt_exp(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let bytes = crate::shard::base64_decode(payload)?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.get("exp").and_then(|v| v.as_i64())
}

pub fn parse_proxy_pass(
    status: u16,
    body: &str,
    headers: &dyn Fn(&str) -> Option<String>,
) -> Result<ProxyPass, GuardianError> {
    match status {
        401 | 403 => return Err(GuardianError::TokenInvalid),
        429 => return Err(GuardianError::QuotaExceeded),
        200 => {}
        other => {
            return Err(GuardianError::Http(
                other,
                body.chars().take(2048).collect(),
            ))
        }
    }
    let value: Value = serde_json::from_str(body)
        .map_err(|e| GuardianError::Malformed(format!("guardian token body: {e}")))?;
    let token = value
        .get("token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| GuardianError::Malformed("guardian token missing".to_string()))?
        .to_string();
    let expires_at = value
        .get("expires_at")
        .and_then(|v| v.as_i64())
        .filter(|v| *v > 0)
        .or_else(|| jwt_exp(&token));
    let header_i64 = |name: &str| headers(name).and_then(|v| v.trim().parse::<i64>().ok());
    Ok(ProxyPass {
        token,
        expires_at,
        quota: Quota {
            limit: header_i64("X-Quota-Limit"),
            remaining: header_i64("X-Quota-Remaining"),
            reset: header_i64("X-Quota-Reset"),
        },
    })
}

/// UI quota text value: GiB remaining with one decimal, `None`
/// means Unlimited (Android `fetchFoxyQuota`).
pub fn quota_remaining_gib(quota: &Quota) -> Option<f64> {
    quota
        .remaining
        .map(|remaining| ((remaining >> 20) as f64) / 1024.0)
}

// ---------------------------------------------------------------------
// Server list (Android ServerListClient)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EdgeCandidate {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FoxyCountry {
    pub name: String,
    pub code: String,
    pub candidates: Vec<EdgeCandidate>,
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Parse the Remote Settings server list into countries with
/// dialable `connect` candidates, applying Android's caps,
/// validation, dedupe and exclusions (CatchAll Anycast, REC).
pub fn parse_server_list(body: &str) -> Result<Vec<FoxyCountry>, String> {
    if body.len() > SERVER_LIST_MAX_BYTES {
        return Err("server list exceeds 2 MiB cap".to_string());
    }
    let value: Value =
        serde_json::from_str(body).map_err(|e| format!("server list JSON: {e}"))?;
    let records = value
        .get("data")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "server list has no data array".to_string())?;
    let mut countries: Vec<FoxyCountry> = Vec::new();
    for record in records.iter().take(256) {
        let country = record.get("country").unwrap_or(record);
        let name = country
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let code = country
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if code.is_empty() || code == "REC" || name.eq_ignore_ascii_case("CatchAll Anycast") {
            continue;
        }
        if countries.iter().any(|c| c.code == code) {
            continue;
        }
        let mut candidates: Vec<EdgeCandidate> = Vec::new();
        if let Some(cities) = country.get("cities").and_then(|v| v.as_array()) {
            for city in cities.iter().take(128) {
                if let Some(servers) = city.get("servers").and_then(|v| v.as_array()) {
                    for server in servers.iter().take(256) {
                        if server
                            .get("quarantined")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        {
                            continue;
                        }
                        let hostname = server
                            .get("hostname")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let server_port = server
                            .get("port")
                            .and_then(|v| v.as_u64())
                            .filter(|p| (1..=65535).contains(p))
                            .map(|p| p as u16);
                        let protocols = server.get("protocols").and_then(|v| v.as_array());
                        let candidate = match protocols {
                            None => match (valid_hostname(hostname), server_port) {
                                (true, Some(port)) => Some(EdgeCandidate {
                                    host: hostname.to_string(),
                                    port,
                                }),
                                _ => None,
                            },
                            Some(list) => list
                                .iter()
                                .take(32)
                                .find(|p| {
                                    p.get("name").and_then(|v| v.as_str()) == Some("connect")
                                })
                                .and_then(|protocol| {
                                    let host = protocol
                                        .get("host")
                                        .and_then(|v| v.as_str())
                                        .filter(|h| !h.is_empty())
                                        .unwrap_or(hostname);
                                    let port = protocol
                                        .get("port")
                                        .and_then(|v| v.as_u64())
                                        .filter(|p| (1..=65535).contains(p))
                                        .map(|p| p as u16)
                                        .or(server_port)?;
                                    if valid_hostname(host) {
                                        Some(EdgeCandidate {
                                            host: host.to_string(),
                                            port,
                                        })
                                    } else {
                                        None
                                    }
                                }),
                        };
                        if let Some(candidate) = candidate {
                            if !candidates.contains(&candidate) {
                                candidates.push(candidate);
                            }
                        }
                    }
                }
            }
        }
        if !candidates.is_empty() {
            countries.push(FoxyCountry {
                name,
                code,
                candidates,
            });
        }
    }
    if countries.is_empty() {
        return Err("server list contained no usable countries".to_string());
    }
    Ok(countries)
}

/// Pick the country: pinned code as-is (hard error if stale), or
/// Automatic = minimum measured ping, ties keep list order.
pub fn choose_country<'a>(
    countries: &'a [FoxyCountry],
    selected: Option<&str>,
    pings_ms: &HashMap<String, i64>,
) -> Result<&'a FoxyCountry, String> {
    if let Some(code) = selected {
        return countries
            .iter()
            .find(|c| c.code.eq_ignore_ascii_case(code))
            .ok_or_else(|| format!("selected Foxy country {code} not in server list"));
    }
    countries
        .iter()
        .filter_map(|country| {
            pings_ms
                .get(&country.code)
                .filter(|ping| **ping >= 0)
                .map(|ping| (*ping, country))
        })
        .min_by_key(|(ping, _)| *ping)
        .map(|(_, country)| country)
        .ok_or_else(|| "no Foxy country answered the ping".to_string())
}

// ---------------------------------------------------------------------
// TLS ClientHello splitting (Android TlsClientHelloSplitter)
// ---------------------------------------------------------------------

/// Byte offsets at which to split the first ClientHello write.
/// Empty = send unsplit. Bytes are never modified, only segmented.
pub fn client_hello_split_points(record: &[u8], mode: TlsSplitMode) -> Vec<usize> {
    if mode == TlsSplitMode::Off || record.len() < 6 {
        return Vec::new();
    }
    // TLS record: type 0x16, version 0x03.., handshake type 0x01.
    if record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        return Vec::new();
    }
    match mode {
        TlsSplitMode::Off => Vec::new(),
        TlsSplitMode::FirstByte => vec![1],
        TlsSplitMode::Sni => match sni_start(record) {
            Some(start) if start > 0 && start + 1 < record.len() => vec![start, start + 1],
            _ => Vec::new(),
        },
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*data.get(offset)?, *data.get(offset + 1)?]) as usize)
}

fn sni_start(record: &[u8]) -> Option<usize> {
    // record hdr 5 + handshake hdr 4 + version 2 + random 32
    let mut pos = 5 + 4 + 2 + 32;
    let session_len = *record.get(pos)? as usize;
    pos += 1 + session_len;
    let ciphers_len = read_u16(record, pos)?;
    pos += 2 + ciphers_len;
    let compression_len = *record.get(pos)? as usize;
    pos += 1 + compression_len;
    let extensions_len = read_u16(record, pos)?;
    pos += 2;
    let extensions_end = (pos + extensions_len).min(record.len());
    while pos + 4 <= extensions_end {
        let ext_type = read_u16(record, pos)?;
        let ext_len = read_u16(record, pos + 2)?;
        let ext_start = pos + 4;
        if ext_type == 0 {
            // server_name list: u16 len, name type 0, u16 len, name
            let name_type = *record.get(ext_start + 2)?;
            if name_type != 0 {
                return None;
            }
            return Some(ext_start + 5);
        }
        pos = ext_start + ext_len;
    }
    None
}

// ---------------------------------------------------------------------
// SOCKS front policy + health (Android FoxySocksServer / tracker)
// ---------------------------------------------------------------------

/// Fake-DNS range 100.64.0.0/10 (mapdns). Stale mappings are
/// refused rather than dialled.
pub fn is_fake_dns_address(host: &str) -> bool {
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            let bits = u32::from(ip);
            bits & 0xffc0_0000 == 0x6440_0000
        }
        Err(_) => false,
    }
}

/// Literal destinations the front refuses (loopback/private/etc.).
/// Domain names are not resolved locally; the edge resolves them.
pub fn is_local_destination(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    // ULA fc00::/7 and link-local fe80::/10.
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    // IPv4-mapped loopback/private (::ffff:127.0.0.1).
                    || v6
                        .to_ipv4_mapped()
                        .map(|v4| {
                            v4.is_loopback() || v4.is_private() || v4.is_link_local()
                        })
                        .unwrap_or(false)
            }
        };
    }
    // Names that must never be handed to the edge to resolve.
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// SOCKS reply code for an upstream CONNECT status (Android map).
pub fn socks_reply_for_status(status: Option<u16>) -> u8 {
    match status {
        Some(502) | Some(503) | Some(504) => 0x04,
        Some(_) => 0x01,
        None => 0x06, // timeout / no cause
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthVerdict {
    Ok,
    TargetOnly,
    /// 401/403/407: latch session, redial with a fresh pass.
    SessionUnauthenticated,
    /// 10 distinct silent targets: session is unhealthy, redial.
    SessionUnhealthy,
}

/// Distinct silent targets before the session is declared dead.
pub const SILENCE_TARGET_LIMIT: usize = 10;

#[derive(Debug, Default)]
pub struct HealthTracker {
    silent_targets: HashSet<String>,
    latched_unauthenticated: bool,
}

impl HealthTracker {
    pub fn new() -> HealthTracker {
        HealthTracker::default()
    }

    pub fn record_success(&mut self) {
        self.silent_targets.clear();
    }

    /// `status` is the upstream CONNECT status when one arrived;
    /// `silent` marks timeout-class failures with no response.
    pub fn record_failure(
        &mut self,
        target: &str,
        status: Option<u16>,
        silent: bool,
    ) -> HealthVerdict {
        match status {
            Some(401) | Some(403) | Some(407) => {
                self.latched_unauthenticated = true;
                HealthVerdict::SessionUnauthenticated
            }
            _ if silent => {
                self.silent_targets.insert(target.to_string());
                if self.silent_targets.len() >= SILENCE_TARGET_LIMIT {
                    HealthVerdict::SessionUnhealthy
                } else {
                    HealthVerdict::TargetOnly
                }
            }
            _ => HealthVerdict::TargetOnly,
        }
    }

    pub fn is_latched(&self) -> bool {
        self.latched_unauthenticated
    }

    pub fn reset(&mut self) {
        self.silent_targets.clear();
        self.latched_unauthenticated = false;
    }
}

/// Unreachable-target cache TTL: 30 s doubling per strike, cap
/// 600 s (Android). Only 502/503/504 refusals are remembered.
pub fn unreachable_ttl_secs(strikes: u32) -> u64 {
    let shift = strikes.saturating_sub(1).min(5);
    (30u64 << shift).min(600)
}

/// Endpoint URL validation for remote config: https only, no
/// userinfo, no fragment (Android rule).
pub fn valid_endpoint_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.contains('@') || rest.contains('#') || rest.is_empty() {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    valid_hostname(host.split(':').next().unwrap_or(""))
}

// ---------------------------------------------------------------------
// FxA browser sign-in (WebChannel) + OAuth exchange payloads.
// Android: FoxyBrowserLogin.kt + FxaAuth.kt. The login page runs in
// a dedicated WebView2 window; an injected hook forwards
// WebChannelMessageToChrome envelopes to the app, which replies via
// WebChannelMessageToContent. Session token -> verified poll ->
// PKCE authorization code (Hawk-signed, no redirect) -> tokens.
// ---------------------------------------------------------------------

/// Browser login URL (Firefox-desktop Sync context emits the
/// session token over WebChannel; VPN scope comes later via API).
pub const FXA_LOGIN_URL: &str =
    "https://accounts.firefox.com/?context=fx_desktop_v3&service=sync&action=email";
pub const FXA_API_BASE: &str = "https://api.accounts.firefox.com/v1";
pub const FXA_OAUTH_TOKEN_URL: &str = "https://oauth.accounts.firefox.com/v1/token";
pub const FXA_OAUTH_TOKEN_FALLBACK: &str =
    "https://api.accounts.firefox.com/v1/oauth/token";
/// Desktop Firefox UA for the login WebView (Android spoofs mobile;
/// WebView2 is Chromium, so a desktop Firefox UA is the closer lie —
/// live behaviour still needs a real Windows spike).
pub const FXA_LOGIN_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0";

/// Hosts allowed to navigate inside the login window / send
/// WebChannel messages (Android allowlist).
pub fn fxa_host_allowed(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    matches!(
        host.as_str(),
        "accounts.firefox.com" | "api.accounts.firefox.com" | "oauth.accounts.firefox.com"
    ) || host == "mozilla.org"
        || host.ends_with(".mozilla.org")
        || host.ends_with(".firefox.com")
}

/// JS hook injected at document creation. Forwards envelopes by
/// navigating a hidden iframe to `minab-foxy://webchannel/<b64url>`
/// which the app intercepts and cancels (no Tauri IPC capability is
/// granted to the remote FxA origin). `__foxyReply` is called by the
/// app via script evaluation.
pub const FXA_WEBCHANNEL_HOOK_JS: &str = r#"
(function () {
  if (window.__foxyHookInstalled) return;
  window.__foxyHookInstalled = true;
  function b64url(s) {
    return btoa(unescape(encodeURIComponent(s)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function forward(detail) {
    try {
      var payload = JSON.stringify(detail);
      var f = document.createElement('iframe');
      f.style.display = 'none';
      f.src = 'minab-foxy://webchannel/' + b64url(payload);
      (document.documentElement || document).appendChild(f);
      setTimeout(function () { f.remove(); }, 1000);
    } catch (e) {}
  }
  window.addEventListener('WebChannelMessageToChrome', function (e) { forward(e.detail); });
  document.addEventListener('WebChannelMessageToChrome', function (e) { forward(e.detail); });
  window.__foxyReply = function (id, messageId, command, data) {
    var detail = { id: id, message: { messageId: messageId, command: command, data: data } };
    window.dispatchEvent(new CustomEvent('WebChannelMessageToContent', { detail: detail }));
    document.dispatchEvent(new CustomEvent('WebChannelMessageToContent', { detail: detail }));
  };
})();
"#;

/// What one WebChannel envelope asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebChannelAction {
    /// Reply with this JSON data object.
    Reply(serde_json::Value),
    /// Session token captured; `verified=false` means stash as
    /// pending until a verified command / status poll confirms.
    SessionToken { token: String, verified: bool },
    /// A verified-flavoured command arrived; dispatch any pending.
    VerifiedSignal,
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebChannelMessage {
    pub id: String,
    pub message_id: Option<String>,
    pub command: String,
    pub action: WebChannelAction,
}

/// Parse one envelope `{id, message:{command, data, messageId}}`.
pub fn parse_webchannel(envelope_json: &str) -> Option<WebChannelMessage> {
    let value: Value = serde_json::from_str(envelope_json).ok()?;
    let id = value.get("id")?.as_str()?.to_string();
    let message = value.get("message")?;
    let command = message.get("command")?.as_str()?.to_string();
    let message_id = message
        .get("messageId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let data = message.get("data").cloned().unwrap_or(Value::Null);
    let action = match command.as_str() {
        "fxaccounts:fxa_status" => WebChannelAction::Reply(serde_json::json!({
            "capabilities": {}, "signedInUser": null
        })),
        "fxaccounts:can_link_account" => {
            WebChannelAction::Reply(serde_json::json!({ "ok": true }))
        }
        "fxaccounts:login" | "fxaccounts:oauth_login" => {
            let token = data
                .get("sessionToken")
                .or_else(|| data.get("token"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !valid_session_token(token) {
                WebChannelAction::Reply(serde_json::json!({ "ok": true }))
            } else {
                let verified = data.get("verified").and_then(|v| v.as_bool());
                let reason = data
                    .get("verificationReason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                WebChannelAction::SessionToken {
                    token: token.to_ascii_lowercase(),
                    verified: verified != Some(false) && reason.is_empty(),
                }
            }
        }
        other if other.contains("verified") => WebChannelAction::VerifiedSignal,
        _ => WebChannelAction::Reply(serde_json::json!({ "ok": true })),
    };
    Some(WebChannelMessage {
        id,
        message_id,
        command,
        action,
    })
}

/// JS to evaluate in the login window to answer one envelope.
pub fn webchannel_reply_js(msg: &WebChannelMessage, data: &Value) -> String {
    format!(
        "window.__foxyReply({}, {}, {}, {})",
        serde_json::to_string(&msg.id).unwrap_or_else(|_| "\"account_updates\"".into()),
        serde_json::to_string(&msg.message_id).unwrap_or_else(|_| "null".into()),
        serde_json::to_string(&msg.command).unwrap_or_else(|_| "\"\"".into()),
        data
    )
}

/// PKCE authorization request body (Hawk-signed POST, no redirect).
pub fn oauth_authorization_body(state: &str, code_challenge: &str) -> String {
    serde_json::json!({
        "client_id": FXA_CLIENT_ID,
        "response_type": "code",
        "scope": FXA_SCOPE,
        "state": state,
        "access_type": "offline",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    .to_string()
}

pub fn oauth_token_body(code: &str, code_verifier: &str) -> String {
    serde_json::json!({
        "client_id": FXA_CLIENT_ID,
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
    })
    .to_string()
}

pub fn oauth_refresh_body(refresh_token: &str) -> String {
    serde_json::json!({
        "client_id": FXA_CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": FXA_SCOPE,
    })
    .to_string()
}

/// Parse `{code, state}` and require the state echo to match.
pub fn parse_authorization_code(body: &str, expected_state: &str) -> Result<String, String> {
    let value: Value =
        serde_json::from_str(body).map_err(|e| format!("authorization response: {e}"))?;
    let state = value.get("state").and_then(|v| v.as_str()).unwrap_or("");
    if state != expected_state {
        return Err("authorization state mismatch; refusing token exchange".to_string());
    }
    value
        .get("code")
        .and_then(|v| v.as_str())
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .ok_or_else(|| "authorization response has no code".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxaTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in_secs: u64,
}

pub fn parse_oauth_tokens(body: &str) -> Result<FxaTokens, String> {
    let value: Value =
        serde_json::from_str(body).map_err(|e| format!("token response: {e}"))?;
    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "token response has no access_token".to_string())?
        .to_string();
    Ok(FxaTokens {
        access_token,
        refresh_token: value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|t| !t.is_empty())
            .map(|t| t.to_string()),
        expires_in_secs: value
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(24 * 60 * 60),
    })
}

/// `GET /v1/recovery_email/status` body -> verified?
pub fn parse_verified_status(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("verified").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

/// base64url without padding (PKCE verifier/state from random bytes).
pub fn base64url_nopad(bytes: &[u8]) -> String {
    base64_encode(bytes, true, false)
}

// ---------------------------------------------------------------------
// Control-plane helpers used by the service transport: DoH answer
// parsing, country-ping aggregation, unreachable-target cache and
// token/pass refresh timing. Pure + clock-injected for tests.
// ---------------------------------------------------------------------

/// Parse a Cloudflare/Google JSON DoH response into validated,
/// deduplicated A/AAAA addresses (answer order kept, cap 16).
/// CNAME/other records and non-IP `data` values are dropped, so a
/// hostile or broken resolver cannot inject a dial string.
pub fn parse_doh_answers(body: &str) -> Vec<std::net::IpAddr> {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(answers) = value.get("Answer").and_then(|a| a.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for answer in answers {
        let rtype = answer.get("type").and_then(|t| t.as_u64());
        if rtype != Some(1) && rtype != Some(28) {
            continue;
        }
        let Some(data) = answer.get("data").and_then(|d| d.as_str()) else {
            continue;
        };
        if let Ok(ip) = data.trim().parse::<std::net::IpAddr>() {
            // Family must match the record type.
            if (rtype == Some(1)) != ip.is_ipv4() {
                continue;
            }
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// Best (minimum) measured ping per country code from raw attempts;
/// `None` attempts (timeout/refused) are ignored. Feeds
/// [`choose_country`] for Automatic selection.
pub fn best_pings(attempts: &[(String, Option<i64>)]) -> HashMap<String, i64> {
    let mut best: HashMap<String, i64> = HashMap::new();
    for (code, ping) in attempts {
        if let Some(ping) = ping.filter(|p| *p >= 0) {
            best.entry(code.clone())
                .and_modify(|cur| *cur = (*cur).min(ping))
                .or_insert(ping);
        }
    }
    best
}

/// Cache of targets the edge refused with 502/503/504, so repeat
/// flows fail fast instead of re-dialling through the session.
/// TTL per target follows [`unreachable_ttl_secs`] by strike count.
#[derive(Debug, Default)]
pub struct UnreachableCache {
    entries: HashMap<String, (u32, i64)>, // authority -> (strikes, until_unix)
}

impl UnreachableCache {
    pub fn new() -> UnreachableCache {
        UnreachableCache::default()
    }

    /// Remember a refusal; returns true only for 502/503/504.
    pub fn record_refusal(&mut self, authority: &str, status: Option<u16>, now_unix: i64) -> bool {
        if !matches!(status, Some(502) | Some(503) | Some(504)) {
            return false;
        }
        // Bound memory: expired entries keep their strike count
        // (so repeat refusals keep doubling), pruned only at cap.
        if self.entries.len() >= 512 && !self.entries.contains_key(authority) {
            self.entries.retain(|_, (_, until)| *until > now_unix);
            if self.entries.len() >= 512 {
                return true;
            }
        }
        let strikes = self
            .entries
            .get(authority)
            .map(|(s, _)| s.saturating_add(1))
            .unwrap_or(1);
        let until = now_unix + unreachable_ttl_secs(strikes) as i64;
        self.entries.insert(authority.to_string(), (strikes, until));
        true
    }

    pub fn is_blocked(&self, authority: &str, now_unix: i64) -> bool {
        self.entries
            .get(authority)
            .map(|(_, until)| *until > now_unix)
            .unwrap_or(false)
    }

    /// A successful CONNECT clears any remembered refusal.
    pub fn record_success(&mut self, authority: &str) {
        self.entries.remove(authority);
    }
}

/// Seconds from `now_unix` until the Guardian pass should be
/// re-minted: 5 minutes before expiry, immediately if already
/// inside that window, `None` when expiry is unknown (caller then
/// relies on 401/403 health latching instead of a timer).
pub fn pass_refresh_delay_secs(expires_at: Option<i64>, now_unix: i64) -> Option<u64> {
    let expires_at = expires_at?;
    Some((expires_at - 300 - now_unix).max(0) as u64)
}

/// Whether the stored FxA access token is expired or within the
/// 120 s skew window and should be refreshed before use. Unknown
/// timestamps (`stored_at_unix == 0`) count as needing refresh
/// only when a lifetime was recorded.
pub fn token_needs_refresh(stored_at_unix: i64, expires_in_secs: u64, now_unix: i64) -> bool {
    if stored_at_unix <= 0 || expires_in_secs == 0 {
        return false;
    }
    now_unix + 120 >= stored_at_unix + expires_in_secs as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalisation_and_auth_pw_stable() {
        assert_eq!(normalise_email("  User@Example.COM "), "user@example.com");
        let a = derive_auth_pw("user@example.com", "hunter2");
        let b = derive_auth_pw(" User@example.com", "hunter2");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(a, derive_auth_pw("user@example.com", "hunter3"));
    }

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 test case 1 (SHA-256).
        let ikm = vec![0x0bu8; 22];
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&ikm, Some(&salt), &info, 42);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn pkce_rfc7636() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn hawk_header_shape() {
        let token = "ab".repeat(32);
        let header = hawk_header(
            &token,
            "GET",
            "api.accounts.firefox.com",
            443,
            "/v1/recovery_email/status",
            None,
            1_700_000_000,
            "abc123",
        )
        .unwrap();
        assert!(header.starts_with("Hawk id=\""));
        assert!(header.contains("ts=\"1700000000\""));
        assert!(!header.contains("hash="));
        let with_body = hawk_header(
            &token,
            "POST",
            "api.accounts.firefox.com",
            443,
            "/v1/session/verify_code",
            Some("{\"code\":\"123456\"}"),
            1_700_000_000,
            "abc123",
        )
        .unwrap();
        assert!(with_body.contains("hash=\""));
    }

    #[test]
    fn session_token_validation() {
        assert!(valid_session_token(&"a".repeat(64)));
        assert!(!valid_session_token(&"g".repeat(64)));
        assert!(!valid_session_token("abc"));
    }

    #[test]
    fn guardian_pass_and_errors() {
        let headers = |name: &str| match name {
            "X-Quota-Remaining" => Some("1073741824".to_string()),
            _ => None,
        };
        let pass = parse_proxy_pass(200, "{\"token\":\"x.y.z\",\"expires_at\":123}", &headers)
            .unwrap();
        assert_eq!(pass.expires_at, Some(123));
        assert_eq!(quota_remaining_gib(&pass.quota), Some(1.0));
        assert_eq!(
            parse_proxy_pass(401, "", &headers),
            Err(GuardianError::TokenInvalid)
        );
        assert_eq!(
            parse_proxy_pass(429, "", &headers),
            Err(GuardianError::QuotaExceeded)
        );
    }

    #[test]
    fn server_list_parsing_and_choice() {
        let body = r#"{"data":[
          {"country":{"name":"Germany","code":"de","cities":[{"name":"Berlin","code":"BER","servers":[
            {"hostname":"de1.example.com","port":443,"protocols":[{"name":"connect","host":"de1.example.com","port":443}]},
            {"hostname":"de2.example.com","port":443,"quarantined":true,"protocols":[{"name":"connect"}]}
          ]}]}},
          {"country":{"name":"Recommended","code":"REC","cities":[{"name":"x","code":"x","servers":[{"hostname":"r.example.com","port":443}]}]}}
        ]}"#;
        let countries = parse_server_list(body).unwrap();
        assert_eq!(countries.len(), 1);
        assert_eq!(countries[0].candidates.len(), 1);
        let mut pings = HashMap::new();
        pings.insert("DE".to_string(), 42);
        assert_eq!(
            choose_country(&countries, None, &pings).unwrap().code,
            "DE"
        );
        assert!(choose_country(&countries, Some("FR"), &pings).is_err());
    }

    #[test]
    fn client_hello_splitting() {
        // Minimal ClientHello with SNI "example.com".
        let mut record = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        record.extend_from_slice(&[0x03, 0x03]);
        record.extend_from_slice(&[0u8; 32]);
        record.push(0); // session id len
        record.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // ciphers
        record.extend_from_slice(&[0x01, 0x00]); // compression
        let sni = b"example.com";
        let ext_len = 2 + 1 + 2 + sni.len();
        let extensions_len = 4 + ext_len;
        record.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        record.extend_from_slice(&[0x00, 0x00]);
        record.extend_from_slice(&(ext_len as u16).to_be_bytes());
        record.extend_from_slice(&((ext_len - 2) as u16).to_be_bytes());
        record.push(0);
        record.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        let sni_offset = record.len();
        record.extend_from_slice(sni);
        assert_eq!(
            client_hello_split_points(&record, TlsSplitMode::FirstByte),
            vec![1]
        );
        assert_eq!(
            client_hello_split_points(&record, TlsSplitMode::Sni),
            vec![sni_offset, sni_offset + 1]
        );
        assert!(client_hello_split_points(&record, TlsSplitMode::Off).is_empty());
        assert!(client_hello_split_points(b"GET / HTTP", TlsSplitMode::Sni).is_empty());
    }

    #[test]
    fn socks_policy() {
        assert!(is_fake_dns_address("100.64.0.5"));
        assert!(!is_fake_dns_address("100.128.0.5"));
        assert!(is_local_destination("127.0.0.1"));
        assert!(is_local_destination("192.168.1.1"));
        assert!(!is_local_destination("example.com"));
        assert_eq!(socks_reply_for_status(Some(503)), 0x04);
        assert_eq!(socks_reply_for_status(Some(407)), 0x01);
        assert_eq!(socks_reply_for_status(None), 0x06);
        assert_eq!(unreachable_ttl_secs(1), 30);
        assert_eq!(unreachable_ttl_secs(10), 600);
    }

    #[test]
    fn health_tracker_latches_and_counts_silence() {
        let mut tracker = HealthTracker::new();
        assert_eq!(
            tracker.record_failure("a:443", Some(407), false),
            HealthVerdict::SessionUnauthenticated
        );
        assert!(tracker.is_latched());
        tracker.reset();
        for i in 0..9 {
            assert_eq!(
                tracker.record_failure(&format!("h{i}:443"), None, true),
                HealthVerdict::TargetOnly
            );
        }
        assert_eq!(
            tracker.record_failure("h9:443", None, true),
            HealthVerdict::SessionUnhealthy
        );
        tracker.record_success();
        assert_eq!(
            tracker.record_failure("h0:443", None, true),
            HealthVerdict::TargetOnly
        );
    }

    #[test]
    fn endpoint_validation() {
        assert!(valid_endpoint_url("https://vpn.mozilla.org/api/v1/fpn/token"));
        assert!(!valid_endpoint_url("http://vpn.mozilla.org/"));
        assert!(!valid_endpoint_url("https://user@vpn.mozilla.org/"));
        assert!(!valid_endpoint_url("https://vpn.mozilla.org/#frag"));
    }

    #[test]
    fn settings_normalisation() {
        let settings = FoxySettings {
            selected_country: " DE ".to_string(),
            tls_split_mode: TlsSplitMode::Sni,
            multiplex_streams: 500,
            upstream_proxy_enabled: false,
        }
        .normalised();
        assert_eq!(settings.multiplex_streams, 64);
        assert_eq!(settings.country(), Some("DE".to_string()));
        assert_eq!(FoxySettings::default().country(), None);
    }

    #[test]
    fn webchannel_login_capture() {
        let token = "ab".repeat(32);
        let env = format!(
            r#"{{"id":"account_updates","message":{{"command":"fxaccounts:oauth_login","messageId":"m1","data":{{"sessionToken":"{token}","verified":true}}}}}}"#
        );
        let msg = parse_webchannel(&env).unwrap();
        assert_eq!(
            msg.action,
            WebChannelAction::SessionToken { token: token.clone(), verified: true }
        );
        let env_pending = format!(
            r#"{{"id":"account_updates","message":{{"command":"fxaccounts:login","data":{{"sessionToken":"{token}","verified":false,"verificationReason":"login"}}}}}}"#
        );
        assert_eq!(
            parse_webchannel(&env_pending).unwrap().action,
            WebChannelAction::SessionToken { token, verified: false }
        );
        // Forged/short token never captures.
        let bad = r#"{"id":"account_updates","message":{"command":"fxaccounts:login","data":{"sessionToken":"xyz"}}}"#;
        assert!(matches!(
            parse_webchannel(bad).unwrap().action,
            WebChannelAction::Reply(_)
        ));
        let status = parse_webchannel(
            r#"{"id":"account_updates","message":{"command":"fxaccounts:fxa_status","data":{}}}"#,
        )
        .unwrap();
        assert!(matches!(status.action, WebChannelAction::Reply(_)));
        assert!(fxa_host_allowed("accounts.firefox.com"));
        assert!(fxa_host_allowed("vpn.mozilla.org"));
        assert!(!fxa_host_allowed("evil.example"));
        assert!(!fxa_host_allowed("firefox.com.evil.example"));
    }

    #[test]
    fn oauth_exchange_payloads() {
        let body = oauth_authorization_body("st", "ch");
        assert!(body.contains("\"code_challenge_method\":\"S256\""));
        assert!(!body.contains("redirect_uri"));
        assert_eq!(
            parse_authorization_code(r#"{"code":"c1","state":"st"}"#, "st").unwrap(),
            "c1"
        );
        assert!(parse_authorization_code(r#"{"code":"c1","state":"xx"}"#, "st").is_err());
        let tokens = parse_oauth_tokens(
            r#"{"access_token":"at","refresh_token":"rt","expires_in":3600}"#,
        )
        .unwrap();
        assert_eq!(tokens.expires_in_secs, 3600);
        assert!(parse_verified_status(r#"{"verified":true}"#));
        assert!(!parse_verified_status(r#"{"verified":false}"#));
        assert_eq!(base64url_nopad(&[0xff, 0xee]), "_-4");
    }

    #[test]
    fn doh_answers_validated_and_deduped() {
        let body = r#"{"Answer":[
            {"type":5,"data":"edge.example.net."},
            {"type":1,"data":"203.0.113.7"},
            {"type":1,"data":"203.0.113.7"},
            {"type":1,"data":"not-an-ip"},
            {"type":1,"data":"2001:db8::1"},
            {"type":28,"data":"2001:db8::1"},
            {"type":28,"data":"203.0.113.9"}
        ]}"#;
        let ips = parse_doh_answers(body);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].to_string(), "203.0.113.7");
        assert_eq!(ips[1].to_string(), "2001:db8::1");
        assert!(parse_doh_answers("nope").is_empty());
        assert!(parse_doh_answers(r#"{"Status":3}"#).is_empty());
    }

    #[test]
    fn best_pings_and_refresh_timing() {
        let attempts = vec![
            ("DE".to_string(), Some(80)),
            ("DE".to_string(), Some(45)),
            ("DE".to_string(), None),
            ("NL".to_string(), None),
            ("FR".to_string(), Some(-1)),
        ];
        let best = best_pings(&attempts);
        assert_eq!(best.get("DE"), Some(&45));
        assert!(!best.contains_key("NL"));
        assert!(!best.contains_key("FR"));

        assert_eq!(pass_refresh_delay_secs(None, 1_000), None);
        assert_eq!(pass_refresh_delay_secs(Some(2_000), 1_000), Some(700));
        assert_eq!(pass_refresh_delay_secs(Some(1_100), 1_000), Some(0));
        assert!(token_needs_refresh(1_000, 3_600, 4_500));
        assert!(!token_needs_refresh(1_000, 3_600, 2_000));
        assert!(!token_needs_refresh(0, 3_600, 9_999_999));
    }

    #[test]
    fn unreachable_cache_ttl_and_clear() {
        let mut cache = UnreachableCache::new();
        assert!(!cache.record_refusal("a.example:443", Some(404), 1_000));
        assert!(!cache.is_blocked("a.example:443", 1_000));
        assert!(cache.record_refusal("a.example:443", Some(503), 1_000));
        assert!(cache.is_blocked("a.example:443", 1_029));
        assert!(!cache.is_blocked("a.example:443", 1_031));
        // Second strike doubles the TTL.
        assert!(cache.record_refusal("a.example:443", Some(502), 2_000));
        assert!(cache.is_blocked("a.example:443", 2_059));
        cache.record_success("a.example:443");
        assert!(!cache.is_blocked("a.example:443", 2_001));
    }

    #[test]
    fn local_destination_names_and_v6() {
        assert!(is_local_destination("localhost"));
        assert!(is_local_destination("foo.localhost."));
        assert!(is_local_destination("fe80::1"));
        assert!(is_local_destination("::ffff:127.0.0.1"));
        assert!(!is_local_destination("example.com"));
        assert!(!is_local_destination("notlocalhost.example"));
    }
}

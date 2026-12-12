//! Psiphon configuration generation, mirroring upstream Android
//! (`MsnGuardVpnService.buildPsiphonConfig` / `putCdnFrontingConfig`,
//! `PsiphonRegions.kt` @ bfb48bd).
//!
//! Pure data + JSON generation; the service owns the
//! `psiphon-tunnel-core.exe` (ConsoleClient) process. Two honesty
//! rules:
//!
//! - The CDN-fronting keys (`FrontedMeekDialOverrides`, …) only exist
//!   in the Shirokhorshid fork of psiphon-tunnel-core. Stock
//!   Psiphon-Labs builds silently ignore them, which would make CDN
//!   mode a silent no-op; CI must strings-verify the built binary
//!   (docs/tor-psiphon.md).
//! - Network material (server entries + signature/exchange keys) is
//!   NOT bundled in this repo. Without it the transport reports
//!   `NotImplemented`; see the licensing/network-access gate in
//!   docs/tor-psiphon.md before shipping any material.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Fronted-meek family (rung A hard limit).
pub const PROTOCOLS_FRONTED: [&str; 3] = [
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
];

/// Direct-dial protocols (winner detection; rung D passes no limit).
pub const PROTOCOLS_DIRECT: [&str; 8] = [
    "QUIC-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "CONJURE-OSSH",
    "OSSH",
    "SSH",
];

/// CDN-fronted family, hard limit in CDN Fronting mode. All TCP.
pub const PROTOCOLS_CDN_FRONTING: [&str; 3] = [
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
];

/// Every protocol that can cross a SOCKS5 upstream (TCP only); hard
/// limit whenever Psiphon runs over WARP. QUIC and in-proxy (WebRTC)
/// are excluded: UDP cannot cross the upstream and would leak.
pub const PROTOCOLS_CHAINABLE: [&str; 11] = [
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "OSSH",
    "SSH",
];

/// Public resolvers on non-standard ports for Psiphon's own resolver
/// (operator UDP/53 hijack workaround, upstream field log).
pub const ALTERNATE_DNS: [&str; 3] = [
    "208.67.222.222:5353",
    "9.9.9.9:9953",
    "208.67.220.220:5353",
];

/// Built-in Akamai edge IPs, tried after user edges (upstream).
pub const BUILTIN_CDN_EDGES: [&str; 9] = [
    "23.215.0.206",
    "23.215.0.203",
    "23.212.250.91",
    "23.212.250.78",
    "23.12.147.13",
    "23.12.147.29",
    "23.73.207.8",
    "23.73.207.15",
    "92.123.102.43",
];

/// Akamai verify names trusted on every edge override (upstream
/// `CoreConfig.CDN_DEFAULT_VERIFY_NAMES`, verbatim).
pub const AKAMAI_VERIFY_NAMES: [&str; 6] = [
    "a248.e.akamai.net",
    "a.akamaized.net",
    "a.akamaized-staging.net",
    "a.akamaihd.net",
    "a.akamaihd-staging.net",
    "www.akamai.com",
];

/// Fastly verify names (upstream `putCdnFrontingConfig`, verbatim).
pub const FASTLY_VERIFY_NAMES: [&str; 9] = [
    "www.python.org",
    "pypi.org",
    "fastly.com",
    "www.fastly.com",
    "developer.fastly.com",
    "githubassets.com",
    "github.com",
    "github.io",
    "githubusercontent.com",
];

/// Egress countries bundled upstream (`PsiphonRegions`, 25).
pub const PSIPHON_REGIONS: &[&str] = &[
    "us", "ca", "de", "nl", "gb", "fr", "se", "ch", "at", "be", "cz", "dk", "es", "fi", "hu",
    "ie", "it", "jp", "no", "pl", "pt", "sg", "sk", "ua", "ro",
];

/// Psiphon connection mode (Android `psiphon_connection_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PsiphonMode {
    #[default]
    Auto,
    CdnFronting,
}

/// Psiphon settings mirroring the Android preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PsiphonSettings {
    pub mode: PsiphonMode,
    /// Free-text CDN edge IPs/CIDRs (multiline editor).
    pub cdn_edge_ips: String,
    /// Free-text CDN SNI hostnames (multiline editor).
    pub cdn_sni_hostnames: String,
    /// `auto` or a country code.
    pub egress_region: String,
}

impl Default for PsiphonSettings {
    fn default() -> Self {
        PsiphonSettings {
            mode: PsiphonMode::Auto,
            cdn_edge_ips: String::new(),
            cdn_sni_hostnames: String::new(),
            egress_region: "auto".to_string(),
        }
    }
}

fn is_valid_ipv4(value: &str) -> bool {
    // Upstream `CoreConfig.isValidIpv4`: four 1-3 digit parts, 0-255.
    // (Rust's Ipv4Addr parser rejects leading zeros upstream accepts.)
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u32>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn is_valid_ipv4_cidr(value: &str) -> bool {
    // Upstream `isValidIpv4Cidr`: prefix 1-2 digits, 0-32.
    match value.split_once('/') {
        Some((ip, bits)) => {
            is_valid_ipv4(ip)
                && !bits.is_empty()
                && bits.len() <= 2
                && bits.bytes().all(|b| b.is_ascii_digit())
                && bits.parse::<u32>().map(|n| n <= 32).unwrap_or(false)
        }
        None => false,
    }
}

/// Parse user CDN edge IPs: split on whitespace/comma/semicolon, keep
/// valid IPv4 or IPv4-CIDR, dedupe, silently drop garbage (a bad
/// entry would make the Go core reject the whole config).
/// Mirrors upstream `CoreConfig.parseCdnIpList`.
pub fn parse_cdn_edges(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if (is_valid_ipv4(token) || is_valid_ipv4_cidr(token))
            && !out.iter().any(|e| e == token)
        {
            out.push(token.to_string());
        }
    }
    out
}

fn is_valid_hostname(value: &str) -> bool {
    // Upstream `CoreConfig.isValidHostname`: per-label rules.
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Parse user CDN SNI hostnames: lowercase, hostname-validated, dedupe.
/// Mirrors upstream `CoreConfig.parseCdnSniList`.
pub fn parse_cdn_snis(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let host = token.trim().to_ascii_lowercase();
        if is_valid_hostname(&host) && !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

/// SNI variants tried for custom edges, in order: the user's list,
/// then the no-SNI variant (`None`). The fork core attempts the
/// no-SNI variant itself when given the scan spec (upstream UI:
/// "No-SNI variants are also tested"); this is the pure ordering
/// contract, not a wire value — never render `None` as an empty
/// `SNIServerName`, which the core may reject.
pub fn cdn_sni_variants(settings: &PsiphonSettings) -> Vec<Option<String>> {
    let mut variants: Vec<Option<String>> = parse_cdn_snis(&settings.cdn_sni_hostnames)
        .into_iter()
        .map(Some)
        .collect();
    variants.push(None);
    variants
}

/// Edge dial order: user edges first, then built-ins, deduped across
/// both (a user repeating a built-in must not dial it twice).
/// Returns `(override_id, address)` with upstream IDs
/// (`user-edge-{i}` / `edge-{overall index}`).
pub fn cdn_edge_order(settings: &PsiphonSettings) -> Vec<(String, String)> {
    let user_edges = parse_cdn_edges(&settings.cdn_edge_ips);
    let all: Vec<String> = user_edges
        .iter()
        .cloned()
        .chain(BUILTIN_CDN_EDGES.iter().map(|s| s.to_string()))
        .collect();
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for (index, ip) in all.iter().enumerate() {
        if seen.contains(ip) {
            continue;
        }
        seen.push(ip.clone());
        let id = if index < user_edges.len() {
            format!("user-edge-{index}")
        } else {
            format!("edge-{index}")
        };
        out.push((id, ip.clone()));
    }
    out
}

/// One rung of the Auto escalation ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsiphonRung {
    pub name: &'static str,
    pub label: &'static str,
    pub timeout_secs: u64,
}

pub const RUNG_A: PsiphonRung = PsiphonRung {
    name: "A",
    label: "domain-fronted (CDN)",
    timeout_secs: 60,
};
pub const RUNG_D: PsiphonRung = PsiphonRung {
    name: "D",
    label: "all protocols (direct)",
    timeout_secs: 45,
};
pub const RUNG_C: PsiphonRung = PsiphonRung {
    name: "C",
    label: "in-proxy (peer relay)",
    timeout_secs: 75,
};
/// Preferred-region attempt budget, in front of the ladder.
pub const REGION_ATTEMPT_SECS: u64 = 25;

/// Ladder for a session. Chained runs drop rung C (WebRTC cannot
/// cross a SOCKS5 upstream and leaks STUN/DNS untunneled).
pub fn ladder(chained: bool) -> Vec<PsiphonRung> {
    if chained {
        vec![RUNG_A, RUNG_D]
    } else {
        vec![RUNG_A, RUNG_D, RUNG_C]
    }
}

impl PsiphonRung {
    /// Protocols this rung asks for first (upstream
    /// `PsiphonStrategy.preferredProtocols`); winner attribution
    /// reads these, never assumes the active rung won.
    pub fn preferred_protocols(&self) -> &'static [&'static str] {
        match self.name {
            "A" => &PROTOCOLS_FRONTED,
            "D" => &PROTOCOLS_DIRECT,
            _ => &[],
        }
    }
}

/// Ladder composition signature, e.g. `"A,D,C"` (upstream
/// `ladderSignature`). A remembered index is only meaningful for
/// the exact ladder shape that wrote it.
pub fn ladder_signature(chained: bool) -> String {
    ladder(chained)
        .iter()
        .map(|rung| rung.name)
        .collect::<Vec<_>>()
        .join(",")
}

/// Prefs key for the remembered rung, per mode (upstream
/// `winningStrategyKey`): chained and unchained ladders differ, so
/// sharing one key once started the chain on in-proxy rung C.
pub fn winning_strategy_key(chained: bool) -> &'static str {
    if chained {
        "psiphon_winning_strategy_chained"
    } else {
        "psiphon_winning_strategy"
    }
}

/// Starting rung index from persisted memory. The stored index is
/// honoured only when the stored shape matches the current ladder;
/// otherwise start at the top (upstream `rememberedRungIndex`).
pub fn remembered_rung_index(
    chained: bool,
    stored_index: Option<i64>,
    stored_shape: Option<&str>,
) -> usize {
    if stored_shape != Some(ladder_signature(chained).as_str()) {
        return 0;
    }
    let size = ladder(chained).len() as i64;
    stored_index.unwrap_or(0).clamp(0, size - 1) as usize
}

/// One connect attempt: a rung, optionally as the short
/// preferred-country attempt in front of the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsiphonAttempt {
    pub rung: PsiphonRung,
    pub region: bool,
}

impl PsiphonAttempt {
    pub fn timeout_secs(&self) -> u64 {
        if self.region {
            REGION_ATTEMPT_SECS
        } else {
            self.rung.timeout_secs
        }
    }
}

/// Full attempt plan for one connect (upstream ladder walk):
/// preferred-country attempt first on the remembered rung (once,
/// 25 s), then every rung exactly once starting at the remembered
/// rung and wrapping — so a failed country preference falls back
/// to all countries at the same rung, and "exhausted" means every
/// rung had a turn, not that the index hit the last slot.
pub fn attempt_plan(
    settings: &PsiphonSettings,
    chained: bool,
    stored_index: Option<i64>,
    stored_shape: Option<&str>,
) -> Vec<PsiphonAttempt> {
    let rungs = ladder(chained);
    let start = remembered_rung_index(chained, stored_index, stored_shape);
    let mut plan = Vec::new();
    if wants_region_attempt(settings) {
        plan.push(PsiphonAttempt {
            rung: rungs[start],
            region: true,
        });
    }
    for offset in 0..rungs.len() {
        plan.push(PsiphonAttempt {
            rung: rungs[(start + offset) % rungs.len()],
            region: false,
        });
    }
    plan
}

/// Which rung to credit (and remember) for a connected tunnel,
/// by evidence (upstream `recordLadderWinner`): in-proxy protocol
/// or broker evidence wins; else a protocol unique to one rung;
/// else keep the active rung when consistent or unknown.
pub fn winning_rung_index(
    chained: bool,
    active_index: usize,
    active_protocol: &str,
    inproxy_in_use: bool,
) -> usize {
    let rungs = ladder(chained);
    let active = active_index.min(rungs.len() - 1);
    let inproxy_rung = rungs.iter().position(|rung| rung.name == "C");
    if active_protocol.starts_with("INPROXY") {
        if let Some(index) = inproxy_rung {
            return index;
        }
    }
    if !active_protocol.is_empty() {
        let matches: Vec<usize> = rungs
            .iter()
            .enumerate()
            .filter(|(_, rung)| rung.preferred_protocols().contains(&active_protocol))
            .map(|(index, _)| index)
            .collect();
        return match matches.len() {
            1 => matches[0],
            _ if matches.contains(&active) => active,
            _ if !matches.is_empty() => matches[0],
            _ => active,
        };
    }
    if inproxy_in_use {
        if let Some(index) = inproxy_rung {
            return index;
        }
    }
    active
}

// ---------------------------------------------------------------------
// Chain outer transport: remembered / pinned (upstream
// CoreConfig.chainOuterCandidates + raiseOuterLeg start logic).
// Pure string-level logic; the service owns persistence and legs.
// ---------------------------------------------------------------------

/// Outer transports for Psiphon-over-WARP, in ladder order.
pub const CHAIN_OUTER_LADDER: [&str; 3] = ["wireguard", "masque", "gool"];
/// Ladder order before the alpha46 reorder, for remapping a stored
/// index written under it (by name, never by position).
pub const CHAIN_OUTER_OLD_LADDER: [&str; 3] = ["masque", "wireguard", "gool"];

/// Candidates for a pin value: `auto`/empty/unknown = whole ladder
/// (a stale pin must not produce an empty ladder); a known pin =
/// only itself, no silent fallback.
pub fn chain_outer_candidates(mode: &str) -> Vec<&'static str> {
    let mode = mode.trim().to_ascii_lowercase();
    match CHAIN_OUTER_LADDER.iter().find(|name| **name == mode) {
        Some(pinned) => vec![pinned],
        None => CHAIN_OUTER_LADDER.to_vec(),
    }
}

pub fn chain_outer_is_auto(mode: &str) -> bool {
    chain_outer_candidates(mode).len() > 1
}

pub fn chain_outer_label(protocol: &str) -> String {
    match protocol {
        "masque" => "MASQUE".to_string(),
        "wireguard" => "WireGuard".to_string(),
        "gool" => "WoW".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

/// Per-rung outer budget, ms (upstream `chainOuterBudgetMs`):
/// MASQUE scans gateways, WireGuard handshakes or is dropped,
/// WoW raises two tunnels in sequence.
pub fn chain_outer_budget_ms(protocol: &str) -> u64 {
    match protocol {
        "masque" => 50_000,
        "wireguard" => 40_000,
        _ => 60_000,
    }
}

/// Attempt order for the outer leg. Pinned: exactly one attempt.
/// Auto: start at the remembered winner — re-anchored by transport
/// name when present, legacy-remapped when only an old-ladder
/// index exists — else the plain-history hint (last transport that
/// carried real traffic unchained), else WireGuard first; then
/// wrap through the rest of the ladder exactly once.
pub fn chain_outer_attempt_order(
    mode: &str,
    remembered_index: Option<i64>,
    remembered_name: Option<&str>,
    plain_hint: Option<&str>,
) -> Vec<&'static str> {
    let candidates = chain_outer_candidates(mode);
    if candidates.len() == 1 {
        return candidates;
    }
    let legacy = remembered_index.unwrap_or(-1);
    let chain_memory = if remembered_name.is_none()
        && (0..CHAIN_OUTER_OLD_LADDER.len() as i64).contains(&legacy)
    {
        let name = CHAIN_OUTER_OLD_LADDER[legacy as usize];
        CHAIN_OUTER_LADDER
            .iter()
            .position(|entry| *entry == name)
            .map(|index| index as i64)
            .unwrap_or(-1)
    } else {
        legacy
    };
    let named_index = remembered_name
        .and_then(|name| CHAIN_OUTER_LADDER.iter().position(|entry| *entry == name))
        .map(|index| index as i64)
        .unwrap_or(chain_memory);
    let plain_index = plain_hint.and_then(|hint| {
        candidates
            .iter()
            .position(|entry| *entry == hint)
    });
    let start = if (0..candidates.len() as i64).contains(&named_index) {
        named_index as usize
    } else if let Some(index) = plain_index {
        index
    } else {
        candidates
            .iter()
            .position(|entry| *entry == "wireguard")
            .unwrap_or(0)
    };
    (0..candidates.len())
        .map(|offset| candidates[(start + offset) % candidates.len()])
        .collect()
}

/// Network material a legitimate Psiphon deployment supplies. Not
/// bundled in this repo; see docs/tor-psiphon.md (licensing gate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsiphonNetworkMaterial {
    pub propagation_channel_id: String,
    pub sponsor_id: String,
    pub remote_server_list_signature_public_key: String,
    pub server_entry_signature_public_key: String,
    pub exchange_obfuscation_key: String,
}

/// Inputs for one config render.
#[derive(Debug, Clone)]
pub struct PsiphonConfigParams {
    pub data_dir: String,
    pub socks_port: u16,
    pub lan_sharing: bool,
    /// `socks5://127.0.0.1:1820` when chained over WARP.
    pub upstream_proxy_url: Option<String>,
    pub material: PsiphonNetworkMaterial,
}

fn cdn_overrides(settings: &PsiphonSettings) -> Vec<Value> {
    let snis = parse_cdn_snis(&settings.cdn_sni_hostnames);
    // First custom SNI is the override SNI for every edge; the whole
    // list seeds the scan spec (plus the core's own no-SNI variant).
    let edge_sni = snis.first().cloned().unwrap_or_default();
    let mut overrides = vec![
        json!({
            "OverrideID": "fastly-provider",
            "MatchFrontingProviderIDRegexes": ["(?i)fastly"],
            "DialAddresses": ["pypi.org"],
            "SNIServerName": "pypi.org",
            "VerifyServerNames": FASTLY_VERIFY_NAMES,
            "ALPNProtocols": ["h2", "http/1.1"],
            "TLSProfile": "Chrome-83",
        }),
        json!({
            "OverrideID": "fastly-address",
            "MatchDialAddressRegexes": ["(?i)(fastly|pypi|python|github)"],
            "DialAddresses": ["pypi.org"],
            "SNIServerName": "pypi.org",
            "VerifyServerNames": FASTLY_VERIFY_NAMES,
            "ALPNProtocols": ["h2", "http/1.1"],
            "TLSProfile": "Chrome-83",
        }),
    ];
    // User edges first, then built-ins, deduped (cdn_edge_order).
    for (id, ip) in cdn_edge_order(settings) {
        // Blank custom SNI: the edge's own address is the SNI.
        let sni = if edge_sni.is_empty() {
            ip.clone()
        } else {
            edge_sni.clone()
        };
        // Verify = [sni, ip, ...Akamai defaults], deduped (upstream
        // cdnEdgeOverride) — also when a custom SNI is set.
        let mut verify: Vec<String> = Vec::new();
        for name in std::iter::once(sni.clone())
            .chain(std::iter::once(ip.clone()))
            .chain(AKAMAI_VERIFY_NAMES.iter().map(|s| s.to_string()))
        {
            if !name.is_empty() && !verify.contains(&name) {
                verify.push(name);
            }
        }
        overrides.push(json!({
            "OverrideID": id,
            "MatchDialAddressRegexes": [".*"],
            "DialAddresses": [ip],
            "SNIServerName": sni,
            "VerifyServerNames": verify,
            "ALPNProtocols": ["http/1.1"],
            "TLSProfile": "Chrome-83",
        }));
    }
    overrides
}

/// Render the ConsoleClient config JSON for one attempt.
///
/// Order of application mirrors Android: base → rung → CDN mode
/// (wins over rung) → chain narrowing (hard TCP-only limit,
/// intersected with the CDN family in CDN mode) → region attempt
/// (hard egress filter, rung preference stripped because
/// fronted-only × non-US/GB matches almost nothing; the CDN-mode
/// fronting-only limit itself is kept).
pub fn render_config(
    settings: &PsiphonSettings,
    params: &PsiphonConfigParams,
    rung: PsiphonRung,
    region_attempt: bool,
) -> Value {
    let chained = params.upstream_proxy_url.is_some();
    let mut config = Map::new();
    let mut set = |key: &str, value: Value| {
        config.insert(key.to_string(), value);
    };
    set(
        "PropagationChannelId",
        json!(params.material.propagation_channel_id),
    );
    set("SponsorId", json!(params.material.sponsor_id));
    set("EgressRegion", json!(""));
    set(
        "EstablishTunnelTimeoutSeconds",
        json!(if region_attempt {
            REGION_ATTEMPT_SECS
        } else {
            rung.timeout_secs
        }),
    );
    // ConsoleClient spelling; the Android mobile wrapper uses
    // DataDirectory. Verify against the fork in CI (docs).
    set("DataRootDirectory", json!(params.data_dir));
    set("ClientVersion", json!("1"));
    set("TunnelProtocol", json!(""));
    set("RemoteServerListURL", json!(""));
    set("LocalSocksProxyPort", json!(params.socks_port));
    if params.lan_sharing {
        // "any" is the core's spelling for 0.0.0.0; the HTTP proxy is
        // bound only when sharing (an unshared tunnel opens no
        // second listener).
        set("ListenInterface", json!("any"));
        set(
            "LocalHttpProxyPort",
            json!(crate::config::HTTP_PROXY_PORT),
        );
    } else {
        // Explicit loopback: upstream relies on the Go default
        // (127.0.0.1); naming it keeps SOCKS off the LAN even if a
        // fork build changes that default.
        set("ListenInterface", json!("127.0.0.1"));
    }
    set(
        "RemoteServerListSignaturePublicKey",
        json!(params.material.remote_server_list_signature_public_key),
    );
    set(
        "ServerEntrySignaturePublicKey",
        json!(params.material.server_entry_signature_public_key),
    );
    set(
        "ExchangeObfuscationKey",
        json!(params.material.exchange_obfuscation_key),
    );
    set("EmitBytesTransferred", json!(true));
    set("EmitDiagnosticNotices", json!(true));
    set("DeviceRegion", json!("IR"));
    set("ConnectionWorkerPoolSize", json!(12));
    set(
        "DNSResolverPreferredAlternateServers",
        json!(ALTERNATE_DNS),
    );
    set("DNSResolverPreferAlternateServerProbability", json!(1.0));
    set("DNSResolverAttemptsPerPreferredServer", json!(2));
    if let Some(upstream) = &params.upstream_proxy_url {
        set("UpstreamProxyURL", json!(upstream));
    }

    // Rung.
    match rung.name {
        "A" => {
            set("InitialLimitTunnelProtocols", json!(PROTOCOLS_FRONTED));
            set("InitialLimitTunnelProtocolsCandidateCount", json!(30));
            set("LimitTunnelProtocols", json!(PROTOCOLS_FRONTED));
            set("ConnectionWorkerPoolSize", json!(12));
            set("NetworkLatencyMultiplier", json!(2.0));
            if !chained {
                // Iran tactics otherwise override protocol order and
                // force in-proxy; chained runs keep tactics. With
                // tactics off there are no broker specs, so in-proxy
                // is disabled too (upstream applyTacticsOverride).
                set("DisableTactics", json!(true));
                set("InproxyEnabled", json!(false));
                set("InproxyAllowClient", json!(false));
            }
        }
        "D" => {
            set("ConnectionWorkerPoolSize", json!(16));
            if !chained {
                set("DisableTactics", json!(true));
                set("InproxyEnabled", json!(false));
                set("InproxyAllowClient", json!(false));
            }
        }
        "C" => {
            set("InproxyEnabled", json!(true));
            set("InproxyAllowClient", json!(true));
            set("InproxySkipAwaitFullyConnected", json!(true));
            set("ConnectionWorkerPoolSize", json!(16));
            set("NetworkLatencyMultiplier", json!(3.0));
        }
        _ => {}
    }

    // CDN Fronting mode wins over the rung.
    if settings.mode == PsiphonMode::CdnFronting {
        set(
            "FrontedMeekDialOverrides",
            Value::Array(cdn_overrides(settings)),
        );
        set("FrontedMeekDialOverridesProbability", json!(1.0));
        set("FrontedMeekCDNScanUseBuiltInSpec", json!(true));
        let user_edges = parse_cdn_edges(&settings.cdn_edge_ips);
        if !user_edges.is_empty() {
            // Scan spec only with candidates; SNIServerNames omitted
            // (not sent empty) when no custom SNI — the core then
            // tries its own names plus the no-SNI variant.
            let mut spec = Map::new();
            spec.insert("IPCandidates".to_string(), json!(user_edges));
            let snis = parse_cdn_snis(&settings.cdn_sni_hostnames);
            if !snis.is_empty() {
                spec.insert("SNIServerNames".to_string(), json!(snis));
            }
            set("FrontedMeekCDNScanSpec", Value::Object(spec));
        }
        set("LimitTunnelProtocols", json!(PROTOCOLS_CDN_FRONTING));
        // CDN-fronting-only: in-proxy (rung C) is not fronting and
        // must not survive the mode override.
        set("InproxyEnabled", json!(false));
        set("InproxyAllowClient", json!(false));
    }

    // Chain narrowing: hard TCP-only limit, in-proxy off. In CDN
    // mode the limit is the intersection, so fronting-only survives
    // the chain (all CDN protocols are TCP/chainable upstream).
    if chained {
        if settings.mode == PsiphonMode::CdnFronting {
            let narrowed: Vec<&str> = PROTOCOLS_CDN_FRONTING
                .iter()
                .filter(|name| PROTOCOLS_CHAINABLE.contains(name))
                .copied()
                .collect();
            set("LimitTunnelProtocols", json!(narrowed));
        } else {
            set("LimitTunnelProtocols", json!(PROTOCOLS_CHAINABLE));
        }
        if let Some(Value::Array(preference)) = config.get("InitialLimitTunnelProtocols") {
            let kept: Vec<Value> = preference
                .iter()
                .filter(|p| {
                    p.as_str()
                        .map(|name| PROTOCOLS_CHAINABLE.contains(&name))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            if kept.is_empty() {
                config.remove("InitialLimitTunnelProtocols");
                config.remove("InitialLimitTunnelProtocolsCandidateCount");
            } else {
                config.insert(
                    "InitialLimitTunnelProtocols".to_string(),
                    Value::Array(kept),
                );
            }
        }
        config.insert("InproxyEnabled".to_string(), json!(false));
        config.insert("InproxyAllowClient".to_string(), json!(false));
    }

    // Region attempt: hard egress filter, protocol preference
    // stripped (fronted-only x non-US/GB matches almost nothing).
    // In CDN mode the fronting-only hard limit is the mode's whole
    // promise, so it stays; only the rung preference is dropped.
    // Chained runs re-narrowed above keep their TCP-only limit when
    // the region attempt is not in CDN mode either: upstream strips
    // then re-applies chain narrowing, netting PROTOCOLS_CHAINABLE.
    if region_attempt {
        if let Some(region) = preferred_region(settings) {
            config.insert("EgressRegion".to_string(), json!(region));
        }
        config.remove("InitialLimitTunnelProtocols");
        config.remove("InitialLimitTunnelProtocolsCandidateCount");
        if settings.mode == PsiphonMode::CdnFronting {
            let limit: Vec<&str> = if chained {
                PROTOCOLS_CDN_FRONTING
                    .iter()
                    .filter(|name| PROTOCOLS_CHAINABLE.contains(name))
                    .copied()
                    .collect()
            } else {
                PROTOCOLS_CDN_FRONTING.to_vec()
            };
            config.insert("LimitTunnelProtocols".to_string(), json!(limit));
        } else if chained {
            config.insert(
                "LimitTunnelProtocols".to_string(),
                json!(PROTOCOLS_CHAINABLE),
            );
        } else {
            config.remove("LimitTunnelProtocols");
        }
    }

    Value::Object(config)
}

/// Preferred egress country, normalised, or `None` for auto /
/// empty / not a 2-letter code (upstream `CoreConfig.egressRegion`
/// + `PsiphonRegions.isCode`; any code is accepted because the
/// live region list merges over the bundled [`PSIPHON_REGIONS`]).
pub fn preferred_region(settings: &PsiphonSettings) -> Option<String> {
    let region = settings.egress_region.trim().to_ascii_uppercase();
    if region.is_empty() || region == "AUTO" {
        return None;
    }
    if region.len() == 2 && region.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(region)
    } else {
        None
    }
}

/// Whether a preferred-region attempt should precede the ladder.
/// The attempt is a preference with fallback-to-all (see
/// [`attempt_plan`]), never a session-long hard filter.
pub fn wants_region_attempt(settings: &PsiphonSettings) -> bool {
    preferred_region(settings).is_some()
}

impl PsiphonSettings {
    pub fn validate(&self) -> Result<(), String> {
        let region = self.egress_region.trim();
        if !region.is_empty()
            && !region.eq_ignore_ascii_case("auto")
            && preferred_region(self).is_none()
        {
            return Err(format!(
                "Psiphon preferred country {region:?} is not a 2-letter country code"
            ));
        }
        Ok(())
    }
}

/// Parse one ConsoleClient stdout notice line. Notices are JSON
/// objects like `{"noticeType":"Tunnels","data":{"count":1}}` in
/// newer cores and `Tunnels: {"count":1}` in older ones; accept both.
/// Returns (notice type, data).
pub fn parse_notice(line: &str) -> Option<(String, Value)> {
    let line = line.trim();
    if let Ok(value) = serde_json::from_str::<Value>(line) {
        let notice_type = value.get("noticeType")?.as_str()?.to_string();
        let data = value.get("data").cloned().unwrap_or(Value::Null);
        return Some((notice_type, data));
    }
    let (name, rest) = line.split_once(':')?;
    let data: Value = serde_json::from_str(rest.trim()).ok()?;
    Some((name.trim().to_string(), data))
}

/// Tunnel count from a `Tunnels` notice; >=1 is necessary (not
/// sufficient — the data-plane probe still decides Connected).
pub fn notice_tunnel_count(notice_type: &str, data: &Value) -> Option<u64> {
    if notice_type != "Tunnels" {
        return None;
    }
    data.get("count")?.as_u64()
}

/// Live protocol from an `ActiveTunnel` notice — the evidence
/// winner attribution reads (upstream `activeTunnelProtocol`).
pub fn notice_active_protocol(notice_type: &str, data: &Value) -> Option<String> {
    if notice_type != "ActiveTunnel" {
        return None;
    }
    data.get("protocol")?.as_str().map(|s| s.to_string())
}

/// Normalise one region code: 2 ASCII letters, lowercase
/// (the form settings store). Anything else is dropped.
pub fn normalise_region(code: &str) -> Option<String> {
    let code = code.trim().to_ascii_lowercase();
    if code.len() == 2 && code.bytes().all(|b| b.is_ascii_lowercase()) {
        Some(code)
    } else {
        None
    }
}

/// Live egress regions from an `AvailableEgressRegions` notice
/// (ConsoleClient emits it after handshake; upstream
/// `PsiphonRegions` merges this list over the bundled one).
/// Accepts `{"regions": ["US", ...]}` and a bare array; invalid
/// codes are dropped, duplicates removed, order kept.
pub fn notice_available_regions(notice_type: &str, data: &Value) -> Option<Vec<String>> {
    if notice_type != "AvailableEgressRegions" {
        return None;
    }
    let list = data
        .get("regions")
        .and_then(|v| v.as_array())
        .or_else(|| data.as_array())?;
    let mut out: Vec<String> = Vec::new();
    for entry in list {
        if let Some(code) = entry.as_str().and_then(normalise_region) {
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    Some(out)
}

/// Picker region list: bundled regions in bundled order, then
/// live-only regions in live order. A live list never removes a
/// bundled region (it may be a partial handshake view), and a
/// stale live code stays selectable — `preferred_region`
/// already accepts any 2-letter code.
pub fn merge_regions(live: &[String]) -> Vec<String> {
    let mut out: Vec<String> = PSIPHON_REGIONS.iter().map(|c| c.to_string()).collect();
    for code in live.iter().filter_map(|c| normalise_region(c)) {
        if !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

/// In-proxy broker evidence in a log/notice line (upstream checks
/// for `inproxy: selected broker`).
pub fn line_shows_inproxy_broker(line: &str) -> bool {
    line.to_ascii_lowercase().contains("inproxy: selected broker")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> PsiphonSettings {
        PsiphonSettings::default()
    }

    fn params(chained: bool) -> PsiphonConfigParams {
        PsiphonConfigParams {
            data_dir: r"C:\ProgramData\MinabFum\psiphon".to_string(),
            socks_port: 1819,
            lan_sharing: false,
            upstream_proxy_url: chained.then(|| "socks5://127.0.0.1:1820".to_string()),
            material: PsiphonNetworkMaterial {
                propagation_channel_id: "TEST".to_string(),
                sponsor_id: "TEST".to_string(),
                remote_server_list_signature_public_key: "k1".to_string(),
                server_entry_signature_public_key: "k2".to_string(),
                exchange_obfuscation_key: "k3".to_string(),
            },
        }
    }

    #[test]
    fn edge_and_sni_parsing() {
        assert_eq!(
            parse_cdn_edges("23.215.0.206, garbage; 10.0.0.0/8\n23.215.0.206 999.1.1.1"),
            vec!["23.215.0.206".to_string(), "10.0.0.0/8".to_string()]
        );
        assert_eq!(
            parse_cdn_snis("A.Akamaized.NET, bad_host, example.com"),
            vec!["a.akamaized.net".to_string(), "example.com".to_string()]
        );
    }

    #[test]
    fn ladder_drops_inproxy_when_chained() {
        assert_eq!(ladder(false).len(), 3);
        assert_eq!(ladder(true), vec![RUNG_A, RUNG_D]);
    }

    #[test]
    fn rung_a_and_chain_narrowing() {
        let config = render_config(&settings(), &params(false), RUNG_A, false);
        assert_eq!(config["LimitTunnelProtocols"], json!(PROTOCOLS_FRONTED));
        assert_eq!(config["DisableTactics"], json!(true));
        assert_eq!(config["LocalSocksProxyPort"], json!(1819));
        assert!(config.get("LocalHttpProxyPort").is_none());

        let chained = render_config(&settings(), &params(true), RUNG_A, false);
        assert_eq!(
            chained["LimitTunnelProtocols"],
            json!(PROTOCOLS_CHAINABLE)
        );
        assert_eq!(chained["InproxyEnabled"], json!(false));
        assert_eq!(
            chained["UpstreamProxyURL"],
            json!("socks5://127.0.0.1:1820")
        );
        assert!(chained.get("DisableTactics").is_none());
    }

    #[test]
    fn cdn_mode_overrides_and_region_attempt() {
        let mut s = settings();
        s.mode = PsiphonMode::CdnFronting;
        s.cdn_edge_ips = "203.0.113.10".to_string();
        s.egress_region = "de".to_string();
        let config = render_config(&s, &params(false), RUNG_D, false);
        assert_eq!(
            config["LimitTunnelProtocols"],
            json!(PROTOCOLS_CDN_FRONTING)
        );
        let overrides = config["FrontedMeekDialOverrides"].as_array().unwrap();
        // 2 Fastly + 1 user edge + 9 built-ins.
        assert_eq!(overrides.len(), 12);
        assert_eq!(overrides[2]["OverrideID"], json!("user-edge-0"));
        assert!(config.get("FrontedMeekCDNScanSpec").is_some());

        let region = render_config(&s, &params(false), RUNG_A, true);
        assert_eq!(region["EgressRegion"], json!("DE"));
        // CDN-fronting-only survives the region attempt.
        assert_eq!(region["LimitTunnelProtocols"], json!(PROTOCOLS_CDN_FRONTING));
        assert_eq!(region["EstablishTunnelTimeoutSeconds"], json!(25));
    }

    #[test]
    fn notice_parsing() {
        let (kind, data) =
            parse_notice(r#"{"noticeType":"Tunnels","data":{"count":1}}"#).unwrap();
        assert_eq!(notice_tunnel_count(&kind, &data), Some(1));
        let (kind, data) = parse_notice(r#"Tunnels: {"count":0}"#).unwrap();
        assert_eq!(notice_tunnel_count(&kind, &data), Some(0));
        assert!(parse_notice("not a notice").is_none());
        let (kind, data) = parse_notice(
            r#"{"noticeType":"AvailableEgressRegions","data":{"regions":["US","jp","XX","us","bad","JPN"]}}"#,
        )
        .unwrap();
        let live = notice_available_regions(&kind, &data).unwrap();
        assert_eq!(live, vec!["us", "jp", "xx"]);
        let merged = merge_regions(&live);
        assert_eq!(&merged[..PSIPHON_REGIONS.len()], PSIPHON_REGIONS);
        assert_eq!(merged.last().map(|s| s.as_str()), Some("xx"));
        assert_eq!(merged.iter().filter(|c| *c == "us").count(), 1);
        assert!(notice_available_regions("Tunnels", &data).is_none());
        assert_eq!(merge_regions(&[]).len(), PSIPHON_REGIONS.len());
    }

    #[test]
    fn cdn_edges_user_first_deduped_verify_and_scan_spec() {
        let mut s = settings();
        s.mode = PsiphonMode::CdnFronting;
        // User repeats a built-in and adds a CIDR; custom SNIs given.
        s.cdn_edge_ips = "203.0.113.0/24 23.215.0.206".to_string();
        s.cdn_sni_hostnames = "front.example.com other.example.com".to_string();
        let order = cdn_edge_order(&s);
        assert_eq!(order[0], ("user-edge-0".to_string(), "203.0.113.0/24".to_string()));
        assert_eq!(order[1].0, "user-edge-1");
        // 2 user + 8 remaining built-ins (one deduped).
        assert_eq!(order.len(), 10);
        assert_eq!(
            cdn_sni_variants(&s),
            vec![
                Some("front.example.com".to_string()),
                Some("other.example.com".to_string()),
                None
            ]
        );
        let config = render_config(&s, &params(false), RUNG_C, false);
        // CDN-fronting-only even on the in-proxy rung.
        assert_eq!(config["LimitTunnelProtocols"], json!(PROTOCOLS_CDN_FRONTING));
        assert_eq!(config["InproxyEnabled"], json!(false));
        let overrides = config["FrontedMeekDialOverrides"].as_array().unwrap();
        assert_eq!(overrides[1]["OverrideID"], json!("fastly-address"));
        assert_eq!(overrides[1]["VerifyServerNames"], json!(FASTLY_VERIFY_NAMES));
        // First user edge: SNI = first custom, verify = sni+ip+defaults.
        assert_eq!(overrides[2]["SNIServerName"], json!("front.example.com"));
        let verify = overrides[2]["VerifyServerNames"].as_array().unwrap();
        assert_eq!(verify[0], json!("front.example.com"));
        assert_eq!(verify[1], json!("203.0.113.0/24"));
        assert!(verify.contains(&json!("a.akamaihd.net")));
        assert_eq!(
            config["FrontedMeekCDNScanSpec"]["SNIServerNames"],
            json!(["front.example.com", "other.example.com"])
        );

        // No custom SNI: scan spec omits SNIServerNames entirely,
        // edge SNI falls back to the edge address.
        s.cdn_sni_hostnames = String::new();
        let config = render_config(&s, &params(false), RUNG_A, false);
        assert!(config["FrontedMeekCDNScanSpec"]
            .get("SNIServerNames")
            .is_none());
        let overrides = config["FrontedMeekDialOverrides"].as_array().unwrap();
        assert_eq!(overrides[2]["SNIServerName"], json!("203.0.113.0/24"));
    }

    #[test]
    fn cdn_mode_survives_chain_and_region_attempt() {
        let mut s = settings();
        s.mode = PsiphonMode::CdnFronting;
        s.egress_region = "de".to_string();
        let chained = render_config(&s, &params(true), RUNG_D, false);
        assert_eq!(
            chained["LimitTunnelProtocols"],
            json!(PROTOCOLS_CDN_FRONTING)
        );
        let region = render_config(&s, &params(true), RUNG_A, true);
        assert_eq!(region["EgressRegion"], json!("DE"));
        assert_eq!(region["LimitTunnelProtocols"], json!(PROTOCOLS_CDN_FRONTING));
        assert!(region.get("InitialLimitTunnelProtocols").is_none());
        // Auto + chained + region: TCP-only chainable limit remains.
        s.mode = PsiphonMode::Auto;
        let region = render_config(&s, &params(true), RUNG_A, true);
        assert_eq!(region["LimitTunnelProtocols"], json!(PROTOCOLS_CHAINABLE));
    }

    #[test]
    fn region_validation_and_fallback_plan() {
        let mut s = settings();
        s.egress_region = " de ".to_string();
        assert_eq!(preferred_region(&s).as_deref(), Some("DE"));
        s.egress_region = "germany".to_string();
        assert_eq!(preferred_region(&s), None);
        assert!(!wants_region_attempt(&s));
        assert!(s.validate().is_err());
        s.egress_region = "auto".to_string();
        assert!(s.validate().is_ok());

        // Remembered rung D, region first on D, then D,A,C wrap:
        // country failure falls back to all countries at same rung.
        s.egress_region = "de".to_string();
        let plan = attempt_plan(&s, false, Some(1), Some("A,D,C"));
        let shape: Vec<(&str, bool)> = plan.iter().map(|a| (a.rung.name, a.region)).collect();
        assert_eq!(
            shape,
            vec![("D", true), ("D", false), ("C", false), ("A", false)]
        );
        assert_eq!(plan[0].timeout_secs(), REGION_ATTEMPT_SECS);
        // Stale shape discards the remembered index.
        let plan = attempt_plan(&s, false, Some(2), Some("A,B,D,C"));
        assert_eq!(plan[0].rung.name, "A");
        // Chained ladder has no C and its own memory key.
        assert_eq!(ladder_signature(true), "A,D");
        assert_eq!(winning_strategy_key(true), "psiphon_winning_strategy_chained");
        let plan = attempt_plan(&settings(), true, Some(1), Some("A,D"));
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].rung.name, "D");
    }

    #[test]
    fn winner_attribution_by_evidence() {
        // Fronted protocol is unique to rung A.
        assert_eq!(winning_rung_index(false, 1, "FRONTED-MEEK-OSSH", false), 0);
        // Direct protocol unique to D.
        assert_eq!(winning_rung_index(false, 0, "QUIC-OSSH", false), 1);
        // In-proxy evidence credits C; chained has no C to credit.
        assert_eq!(winning_rung_index(false, 0, "INPROXY-WEBRTC-OSSH", false), 2);
        assert_eq!(winning_rung_index(false, 0, "", true), 2);
        assert_eq!(winning_rung_index(true, 0, "", true), 0);
        // Unknown protocol keeps the active rung.
        assert_eq!(winning_rung_index(false, 1, "MYSTERY", false), 1);
        assert!(line_shows_inproxy_broker("x Inproxy: selected broker y"));
        let (kind, data) =
            parse_notice(r#"{"noticeType":"ActiveTunnel","data":{"protocol":"TLS-OSSH"}}"#)
                .unwrap();
        assert_eq!(notice_active_protocol(&kind, &data).as_deref(), Some("TLS-OSSH"));
    }

    #[test]
    fn chain_outer_remembered_and_pinned() {
        // Pinned: one attempt, no fallback; unknown pin = auto.
        assert_eq!(chain_outer_candidates("masque"), vec!["masque"]);
        assert_eq!(chain_outer_attempt_order("gool", Some(0), None, None), vec!["gool"]);
        assert!(chain_outer_is_auto("bogus"));
        // No history: WireGuard first, then ladder wrap.
        assert_eq!(
            chain_outer_attempt_order("auto", None, None, None),
            vec!["wireguard", "masque", "gool"]
        );
        // Remembered by name re-anchors the index.
        assert_eq!(
            chain_outer_attempt_order("auto", Some(0), Some("masque"), None),
            vec!["masque", "gool", "wireguard"]
        );
        // Legacy index (old ladder masque,wireguard,gool): 0 meant
        // MASQUE, which is index 1 now — transport preserved.
        assert_eq!(
            chain_outer_attempt_order("auto", Some(0), None, None),
            vec!["masque", "gool", "wireguard"]
        );
        // Plain-history hint when no chained memory.
        assert_eq!(
            chain_outer_attempt_order("auto", None, None, Some("gool")),
            vec!["gool", "wireguard", "masque"]
        );
        assert_eq!(chain_outer_budget_ms("masque"), 50_000);
        assert_eq!(chain_outer_budget_ms("wireguard"), 40_000);
        assert_eq!(chain_outer_budget_ms("gool"), 60_000);
        assert_eq!(chain_outer_label("gool"), "WoW");
    }

    #[test]
    fn socks_lan_listen_interface() {
        let local = render_config(&settings(), &params(false), RUNG_A, false);
        assert_eq!(local["ListenInterface"], json!("127.0.0.1"));
        assert!(local.get("LocalHttpProxyPort").is_none());
        assert_eq!(local["InproxyEnabled"], json!(false));
        let mut shared = params(false);
        shared.lan_sharing = true;
        let lan = render_config(&settings(), &shared, RUNG_A, false);
        assert_eq!(lan["ListenInterface"], json!("any"));
        assert!(lan.get("LocalHttpProxyPort").is_some());
    }
}

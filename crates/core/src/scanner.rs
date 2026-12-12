//! Endpoint-scanner completeness: the pure logic behind the Scanner
//! screen, the Warp Setting endpoint scanner, and gateway-cache
//! discovery.
//!
//! Before this module the settings existed in the UI and in
//! [`CoreConfig`] but three of them never reached the engine:
//! `warp_scanner_mode` (Ptech pool), `scan_cidrs` / `scan_ports`, and
//! `endpoint_discovery` (gateway cache vs fresh scan — the supervisor
//! hardcoded `AETHER_QUICK_RECONNECT=0`, so "cache" could never
//! happen). The env names/semantics below are read from the vendored
//! engine source (`third_party/aether/src/wireguard.rs`,
//! `prober.rs`, `lib.rs::want_quick_reconnect`), not invented:
//!
//! - `AETHER_PTECH_SCAN` — presence-only flag; when set the prober
//!   expands only [`PTECH_CIDRS_V4`] / [`PTECH_CIDRS_V6`].
//! - `AETHER_SCAN_CIDRS_V4` / `AETHER_SCAN_CIDRS_V6` — comma lists
//!   that override the Ptech pool per family (checked first). An
//!   empty list would override with *nothing*, so empty families are
//!   never emitted.
//! - `AETHER_WG_PORTS` — comma list replacing the built-in WG ports.
//! - `AETHER_QUICK_RECONNECT=1|0` — reuse the saved gateway ring
//!   (`aether-lastconn.toml` beside the identity) before scanning,
//!   or always scan fresh. Either value also suppresses the
//!   engine's interactive prompt, which a service must never hit.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::{
    CoreConfig, IpVersion, MasqueTransport, ObfuscationProfile, Protocol, ScanMode,
    WarpScannerMode,
};

/// Ptech IPv4 pool (engine `PTECH_CIDRS_V4`): 7 × /24.
pub const PTECH_CIDRS_V4: [&str; 7] = [
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
];

/// Ptech IPv6 pool (engine `PTECH_CIDRS_V6`): 2 × /48.
pub const PTECH_CIDRS_V6: [&str; 2] = ["2606:4700:d0::/48", "2606:4700:d1::/48"];

/// Built-in WireGuard scan ports, head of the engine list
/// (`WG_PORTS`); the primary sweep port leads.
pub const WG_PRIMARY_PORTS: [u16; 4] = [2408, 500, 1701, 4500];

/// Upper bounds so a pasted list cannot make the engine scan the
/// internet or the IPC frame balloon.
pub const MAX_SCAN_CIDRS: usize = 64;
pub const MAX_SCAN_PORTS: usize = 64;

/// Gateway-cache behaviour (Android `endpoint_discovery`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EndpointDiscovery {
    /// Verify saved gateways first, scan only if none answer.
    #[default]
    Cache,
    /// Ignore saved gateways; scan on every connect.
    Fresh,
}

impl EndpointDiscovery {
    pub fn wire_name(self) -> &'static str {
        match self {
            EndpointDiscovery::Cache => "cache",
            EndpointDiscovery::Fresh => "fresh",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<EndpointDiscovery> {
        match name.trim().to_ascii_lowercase().as_str() {
            "cache" | "cached" | "quick" | "quick_reconnect" => {
                Some(EndpointDiscovery::Cache)
            }
            "fresh" | "rescan" | "scan" => Some(EndpointDiscovery::Fresh),
            _ => None,
        }
    }

    /// `AETHER_QUICK_RECONNECT` value. Always emitted (never left
    /// unset): unset makes the engine prompt on stdin.
    pub fn quick_reconnect_env(self) -> &'static str {
        match self {
            EndpointDiscovery::Cache => "1",
            EndpointDiscovery::Fresh => "0",
        }
    }
}

impl ScanMode {
    pub const ALL: [ScanMode; 5] = [
        ScanMode::Turbo,
        ScanMode::Balanced,
        ScanMode::Thorough,
        ScanMode::Verified,
        ScanMode::Ironclad,
    ];

    /// Parse a settings/engine scan-mode string. `stealth` is the UI
    /// name for the engine's `verified` mode (`--stealth` alias in
    /// the engine CLI), so both spellings land on the same mode.
    pub fn from_wire_name(name: &str) -> Option<ScanMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "turbo" => Some(ScanMode::Turbo),
            "balanced" => Some(ScanMode::Balanced),
            "thorough" => Some(ScanMode::Thorough),
            "verified" | "stealth" => Some(ScanMode::Verified),
            "ironclad" => Some(ScanMode::Ironclad),
            _ => None,
        }
    }
}

impl IpVersion {
    pub fn from_wire_name(name: &str) -> Option<IpVersion> {
        match name.trim().to_ascii_lowercase().as_str() {
            "v4" | "ipv4" | "4" => Some(IpVersion::V4),
            "v6" | "ipv6" | "6" => Some(IpVersion::V6),
            "both" | "all" | "dual" => Some(IpVersion::Both),
            _ => None,
        }
    }

    pub fn want_v4(self) -> bool {
        matches!(self, IpVersion::V4 | IpVersion::Both)
    }

    pub fn want_v6(self) -> bool {
        matches!(self, IpVersion::V6 | IpVersion::Both)
    }
}

impl WarpScannerMode {
    pub fn wire_name(self) -> &'static str {
        match self {
            WarpScannerMode::Normal => "normal",
            WarpScannerMode::PtechIpv4 => "ptech-ipv4",
            WarpScannerMode::PtechIpv6 => "ptech-ipv6",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<WarpScannerMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "normal" | "off" => Some(WarpScannerMode::Normal),
            "ptech-ipv4" | "ptech_ipv4" | "ptech" => Some(WarpScannerMode::PtechIpv4),
            "ptech-ipv6" | "ptech_ipv6" => Some(WarpScannerMode::PtechIpv6),
            _ => None,
        }
    }
}

/// Normalise one scanner CIDR: parse `addr/prefix` (bare address =
/// host route), mask off host bits so `162.159.192.9/24` and
/// `162.159.192.0/24` dedupe to the same network, and render
/// canonically. Returns `(is_v6, "addr/prefix")`.
pub fn normalize_cidr(raw: &str) -> Result<(bool, String), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("scanner CIDR must not be empty".to_string());
    }
    let (addr_text, prefix_text) = match raw.split_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (raw, None),
    };
    let addr: IpAddr = addr_text
        .parse()
        .map_err(|_| format!("scanner CIDR {raw:?} is not an IP address or CIDR"))?;
    let max_prefix: u32 = if addr.is_ipv6() { 128 } else { 32 };
    let prefix: u32 = match prefix_text {
        Some(text) => text
            .parse()
            .map_err(|_| format!("scanner CIDR {raw:?} has a non-numeric prefix"))?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(format!(
            "scanner CIDR {raw:?} prefix /{prefix} exceeds /{max_prefix}"
        ));
    }
    let masked: IpAddr = match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(std::net::Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(std::net::Ipv6Addr::from(bits & mask))
        }
    };
    Ok((addr.is_ipv6(), format!("{masked}/{prefix}")))
}

/// Split + normalise + dedupe the configured scanner CIDRs into the
/// per-family lists the engine env vars take. Order is preserved
/// (first occurrence wins) because the prober samples in list order.
pub fn split_scan_cidrs(cidrs: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    if cidrs.len() > MAX_SCAN_CIDRS {
        return Err(format!(
            "too many scanner CIDRs ({} > {MAX_SCAN_CIDRS})",
            cidrs.len()
        ));
    }
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    for raw in cidrs {
        // Settings editors produce comma/space/newline separated text;
        // accept that shape inside one entry too.
        for piece in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            if piece.is_empty() {
                continue;
            }
            let (is_v6, normalized) = normalize_cidr(piece)?;
            let list = if is_v6 { &mut v6 } else { &mut v4 };
            if !list.contains(&normalized) {
                list.push(normalized);
            }
        }
    }
    if v4.len() + v6.len() > MAX_SCAN_CIDRS {
        return Err(format!("too many scanner CIDRs (> {MAX_SCAN_CIDRS})"));
    }
    Ok((v4, v6))
}

/// Normalise scanner ports: reject 0, dedupe preserving order (the
/// head of the list is the primary sweep port, so do not sort).
pub fn normalize_scan_ports(ports: &[u16]) -> Result<Vec<u16>, String> {
    if ports.len() > MAX_SCAN_PORTS {
        return Err(format!(
            "too many scanner ports ({} > {MAX_SCAN_PORTS})",
            ports.len()
        ));
    }
    let mut out: Vec<u16> = Vec::new();
    for port in ports {
        if *port == 0 {
            return Err("scanner port must not be 0".to_string());
        }
        if !out.contains(port) {
            out.push(*port);
        }
    }
    Ok(out)
}

/// Parse a settings-editor port list (`"2408, 500 1701"`).
pub fn parse_scan_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    for piece in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        if piece.is_empty() {
            continue;
        }
        let port: u16 = piece
            .parse()
            .map_err(|_| format!("scanner port {piece:?} is not a port number"))?;
        ports.push(port);
    }
    normalize_scan_ports(&ports)
}

/// Validate a manually pinned endpoint. The engine parses pins as
/// `SocketAddr` (`parse_endpoint` / `p.parse::<SocketAddr>()` in
/// `third_party/aether/src/lib.rs`): a bare IP is refused ("the port
/// is required") and a hostname dies as "bad peer address", in both
/// cases only after the sidecar starts. Reject both here, at config
/// validation time, with the `IP:port` shape the UI placeholder
/// promises. Returns the canonical `SocketAddr` rendering.
pub fn validate_manual_endpoint(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("manual endpoint must not be empty".to_string());
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("manual endpoint {value:?} contains whitespace"));
    }
    match value.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.port() != 0 => Ok(addr.to_string()),
        Ok(_) => Err(format!("manual endpoint {value:?} port must not be 0")),
        Err(_) => Err(format!(
            "manual endpoint {value:?} must be IP:port or [IPv6]:port \
             (the engine does not resolve hostnames or default the port)"
        )),
    }
}

/// Validate the manual outer/inner pin pair for a nested method
/// (WoW / MiM). The engine rejects two hops on the same edge IP
/// (`WiwEndpoints::checked`: "the two hops need separate edges"),
/// again only after spawn; catch it here. `Ok(())` when either pin
/// is unset (the unset hop is scanned / chosen by the engine —
/// blank inner does *not* mean "same as outer").
pub fn validate_nested_endpoints(
    outer: Option<&str>,
    inner: Option<&str>,
) -> Result<(), String> {
    let parse = |label: &str, value: Option<&str>| -> Result<Option<std::net::SocketAddr>, String> {
        match value.map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => validate_manual_endpoint(v)
                .map_err(|e| format!("{label}: {e}"))
                .and_then(|canonical| {
                    canonical
                        .parse::<std::net::SocketAddr>()
                        .map(Some)
                        .map_err(|_| format!("{label}: {v:?} is not IP:port"))
                }),
        }
    };
    let outer = parse("manual_endpoint", outer)?;
    let inner = parse("manual_inner_endpoint", inner)?;
    if let (Some(outer), Some(inner)) = (outer, inner) {
        if outer.ip() == inner.ip() {
            return Err(format!(
                "manual outer and inner endpoints both point at {}; \
                 the two hops need separate edges",
                outer.ip()
            ));
        }
    }
    Ok(())
}

/// The scanner decision for one connect, resolved from the config.
/// `to_aether_env` emits exactly this; the UI/service can also log it
/// so "which pool/families did we scan" is answerable from logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPlan {
    /// False for non-WARP methods: their engines do their own
    /// discovery and must not receive WARP scanner env.
    pub applies: bool,
    /// Address families actually scanned after MASQUE/Ptech rules.
    pub ip_version: IpVersion,
    /// Emit `AETHER_PTECH_SCAN=1` (Ptech pool instead of built-ins).
    pub use_ptech_pool: bool,
    /// Custom CIDR overrides per family; empty = no override (the
    /// engine would treat an emitted empty list as "scan nothing").
    pub cidrs_v4: Vec<String>,
    pub cidrs_v6: Vec<String>,
    /// Custom WG ports; empty = engine built-ins.
    pub ports: Vec<u16>,
    /// Saved gateways are tried before scanning.
    pub use_gateway_cache: bool,
    /// A manual endpoint is pinned: the engine skips scanning (and
    /// the gateway cache) entirely.
    pub manual_endpoint_pinned: bool,
    /// A manual inner endpoint is pinned (WoW/MiM second hop).
    pub manual_inner_endpoint_pinned: bool,
    /// Supervisor readiness bound for this connect, seconds
    /// ([`readiness_budget_secs`]).
    pub readiness_budget_secs: u64,
}

impl ScanPlan {
    /// One-line human summary for the service log.
    pub fn describe(&self) -> String {
        if !self.applies {
            return "scanner: not a WARP method, engine discovery".to_string();
        }
        if self.manual_endpoint_pinned {
            return "scanner: manual endpoint pinned, scan skipped".to_string();
        }
        let pool = if !self.cidrs_v4.is_empty() || !self.cidrs_v6.is_empty() {
            "custom CIDRs"
        } else if self.use_ptech_pool {
            "Ptech pool"
        } else {
            "engine CIDRs"
        };
        format!(
            "scanner: {pool}, ip={}, gateway_cache={}, readiness_budget={}s",
            self.ip_version.wire_name(),
            if self.use_gateway_cache { "on" } else { "off (fresh)" },
            self.readiness_budget_secs
        )
    }
}

/// Resolve the scan plan. Family rules (Android Warp Setting):
/// MASQUE is always IPv4; Ptech-ipv6 scans only the v6 /48s and is
/// WireGuard/WoW-only (MASQUE stays on the v4 pool); Ptech-ipv4
/// makes the full pool available subject to the Scanner screen's IP
/// version. Custom CIDRs override the pool per family in the engine,
/// so the Ptech flag is still emitted for the other family.
pub fn plan_scan(config: &CoreConfig) -> Result<ScanPlan, String> {
    let (cidrs_v4, cidrs_v6) = split_scan_cidrs(&config.scan_cidrs)?;
    let ports = normalize_scan_ports(&config.scan_ports)?;
    let applies = config.protocol.is_warp_family();
    let ip_version = if config.protocol == Protocol::Masque {
        IpVersion::V4
    } else if applies && config.warp_scanner_mode == WarpScannerMode::PtechIpv6 {
        IpVersion::V6
    } else {
        config.ip_version
    };
    Ok(ScanPlan {
        applies,
        ip_version,
        use_ptech_pool: applies && config.warp_scanner_mode != WarpScannerMode::Normal,
        cidrs_v4,
        cidrs_v6,
        ports,
        use_gateway_cache: config.endpoint_discovery == EndpointDiscovery::Cache,
        manual_endpoint_pinned: config
            .manual_endpoint
            .as_deref()
            .map(str::trim)
            .is_some_and(|v| !v.is_empty()),
        manual_inner_endpoint_pinned: config
            .manual_inner_endpoint
            .as_deref()
            .map(str::trim)
            .is_some_and(|v| !v.is_empty()),
        readiness_budget_secs: readiness_budget_secs(config),
    })
}

/// Engine overall scan deadline (seconds) for one endpoint hunt,
/// mirrored from the vendored strategies so the supervisor does not
/// declare failure mid-scan: MASQUE `prober::ScanMode::strategy`,
/// WireGuard/WoW `wg_prober::WgScanMode::strategy`. Thorough
/// (250/300 s) and Ironclad (180 s) already exceed a flat 180 s
/// readiness deadline before tunnel setup even starts.
pub fn scan_deadline_secs(protocol: Protocol, mode: ScanMode) -> u64 {
    match (protocol, mode) {
        (Protocol::Masque, ScanMode::Turbo) => 45,
        (Protocol::Masque, ScanMode::Balanced) => 120,
        (Protocol::Masque, ScanMode::Thorough) => 300,
        (Protocol::Masque, ScanMode::Verified) => 60,
        (Protocol::Masque, ScanMode::Ironclad) => 180,
        (_, ScanMode::Turbo) => 30,
        (_, ScanMode::Balanced) => 80,
        (_, ScanMode::Thorough) => 250,
        (_, ScanMode::Verified) => 60,
        (_, ScanMode::Ironclad) => 180,
    }
}

/// Obfuscation profiles the engine tries, in order, for plain
/// WireGuard (`wg_profile_candidates`): the configured profile,
/// then balanced/aggressive/light/off, deduplicated. Each is a
/// full endpoint hunt, so this order also sizes the readiness
/// budget. (The `retry_obfuscation_profiles` UI toggle has no
/// `CoreConfig` field yet; until it does, the engine default —
/// retry on — is what runs, and this order is the truth.)
pub fn profile_retry_order(primary: ObfuscationProfile) -> Vec<ObfuscationProfile> {
    let mut order = vec![primary];
    for fallback in [
        ObfuscationProfile::Balanced,
        ObfuscationProfile::Aggressive,
        ObfuscationProfile::Light,
        ObfuscationProfile::Off,
    ] {
        if !order.contains(&fallback) {
            order.push(fallback);
        }
    }
    order
}

/// Supervisor readiness bound (seconds) for one WARP-family
/// connect: how long the sidecar may stay unproven before the
/// session is honestly `Failed`. Sized from the engine's own
/// behaviour, capped so a hopeless network still fails in bounded
/// time (the engine itself rescans forever):
///
/// - plain WG: one hunt per obfuscation profile in
///   [`profile_retry_order`] (scan component capped at 480 s);
/// - plain MASQUE over H3: the hunt, plus the engine's H3→H2
///   fallback hunt of the same candidates; H2: one hunt;
/// - WoW: one hunt for both hops (primary profile only, no
///   profile retry in `run_gool`), plus inner-tunnel setup;
/// - MiM: one outer hunt (no H3 fallback in `run_mim`), plus
///   inner-hop setup;
/// - gateway cache (plain WG/MASQUE only): verifying the saved
///   ring precedes any scan;
/// - manual pins skip the scan they pin; a forced WG peer is
///   still verified once per profile (10 s each upstream).
pub fn readiness_budget_secs(config: &CoreConfig) -> u64 {
    const SETUP_SECS: u64 = 45;
    const CACHE_VERIFY_SECS: u64 = 30;
    const INNER_SETUP_SECS: u64 = 60;
    const MAX_BUDGET_SECS: u64 = 660;
    if !config.protocol.is_warp_family() {
        return 180;
    }
    let pinned = |value: &Option<String>| {
        value.as_deref().map(str::trim).is_some_and(|v| !v.is_empty())
    };
    let outer_pinned = pinned(&config.manual_endpoint);
    let inner_pinned = pinned(&config.manual_inner_endpoint);
    let nested = config.protocol == Protocol::Wow
        || (config.protocol == Protocol::Masque && config.mim);
    let deadline = scan_deadline_secs(config.protocol, config.scan_mode);
    let budget = if outer_pinned && (!nested || inner_pinned) {
        // No scan at all: forced-peer verification + tunnel setup.
        120
    } else if outer_pinned {
        // One hop pinned, the other still scanned/chosen.
        deadline + SETUP_SECS + INNER_SETUP_SECS
    } else {
        let cache = if config.endpoint_discovery == EndpointDiscovery::Cache
            && !nested
        {
            CACHE_VERIFY_SECS
        } else {
            0
        };
        let scan = match config.protocol {
            Protocol::WireGuard => {
                let attempts = profile_retry_order(config.obfuscation_profile).len() as u64;
                (deadline * attempts).min(480)
            }
            Protocol::Masque if config.mim => deadline + INNER_SETUP_SECS,
            Protocol::Masque => {
                if config.masque_transport == MasqueTransport::Http3 {
                    deadline * 2
                } else {
                    deadline
                }
            }
            // WoW: single hunt, both hops.
            _ => deadline + INNER_SETUP_SECS,
        };
        scan + cache + SETUP_SECS
    };
    budget.clamp(90, MAX_BUDGET_SECS)
}

/// TLS fingerprint env for a `tls_curve_preset` name, as
/// `(AETHER_TLS_GROUPS, AETHER_TLS_CIPHERS)`. The preset *names*
/// ("chrome"/"compatibility") are not valid BoringSSL group or
/// cipher lists — passing them through verbatim makes the engine's
/// `check_tls_options` refuse to start. Chrome mirrors the
/// engine's own `CHROME_GROUPS`/`CHROME_CIPHERS`; compatibility is
/// the UI's "P-256 and X25519 only". An explicit group list
/// (`X25519:P-256`) is honoured as groups with Chrome ciphers;
/// anything else returns `None` (leave the engine default rather
/// than crash the sidecar on a restored-backup value).
pub fn tls_preset_env(preset: &str) -> Option<(String, String)> {
    const CHROME_GROUPS: &str = "P-256:X25519:P-384";
    const CHROME_CIPHERS: &str = "ALL:!aPSK:!ECDSA+SHA1:!3DES";
    match preset.trim().to_ascii_lowercase().as_str() {
        "" | "chrome" => Some((CHROME_GROUPS.to_string(), CHROME_CIPHERS.to_string())),
        "compatibility" | "compat" => {
            Some(("P-256:X25519".to_string(), CHROME_CIPHERS.to_string()))
        }
        other if other.contains(':')
            && other
                .split(':')
                .all(|g| matches!(g, "x25519" | "p-256" | "p-384" | "p-521" | "x448")) =>
        {
            // Preserve the user's ordering/casing style canonically.
            let groups = other
                .split(':')
                .map(|g| match g {
                    "x25519" => "X25519",
                    "x448" => "X448",
                    "p-256" => "P-256",
                    "p-384" => "P-384",
                    _ => "P-521",
                })
                .collect::<Vec<_>>()
                .join(":");
            Some((groups, CHROME_CIPHERS.to_string()))
        }
        _ => None,
    }
}

/// Mixed-case rendering of the default MASQUE SNI
/// (`www.cloudflare.com`, engine `DEFAULT_MASQUE_SNI`) for the
/// `mixed_case_sni` toggle: SNI is case-insensitive, the engine's
/// domain check accepts it, and only the TLS name changes (the
/// CONNECT authority stays put). Deterministic so logs/tests are
/// stable; applied via `AETHER_MASQUE_SNI`.
pub fn mixed_case_sni() -> &'static str {
    "WwW.ClOuDfLaRe.CoM"
}

/// Engine MTU floor: `AETHER_WG_MTU` / `AETHER_MASQUE_MTU` values
/// outside 576..=1500 are silently ignored upstream, so a user MTU
/// of e.g. 400 would quietly run at the engine default instead.
/// Clamp into the honoured range.
pub fn engine_mtu(user_mtu: u16) -> u16 {
    user_mtu.clamp(576, 1500)
}

/// WoW outer-leg MTU. The inner WG leg is fixed at 1200 upstream
/// (`INNER_MTU`) and its packets ride inside the outer leg, so an
/// outer MTU below the engine's 1280 tunnel default squeezes the
/// inner hop; never go below it for WoW.
pub fn wow_outer_mtu(user_mtu: u16) -> u16 {
    engine_mtu(user_mtu).max(1280)
}

/// Effective inner-hop MTU for a nested method given the outer
/// MTU: capped at the engine's 1200 inner default, and at least
/// ~80 bytes under the outer MTU for the inner WG/UDP/IP headers.
pub fn nested_inner_mtu(outer_mtu: u16) -> u16 {
    outer_mtu.saturating_sub(80).clamp(576, 1200)
}

/// A parsed custom V2Ray-style exit config (the Warp Setting
/// "Exit-Node" field). Parsing/validation only: there is no
/// `CoreConfig` field carrying this to the service yet, so nothing
/// dials it — this is the checked shape that wiring will consume,
/// and it rejects what the UI regex alone would wave through
/// (empty host, port 0/out of range, whitespace).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomExit {
    /// Lowercase scheme: vless/vmess/trojan/ss/socks5/hysteria2.
    pub scheme: String,
    /// Server host when the URI carries one in the clear
    /// (`vmess://` payloads are base64 JSON, so `None` there).
    pub host: Option<String>,
    pub port: Option<u16>,
}

pub fn parse_custom_exit(raw: &str) -> Result<CustomExit, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("custom exit config must not be empty".to_string());
    }
    if value.chars().any(char::is_whitespace) {
        return Err("custom exit config contains whitespace".to_string());
    }
    let (scheme_raw, rest) = value
        .split_once("://")
        .ok_or_else(|| "custom exit config must be a scheme:// URI".to_string())?;
    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "ss" => "ss",
        "socks" | "socks5" => "socks5",
        "hysteria2" | "hy2" => "hysteria2",
        other => return Err(format!("unsupported custom exit scheme {other:?}")),
    }
    .to_string();
    if rest.is_empty() {
        return Err("custom exit config has no server part".to_string());
    }
    if scheme == "vmess" {
        // Opaque base64 JSON payload; host/port are inside it.
        return Ok(CustomExit { scheme, host: None, port: None });
    }
    // authority = [user@]host[:port], up to / ? or #.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    if hostport.is_empty() {
        return Err("custom exit config has an empty host".to_string());
    }
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "custom exit config has an unclosed '['".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(text) => Some(parse_exit_port(text)?),
            None if tail.is_empty() => None,
            None => return Err("custom exit config has trailing junk after ']'".to_string()),
        };
        (host.to_string(), port)
    } else if let Some((host, text)) = hostport.rsplit_once(':') {
        (host.to_string(), Some(parse_exit_port(text)?))
    } else {
        (hostport.to_string(), None)
    };
    if host.is_empty() {
        return Err("custom exit config has an empty host".to_string());
    }
    Ok(CustomExit { scheme, host: Some(host), port })
}

fn parse_exit_port(text: &str) -> Result<u16, String> {
    let port: u32 = text
        .parse()
        .map_err(|_| format!("custom exit port {text:?} is not a number"))?;
    if port == 0 || port > 65535 {
        return Err(format!("custom exit port {port} is outside 1..=65535"));
    }
    Ok(port as u16)
}

/// Gateway-cache file name the engine derives beside an identity
/// file (`aether.toml` → `aether-lastconn.toml`,
/// `aether-masque.toml` → `aether-masque-lastconn.toml`; engine
/// `derive_sibling_path(base, "lastconn")`).
pub fn gateway_cache_file_name(identity_file: &str) -> String {
    match identity_file.rfind('.') {
        Some(dot) if dot > 0 => {
            format!("{}-lastconn{}", &identity_file[..dot], &identity_file[dot..])
        }
        _ => format!("{identity_file}-lastconn"),
    }
}

/// True for any engine gateway-cache file (including team-scoped
/// siblings like `aether-team-x-lastconn.toml`), so clearing the
/// cache cannot miss a variant — and cannot delete an identity.
pub fn is_gateway_cache_file(name: &str) -> bool {
    name.ends_with("-lastconn.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(protocol: Protocol) -> CoreConfig {
        CoreConfig {
            protocol,
            ..CoreConfig::default()
        }
    }

    #[test]
    fn wire_names_round_trip_and_stealth_alias() {
        for mode in ScanMode::ALL {
            assert_eq!(ScanMode::from_wire_name(mode.wire_name()), Some(mode));
        }
        assert_eq!(ScanMode::from_wire_name("stealth"), Some(ScanMode::Verified));
        assert_eq!(ScanMode::from_wire_name("bogus"), None);
        assert_eq!(IpVersion::from_wire_name("ipv6"), Some(IpVersion::V6));
        assert_eq!(
            WarpScannerMode::from_wire_name("ptech-ipv6"),
            Some(WarpScannerMode::PtechIpv6)
        );
        assert_eq!(
            EndpointDiscovery::from_wire_name("fresh"),
            Some(EndpointDiscovery::Fresh)
        );
        assert_eq!(EndpointDiscovery::Cache.quick_reconnect_env(), "1");
        assert_eq!(EndpointDiscovery::Fresh.quick_reconnect_env(), "0");
    }

    #[test]
    fn cidr_normalisation_masks_and_dedupes() {
        let (v4, v6) = split_scan_cidrs(&[
            "162.159.192.9/24, 162.159.192.0/24".to_string(),
            "188.114.96.1".to_string(),
            "2606:4700:d0::1234/48".to_string(),
        ])
        .unwrap();
        assert_eq!(v4, vec!["162.159.192.0/24", "188.114.96.1/32"]);
        assert_eq!(v6, vec!["2606:4700:d0::/48"]);
        assert!(split_scan_cidrs(&["10.0.0.0/33".to_string()]).is_err());
        assert!(split_scan_cidrs(&["not-an-ip/24".to_string()]).is_err());
        assert!(split_scan_cidrs(&["::1/129".to_string()]).is_err());
    }

    #[test]
    fn ports_dedupe_preserving_primary_order() {
        assert_eq!(
            parse_scan_ports("2408, 500 2408;1701").unwrap(),
            vec![2408, 500, 1701]
        );
        assert!(parse_scan_ports("0").is_err());
        assert!(parse_scan_ports("99999").is_err());
        assert!(normalize_scan_ports(&[0]).is_err());
    }

    #[test]
    fn manual_endpoint_validation() {
        assert!(validate_manual_endpoint("162.159.192.1:2408").is_ok());
        assert!(validate_manual_endpoint("[2606:4700::1]:443").is_ok());
        // The engine parses pins as SocketAddr: bare IPs and
        // hostnames die after spawn, so they die here instead.
        assert!(validate_manual_endpoint("162.159.192.1").is_err());
        assert!(validate_manual_endpoint("edge.example.com:443").is_err());
        assert!(validate_manual_endpoint("162.159.192.1:0").is_err());
        assert!(validate_manual_endpoint("host:0").is_err());
        assert!(validate_manual_endpoint("host:99999").is_err());
        assert!(validate_manual_endpoint("ho st:443").is_err());
        assert!(validate_manual_endpoint("justahost").is_err());
        assert!(validate_manual_endpoint("").is_err());
    }

    #[test]
    fn plan_family_rules() {
        // Default: WG + Ptech-ipv4 + both families + gateway cache.
        let plan = plan_scan(&cfg(Protocol::WireGuard)).unwrap();
        assert!(plan.applies && plan.use_ptech_pool && plan.use_gateway_cache);
        assert_eq!(plan.ip_version, IpVersion::Both);

        // Ptech-ipv6 forces v6 for WG/WoW…
        let mut c = cfg(Protocol::Wow);
        c.warp_scanner_mode = WarpScannerMode::PtechIpv6;
        assert_eq!(plan_scan(&c).unwrap().ip_version, IpVersion::V6);
        // …but MASQUE stays v4 (on the Ptech v4 pool).
        let mut c = cfg(Protocol::Masque);
        c.warp_scanner_mode = WarpScannerMode::PtechIpv6;
        let plan = plan_scan(&c).unwrap();
        assert_eq!(plan.ip_version, IpVersion::V4);
        assert!(plan.use_ptech_pool);

        // Normal = engine CIDRs, no Ptech flag; fresh = no cache.
        let mut c = cfg(Protocol::WireGuard);
        c.warp_scanner_mode = WarpScannerMode::Normal;
        c.endpoint_discovery = EndpointDiscovery::Fresh;
        let plan = plan_scan(&c).unwrap();
        assert!(!plan.use_ptech_pool && !plan.use_gateway_cache);

        // Non-WARP methods never get WARP scanner env.
        let plan = plan_scan(&cfg(Protocol::Tor)).unwrap();
        assert!(!plan.applies && !plan.use_ptech_pool);
    }

    #[test]
    fn gateway_cache_names() {
        assert_eq!(gateway_cache_file_name("aether.toml"), "aether-lastconn.toml");
        assert_eq!(
            gateway_cache_file_name("aether-masque.toml"),
            "aether-masque-lastconn.toml"
        );
        assert!(is_gateway_cache_file("aether-team-x-lastconn.toml"));
        assert!(!is_gateway_cache_file("aether.toml"));
        assert!(!is_gateway_cache_file("aether-masque.toml"));
    }

    #[test]
    fn nested_pins_reject_same_edge() {
        assert!(validate_nested_endpoints(
            Some("162.159.192.1:2408"),
            Some("188.114.96.1:2408")
        )
        .is_ok());
        assert!(validate_nested_endpoints(
            Some("162.159.192.1:2408"),
            Some("162.159.192.1:443")
        )
        .is_err());
        assert!(validate_nested_endpoints(None, Some("188.114.96.1:2408")).is_ok());
        assert!(validate_nested_endpoints(Some("host:2408"), None).is_err());
    }

    #[test]
    fn readiness_budgets_cover_engine_scans() {
        // Balanced WG (default): 4 profile hunts x 80s, capped
        // scan 320 + cache verify 30 + setup 45. The old flat
        // 180s killed this mid-retry.
        assert_eq!(readiness_budget_secs(&cfg(Protocol::WireGuard)), 395);
        // Thorough MASQUE H2: single 300s hunt + cache + setup.
        let mut c = cfg(Protocol::Masque);
        c.scan_mode = ScanMode::Thorough;
        assert_eq!(readiness_budget_secs(&c), 375);
        // H3 adds the fallback hunt; capped at 660.
        c.masque_transport = MasqueTransport::Http3;
        assert_eq!(readiness_budget_secs(&c), 660);
        // Ironclad WG: scan capped at 480.
        let mut c = cfg(Protocol::WireGuard);
        c.scan_mode = ScanMode::Ironclad;
        assert_eq!(readiness_budget_secs(&c), 555);
        // Manual pin: no scan, short bound.
        let mut c = cfg(Protocol::WireGuard);
        c.manual_endpoint = Some("162.159.192.1:2408".to_string());
        assert_eq!(readiness_budget_secs(&c), 120);
        // WoW balanced: one 80s hunt + inner setup + setup, no
        // gateway-cache allowance (nested methods do not reuse it).
        assert_eq!(readiness_budget_secs(&cfg(Protocol::Wow)), 185);
        // Fresh discovery drops the cache allowance.
        let mut c = cfg(Protocol::Masque);
        c.endpoint_discovery = EndpointDiscovery::Fresh;
        assert_eq!(readiness_budget_secs(&c), 165);
        // Plan carries the same budget.
        assert_eq!(
            plan_scan(&cfg(Protocol::WireGuard)).unwrap().readiness_budget_secs,
            395
        );
    }

    #[test]
    fn profile_retry_order_matches_engine() {
        assert_eq!(
            profile_retry_order(ObfuscationProfile::Balanced),
            vec![
                ObfuscationProfile::Balanced,
                ObfuscationProfile::Aggressive,
                ObfuscationProfile::Light,
                ObfuscationProfile::Off,
            ]
        );
        // Firewall/GFW are not in the fallback list: 5 attempts.
        assert_eq!(profile_retry_order(ObfuscationProfile::Gfw).len(), 5);
        assert_eq!(profile_retry_order(ObfuscationProfile::Off).len(), 4);
    }

    #[test]
    fn tls_presets_map_to_engine_lists() {
        let (groups, ciphers) = tls_preset_env("chrome").unwrap();
        assert_eq!(groups, "P-256:X25519:P-384");
        assert!(ciphers.starts_with("ALL:"));
        assert_eq!(tls_preset_env("compatibility").unwrap().0, "P-256:X25519");
        assert_eq!(tls_preset_env("x25519:p-256").unwrap().0, "X25519:P-256");
        // Bare unknown words must never reach BoringSSL.
        assert!(tls_preset_env("firefox").is_none());
        assert!(mixed_case_sni().eq_ignore_ascii_case("www.cloudflare.com"));
    }

    #[test]
    fn nested_mtu_rules() {
        assert_eq!(engine_mtu(400), 576);
        assert_eq!(engine_mtu(1440), 1440);
        assert_eq!(wow_outer_mtu(900), 1280);
        assert_eq!(wow_outer_mtu(1400), 1400);
        assert_eq!(nested_inner_mtu(1280), 1200);
        assert_eq!(nested_inner_mtu(1500), 1200);
        assert_eq!(nested_inner_mtu(1000), 920);
    }

    #[test]
    fn custom_exit_parsing() {
        let exit = parse_custom_exit("vless://uuid@exit.example.com:443?security=tls#node")
            .unwrap();
        assert_eq!(exit.scheme, "vless");
        assert_eq!(exit.host.as_deref(), Some("exit.example.com"));
        assert_eq!(exit.port, Some(443));
        let exit = parse_custom_exit("socks5://127.0.0.1:1080").unwrap();
        assert_eq!(exit.port, Some(1080));
        assert_eq!(parse_custom_exit("vmess://eyJ2IjoiMiJ9").unwrap().host, None);
        assert!(parse_custom_exit("vless://@ :443").is_err());
        assert!(parse_custom_exit("trojan://host:0").is_err());
        assert!(parse_custom_exit("trojan://host:99999").is_err());
        assert!(parse_custom_exit("http://host:80").is_err());
        assert!(parse_custom_exit("").is_err());
    }
}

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

use crate::config::{CoreConfig, IpVersion, Protocol, ScanMode, WarpScannerMode};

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

/// Validate a manually pinned endpoint: bare IP, `host:port`,
/// `ipv4:port`, or `[ipv6]:port`. Hostnames are allowed (the engine
/// resolves them); whitespace and out-of-range ports are not, since
/// either would make the engine silently fall back to scanning and
/// the user would believe their pin was honoured.
pub fn validate_manual_endpoint(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("manual endpoint must not be empty".to_string());
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("manual endpoint {value:?} contains whitespace"));
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(value.to_string());
    }
    let (host, port_text) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| format!("manual endpoint {value:?} has an unclosed '['"))?;
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("manual endpoint {value:?} needs :port after ']'"))?;
        (host, port)
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() => (host, port),
            _ => {
                return Err(format!(
                    "manual endpoint {value:?} must be an IP or host:port"
                ))
            }
        }
    };
    if host.is_empty() {
        return Err(format!("manual endpoint {value:?} has an empty host"));
    }
    let port: u32 = port_text
        .parse()
        .map_err(|_| format!("manual endpoint {value:?} has a non-numeric port"))?;
    if port == 0 || port > 65535 {
        return Err(format!(
            "manual endpoint {value:?} port {port} is outside 1..=65535"
        ));
    }
    Ok(value.to_string())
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
            "scanner: {pool}, ip={}, gateway_cache={}",
            self.ip_version.wire_name(),
            if self.use_gateway_cache { "on" } else { "off (fresh)" }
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
    })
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
        assert!(validate_manual_endpoint("162.159.192.1").is_ok());
        assert!(validate_manual_endpoint("[2606:4700::1]:443").is_ok());
        assert!(validate_manual_endpoint("edge.example.com:443").is_ok());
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
}

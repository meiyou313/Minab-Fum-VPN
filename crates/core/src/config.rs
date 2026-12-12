//! Connection configuration mirroring the Android settings inventory.
//!
//! Sources (upstream MSN-GUARD clone):
//! - `app/src/main/java/com/msnguard/vpn/CoreConfig.kt` — protocol names,
//!   SOCKS ports, scan modes, obfuscation, `AETHER_*` environment surface.
//! - `app/src/main/java/com/msnguard/vpn/MtuConfig.kt` — per-method MTU
//!   defaults and the legal range (68..=1500).
//!
//! This module is pure data + validation + projection onto the aether
//! engine's `AETHER_*` environment. It performs no I/O and never claims a
//! tunnel exists.

use serde::{Deserialize, Serialize};

use crate::dns_tunnel::DnsTunnelSettings;
use crate::foxy::FoxySettings;
use crate::lantern::LanternSettings;
use crate::psiphon::PsiphonSettings;
use crate::scanner::EndpointDiscovery;
use crate::shard::ShardSettings;
use crate::tor::TorSettings;

/// Internal SOCKS5 port the core publishes in VPN mode
/// (Android `CoreConfig.SOCKS_PORT`). The TUN bridge dials this port;
/// it is never user-facing.
pub const INTERNAL_SOCKS_PORT: u16 = 1819;
/// SOCKS port for the outer leg of a chained (Psiphon/Tor-over-WARP)
/// session (Android `CoreConfig.CHAIN_SOCKS_PORT`). Must differ from
/// [`INTERNAL_SOCKS_PORT`] because both listeners exist at once.
pub const CHAIN_SOCKS_PORT: u16 = 1820;
/// Default user-facing SOCKS port in proxy (SOCKS) tunnel mode
/// (Android `CoreConfig.DEFAULT_PROXY_PORT`, the v2rayNG/Nekobox
/// convention).
pub const DEFAULT_PROXY_PORT: u16 = 10808;
/// HTTP CONNECT port published when LAN sharing is on
/// (Android `CoreConfig.HTTP_PROXY_PORT`).
pub const HTTP_PROXY_PORT: u16 = 8080;
/// Legal MTU range from Android `MtuConfig` (IPv4 minimum .. Ethernet).
pub const MIN_MTU: u16 = 68;
pub const MAX_MTU: u16 = 1500;

/// Connection method. The seven code-evidenced Android methods plus
/// Lantern, which upstream promises in its README but has no Android
/// code yet (see PARITY.md §2.8); it exists here so the settings/UI
/// surface is complete, and its transport honestly returns
/// `NotImplemented` until an engine is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Masque,
    WireGuard,
    /// WARP-in-WARP ("WoW" in the UI, `gool` on the wire).
    Wow,
    Psiphon,
    Tor,
    Foxy,
    Shard,
    Lantern,
    /// DNS-tunnel family (11 README methods; settings carry the
    /// concrete method). Not an Android rail row; entered from
    /// the DNS tunnel screen.
    DnsTunnel,
}

impl Protocol {
    pub const ALL: [Protocol; 9] = [
        Protocol::Masque,
        Protocol::WireGuard,
        Protocol::Wow,
        Protocol::Psiphon,
        Protocol::Tor,
        Protocol::Foxy,
        Protocol::Shard,
        Protocol::Lantern,
        Protocol::DnsTunnel,
    ];

    /// Name the aether engine / Android preferences use for this method
    /// (`CoreConfig.env` writes it to `AETHER_PROTOCOL`).
    pub fn wire_name(self) -> &'static str {
        match self {
            Protocol::Masque => "masque",
            Protocol::WireGuard => "wireguard",
            Protocol::Wow => "gool",
            Protocol::Psiphon => "psiphon",
            Protocol::Tor => "tor",
            Protocol::Foxy => "foxy",
            Protocol::Shard => "shard",
            Protocol::Lantern => "lantern",
            Protocol::DnsTunnel => "dns_tunnel",
        }
    }

    /// Parse an Android/engine protocol string. Returns `None` for
    /// unknown names instead of silently defaulting (the engine's own
    /// parser defaults unknown values to MASQUE; the app layer must not
    /// hide a typo that way).
    pub fn from_wire_name(name: &str) -> Option<Protocol> {
        match name.trim().to_ascii_lowercase().as_str() {
            "masque" | "mim" => Some(Protocol::Masque),
            "wireguard" | "wg" => Some(Protocol::WireGuard),
            "gool" | "wow" | "warp-in-warp" | "warp_in_warp" | "wiw" => Some(Protocol::Wow),
            "psiphon" => Some(Protocol::Psiphon),
            "tor" => Some(Protocol::Tor),
            "foxy" => Some(Protocol::Foxy),
            "shard" => Some(Protocol::Shard),
            "lantern" => Some(Protocol::Lantern),
            "dns_tunnel" | "dnstunnel" | "dns-tunnel" => Some(Protocol::DnsTunnel),
            _ => None,
        }
    }

    /// Default TUN MTU for this method (Android `MtuConfig` defaults;
    /// Lantern has no Android row yet and takes the plain-TCP default).
    pub fn default_mtu(self) -> u16 {
        match self {
            Protocol::Masque => 1304,
            Protocol::WireGuard => 1440,
            Protocol::Wow => 1280,
            Protocol::Psiphon => 1500,
            Protocol::Tor => 1500,
            Protocol::Foxy => 1400,
            Protocol::Shard => 1500,
            Protocol::Lantern => 1500,
            // DNS tunnels carry small frames; TUN MTU stays modest.
            Protocol::DnsTunnel => 1280,
        }
    }

    /// True for the WARP-family methods carried by the aether engine's
    /// own transports (MASQUE / WireGuard / WoW).
    pub fn is_warp_family(self) -> bool {
        matches!(self, Protocol::Masque | Protocol::WireGuard | Protocol::Wow)
    }
}

impl Default for Protocol {
    /// Android falls back to WireGuard before the user picks anything
    /// (`CoreConfig.json`/`env`: `default_protocol` default
    /// `"wireguard"`).
    fn default() -> Self {
        Protocol::WireGuard
    }
}

/// Endpoint scan intensity (Android `default_scan_mode`, engine
/// `AETHER_SCAN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Turbo,
    #[default]
    Balanced,
    Thorough,
    Verified,
    Ironclad,
}

impl ScanMode {
    pub fn wire_name(self) -> &'static str {
        match self {
            ScanMode::Turbo => "turbo",
            ScanMode::Balanced => "balanced",
            ScanMode::Thorough => "thorough",
            ScanMode::Verified => "verified",
            ScanMode::Ironclad => "ironclad",
        }
    }
}

/// Which IP families the endpoint scanner samples (Android
/// `default_scan`, engine `AETHER_IP`). MASQUE is forced to IPv4 by
/// Android policy; see [`CoreConfig::effective_ip_version`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpVersion {
    V4,
    V6,
    #[default]
    Both,
}

impl IpVersion {
    pub fn wire_name(self) -> &'static str {
        match self {
            IpVersion::V4 => "v4",
            IpVersion::V6 => "v6",
            IpVersion::Both => "both",
        }
    }
}

/// How MASQUE is carried. Android hardcodes HTTP/2
/// (`AETHER_MASQUE_HTTP2=1`) because UDP/QUIC is killed on the target
/// carriers, so HTTP/2 is the default here too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MasqueTransport {
    #[default]
    Http2,
    Http3,
}

/// Obfuscation (aethernoize) profile, Android `obfuscation_profile` /
/// engine `AETHER_NOIZE`. Not applied to MASQUE-over-H2 (UDP-only
/// mechanism), matching Android.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ObfuscationProfile {
    Off,
    Light,
    #[default]
    Balanced,
    Aggressive,
    Firewall,
    Gfw,
}

impl ObfuscationProfile {
    pub fn wire_name(self) -> &'static str {
        match self {
            ObfuscationProfile::Off => "off",
            ObfuscationProfile::Light => "light",
            ObfuscationProfile::Balanced => "balanced",
            ObfuscationProfile::Aggressive => "aggressive",
            ObfuscationProfile::Firewall => "firewall",
            ObfuscationProfile::Gfw => "gfw",
        }
    }
}

/// Advanced obfuscation / TLS-shaping knobs from the Android settings
/// inventory (`tls_curve_preset`, `h2_fragmentation`, `mixed_case_sni`,
/// `wireguard_data_check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObfuscationAdvanced {
    /// TLS curve/cipher preset name (`AETHER_TLS_GROUPS` /
    /// `AETHER_TLS_CIPHERS`); Android default `"chrome"`.
    pub tls_curve_preset: String,
    /// HTTP/2 ClientHello fragmentation (Android default on).
    pub h2_fragmentation: bool,
    /// Randomise SNI casing (Android default off).
    pub mixed_case_sni: bool,
    /// Verify WireGuard carries real data before reporting connected
    /// (Android default on; the anti-fake-connected check).
    pub wireguard_data_check: bool,
}

impl Default for ObfuscationAdvanced {
    fn default() -> Self {
        ObfuscationAdvanced {
            tls_curve_preset: "chrome".to_string(),
            h2_fragmentation: true,
            mixed_case_sni: false,
            wireguard_data_check: true,
        }
    }
}

/// Per-method MTU overrides. `None` means "use the method default"
/// ([`Protocol::default_mtu`]), exactly like an unset Android
/// `mtu_<method>` preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MtuSettings {
    pub masque: Option<u16>,
    pub wireguard: Option<u16>,
    pub wow: Option<u16>,
    pub psiphon: Option<u16>,
    pub tor: Option<u16>,
    pub foxy: Option<u16>,
    pub shard: Option<u16>,
    pub lantern: Option<u16>,
    pub dns_tunnel: Option<u16>,
}

impl MtuSettings {
    pub fn get(&self, protocol: Protocol) -> u16 {
        let chosen = match protocol {
            Protocol::Masque => self.masque,
            Protocol::WireGuard => self.wireguard,
            Protocol::Wow => self.wow,
            Protocol::Psiphon => self.psiphon,
            Protocol::Tor => self.tor,
            Protocol::Foxy => self.foxy,
            Protocol::Shard => self.shard,
            Protocol::Lantern => self.lantern,
            Protocol::DnsTunnel => self.dns_tunnel,
        };
        chosen.unwrap_or_else(|| protocol.default_mtu())
    }

    pub fn validate(&self) -> Result<(), String> {
        for protocol in Protocol::ALL {
            let mtu = self.get(protocol);
            if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
                return Err(format!(
                    "MTU for {} is {mtu}, outside the legal range {MIN_MTU}..={MAX_MTU}",
                    protocol.wire_name()
                ));
            }
        }
        Ok(())
    }
}

/// Whether the session captures the whole device (Wintun adapter +
/// routes) or only publishes a local SOCKS5/HTTP proxy. Android keeps
/// both (`tunnelMode` / `proxyOnly` in CoreConfig) despite older docs
/// claiming proxy mode was removed — port the code, not the docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    #[default]
    Vpn,
    Socks,
}

/// WARP endpoint scanner candidate source (Android Warp Setting,
/// `warp_scanner_mode`; default `ptech-ipv4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WarpScannerMode {
    Normal,
    #[default]
    PtechIpv4,
    PtechIpv6,
}

/// Outer WARP transport for a chained session (Android
/// `chain_outer_mode` / `chain_outer_mode_tor`). Auto remembers the
/// last outer that worked (WG -> MASQUE -> WoW order upstream).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChainOuterMode {
    #[default]
    Auto,
    Masque,
    WireGuard,
    Wow,
}

impl ChainOuterMode {
    /// Concrete outer protocol; Auto resolves to the remembered
    /// winner when known, else WireGuard (first in upstream order).
    pub fn resolve(self, remembered: Option<Protocol>) -> Protocol {
        match self {
            ChainOuterMode::Masque => Protocol::Masque,
            ChainOuterMode::WireGuard => Protocol::WireGuard,
            ChainOuterMode::Wow => Protocol::Wow,
            ChainOuterMode::Auto => remembered
                .filter(|p| p.is_warp_family())
                .unwrap_or(Protocol::WireGuard),
        }
    }
}


/// Per-executable split tunneling mode (Android split-tunneling
/// screen: ALL / INCLUDE / EXCLUDE package sets; Windows maps
/// packages to executable paths). Enforcement is WFP app-id
/// filters in the service; see docs/connect-orchestration.md for
/// the honest limits (no callout driver, so this is not true
/// per-app routing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode {
    #[default]
    All,
    Include,
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SplitTunnelSettings {
    pub mode: SplitTunnelMode,
    /// Absolute executable paths (e.g. `C:\\Apps\\foo.exe`).
    pub apps: Vec<String>,
}

impl SplitTunnelSettings {
    pub fn validate(&self) -> Result<(), String> {
        for app in &self.apps {
            let app = app.trim();
            if app.is_empty() {
                return Err("split-tunnel app path must not be empty".to_string());
            }
            // WFP app-id derivation needs the real file path; a
            // relative path would silently match nothing.
            let absolute = app.len() >= 3
                && app.as_bytes()[1] == b':'
                && (app.as_bytes()[2] == b'\\' || app.as_bytes()[2] == b'/');
            if !absolute {
                return Err(format!(
                    "split-tunnel app path must be absolute (drive-letter path): {app}"
                ));
            }
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

/// Full connection configuration sent from the UI to the service in an
/// IPC `Connect` request. Every field has an Android-matching default
/// so a minimal `{}`-ish config from an older UI still deserialises.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    pub protocol: Protocol,
    pub scan_mode: ScanMode,
    pub ip_version: IpVersion,
    pub masque_transport: MasqueTransport,
    pub obfuscation_profile: ObfuscationProfile,
    pub obfuscation_advanced: ObfuscationAdvanced,
    /// Manually pinned endpoint (`manual_endpoint` / `forced_peer`),
    /// `host:port` or bare IP. `None` = scan for one.
    pub manual_endpoint: Option<String>,
    /// Pinned inner endpoint for WoW/MIM (`manual_inner_endpoint`).
    pub manual_inner_endpoint: Option<String>,
    /// Extra scanner CIDRs; empty = engine built-ins.
    pub scan_cidrs: Vec<String>,
    /// Scanner wire ports; empty = engine built-ins.
    pub scan_ports: Vec<u16>,
    pub warp_scanner_mode: WarpScannerMode,
    /// Gateway-cache vs fresh scan (`endpoint_discovery`).
    #[serde(default)]
    pub endpoint_discovery: EndpointDiscovery,
    pub mtu: MtuSettings,
    /// MASQUE-in-MASQUE second hop (Android `mim_armed`, off by
    /// default). Only meaningful with [`Protocol::Masque`].
    pub mim: bool,
    /// Chain Psiphon inside a WARP outer leg.
    pub chain_psiphon_over_warp: bool,
    /// Chain Tor inside a WARP outer leg.
    pub chain_tor_over_warp: bool,
    /// Outer transport for Psiphon-over-WARP.
    pub chain_outer_mode: ChainOuterMode,
    /// Outer transport for Tor-over-WARP.
    pub chain_outer_mode_tor: ChainOuterMode,
    /// Generic chain outer protocol (Tor/Psiphon/Foxy/SHARD or a
    /// WARP-family method) for the inner `protocol`. `None` = no
    /// generic chain; the legacy `chain_*_over_warp` booleans are
    /// the Android WARP-outer form. Setting both forms is rejected
    /// in `validate`. The service's chain matrix
    /// (`crates/service/src/chain.rs`) is the authority on which
    /// combinations can actually run.
    #[serde(default)]
    pub chain_outer_protocol: Option<Protocol>,
    /// Tor settings (mode, manual bridges, exit region).
    pub tor: TorSettings,
    /// Psiphon settings (mode, CDN edges/SNIs, egress region).
    pub psiphon: PsiphonSettings,
    /// Foxy settings (country, TLS split, multiplex).
    pub foxy: FoxySettings,
    /// SHARD settings (custom CF IP, SmartSplit).
    pub shard: ShardSettings,
    /// DNS-tunnel settings (11 README methods; docs/dns-tunnels.md).
    pub dns_tunnel: DnsTunnelSettings,
    /// Lantern settings (README-only upstream).
    pub lantern: LanternSettings,
    /// Smart split: route only blocked destinations through the tunnel
    /// (Android smart-split / route-direct lists).
    pub smart_split: bool,
    /// CIDRs/hosts always routed direct (Android `route_direct`).
    pub route_direct: Vec<String>,
    /// CIDRs/hosts always blocked (Android `route_block`).
    pub route_block: Vec<String>,
    pub tunnel_mode: TunnelMode,
    /// User-facing SOCKS port in [`TunnelMode::Socks`].
    pub socks_port: u16,
    /// Publish the SOCKS/HTTP proxy on the LAN (0.0.0.0) instead of
    /// loopback. Only honoured in SOCKS mode, never for chain legs.
    pub lan_sharing: bool,
    /// Desired kill-switch state. The service reports separately
    /// whether it is actually enforced; this flag alone never means
    /// traffic is blocked.
    pub kill_switch: bool,
    /// Permit LAN destinations outside the tunnel (Android local
    /// network access toggle; off by default).
    pub allow_lan: bool,
    /// Reconnect automatically after a drop / network change
    /// (Android `auto_reconnect`, default on; backoff
    /// 5/15/30/60/120 s repeating).
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    /// Per-executable split tunneling (VPN mode only).
    pub split_tunnel: SplitTunnelSettings,
    /// DNS resolvers to use inside the tunnel (plain IPs or
    /// `tls://`/`https://` encrypted-DNS entries, as on Android).
    /// Empty = engine/app defaults.
    pub dns_resolvers: Vec<String>,
    /// Log verbosity (`log_level`, default `"info"`).
    pub log_level: String,
    /// Performance profile (`perf_profile`, default `"auto"`).
    pub perf_profile: String,
}

impl Default for CoreConfig {
    fn default() -> Self {
        CoreConfig {
            protocol: Protocol::default(),
            scan_mode: ScanMode::default(),
            ip_version: IpVersion::default(),
            masque_transport: MasqueTransport::default(),
            obfuscation_profile: ObfuscationProfile::default(),
            obfuscation_advanced: ObfuscationAdvanced::default(),
            manual_endpoint: None,
            manual_inner_endpoint: None,
            scan_cidrs: Vec::new(),
            scan_ports: Vec::new(),
            warp_scanner_mode: WarpScannerMode::default(),
            endpoint_discovery: EndpointDiscovery::default(),
            mtu: MtuSettings::default(),
            mim: false,
            chain_psiphon_over_warp: false,
            chain_tor_over_warp: false,
            chain_outer_mode: ChainOuterMode::Auto,
            chain_outer_mode_tor: ChainOuterMode::Auto,
            chain_outer_protocol: None,
            tor: TorSettings::default(),
            psiphon: PsiphonSettings::default(),
            foxy: FoxySettings::default(),
            shard: ShardSettings::default(),
            dns_tunnel: DnsTunnelSettings::default(),
            lantern: LanternSettings::default(),
            smart_split: false,
            route_direct: Vec::new(),
            route_block: Vec::new(),
            tunnel_mode: TunnelMode::default(),
            socks_port: DEFAULT_PROXY_PORT,
            lan_sharing: false,
            kill_switch: false,
            allow_lan: false,
            auto_reconnect: true,
            split_tunnel: SplitTunnelSettings::default(),
            dns_resolvers: Vec::new(),
            log_level: "info".to_string(),
            perf_profile: "auto".to_string(),
        }
    }
}

impl CoreConfig {
    /// IP family actually used: Android forces MASQUE/MIM to IPv4
    /// regardless of the user's scan setting.
    pub fn effective_ip_version(&self) -> IpVersion {
        // MASQUE is always IPv4; Ptech-ipv6 scans only the v6 pool
        // (WireGuard/WoW only — MASQUE stays on the v4 pool).
        if self.protocol == Protocol::Masque {
            IpVersion::V4
        } else if self.protocol.is_warp_family()
            && self.warp_scanner_mode == WarpScannerMode::PtechIpv6
        {
            IpVersion::V6
        } else {
            self.ip_version
        }
    }

    /// Engine protocol name, honouring the MIM rewrite Android does in
    /// `CoreConfig.env` (armed MIM turns a MASQUE connect into `mim`).
    pub fn effective_wire_protocol(&self) -> &'static str {
        if self.protocol == Protocol::Masque && self.mim {
            "mim"
        } else {
            self.protocol.wire_name()
        }
    }

    /// Where the core's SOCKS listener should bind for this config.
    /// Chain outer legs are handled by the caller with
    /// [`CHAIN_SOCKS_PORT`] and are always loopback.
    pub fn socks_listen_addr(&self) -> String {
        match self.tunnel_mode {
            TunnelMode::Vpn => format!("127.0.0.1:{INTERNAL_SOCKS_PORT}"),
            TunnelMode::Socks => {
                let host = if self.lan_sharing { "0.0.0.0" } else { "127.0.0.1" };
                format!("{host}:{}", self.socks_port)
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.mtu.validate()?;
        if self.socks_port == 0 {
            return Err("SOCKS port must not be 0".to_string());
        }
        // Reserved internal ports must not be handed to the user-facing
        // proxy, or the second bind fails and the chain collapses
        // (Android CoreConfig.RESERVED_PORTS reasoning).
        if self.tunnel_mode == TunnelMode::Socks
            && [INTERNAL_SOCKS_PORT, CHAIN_SOCKS_PORT, HTTP_PROXY_PORT].contains(&self.socks_port)
        {
            return Err(format!(
                "SOCKS port {} is reserved for internal use",
                self.socks_port
            ));
        }
        for (label, endpoint) in [
            ("manual_endpoint", &self.manual_endpoint),
            ("manual_inner_endpoint", &self.manual_inner_endpoint),
        ] {
            if let Some(value) = endpoint {
                if value.trim().is_empty() {
                    return Err(format!("{label} must not be empty when set"));
                }
            }
        }
        for (label, endpoint) in [
            ("manual_endpoint", &self.manual_endpoint),
            ("manual_inner_endpoint", &self.manual_inner_endpoint),
        ] {
            if let Some(value) = endpoint {
                crate::scanner::validate_manual_endpoint(value)
                    .map_err(|e| format!("{label}: {e}"))?;
            }
        }
        // Scanner overrides must parse here, not be silently dropped
        // by the engine (which ignores unparseable CIDRs/ports).
        crate::scanner::split_scan_cidrs(&self.scan_cidrs)?;
        crate::scanner::normalize_scan_ports(&self.scan_ports)?;
        if crate::logs::LogLevel::parse(&self.log_level).is_none() {
            return Err(format!(
                "log_level {:?} must be error|warn|info|debug|trace",
                self.log_level
            ));
        }
        for resolver in &self.dns_resolvers {
            if resolver.trim().is_empty() {
                return Err("DNS resolver entries must not be empty".to_string());
            }
        }
        self.split_tunnel.validate()?;
        self.dns_tunnel.validate()?;
        self.lantern.validate()?;
        if self.protocol == Protocol::Tor {
            self.tor.validate()?;
            if self.tunnel_mode == TunnelMode::Socks {
                // Android guard: Tor cannot run in SOCKS-proxy tunnel
                // type (its front owns the SOCKS surface).
                return Err(
                    "Tor cannot run in SOCKS proxy tunnel mode; use VPN mode".to_string(),
                );
            }
            if self.chain_tor_over_warp
                && self.tor.mode == crate::tor::TorMode::Manual
            {
                let bridges = crate::tor::parse_manual_bridges(&self.tor.manual_bridges)?;
                if let Some(blocker) = crate::tor::manual_chain_blocker(&bridges) {
                    return Err(blocker.to_string());
                }
            }
        }
        if self.protocol == Protocol::Shard {
            self.shard.validate()?;
            if self.tunnel_mode == TunnelMode::Socks {
                // Android guard: SHARD is VPN-mode only.
                return Err(
                    "SHARD cannot run in SOCKS proxy tunnel mode; use VPN mode".to_string(),
                );
            }
        }
        if let Some(outer) = self.chain_outer_protocol {
            if self.chain_psiphon_over_warp || self.chain_tor_over_warp {
                return Err(
                    "set only one chain style: chain_outer_protocol or the                      legacy chain_*_over_warp flags, not both"
                        .to_string(),
                );
            }
            if outer == self.protocol {
                return Err(format!(
                    "{} over {} is not supported: same-protocol chains                      collide on one data directory and SOCKS front",
                    self.protocol.wire_name(),
                    outer.wire_name()
                ));
            }
            if matches!(outer, Protocol::Lantern | Protocol::DnsTunnel) {
                return Err(format!(
                    "{} cannot be a chain outer leg (no SOCKS front)",
                    outer.wire_name()
                ));
            }
            if !matches!(self.protocol, Protocol::Tor | Protocol::Psiphon) {
                return Err(format!(
                    "{} cannot be the inner leg of a chain: only Tor and                      Psiphon accept an upstream SOCKS proxy",
                    self.protocol.wire_name()
                ));
            }
        }
        if self.mim && self.protocol != Protocol::Masque {
            return Err("MASQUE-in-MASQUE (mim) requires the MASQUE protocol".to_string());
        }
        Ok(())
    }

    /// Project this config onto the aether engine's `AETHER_*`
    /// environment surface, mirroring Android `CoreConfig.env`.
    /// `identity_path` is the `aether.toml` identity file location
    /// (service-owned directory on Windows). Only keys the engine
    /// actually reads are emitted; unknown/future settings stay in the
    /// struct and are not invented as env vars.
    pub fn to_aether_env(&self, identity_path: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut set = |key: &str, value: String| out.push((key.to_string(), value));

        set("AETHER_CONFIG", identity_path.to_string());
        set("AETHER_PROTOCOL", self.effective_wire_protocol().to_string());
        if self.protocol == Protocol::Wow {
            // Classic gool = WireGuard-in-WireGuard; without this the
            // engine treats "gool" as WARP-in-MASQUE (Android comment
            // in CoreConfig.env).
            set("AETHER_GOOL_MODE", "classic".to_string());
        }
        set("AETHER_SOCKS", self.socks_listen_addr());
        if self.tunnel_mode == TunnelMode::Socks && self.lan_sharing {
            set("AETHER_HTTP_PROXY", format!("0.0.0.0:{HTTP_PROXY_PORT}"));
        }
        set("AETHER_SCAN", self.scan_mode.wire_name().to_string());
        set("AETHER_IP", self.effective_ip_version().wire_name().to_string());
        // Gateway cache vs fresh scan. Always set: unset makes the
        // engine prompt on stdin, which a service must never hit.
        set(
            "AETHER_QUICK_RECONNECT",
            self.endpoint_discovery.quick_reconnect_env().to_string(),
        );
        // Warp Setting scanner: Ptech pool flag + custom CIDR/port
        // overrides (engine wireguard.rs). Empty override lists are
        // never emitted — the engine would read them as "scan
        // nothing". Non-WARP methods get none of this.
        if self.protocol.is_warp_family() {
            if self.warp_scanner_mode != WarpScannerMode::Normal {
                set("AETHER_PTECH_SCAN", "1".to_string());
            }
            if let Ok((cidrs_v4, cidrs_v6)) =
                crate::scanner::split_scan_cidrs(&self.scan_cidrs)
            {
                if !cidrs_v4.is_empty() {
                    set("AETHER_SCAN_CIDRS_V4", cidrs_v4.join(","));
                }
                if !cidrs_v6.is_empty() {
                    set("AETHER_SCAN_CIDRS_V6", cidrs_v6.join(","));
                }
            }
            if let Ok(ports) = crate::scanner::normalize_scan_ports(&self.scan_ports) {
                if !ports.is_empty() {
                    set(
                        "AETHER_WG_PORTS",
                        ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(","),
                    );
                }
            }
        }

        let is_masque = self.protocol == Protocol::Masque;
        if is_masque {
            if self.masque_transport == MasqueTransport::Http2 {
                set("AETHER_MASQUE_HTTP2", "1".to_string());
            }
            set("AETHER_MASQUE_MTU", self.mtu.get(Protocol::Masque).to_string());
            // No AETHER_NOIZE for MASQUE-over-H2 (UDP-only mechanism).
        } else {
            set(
                "AETHER_NOIZE",
                self.obfuscation_profile.wire_name().to_string(),
            );
        }
        match self.protocol {
            Protocol::WireGuard => {
                set(
                    "AETHER_WG_MTU",
                    self.mtu.get(Protocol::WireGuard).to_string(),
                );
            }
            Protocol::Wow => {
                set("AETHER_WG_MTU", self.mtu.get(Protocol::Wow).to_string());
                set("AETHER_MASQUE_MTU", self.mtu.get(Protocol::Wow).to_string());
            }
            _ => {}
        }
        if let Some(peer) = &self.manual_endpoint {
            set("AETHER_PEER", peer.clone());
            set("AETHER_WG_PEER", peer.clone());
        }
        if let Some(inner) = &self.manual_inner_endpoint {
            match self.protocol {
                Protocol::Wow => set("AETHER_WIW_INNER_PEER", inner.clone()),
                Protocol::Masque => set("AETHER_MIM_INNER_PEER", inner.clone()),
                _ => {}
            }
        }
        if !self.obfuscation_advanced.tls_curve_preset.is_empty() {
            set(
                "AETHER_TLS_GROUPS",
                self.obfuscation_advanced.tls_curve_preset.clone(),
            );
            set(
                "AETHER_TLS_CIPHERS",
                self.obfuscation_advanced.tls_curve_preset.clone(),
            );
        }
        if !self.obfuscation_advanced.wireguard_data_check {
            set("AETHER_WG_NO_DATA_CHECK", "1".to_string());
        }
        set(
            "AETHER_MASQUE_H2_FRAGMENT",
            if self.obfuscation_advanced.h2_fragmentation {
                "1".to_string()
            } else {
                "0".to_string()
            },
        );
        if !self.dns_resolvers.is_empty() {
            set("AETHER_DNS", self.dns_resolvers.join(","));
        }
        if !self.route_block.is_empty() {
            set("AETHER_ROUTE_BLOCK", self.route_block.join(","));
        }
        if !self.route_direct.is_empty() {
            set("AETHER_ROUTE_DIRECT", self.route_direct.join(","));
        }
        set(
            "AETHER_LOG_LEVEL",
            crate::logs::LogLevel::normalize(&self.log_level).to_string(),
        );
        set("AETHER_PERF_PROFILE", self.perf_profile.clone());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_defaults_match_android() {
        let mtu = MtuSettings::default();
        assert_eq!(mtu.get(Protocol::Masque), 1304);
        assert_eq!(mtu.get(Protocol::WireGuard), 1440);
        assert_eq!(mtu.get(Protocol::Wow), 1280);
        assert_eq!(mtu.get(Protocol::Psiphon), 1500);
        assert_eq!(mtu.get(Protocol::Tor), 1500);
        assert_eq!(mtu.get(Protocol::Foxy), 1400);
        assert_eq!(mtu.get(Protocol::Shard), 1500);
    }

    #[test]
    fn defaults_match_android() {
        let cfg = CoreConfig::default();
        assert_eq!(cfg.protocol, Protocol::WireGuard);
        assert_eq!(cfg.scan_mode, ScanMode::Balanced);
        assert_eq!(cfg.ip_version, IpVersion::Both);
        assert_eq!(cfg.masque_transport, MasqueTransport::Http2);
        assert_eq!(cfg.socks_port, 10808);
        assert_eq!(cfg.tunnel_mode, TunnelMode::Vpn);
        assert!(!cfg.mim);
        assert!(!cfg.kill_switch);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn masque_forces_ipv4_and_mim_rewrite() {
        let mut cfg = CoreConfig {
            protocol: Protocol::Masque,
            ip_version: IpVersion::Both,
            mim: true,
            ..CoreConfig::default()
        };
        assert_eq!(cfg.effective_ip_version(), IpVersion::V4);
        assert_eq!(cfg.effective_wire_protocol(), "mim");
        cfg.mim = false;
        assert_eq!(cfg.effective_wire_protocol(), "masque");
    }

    #[test]
    fn validation_rejects_bad_mtu_and_reserved_port() {
        let mut cfg = CoreConfig::default();
        cfg.mtu.wireguard = Some(9000);
        assert!(cfg.validate().is_err());
        let mut cfg = CoreConfig {
            tunnel_mode: TunnelMode::Socks,
            socks_port: INTERNAL_SOCKS_PORT,
            ..CoreConfig::default()
        };
        assert!(cfg.validate().is_err());
        cfg.socks_port = DEFAULT_PROXY_PORT;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn aether_env_projection() {
        let cfg = CoreConfig {
            protocol: Protocol::Wow,
            ..CoreConfig::default()
        };
        let env = cfg.to_aether_env("C:/ProgramData/MinabFum/aether.toml");
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("AETHER_PROTOCOL"), Some("gool"));
        assert_eq!(get("AETHER_GOOL_MODE"), Some("classic"));
        assert_eq!(get("AETHER_SOCKS"), Some("127.0.0.1:1819"));
        assert_eq!(get("AETHER_WG_MTU"), Some("1280"));
        assert_eq!(get("AETHER_NOIZE"), Some("balanced"));
    }

    #[test]
    fn protocol_wire_names_round_trip() {
        for protocol in Protocol::ALL {
            assert_eq!(
                Protocol::from_wire_name(protocol.wire_name()),
                Some(protocol)
            );
        }
        assert_eq!(Protocol::from_wire_name("nonsense"), None);
    }

    #[test]
    fn scanner_env_reaches_engine() {
        // Default WG: Ptech pool + gateway cache, no CIDR override
        // (an emitted empty list would mean "scan nothing").
        let cfg = CoreConfig::default();
        let env = cfg.to_aether_env("aether.toml");
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("AETHER_PTECH_SCAN"), Some("1"));
        assert_eq!(get("AETHER_QUICK_RECONNECT"), Some("1"));
        assert_eq!(get("AETHER_SCAN_CIDRS_V4"), None);
        assert_eq!(get("AETHER_WG_PORTS"), None);

        // Fresh scan + Normal pool + custom CIDRs/ports.
        let cfg = CoreConfig {
            warp_scanner_mode: WarpScannerMode::Normal,
            endpoint_discovery: EndpointDiscovery::Fresh,
            scan_cidrs: vec!["162.159.192.9/24".into(), "2606:4700:d0::/48".into()],
            scan_ports: vec![2408, 500, 2408],
            ..CoreConfig::default()
        };
        assert!(cfg.validate().is_ok());
        let env = cfg.to_aether_env("aether.toml");
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("AETHER_PTECH_SCAN"), None);
        assert_eq!(get("AETHER_QUICK_RECONNECT"), Some("0"));
        assert_eq!(get("AETHER_SCAN_CIDRS_V4"), Some("162.159.192.0/24"));
        assert_eq!(get("AETHER_SCAN_CIDRS_V6"), Some("2606:4700:d0::/48"));
        assert_eq!(get("AETHER_WG_PORTS"), Some("2408,500"));

        // Ptech-ipv6: WG scans v6 only, MASQUE stays v4.
        let mut cfg = CoreConfig {
            warp_scanner_mode: WarpScannerMode::PtechIpv6,
            ..CoreConfig::default()
        };
        assert_eq!(cfg.effective_ip_version(), IpVersion::V6);
        cfg.protocol = Protocol::Masque;
        assert_eq!(cfg.effective_ip_version(), IpVersion::V4);

        // Bad scanner/log settings fail validation, not silently.
        let mut cfg = CoreConfig::default();
        cfg.scan_cidrs = vec!["bogus/24".into()];
        assert!(cfg.validate().is_err());
        let mut cfg = CoreConfig::default();
        cfg.log_level = "chatty".into();
        assert!(cfg.validate().is_err());
        let mut cfg = CoreConfig::default();
        cfg.manual_endpoint = Some("host:99999".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn split_tunnel_validation_and_defaults() {
        let cfg: CoreConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.auto_reconnect, "Android default is on");
        assert_eq!(cfg.split_tunnel.mode, SplitTunnelMode::All);
        let mut cfg = CoreConfig::default();
        cfg.split_tunnel = SplitTunnelSettings {
            mode: SplitTunnelMode::Include,
            apps: vec!["relative\\foo.exe".to_string()],
        };
        assert!(cfg.validate().is_err());
        cfg.split_tunnel.apps = vec!["C:\\Apps\\foo.exe".to_string()];
        assert!(cfg.validate().is_ok());
    }
    #[test]
    fn generic_chain_outer_validation() {
        // Tor over Foxy / Psiphon over SHARD: valid generic chains.
        let mut cfg = CoreConfig::default();
        cfg.protocol = Protocol::Tor;
        cfg.chain_outer_protocol = Some(Protocol::Foxy);
        assert!(cfg.validate().is_ok());
        cfg.protocol = Protocol::Psiphon;
        cfg.chain_outer_protocol = Some(Protocol::Shard);
        assert!(cfg.validate().is_ok());
        // Same-protocol, non-SOCKS outer, non-upstream inner.
        cfg.chain_outer_protocol = Some(Protocol::Psiphon);
        assert!(cfg.validate().is_err());
        cfg.chain_outer_protocol = Some(Protocol::Lantern);
        assert!(cfg.validate().is_err());
        cfg.protocol = Protocol::Foxy;
        cfg.chain_outer_protocol = Some(Protocol::Tor);
        assert!(cfg.validate().is_err());
        // Both chain styles at once is ambiguous: rejected.
        cfg.protocol = Protocol::Tor;
        cfg.chain_outer_protocol = Some(Protocol::Foxy);
        cfg.chain_tor_over_warp = true;
        assert!(cfg.validate().is_err());
        // Absent in old JSON: defaults to None.
        let cfg: CoreConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.chain_outer_protocol, None);
    }

}

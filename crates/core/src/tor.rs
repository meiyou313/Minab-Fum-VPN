//! Tor configuration, bridge handling and `torrc` generation.
//!
//! Ported from upstream MSN-GUARD Android (`TorManager.kt`,
//! `TorBridges.kt`, `TorManualBridges.kt`, `TorRegions.kt` @ bfb48bd).
//! This module is pure data + text generation: it never spawns a
//! process and never claims a circuit exists. The service-side
//! `TorTransport` (crates/service) owns `tor.exe`/`lyrebird.exe`.
//!
//! Ports mirror Android exactly: the TUN bridge dials the SOCKS front
//! on 1821, tor itself listens on 1822, its DNSPort on 1823. The front
//! exists because tor's SOCKS has no UDP ASSOCIATE (see
//! docs/tor-psiphon.md).

use serde::{Deserialize, Serialize};

/// SOCKS front port the TUN bridge dials (Android `TOR_FRONT_PORT`).
pub const TOR_FRONT_PORT: u16 = 1821;
/// tor's own SocksPort (Android `TOR_SOCKS_PORT`).
pub const TOR_SOCKS_PORT: u16 = 1822;
/// tor's DNSPort, UDP (Android `TOR_DNS_PORT`).
pub const TOR_DNS_PORT: u16 = 1823;
/// Max manual bridge lines Android accepts.
pub const MAX_MANUAL_BRIDGES: usize = 8;
/// PT handshake budget (CMETHODS DONE), Android `PT_HANDSHAKE_MS`.
pub const PT_HANDSHAKE_SECS: u64 = 10;
/// Bootstrap stall detector: same % for this long escalates the rung.
pub const BOOTSTRAP_STALL_SECS: u64 = 90;
/// Absolute connect ceilings per rung (Android).
pub const DIRECT_CEILING_SECS: u64 = 150;
pub const BRIDGE_CEILING_SECS: u64 = 300;
/// Post-connect probe/verify budgets on Tor (Android MainActivity).
pub const TOR_PROBE_SECS: u64 = 12;
pub const TOR_VERIFY_SECS: u64 = 60;

/// Tor connection mode (Android `tor_connection_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TorMode {
    #[default]
    Auto,
    Direct,
    Obfs4,
    Meek,
    Snowflake,
    Manual,
}

impl TorMode {
    pub fn wire_name(self) -> &'static str {
        match self {
            TorMode::Auto => "auto",
            TorMode::Direct => "direct",
            TorMode::Obfs4 => "obfs4",
            TorMode::Meek => "meek",
            TorMode::Snowflake => "snowflake",
            TorMode::Manual => "manual",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<TorMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(TorMode::Auto),
            "direct" => Some(TorMode::Direct),
            "obfs4" => Some(TorMode::Obfs4),
            "meek" | "meek_lite" => Some(TorMode::Meek),
            "snowflake" => Some(TorMode::Snowflake),
            "manual" => Some(TorMode::Manual),
            _ => None,
        }
    }

    /// Pluggable transport this rung needs from lyrebird, if any.
    /// Exactly one transport is requested per rung: requesting
    /// snowflake alongside others disables lyrebird's proxy support,
    /// which the Tor-over-WARP chain depends on.
    pub fn pt_transport(self) -> Option<&'static str> {
        match self {
            TorMode::Obfs4 => Some("obfs4"),
            TorMode::Meek => Some("meek_lite"),
            TorMode::Snowflake => Some("snowflake"),
            _ => None,
        }
    }

    /// Built-in bridge lines for this rung (empty for Direct/Manual).
    pub fn builtin_bridges(self) -> &'static [&'static str] {
        match self {
            TorMode::Obfs4 => OBFS4_BRIDGES,
            TorMode::Meek => MEEK_BRIDGES,
            TorMode::Snowflake => SNOWFLAKE_BRIDGES,
            _ => &[],
        }
    }

    /// Absolute ceiling for one attempt of this rung, seconds.
    pub fn ceiling_secs(self) -> u64 {
        match self {
            TorMode::Direct => DIRECT_CEILING_SECS,
            _ => BRIDGE_CEILING_SECS,
        }
    }

    /// Whether this pinned mode is excluded inside a WARP (or any
    /// upstream-SOCKS) chain. AUTO is never excluded as a whole —
    /// its chained ladder simply drops these rungs — and Manual is
    /// judged per bridge line by [`manual_chain_blocker`].
    pub fn chain_excluded(self) -> bool {
        matches!(self, TorMode::Obfs4 | TorMode::Snowflake)
    }
}

/// AUTO ladder, unchained (Android `AUTO_LADDER`): Direct, then Meek
/// (CDN/HTTPS-shaped, harder to block, slower), obfs4, Snowflake last
/// (highest variance).
pub const AUTO_LADDER: [TorMode; 4] = [
    TorMode::Direct,
    TorMode::Meek,
    TorMode::Obfs4,
    TorMode::Snowflake,
];

/// AUTO ladder inside WARP: Direct and Meek only. obfs4 is excluded
/// (failures unattributable between layers) and Snowflake cannot ride
/// SOCKS5 CONNECT (broker/WebRTC dials). Both still work unchained.
pub const AUTO_LADDER_CHAINED: [TorMode; 2] = [TorMode::Direct, TorMode::Meek];

/// Rungs to try for a connect, honouring a remembered AUTO winner:
/// start at the winner, then continue through the rest of the ladder.
/// A pinned mode is exactly one attempt, no silent fallback.
pub fn ladder_for(mode: TorMode, chained: bool, remembered: Option<TorMode>) -> Vec<TorMode> {
    if mode != TorMode::Auto {
        return vec![mode];
    }
    let ladder: &[TorMode] = if chained {
        &AUTO_LADDER_CHAINED
    } else {
        &AUTO_LADDER
    };
    match remembered.and_then(|winner| ladder.iter().position(|m| *m == winner)) {
        Some(index) => ladder[index..]
            .iter()
            .chain(ladder[..index].iter())
            .copied()
            .collect(),
        None => ladder.to_vec(),
    }
}

/// Built-in obfs4 bridges (Tor Browser public set, via upstream
/// `TorBridges.kt`). Public bridges are the first to be blocked; when
/// obfs4 stops working for many users these lines are the first suspect.
pub const OBFS4_BRIDGES: &[&str] = &[
    "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
    "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
    "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
    "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
];

/// meek_lite via CDN77 (labelled "Meek" in the UI; the front is not
/// Azure). The 192.0.2.x address is a documentation-range placeholder
/// tor's parser requires; the transport dials by URL.
pub const MEEK_BRIDGES: &[&str] = &[
    "meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN",
];

/// Snowflake with a deliberately Google-free STUN list (upstream).
pub const SNOWFLAKE_BRIDGES: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ front=www.cdn77.com ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443,stun:stun.sipgate.net:3478,stun:stun.sipgate.net:10000,stun:stun.sonetel.com:3478,stun:stun.voipia.net:3478 utls-imitate=hellorandomizedalpn",
];

/// Exit countries offered (Android `TorRegions`, >=5 exits cut-off).
/// A stored code outside this list is ignored, never passed to tor.
pub const TOR_EXIT_COUNTRIES: &[&str] = &[
    "us", "nl", "de", "se", "at", "lu", "ro", "fr", "no", "sg", "ch", "ua", "is", "hr", "hu",
    "bg", "it", "dk", "fi", "za", "cz", "pl", "gb", "es", "id", "hk", "ca",
];

/// Normalise a stored exit-region value: `auto`/unknown -> `None`.
pub fn exit_country(value: &str) -> Option<String> {
    let code = value.trim().to_ascii_lowercase();
    if TOR_EXIT_COUNTRIES.contains(&code.as_str()) {
        Some(code)
    } else {
        None
    }
}

/// One parsed manual bridge line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualBridge {
    /// `None` for a plain `IP:port` bridge, else the PT name
    /// (obfs4 / meek_lite / webtunnel / snowflake).
    pub transport: Option<String>,
    /// Normalised line as written to torrc after `Bridge `.
    pub line: String,
}

const MANUAL_TRANSPORTS: [&str; 4] = ["obfs4", "meek_lite", "webtunnel", "snowflake"];

fn normalise_transport(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "obfs4" => Some("obfs4"),
        "meek" | "meek-azure" | "meek_azure" | "meeklite" | "meek-lite" | "meek_lite" => {
            Some("meek_lite")
        }
        "webtunnel" => Some("webtunnel"),
        "snowflake" => Some("snowflake"),
        _ => None,
    }
}

fn valid_ip_port(value: &str) -> bool {
    // Numeric IP:port only; tor refuses hostnames in Bridge lines.
    // IPv6 bridges use the bracketed `[addr]:port` form.
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((host, port)) => (host, port),
            None => return false,
        }
    } else {
        match value.rsplit_once(':') {
            Some(pair) => pair,
            None => return false,
        }
    };
    let Ok(port) = port.parse::<u32>() else {
        return false;
    };
    if !(1..=65535).contains(&port) {
        return false;
    }
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Parse and validate the manual-bridge editor text (Android
/// `TorManualBridges`): max 8 lines, comments and a leading `Bridge`
/// keyword stripped, obfs4 needs `cert=`, webtunnel/snowflake need
/// `url=`, optional fingerprint must be 40 hex chars.
pub fn parse_manual_bridges(text: &str) -> Result<Vec<ManualBridge>, String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // Tor Browser copies use `Bridge `, some lists lowercase it.
        if line
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bridge "))
        {
            line = line[7..].trim();
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let (transport, rest) = match normalise_transport(fields[0]) {
            Some(name) => (Some(name.to_string()), &fields[1..]),
            None => {
                // A leading alphabetic word that is not a known PT is
                // an unsupported transport (conjure, scramblesuit, …),
                // not a plain bridge — say so instead of blaming the
                // address. Plain lines start with a digit or `[`.
                let first = fields[0];
                if first.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && !valid_ip_port(first)
                {
                    return Err(format!(
                        "unsupported bridge transport {first:?} \
                         (supported: {}): {line}",
                        MANUAL_TRANSPORTS.join(", ")
                    ));
                }
                (None, &fields[..])
            }
        };
        if rest.is_empty() || !valid_ip_port(rest[0]) {
            return Err(format!(
                "manual bridge line is not a numeric IP:port bridge: {line}"
            ));
        }
        for field in &rest[1..] {
            if field.contains('=') {
                continue;
            }
            // The only bare field tor accepts after IP:port is the
            // optional 40-hex relay fingerprint. Anything else (a
            // truncated fingerprint, a stray word) would make tor
            // reject the whole torrc at startup, so reject it here
            // with the line named.
            if field.len() != 40 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("bridge fingerprint is not 40 hex chars: {line}"));
            }
        }
        match transport.as_deref() {
            Some("obfs4") if !rest.iter().any(|f| f.starts_with("cert=")) => {
                return Err(format!("obfs4 bridge line needs cert=: {line}"));
            }
            Some("meek_lite") | Some("webtunnel") | Some("snowflake")
                if !rest.iter().any(|f| f.starts_with("url=")) =>
            {
                return Err(format!("bridge line needs url=: {line}"));
            }
            _ => {}
        }
        let normalised = match &transport {
            Some(name) => format!("{name} {}", rest.join(" ")),
            None => rest.join(" "),
        };
        out.push(ManualBridge {
            transport,
            line: normalised,
        });
        if out.len() > MAX_MANUAL_BRIDGES {
            return Err(format!(
                "at most {MAX_MANUAL_BRIDGES} manual bridge lines are supported"
            ));
        }
    }
    Ok(out)
}

/// Why a manual set cannot ride inside WARP, if it cannot (Android
/// `manualChainBlocker`): snowflake dials cannot use SOCKS5, and a
/// mix of plain and PT lines has only one proxy channel — the other
/// kind would dial outside WARP, a silent leak.
pub fn manual_chain_blocker(bridges: &[ManualBridge]) -> Option<&'static str> {
    if bridges
        .iter()
        .any(|b| b.transport.as_deref() == Some("snowflake"))
    {
        return Some("snowflake bridges cannot run inside WARP");
    }
    let has_plain = bridges.iter().any(|b| b.transport.is_none());
    let has_pt = bridges.iter().any(|b| b.transport.is_some());
    if has_plain && has_pt {
        return Some(
            "manual bridges mix plain and pluggable-transport lines; \
             they cannot all ride inside WARP",
        );
    }
    None
}

/// Why these Tor settings cannot run inside an upstream-SOCKS chain
/// (Tor-over-WARP, or Tor as the inner leg of a generic chain), if
/// they cannot. AUTO/Direct/Meek always can (AUTO's chained ladder
/// drops the excluded rungs); a *pinned* obfs4/Snowflake cannot —
/// silently substituting another rung would break the pinned-mode
/// contract, and running it anyway is exactly the Android exclusion
/// (obfs4 failures unattributable between layers; Snowflake's
/// broker/WebRTC dials cannot ride SOCKS5 CONNECT). Manual is judged
/// per line by [`manual_chain_blocker`]. Callers must apply this
/// whenever an upstream proxy is present, not only for the legacy
/// `chain_tor_over_warp` flag.
pub fn chain_blocker(settings: &TorSettings) -> Result<Option<String>, String> {
    match settings.mode {
        TorMode::Obfs4 => Ok(Some(
            "obfs4 cannot run inside WARP; use Auto, Direct or Meek \
             for Tor-over-WARP, or turn the chain off"
                .to_string(),
        )),
        TorMode::Snowflake => Ok(Some(
            "snowflake cannot run inside WARP (its broker/WebRTC dials \
             cannot ride SOCKS5); use Auto, Direct or Meek for \
             Tor-over-WARP, or turn the chain off"
                .to_string(),
        )),
        TorMode::Manual => {
            let bridges = parse_manual_bridges(&settings.manual_bridges)?;
            Ok(manual_chain_blocker(&bridges).map(|s| s.to_string()))
        }
        TorMode::Auto | TorMode::Direct | TorMode::Meek => Ok(None),
    }
}

/// Tor settings mirroring the Android preferences (`tor_*` keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TorSettings {
    pub mode: TorMode,
    /// Raw manual-bridge editor text, re-parsed on each connect.
    pub manual_bridges: String,
    /// `auto` or a country code from [`TOR_EXIT_COUNTRIES`].
    pub exit_region: String,
}

impl Default for TorSettings {
    fn default() -> Self {
        TorSettings {
            mode: TorMode::Auto,
            manual_bridges: String::new(),
            exit_region: "auto".to_string(),
        }
    }
}

impl TorSettings {
    /// Validate for a chained session (upstream SOCKS present):
    /// plain [`TorSettings::validate`] plus the chain exclusions.
    pub fn validate_chained(&self) -> Result<(), String> {
        self.validate()?;
        match chain_blocker(self)? {
            Some(blocker) => Err(blocker),
            None => Ok(()),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.mode == TorMode::Manual {
            let bridges = parse_manual_bridges(&self.manual_bridges)?;
            if bridges.is_empty() {
                return Err(
                    "Tor manual mode needs at least one bridge line".to_string(),
                );
            }
        }
        Ok(())
    }
}

/// Inputs for one torrc render. Paths are service-resolved, never
/// taken from IPC input.
#[derive(Debug, Clone)]
pub struct TorrcParams {
    pub data_dir: String,
    pub geoip_file: Option<String>,
    pub geoip6_file: Option<String>,
    /// LAN sharing: extra 0.0.0.0 SOCKS/HTTP listeners (Android).
    pub lan_sharing: bool,
    /// Upstream SOCKS5 (WARP outer leg) for a chained session.
    /// Applied as torrc `Socks5Proxy` only when the rung uses no PT;
    /// PT rungs get it via lyrebird's `TOR_PT_PROXY` instead, because
    /// tor refuses proxy + managed PT together.
    pub upstream_socks: Option<String>,
}

/// Quote a filesystem path for torrc when it needs it. torrc splits
/// on whitespace, so an unquoted `C:\Users\Jane Doe\…` data dir or
/// GeoIP path silently truncates; tor accepts double-quoted strings
/// with backslash escapes.
fn torrc_path(path: &str) -> String {
    if path.chars().any(|c| c.is_whitespace() || c == '"' || c == '#') {
        let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        path.to_string()
    }
}

/// Render the torrc for one rung, mirroring Android `writeTorrc`.
/// `pt_listeners` maps transport name -> lyrebird CMETHOD address for
/// the transports this rung uses (managed PT, not `exec`).
pub fn render_torrc(
    mode: TorMode,
    settings: &TorSettings,
    params: &TorrcParams,
    pt_listeners: &[(String, String)],
) -> Result<String, String> {
    let bridges: Vec<ManualBridge> = match mode {
        TorMode::Manual => parse_manual_bridges(&settings.manual_bridges)?,
        _ => mode
            .builtin_bridges()
            .iter()
            .map(|line| ManualBridge {
                transport: mode.pt_transport().map(|t| t.to_string()),
                line: line.to_string(),
            })
            .collect(),
    };
    if mode == TorMode::Manual && bridges.is_empty() {
        return Err("Tor manual mode needs at least one bridge line".to_string());
    }
    let uses_pt = bridges.iter().any(|b| b.transport.is_some());
    let slow_pt = bridges.iter().any(|b| {
        matches!(
            b.transport.as_deref(),
            Some("meek_lite") | Some("webtunnel") | Some("snowflake")
        )
    });

    let mut out = String::new();
    let mut push = |line: String| {
        out.push_str(&line);
        out.push('\n');
    };
    push(format!("SocksPort 127.0.0.1:{TOR_SOCKS_PORT}"));
    push(format!("DNSPort 127.0.0.1:{TOR_DNS_PORT}"));
    if params.lan_sharing {
        push(format!(
            "SocksPort 0.0.0.0:{}",
            crate::config::INTERNAL_SOCKS_PORT
        ));
        push(format!(
            "HTTPTunnelPort 0.0.0.0:{}",
            crate::config::HTTP_PROXY_PORT
        ));
    }
    push(format!("DataDirectory {}", torrc_path(&params.data_dir)));
    push("ClientOnly 1".to_string());
    push("SocksPolicy accept 127.0.0.0/8".to_string());
    if params.lan_sharing {
        push("SocksPolicy accept 10.0.0.0/8".to_string());
        push("SocksPolicy accept 172.16.0.0/12".to_string());
        push("SocksPolicy accept 192.168.0.0/16".to_string());
    }
    push("SocksPolicy reject *".to_string());
    push("Log info stdout".to_string());
    push("SafeLogging 0".to_string());
    push("AvoidDiskWrites 1".to_string());
    push("DormantClientTimeout 2419200".to_string());
    push("ClientBootstrapConsensusAuthorityDownloadInitialDelay 0".to_string());
    push("NumEntryGuards 1".to_string());
    push("LearnCircuitBuildTimeout 0".to_string());
    push(format!(
        "CircuitBuildTimeout {}",
        if slow_pt { 120 } else { 60 }
    ));
    push("KeepalivePeriod 30".to_string());
    push("ClientUseIPv4 1".to_string());
    push("ClientUseIPv6 1".to_string());
    push("ClientPreferIPv6ORPort auto".to_string());

    if let Some(upstream) = &params.upstream_socks {
        if !uses_pt {
            push(format!("Socks5Proxy {upstream}"));
        }
        // PT rungs: upstream goes to lyrebird via TOR_PT_PROXY; writing
        // Socks5Proxy here would make tor refuse to start.
    }

    // Exit country is all-or-none: ExitNodes without GeoIP data is an
    // empty set and bootstrap stalls forever (upstream 1.4.3 bug).
    if let (Some(cc), Some(geoip), Some(geoip6)) = (
        exit_country(&settings.exit_region),
        &params.geoip_file,
        &params.geoip6_file,
    ) {
        push(format!("GeoIPFile {}", torrc_path(geoip)));
        push(format!("GeoIPv6File {}", torrc_path(geoip6)));
        push(format!("ExitNodes {{{cc}}}"));
        push("StrictNodes 0".to_string());
    }

    if !bridges.is_empty() {
        push("UseBridges 1".to_string());
        let mut registered: Vec<&str> = Vec::new();
        for bridge in &bridges {
            if let Some(transport) = &bridge.transport {
                if registered.contains(&transport.as_str()) {
                    continue;
                }
                registered.push(transport.as_str());
                let listener = pt_listeners
                    .iter()
                    .find(|(name, _)| name == transport)
                    .map(|(_, addr)| addr.as_str())
                    .ok_or_else(|| {
                        format!("no lyrebird listener registered for {transport}")
                    })?;
                push(format!(
                    "ClientTransportPlugin {transport} socks5 {listener}"
                ));
            }
        }
        for bridge in &bridges {
            push(format!("Bridge {}", bridge.line));
        }
    }
    Ok(out)
}

/// Transports lyrebird must register for one rung (exactly the set
/// the rung's bridge lines use; empty for Direct/plain manual).
pub fn required_pt_transports(
    mode: TorMode,
    settings: &TorSettings,
) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |name: &str| {
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    };
    match mode {
        TorMode::Manual => {
            for bridge in parse_manual_bridges(&settings.manual_bridges)? {
                if let Some(transport) = bridge.transport {
                    add(&transport);
                }
            }
        }
        _ => {
            if let Some(transport) = mode.pt_transport() {
                add(transport);
            }
        }
    }
    Ok(out)
}

/// Parse `Bootstrapped NN%` from a tor log line. 100 is the only
/// success evidence Android accepts; anything less escalates.
pub fn parse_bootstrap_percent(line: &str) -> Option<u32> {
    let index = line.find("Bootstrapped ")?;
    let rest = &line[index + "Bootstrapped ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || !rest[digits.len()..].starts_with('%') {
        return None;
    }
    // Clamp: a garbled >100 must not read as more-than-done.
    digits.parse::<u32>().ok().map(|n| n.min(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> TorrcParams {
        TorrcParams {
            data_dir: r"C:\ProgramData\MinabFum\tor_data".to_string(),
            geoip_file: None,
            geoip6_file: None,
            lan_sharing: false,
            upstream_socks: None,
        }
    }

    #[test]
    fn ladder_rules() {
        assert_eq!(
            ladder_for(TorMode::Auto, false, None),
            vec![
                TorMode::Direct,
                TorMode::Meek,
                TorMode::Obfs4,
                TorMode::Snowflake
            ]
        );
        assert_eq!(
            ladder_for(TorMode::Auto, true, None),
            vec![TorMode::Direct, TorMode::Meek]
        );
        assert_eq!(
            ladder_for(TorMode::Auto, false, Some(TorMode::Obfs4)),
            vec![
                TorMode::Obfs4,
                TorMode::Snowflake,
                TorMode::Direct,
                TorMode::Meek
            ]
        );
        // Remembered winner not in the chained ladder is ignored.
        assert_eq!(
            ladder_for(TorMode::Auto, true, Some(TorMode::Snowflake)),
            vec![TorMode::Direct, TorMode::Meek]
        );
        assert_eq!(ladder_for(TorMode::Obfs4, false, None), vec![TorMode::Obfs4]);
    }

    #[test]
    fn manual_bridge_parsing() {
        let bridges = parse_manual_bridges(
            "# comment\nBridge obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0\nmeek 192.0.2.20:80 url=https://example.org\n5.6.7.8:9001\n",
        )
        .unwrap();
        assert_eq!(bridges.len(), 3);
        assert_eq!(bridges[0].transport.as_deref(), Some("obfs4"));
        assert_eq!(bridges[1].transport.as_deref(), Some("meek_lite"));
        assert_eq!(bridges[2].transport, None);
        assert!(parse_manual_bridges("obfs4 1.2.3.4:443").is_err());
        assert!(parse_manual_bridges("snowflake 1.2.3.4:80").is_err());
        assert!(parse_manual_bridges("example.com:443").is_err());
        assert!(manual_chain_blocker(&bridges).is_some());
    }

    #[test]
    fn torrc_direct_chained_and_exit() {
        let settings = TorSettings {
            exit_region: "de".to_string(),
            ..TorSettings::default()
        };
        let mut p = params();
        p.upstream_socks = Some("127.0.0.1:1820".to_string());
        // No GeoIP files: exit country must be omitted entirely.
        let torrc = render_torrc(TorMode::Direct, &settings, &p, &[]).unwrap();
        assert!(torrc.contains("SocksPort 127.0.0.1:1822"));
        assert!(torrc.contains("DNSPort 127.0.0.1:1823"));
        assert!(torrc.contains("Socks5Proxy 127.0.0.1:1820"));
        assert!(!torrc.contains("ExitNodes"));
        assert!(!torrc.contains("UseBridges"));

        p.geoip_file = Some(r"C:\app\geoip".to_string());
        p.geoip6_file = Some(r"C:\app\geoip6".to_string());
        let torrc = render_torrc(TorMode::Direct, &settings, &p, &[]).unwrap();
        assert!(torrc.contains("ExitNodes {de}"));
        assert!(torrc.contains("StrictNodes 0"));
    }

    #[test]
    fn torrc_pt_rung_has_no_socks5proxy() {
        let settings = TorSettings::default();
        let mut p = params();
        p.upstream_socks = Some("127.0.0.1:1820".to_string());
        let listeners = vec![("meek_lite".to_string(), "127.0.0.1:49152".to_string())];
        let torrc = render_torrc(TorMode::Meek, &settings, &p, &listeners).unwrap();
        assert!(!torrc.contains("Socks5Proxy"));
        assert!(torrc.contains("ClientTransportPlugin meek_lite socks5 127.0.0.1:49152"));
        assert!(torrc.contains("CircuitBuildTimeout 120"));
        // Missing listener is an error, never a guessed address.
        assert!(render_torrc(TorMode::Meek, &settings, &p, &[]).is_err());
    }

    #[test]
    fn chain_exclusions_cover_pinned_modes_and_manual() {
        for mode in [TorMode::Auto, TorMode::Direct, TorMode::Meek] {
            let settings = TorSettings {
                mode,
                ..TorSettings::default()
            };
            assert_eq!(chain_blocker(&settings).unwrap(), None, "{mode:?}");
            assert!(settings.validate_chained().is_ok(), "{mode:?}");
            assert!(!mode.chain_excluded());
        }
        for mode in [TorMode::Obfs4, TorMode::Snowflake] {
            let settings = TorSettings {
                mode,
                ..TorSettings::default()
            };
            assert!(mode.chain_excluded());
            let blocker = chain_blocker(&settings).unwrap().unwrap();
            assert!(blocker.contains(mode.wire_name()), "{blocker}");
            assert!(settings.validate_chained().is_err());
            // Unchained, the same pinned mode is fine.
            assert!(settings.validate().is_ok());
        }
        // Manual: webtunnel-only rides the chain; snowflake and
        // plain+PT mixes do not.
        let webtunnel = TorSettings {
            mode: TorMode::Manual,
            manual_bridges:
                "webtunnel 192.0.2.1:443 url=https://example.org/secret".to_string(),
            ..TorSettings::default()
        };
        assert_eq!(chain_blocker(&webtunnel).unwrap(), None);
        let snowflake = TorSettings {
            manual_bridges:
                "snowflake 192.0.2.3:80 url=https://example.org/".to_string(),
            ..webtunnel.clone()
        };
        assert!(chain_blocker(&snowflake).unwrap().is_some());
        let mixed = TorSettings {
            manual_bridges: "5.6.7.8:9001\nwebtunnel 192.0.2.1:443 url=https://example.org/"
                .to_string(),
            ..webtunnel
        };
        assert!(chain_blocker(&mixed).unwrap().is_some());
    }

    #[test]
    fn manual_bridge_edge_cases() {
        // Lowercase `bridge`, bracketed IPv6, webtunnel.
        let bridges = parse_manual_bridges(
            "bridge webtunnel [2001:db8::1]:443 url=https://example.org/x\n",
        )
        .unwrap();
        assert_eq!(bridges[0].transport.as_deref(), Some("webtunnel"));
        assert!(bridges[0].line.contains("[2001:db8::1]:443"));
        // Unsupported transport is named, not blamed on the address.
        let err = parse_manual_bridges("conjure 1.2.3.4:443").unwrap_err();
        assert!(err.contains("unsupported bridge transport"), "{err}");
        // Truncated fingerprint / stray bare word.
        assert!(parse_manual_bridges("1.2.3.4:9001 ABC123").is_err());
        assert!(parse_manual_bridges(
            "obfs4 1.2.3.4:443 ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ cert=abc"
        )
        .is_err());
        // meek_lite without url= cannot dial anything.
        assert!(parse_manual_bridges("meek_lite 192.0.2.20:80").is_err());
        // Port bounds and the 8-line cap.
        assert!(parse_manual_bridges("1.2.3.4:0").is_err());
        assert!(parse_manual_bridges("1.2.3.4:65536").is_err());
        let nine = (0..9)
            .map(|i| format!("1.2.3.{i}:9001"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_manual_bridges(&nine).is_err());
        // Empty manual mode is a validation error, not a silent Auto.
        let settings = TorSettings {
            mode: TorMode::Manual,
            ..TorSettings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn exit_country_and_required_transports() {
        assert_eq!(exit_country(" DE ").as_deref(), Some("de"));
        assert_eq!(exit_country("auto"), None);
        assert_eq!(exit_country("xx"), None);
        assert_eq!(exit_country(""), None);
        // Every offered country round-trips; built-ins are non-empty
        // exactly for the PT rungs.
        for cc in TOR_EXIT_COUNTRIES {
            assert_eq!(exit_country(cc).as_deref(), Some(*cc));
        }
        assert_eq!(TorMode::Obfs4.builtin_bridges().len(), 6);
        assert_eq!(TorMode::Meek.builtin_bridges().len(), 1);
        assert_eq!(TorMode::Snowflake.builtin_bridges().len(), 1);
        assert!(TorMode::Direct.builtin_bridges().is_empty());
        assert!(TorMode::Auto.builtin_bridges().is_empty());
        let manual = TorSettings {
            mode: TorMode::Manual,
            manual_bridges: "webtunnel 192.0.2.1:443 url=https://a.example/\n\
                             webtunnel 192.0.2.2:443 url=https://b.example/\n\
                             5.6.7.8:9001"
                .to_string(),
            ..TorSettings::default()
        };
        assert_eq!(
            required_pt_transports(TorMode::Manual, &manual).unwrap(),
            vec!["webtunnel".to_string()]
        );
        assert_eq!(
            required_pt_transports(TorMode::Snowflake, &TorSettings::default()).unwrap(),
            vec!["snowflake".to_string()]
        );
        assert!(required_pt_transports(TorMode::Direct, &TorSettings::default())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn torrc_quotes_spaced_paths_and_registers_webtunnel() {
        let settings = TorSettings {
            mode: TorMode::Manual,
            manual_bridges:
                "webtunnel 192.0.2.1:443 url=https://example.org/x".to_string(),
            exit_region: "nl".to_string(),
            ..TorSettings::default()
        };
        let mut p = params();
        p.data_dir = r"C:\Users\Jane Doe\MinabFum\tor_data".to_string();
        p.geoip_file = Some(r"C:\Program Files\MinabFum\geoip".to_string());
        p.geoip6_file = Some(r"C:\Program Files\MinabFum\geoip6".to_string());
        let listeners = vec![("webtunnel".to_string(), "127.0.0.1:49153".to_string())];
        let torrc = render_torrc(TorMode::Manual, &settings, &p, &listeners).unwrap();
        assert!(
            torrc.contains(r#"DataDirectory "C:\\Users\\Jane Doe\\MinabFum\\tor_data""#),
            "{torrc}"
        );
        assert!(torrc.contains("ClientTransportPlugin webtunnel socks5 127.0.0.1:49153"));
        assert!(torrc.contains("Bridge webtunnel 192.0.2.1:443"));
        assert!(torrc.contains("ExitNodes {nl}"));
        // Slow PT (webtunnel) gets the long circuit timeout.
        assert!(torrc.contains("CircuitBuildTimeout 120"));
    }

    #[test]
    fn bootstrap_parsing() {
        assert_eq!(
            parse_bootstrap_percent("Bootstrapped 100% (done): Done"),
            Some(100)
        );
        assert_eq!(
            parse_bootstrap_percent("[notice] Bootstrapped 45% (loading_descriptors)"),
            Some(45)
        );
        assert_eq!(parse_bootstrap_percent("Bootstrapped 150%"), Some(100));
        assert_eq!(parse_bootstrap_percent("Bootstrapped x%"), None);
        assert_eq!(parse_bootstrap_percent("nothing"), None);
    }
}

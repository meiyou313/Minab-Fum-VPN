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

/// Akamai verify names when the user gave no custom SNI.
pub const AKAMAI_VERIFY_NAMES: [&str; 4] = [
    "a248.e.akamai.net",
    "a.akamaized.net",
    "www.akamai.com",
    "www.akamai.net",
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

/// Parse user CDN edge IPs: split on whitespace/comma/semicolon, keep
/// valid IPv4 or IPv4-CIDR, dedupe, silently drop garbage (a bad
/// entry would make the Go core reject the whole config).
pub fn parse_cdn_edges(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let valid = match token.split_once('/') {
            Some((ip, prefix)) => {
                ip.parse::<std::net::Ipv4Addr>().is_ok()
                    && prefix.parse::<u32>().map(|p| p <= 32).unwrap_or(false)
            }
            None => token.parse::<std::net::Ipv4Addr>().is_ok(),
        };
        if valid && !out.iter().any(|e| e == token) {
            out.push(token.to_string());
        }
    }
    out
}

/// Parse user CDN SNI hostnames: lowercase, hostname-validated, dedupe.
pub fn parse_cdn_snis(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let host = token.trim().to_ascii_lowercase();
        let valid = !host.is_empty()
            && host.len() <= 253
            && host.contains('.')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            && !host.starts_with(['-', '.'])
            && !host.ends_with(['-', '.']);
        if valid && !out.contains(&host) {
            out.push(host);
        }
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
    let user_edges = parse_cdn_edges(&settings.cdn_edge_ips);
    let snis = parse_cdn_snis(&settings.cdn_sni_hostnames);
    let mut overrides = vec![
        json!({
            "OverrideID": "fastly-provider",
            "MatchFrontingProviderIDRegexes": ["(?i)fastly"],
            "DialAddresses": ["pypi.org"],
            "SNIServerName": "pypi.org",
            "VerifyServerNames": ["pypi.org", "www.python.org", "github.com", "www.fastly.com"],
            "ALPNProtocols": ["h2", "http/1.1"],
            "TLSProfile": "Chrome-83",
        }),
        json!({
            "OverrideID": "fastly-dial",
            "MatchDialAddressRegexes": ["(?i)(fastly|pypi|python|github)"],
            "DialAddresses": ["pypi.org"],
            "SNIServerName": "pypi.org",
            "VerifyServerNames": ["pypi.org", "www.python.org", "github.com", "www.fastly.com"],
            "ALPNProtocols": ["h2", "http/1.1"],
            "TLSProfile": "Chrome-83",
        }),
    ];
    // User edges first, then built-ins; blank field = standard set.
    let edges: Vec<(String, String)> = user_edges
        .iter()
        .enumerate()
        .map(|(i, ip)| (format!("user-edge-{i}"), ip.clone()))
        .chain(
            BUILTIN_CDN_EDGES
                .iter()
                .enumerate()
                .map(|(i, ip)| (format!("builtin-edge-{i}"), ip.to_string())),
        )
        .collect();
    for (id, ip) in edges {
        let (sni, verify): (String, Vec<String>) = match snis.first() {
            Some(first) => (first.clone(), snis.clone()),
            None => (
                ip.clone(),
                AKAMAI_VERIFY_NAMES.iter().map(|s| s.to_string()).collect(),
            ),
        };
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
/// (wins over rung) → chain narrowing (hard TCP-only limit) → region
/// attempt (hard egress filter, protocol limits stripped because
/// fronted-only × non-US/GB matches almost nothing).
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
    set("DataStoreDirectory", json!(params.data_dir));
    set("ClientVersion", json!("1"));
    set("TunnelProtocol", json!(""));
    set("RemoteServerListURL", json!(""));
    set("LocalSocksProxyPort", json!(params.socks_port));
    if params.lan_sharing {
        set("ListenInterface", json!("any"));
        set(
            "LocalHttpProxyPort",
            json!(crate::config::HTTP_PROXY_PORT),
        );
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
                // force in-proxy; chained runs keep tactics.
                set("DisableTactics", json!(true));
            }
        }
        "D" => {
            set("ConnectionWorkerPoolSize", json!(16));
            if !chained {
                set("DisableTactics", json!(true));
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
            set(
                "FrontedMeekCDNScanSpec",
                json!({
                    "IPCandidates": user_edges,
                    "SNIServerNames": parse_cdn_snis(&settings.cdn_sni_hostnames),
                }),
            );
        }
        set("LimitTunnelProtocols", json!(PROTOCOLS_CDN_FRONTING));
    }

    // Chain narrowing: hard TCP-only limit, in-proxy off.
    if chained {
        set("LimitTunnelProtocols", json!(PROTOCOLS_CHAINABLE));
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

    // Region attempt: hard egress filter, protocol limits stripped.
    if region_attempt {
        let region = settings.egress_region.trim().to_ascii_uppercase();
        config.insert("EgressRegion".to_string(), json!(region));
        config.remove("InitialLimitTunnelProtocols");
        config.remove("InitialLimitTunnelProtocolsCandidateCount");
        config.remove("LimitTunnelProtocols");
    }

    Value::Object(config)
}

/// Whether a preferred-region attempt should precede the ladder.
pub fn wants_region_attempt(settings: &PsiphonSettings) -> bool {
    let region = settings.egress_region.trim().to_ascii_lowercase();
    !region.is_empty() && region != "auto"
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
        assert!(region.get("LimitTunnelProtocols").is_none());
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
    }
}

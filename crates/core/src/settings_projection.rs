//! Project the persisted settings store (flat JSON, Android
//! SharedPreferences layout: profile A bare keys, profiles B–D as
//! `p{n}_<key>`) onto a [`CoreConfig`] for one connect attempt.
//!
//! This is the missing link the final audit found: the UI persisted
//! every setting and the service accepted `Request::Connect`, but
//! nothing turned settings into a config, so the dial could not
//! actually connect. Pure and unit-tested; unknown enum strings fall
//! back to the Android defaults rather than failing the connect.

use serde_json::{Map, Value};

use crate::config::{
    ChainOuterMode, CoreConfig, IpVersion, MasqueTransport, ObfuscationProfile, Protocol,
    ScanMode, SplitTunnelMode, TunnelMode, WarpScannerMode,
};
use crate::dns_tunnel::{DnsTunnelMethod, ResolverTransport};
use crate::foxy::TlsSplitMode;
use crate::psiphon::PsiphonMode;
use crate::scanner::EndpointDiscovery;
use crate::tor::TorMode;

struct Getter<'a> {
    map: &'a Map<String, Value>,
    prefix: String,
}

impl Getter<'_> {
    fn get(&self, key: &str) -> Option<&Value> {
        if self.prefix.is_empty() {
            self.map.get(key)
        } else {
            self.map
                .get(&format!("{}{key}", self.prefix))
                .or_else(|| self.map.get(key))
        }
    }
    fn string(&self, key: &str) -> Option<String> {
        self.get(key).and_then(Value::as_str).map(str::to_string)
    }
    fn non_empty(&self, key: &str) -> Option<String> {
        self.string(key).filter(|s| !s.trim().is_empty())
    }
    fn boolean(&self, key: &str, default: bool) -> bool {
        self.get(key).and_then(Value::as_bool).unwrap_or(default)
    }
    fn number(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(Value::as_u64)
    }
}

/// Build the connect config for the active profile in `settings`
/// (the merged defaults+stored map the app holds).
pub fn config_from_settings(settings: &Map<String, Value>) -> CoreConfig {
    let profile = settings
        .get("active_profile")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(3);
    let g = Getter {
        map: settings,
        prefix: if profile == 0 {
            String::new()
        } else {
            format!("p{profile}_")
        },
    };
    let mut cfg = CoreConfig::default();

    if let Some(p) = g
        .string("default_protocol")
        .and_then(|s| Protocol::from_wire_name(&s))
    {
        cfg.protocol = p;
    }
    cfg.scan_mode = g
        .string("default_scan_mode")
        .and_then(|v| ScanMode::from_wire_name(&v))
        .unwrap_or(ScanMode::Balanced);
    cfg.ip_version = g
        .string("default_scan")
        .and_then(|v| IpVersion::from_wire_name(&v))
        .unwrap_or(IpVersion::Both);
    cfg.endpoint_discovery = g
        .string("endpoint_discovery")
        .and_then(|v| EndpointDiscovery::from_wire_name(&v))
        .unwrap_or_default();
    // Optional scanner overrides (no UI editor yet; settings keys
    // accepted so a restored backup / future editor just works).
    // Invalid entries are dropped here and would fail validation
    // if they ever reached a config another way.
    if let Some(text) = g.string("scan_cidrs") {
        let entries: Vec<String> = text
            .split(|c: char| c == '\n' || c == ',' || c == ';')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect();
        if crate::scanner::split_scan_cidrs(&entries).is_ok() {
            cfg.scan_cidrs = entries;
        }
    }
    if let Some(text) = g.string("scan_ports") {
        if let Ok(ports) = crate::scanner::parse_scan_ports(&text) {
            cfg.scan_ports = ports;
        }
    }
    cfg.masque_transport = match g.string("default_masque_transport").as_deref() {
        Some("h3") | Some("http3") => MasqueTransport::Http3,
        _ => MasqueTransport::Http2,
    };
    cfg.obfuscation_profile = match g.string("obfuscation_profile").as_deref() {
        Some("off") => ObfuscationProfile::Off,
        Some("light") => ObfuscationProfile::Light,
        Some("aggressive") => ObfuscationProfile::Aggressive,
        Some("firewall") => ObfuscationProfile::Firewall,
        Some("gfw") => ObfuscationProfile::Gfw,
        _ => ObfuscationProfile::Balanced,
    };
    if let Some(v) = g.string("tls_curve_preset") {
        cfg.obfuscation_advanced.tls_curve_preset = v;
    }
    cfg.obfuscation_advanced.h2_fragmentation =
        g.string("h2_fragmentation").as_deref() != Some("off");
    cfg.obfuscation_advanced.mixed_case_sni = g.boolean("mixed_case_sni", false);
    cfg.obfuscation_advanced.wireguard_data_check = g.boolean("wireguard_data_check", true);
    cfg.manual_endpoint = g.non_empty("manual_endpoint");
    cfg.manual_inner_endpoint = g.non_empty("manual_inner_endpoint");
    cfg.warp_scanner_mode = g
        .string("warp_scanner_mode")
        .and_then(|v| WarpScannerMode::from_wire_name(&v))
        .unwrap_or_default();
    // MTU: 0/absent = method default; clamp into the legal range.
    let mtu = |key: &str| {
        g.number(key)
            .filter(|v| *v > 0)
            .map(|v| (v as u16).clamp(crate::config::MIN_MTU, crate::config::MAX_MTU))
    };
    cfg.mtu.masque = mtu("mtu_masque");
    cfg.mtu.wireguard = mtu("mtu_wireguard");
    cfg.mtu.wow = mtu("mtu_wow");
    cfg.mtu.psiphon = mtu("mtu_psiphon");
    cfg.mtu.tor = mtu("mtu_tor");
    cfg.mtu.foxy = mtu("mtu_foxy");
    cfg.mtu.shard = mtu("mtu_shard");

    cfg.mim = g.boolean("mim_armed", false);
    cfg.chain_psiphon_over_warp = g.boolean("chain_armed", false);
    cfg.chain_tor_over_warp = g.boolean("tor_chain_armed", false);
    let outer = |key: &str| match g.string(key).as_deref() {
        Some("masque") => ChainOuterMode::Masque,
        Some("wireguard") => ChainOuterMode::WireGuard,
        Some("gool") | Some("wow") => ChainOuterMode::Wow,
        _ => ChainOuterMode::Auto,
    };
    cfg.chain_outer_mode = outer("chain_outer_mode");
    cfg.chain_outer_mode_tor = outer("chain_outer_mode_tor");
    // Generic chain outer (service chain matrix decides what can
    // run). Unknown names stay None rather than guessing a leg.
    cfg.chain_outer_protocol = g
        .string("chain_outer_protocol")
        .and_then(|v| Protocol::from_wire_name(&v));

    cfg.tor.mode = match g.string("tor_connection_mode").as_deref() {
        Some("direct") => TorMode::Direct,
        Some("obfs4") => TorMode::Obfs4,
        Some("meek") => TorMode::Meek,
        Some("snowflake") => TorMode::Snowflake,
        Some("manual") => TorMode::Manual,
        _ => TorMode::Auto,
    };
    cfg.tor.manual_bridges = g.string("tor_manual_bridges").unwrap_or_default();
    cfg.tor.exit_region = g.string("tor_exit_region").unwrap_or_else(|| "auto".into());

    cfg.psiphon.mode = match g.string("psiphon_connection_mode").as_deref() {
        Some("cdn_fronting") | Some("cdn") => PsiphonMode::CdnFronting,
        _ => PsiphonMode::Auto,
    };
    cfg.psiphon.cdn_edge_ips = g.string("psiphon_cdn_edge_ips").unwrap_or_default();
    cfg.psiphon.cdn_sni_hostnames = g.string("psiphon_cdn_sni_hostnames").unwrap_or_default();
    cfg.psiphon.egress_region = g
        .string("psiphon_egress_region")
        .unwrap_or_else(|| "auto".into());

    cfg.foxy.selected_country = g
        .string("foxy_selected_country")
        .unwrap_or_else(|| "auto".into());
    cfg.foxy.tls_split_mode =
        TlsSplitMode::from_wire_name(&g.string("foxy_tls_split_mode").unwrap_or_default());
    if let Some(v) = g.number("foxy_multiplex_streams") {
        cfg.foxy.multiplex_streams = (v as u32).clamp(1, 64);
    }
    cfg.foxy.upstream_proxy_enabled = g.boolean("foxy_upstream_proxy_enabled", false);

    cfg.shard.custom_cf_ip = g.string("shard_custom_cf_ip").unwrap_or_default();
    cfg.shard.smart_split_enabled = g.boolean("smart_split_enabled", false);
    cfg.smart_split = cfg.shard.smart_split_enabled;

    if let Some(m) = g
        .string("dns_tunnel_method")
        .and_then(|s| DnsTunnelMethod::from_wire_name(&s))
    {
        cfg.dns_tunnel.method = m;
    }
    cfg.dns_tunnel.domain = g.string("dns_tunnel_domain").unwrap_or_default();
    cfg.dns_tunnel.key = g.string("dns_tunnel_key").unwrap_or_default();
    cfg.dns_tunnel.resolvers = g
        .string("dns_tunnel_resolvers")
        .unwrap_or_default()
        .split(|c: char| c == '\n' || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    cfg.dns_tunnel.resolver_transport = match g.string("dns_tunnel_transport").as_deref() {
        Some("doh") => ResolverTransport::Doh,
        Some("dot") => ResolverTransport::Dot,
        _ => ResolverTransport::Udp,
    };
    if let Some(v) = g.number("dns_tunnel_encryption") {
        cfg.dns_tunnel.encryption_method = v.min(255) as u8;
    }
    if let Some(v) = g.number("dns_tunnel_qname") {
        cfg.dns_tunnel.max_qname_len = v.min(65535) as u16;
    }
    if let Some(v) = g.number("dns_tunnel_rate") {
        cfg.dns_tunnel.rate_limit_qps = v.min(u32::MAX as u64) as u32;
    }
    cfg.dns_tunnel.record_type = g.string("dns_tunnel_record").unwrap_or_default();
    cfg.dns_tunnel.ssh.host = g.string("dns_tunnel_ssh_host").unwrap_or_default();
    if let Some(v) = g.number("dns_tunnel_ssh_port") {
        if v > 0 {
            cfg.dns_tunnel.ssh.port = v.min(65535) as u16;
        }
    }
    cfg.dns_tunnel.ssh.user = g.string("dns_tunnel_ssh_user").unwrap_or_default();

    cfg.lantern.exit_country = g.string("lantern_country").unwrap_or_else(|| "auto".into());
    cfg.lantern.use_pro_account = g.boolean("lantern_pro", false);
    cfg.lantern.smart_routing = g.boolean("lantern_smart", true);

    cfg.tunnel_mode = match g.string("tunnel_mode").as_deref() {
        Some("socks") => TunnelMode::Socks,
        _ => TunnelMode::Vpn,
    };
    if let Some(v) = g.number("proxy_listen_port") {
        if v > 0 {
            cfg.socks_port = v.min(65535) as u16;
        }
    }
    cfg.lan_sharing = g.boolean("lan_sharing", false);
    cfg.kill_switch = g.boolean("kill_switch", false);
    cfg.allow_lan = g.boolean("local_network_access", false);
    cfg.auto_reconnect = g.boolean("auto_reconnect", true);
    cfg.split_tunnel.mode = match g.string("split_mode").as_deref() {
        Some("include") => SplitTunnelMode::Include,
        Some("exclude") => SplitTunnelMode::Exclude,
        _ => SplitTunnelMode::All,
    };
    // split_apps is stored as a JSON-array string by the UI.
    if let Some(text) = g.string("split_apps") {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&text) {
            cfg.split_tunnel.apps = items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
    }
    cfg.dns_resolvers = g
        .string("dns_servers")
        .unwrap_or_default()
        .split(|c: char| c == '\n' || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(v) = g.string("log_level") {
        // Unknown verbosity falls back to info rather than failing
        // the connect or passing a value the engine ignores.
        cfg.log_level = crate::logs::LogLevel::parse(&v)
            .map(|level| level.wire_name().to_string())
            .unwrap_or_else(|| "info".to_string());
    }
    if let Some(v) = g.string("perf_profile") {
        cfg.perf_profile = v;
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    #[test]
    fn defaults_are_android_defaults() {
        let cfg = config_from_settings(&Map::new());
        assert_eq!(cfg.protocol, Protocol::WireGuard);
        assert_eq!(cfg.socks_port, 10808);
        assert!(cfg.auto_reconnect);
        assert!(!cfg.kill_switch);
    }

    #[test]
    fn profile_b_keys_win_over_bare() {
        let cfg = config_from_settings(&map(json!({
            "active_profile": 1,
            "default_protocol": "wireguard",
            "p1_default_protocol": "tor",
            "p1_kill_switch": true,
            "kill_switch": false
        })));
        assert_eq!(cfg.protocol, Protocol::Tor);
        assert!(cfg.kill_switch);
    }

    #[test]
    fn scanner_and_log_settings_project() {
        let cfg = config_from_settings(&map(json!({
            "default_scan_mode": "stealth",
            "default_scan": "v6",
            "endpoint_discovery": "fresh",
            "warp_scanner_mode": "ptech-ipv6",
            "scan_cidrs": "162.159.192.0/24\n2606:4700:d0::/48",
            "scan_ports": "2408, 500",
            "log_level": "chatty"
        })));
        assert_eq!(cfg.scan_mode, ScanMode::Verified);
        assert_eq!(cfg.ip_version, IpVersion::V6);
        assert_eq!(cfg.endpoint_discovery, EndpointDiscovery::Fresh);
        assert_eq!(cfg.warp_scanner_mode, WarpScannerMode::PtechIpv6);
        assert_eq!(cfg.scan_cidrs.len(), 2);
        assert_eq!(cfg.scan_ports, vec![2408, 500]);
        assert_eq!(cfg.log_level, "info");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn lists_and_clamps() {
        let cfg = config_from_settings(&map(json!({
            "default_protocol": "dns_tunnel",
            "dns_tunnel_method": "dnstt+ssh",
            "dns_tunnel_resolvers": "1.1.1.1\n8.8.8.8, 9.9.9.9",
            "foxy_multiplex_streams": 500,
            "mtu_wireguard": 9999,
            "split_mode": "exclude",
            "split_apps": "[\"C:\\\\Apps\\\\a.exe\"]",
            "dns_servers": "1.1.1.1, https://dns.example/dns-query"
        })));
        assert_eq!(cfg.dns_tunnel.method, DnsTunnelMethod::DnsttSsh);
        assert_eq!(cfg.dns_tunnel.resolvers.len(), 3);
        assert_eq!(cfg.foxy.multiplex_streams, 64);
        assert_eq!(cfg.mtu.wireguard, Some(1500));
        assert_eq!(cfg.split_tunnel.apps.len(), 1);
        assert_eq!(cfg.dns_resolvers.len(), 2);
    }
}

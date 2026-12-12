//! DNS-tunnel method model, settings and client-config generation.
//!
//! Upstream MSN-GUARD lists 11 DNS-tunnel methods in its README but
//! ships no Android code for them (parity-checklist §2.9); the user
//! wants them complete anyway, so this module is new development
//! against the real open-source engines (docs/dns-tunnels.md):
//!
//! - MasterDNS / StormDNS / CottenDNS: one Go lineage
//!   (MasterDnsVPN -> StormDNS -> CottenDNS), TOML client config,
//!   shared encryption key + delegated domain + resolver list,
//!   local SOCKS5.
//! - DNSTT / VayDNS / NoizDNS: dnstt lineage (KCP + Noise), client
//!   flags `-udp <resolver> -pubkey <hex> <domain> <listen>`.
//! - Soar: getlantern/soar (Go) + soar-rs (Rust), delegated zone +
//!   server public key, multi-resolver.
//! - `+SSH` variants chain an SSH dynamic forward through the
//!   tunnel's local SOCKS/TCP endpoint; they need SSH server
//!   material in addition to the DNS-tunnel server.
//!
//! Honesty rule: every method needs a server the user (or the
//! project) operates — a delegated subdomain and key material.
//! Without domain + key + engine binary the service transport
//! returns `NotImplemented`; nothing here fakes a tunnel.

use serde::{Deserialize, Serialize};

/// Local SOCKS port DNS-tunnel engines expose to the TUN bridge.
/// 1824: after Tor front/SOCKS/DNS (1821-1823), before chain 1820.
pub const DNS_TUNNEL_SOCKS_PORT: u16 = 1824;
/// Local port the SSH dynamic forward listens on in +SSH variants.
pub const DNS_TUNNEL_SSH_SOCKS_PORT: u16 = 1825;

/// The 11 README methods, in README order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTunnelMethod {
    StormDns,
    MasterDns,
    CottenDns,
    Soar,
    SoarSsh,
    Dnstt,
    DnsttSsh,
    VayDns,
    VayDnsSsh,
    NoizDns,
    NoizDnsSsh,
}

/// Engine family a method's client binary/config belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineFamily {
    /// MasterDnsVPN lineage: TOML config + resolvers file.
    MasterLineage,
    /// dnstt lineage: CLI flags, Noise pubkey.
    DnsttLineage,
    /// getlantern/soar.
    Soar,
}

impl DnsTunnelMethod {
    pub const ALL: [DnsTunnelMethod; 11] = [
        DnsTunnelMethod::StormDns,
        DnsTunnelMethod::MasterDns,
        DnsTunnelMethod::CottenDns,
        DnsTunnelMethod::Soar,
        DnsTunnelMethod::SoarSsh,
        DnsTunnelMethod::Dnstt,
        DnsTunnelMethod::DnsttSsh,
        DnsTunnelMethod::VayDns,
        DnsTunnelMethod::VayDnsSsh,
        DnsTunnelMethod::NoizDns,
        DnsTunnelMethod::NoizDnsSsh,
    ];

    pub fn wire_name(self) -> &'static str {
        match self {
            DnsTunnelMethod::StormDns => "stormdns",
            DnsTunnelMethod::MasterDns => "masterdns",
            DnsTunnelMethod::CottenDns => "cottendns",
            DnsTunnelMethod::Soar => "soar",
            DnsTunnelMethod::SoarSsh => "soar_ssh",
            DnsTunnelMethod::Dnstt => "dnstt",
            DnsTunnelMethod::DnsttSsh => "dnstt_ssh",
            DnsTunnelMethod::VayDns => "vaydns",
            DnsTunnelMethod::VayDnsSsh => "vaydns_ssh",
            DnsTunnelMethod::NoizDns => "noizdns",
            DnsTunnelMethod::NoizDnsSsh => "noizdns_ssh",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<DnsTunnelMethod> {
        // Accept wire names and display names alike: "dnstt_ssh",
        // "DNSTT + SSH" and "dnstt-ssh" all normalise to "dnstt_ssh"
        // (runs of separators collapse to a single underscore).
        let mut n = String::new();
        for c in name.trim().chars() {
            if c.is_ascii_alphanumeric() {
                n.push(c.to_ascii_lowercase());
            } else if !n.is_empty() && !n.ends_with('_') {
                n.push('_');
            }
        }
        let n = n.trim_end_matches('_');
        DnsTunnelMethod::ALL
            .into_iter()
            .find(|m| m.wire_name() == n)
    }

    pub fn display_name(self) -> &'static str {
        match self {
            DnsTunnelMethod::StormDns => "StormDNS",
            DnsTunnelMethod::MasterDns => "MasterDNS",
            DnsTunnelMethod::CottenDns => "CottenDNS",
            DnsTunnelMethod::Soar => "Soar",
            DnsTunnelMethod::SoarSsh => "Soar + SSH",
            DnsTunnelMethod::Dnstt => "DNSTT",
            DnsTunnelMethod::DnsttSsh => "DNSTT + SSH",
            DnsTunnelMethod::VayDns => "VayDNS",
            DnsTunnelMethod::VayDnsSsh => "VayDNS + SSH",
            DnsTunnelMethod::NoizDns => "NoizDNS",
            DnsTunnelMethod::NoizDnsSsh => "NoizDNS + SSH",
        }
    }

    pub fn family(self) -> EngineFamily {
        match self {
            DnsTunnelMethod::StormDns
            | DnsTunnelMethod::MasterDns
            | DnsTunnelMethod::CottenDns => EngineFamily::MasterLineage,
            DnsTunnelMethod::Soar | DnsTunnelMethod::SoarSsh => EngineFamily::Soar,
            _ => EngineFamily::DnsttLineage,
        }
    }

    pub fn uses_ssh(self) -> bool {
        matches!(
            self,
            DnsTunnelMethod::SoarSsh
                | DnsTunnelMethod::DnsttSsh
                | DnsTunnelMethod::VayDnsSsh
                | DnsTunnelMethod::NoizDnsSsh
        )
    }

    /// Client executable file name the service looks for beside the
    /// app (CI packaging fetches/builds these; see docs).
    pub fn client_binary(self) -> &'static str {
        match self {
            DnsTunnelMethod::StormDns => "stormdns-client.exe",
            DnsTunnelMethod::MasterDns => "masterdns-client.exe",
            DnsTunnelMethod::CottenDns => "cottendns-client.exe",
            DnsTunnelMethod::Soar | DnsTunnelMethod::SoarSsh => "soar-client.exe",
            DnsTunnelMethod::Dnstt | DnsTunnelMethod::DnsttSsh => "dnstt-client.exe",
            DnsTunnelMethod::VayDns | DnsTunnelMethod::VayDnsSsh => "vaydns-client.exe",
            DnsTunnelMethod::NoizDns | DnsTunnelMethod::NoizDnsSsh => "noizdns-client.exe",
        }
    }
}

/// Resolver transport for the client->resolver leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResolverTransport {
    #[default]
    Udp,
    Tcp,
    Doh,
    Dot,
}

/// SSH chain material for +SSH variants. Passwords are never stored
/// in settings; key-based auth via a service-owned key file only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SshChainSettings {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Host key fingerprint pin (SHA256:...), empty = unpinned
    /// (transport refuses unpinned in release builds).
    pub host_key_fingerprint: String,
}

/// Per-method advanced settings (one profile-wide record; the UI
/// edits the selected method's fields, values persist per method
/// via `dns_tunnel_<method>_*` keys in the settings store).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsTunnelSettings {
    pub method: DnsTunnelMethod,
    /// Delegated tunnel domain/zone, e.g. `v.example.com`.
    pub domain: String,
    /// Shared encryption key (Master lineage) or server public key
    /// hex (dnstt lineage / Soar). Stored in settings; the service
    /// writes it only into its ACL-restricted config dir.
    pub key: String,
    /// Recursive resolvers, one per line in UI; empty = engine
    /// defaults / discovery where supported.
    pub resolvers: Vec<String>,
    pub resolver_transport: ResolverTransport,
    /// Master-lineage DATA_ENCRYPTION_METHOD (0 none, 1 XOR,
    /// 2 ChaCha20, 3 AES-128-GCM, 4 AES-192-GCM, 5 AES-256-GCM
    /// per StormDNS docs; exact numbering per engine docs).
    pub encryption_method: u8,
    /// Max QNAME length cap (VayDNS/dnstt wire tuning); 0 = default.
    pub max_qname_len: u16,
    /// Query rate limit per resolver (qps); 0 = engine default.
    pub rate_limit_qps: u32,
    /// Record type override: "", "TXT", "NULL", "CNAME", "MX", "A".
    pub record_type: String,
    pub ssh: SshChainSettings,
}

impl Default for DnsTunnelSettings {
    fn default() -> Self {
        DnsTunnelSettings {
            method: DnsTunnelMethod::StormDns,
            domain: String::new(),
            key: String::new(),
            resolvers: Vec::new(),
            resolver_transport: ResolverTransport::Udp,
            encryption_method: 1,
            max_qname_len: 0,
            rate_limit_qps: 0,
            record_type: String::new(),
            ssh: SshChainSettings {
                port: 22,
                ..Default::default()
            },
        }
    }
}

/// Validate a delegated domain: labels of [a-z0-9-], at least two
/// labels, no leading/trailing dot or hyphen label.
pub fn valid_tunnel_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Parse/validate one resolver entry: `ip`, `ip:port`, `[ipv6]:port`,
/// or CIDR (Master lineage expands ranges). Returns normalized text.
pub fn parse_resolver(entry: &str) -> Option<String> {
    let e = entry.trim();
    if e.is_empty() || e.len() > 64 {
        return None;
    }
    // CIDR form a.b.c.d/n
    if let Some((ip, prefix)) = e.split_once('/') {
        let ok_ip = ip.parse::<std::net::Ipv4Addr>().is_ok();
        let ok_prefix = prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false);
        return if ok_ip && ok_prefix {
            Some(e.to_string())
        } else {
            None
        };
    }
    if e.parse::<std::net::IpAddr>().is_ok() || e.parse::<std::net::SocketAddr>().is_ok() {
        return Some(e.to_string());
    }
    None
}

impl DnsTunnelSettings {
    /// Missing prerequisites, in UI order. Empty = ready to attempt
    /// (engine binary presence is the service's check, not this).
    pub fn missing_prerequisites(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !valid_tunnel_domain(&self.domain) {
            missing.push("domain");
        }
        if self.key.trim().is_empty() {
            missing.push("key");
        }
        if self.method.uses_ssh() {
            if self.ssh.host.trim().is_empty() {
                missing.push("ssh_host");
            }
            if self.ssh.user.trim().is_empty() {
                missing.push("ssh_user");
            }
        }
        missing
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.domain.is_empty() && !valid_tunnel_domain(&self.domain) {
            return Err(format!("invalid tunnel domain: {}", self.domain));
        }
        for r in &self.resolvers {
            if parse_resolver(r).is_none() {
                return Err(format!("invalid resolver: {r}"));
            }
        }
        if self.encryption_method > 5 {
            return Err("encryption_method out of range".into());
        }
        if self.max_qname_len != 0 && !(32..=253).contains(&self.max_qname_len) {
            return Err("max_qname_len out of range".into());
        }
        let rt = self.record_type.trim().to_ascii_uppercase();
        if !rt.is_empty() && !["TXT", "NULL", "CNAME", "MX", "A", "AAAA"].contains(&rt.as_str()) {
            return Err(format!("unsupported record type: {rt}"));
        }
        Ok(())
    }

    /// Master-lineage `client_config.toml` (StormDNS/MasterDNS/
    /// CottenDNS share the schema lineage; unknown keys are the
    /// risk documented in docs/dns-tunnels.md).
    pub fn master_lineage_toml(&self, listen_port: u16) -> String {
        let mut out = String::new();
        out.push_str(&format!("DOMAINS = [{:?}]\n", self.domain.trim()));
        out.push_str(&format!(
            "DATA_ENCRYPTION_METHOD = {}\n",
            self.encryption_method
        ));
        out.push_str(&format!("ENCRYPTION_KEY = {:?}\n", self.key.trim()));
        out.push_str("PROTOCOL_TYPE = \"SOCKS5\"\n");
        out.push_str("LISTEN_IP = \"127.0.0.1\"\n");
        out.push_str(&format!("LISTEN_PORT = {listen_port}\n"));
        out.push_str("STARTUP_MODE = \"resolvers\"\n");
        out
    }

    /// Master-lineage `client_resolvers.txt` body.
    pub fn resolvers_file(&self) -> String {
        let mut out = String::new();
        for r in &self.resolvers {
            if let Some(parsed) = parse_resolver(r) {
                out.push_str(&parsed);
                out.push('\n');
            }
        }
        out
    }

    /// dnstt-lineage client argv (dnstt/VayDNS/NoizDNS share the
    /// flag shape; VayDNS adds wire-format flags when set).
    pub fn dnstt_argv(&self, listen_port: u16) -> Vec<String> {
        let resolver = self
            .resolvers
            .first()
            .and_then(|r| parse_resolver(r))
            .unwrap_or_else(|| "8.8.8.8:53".to_string());
        let resolver = if resolver.contains(':') && !resolver.starts_with('[') {
            resolver
        } else if resolver.contains(':') {
            resolver
        } else {
            format!("{resolver}:53")
        };
        let mut argv = vec![
            "-udp".to_string(),
            resolver,
            "-pubkey".to_string(),
            self.key.trim().to_string(),
        ];
        if self.max_qname_len > 0 {
            argv.push("-max-qname-len".to_string());
            argv.push(self.max_qname_len.to_string());
        }
        if !self.record_type.trim().is_empty() {
            argv.push("-record-type".to_string());
            argv.push(self.record_type.trim().to_ascii_uppercase());
        }
        argv.push(self.domain.trim().to_string());
        argv.push(format!("127.0.0.1:{listen_port}"));
        argv
    }

    /// Soar wrapper argv (`third_party/soar-client`, built by
    /// `scripts/build_soar.py`): plain Soar exposes loopback
    /// SOCKS5 on `listen_port`; Soar + SSH instead TCP-forwards
    /// `listen_port` through the tunnel to the SSH endpoint, so
    /// the service's `ssh -D ... -p <listen_port> user@127.0.0.1`
    /// leg works unchanged. Empty resolver list = wrapper seeds
    /// public resolvers + discovery. Caller must refuse
    /// DoH/DoT resolver transport first: the soar library has no
    /// DoH/DoT resolver ingress, only UDP/TCP paths.
    pub fn soar_argv(&self, listen_port: u16) -> Vec<String> {
        let mut argv = vec![
            "-domain".to_string(),
            self.domain.trim().to_string(),
            "-pubkey".to_string(),
            self.key.trim().to_string(),
        ];
        let resolvers: Vec<String> = self
            .resolvers
            .iter()
            .filter_map(|r| parse_resolver(r))
            .collect();
        if !resolvers.is_empty() {
            argv.push("-resolvers".to_string());
            argv.push(resolvers.join(","));
        }
        argv.push("-tcp".to_string());
        argv.push(
            match self.resolver_transport {
                ResolverTransport::Tcp => "only",
                // UDP preference still keeps upstream's TCP/53
                // fallback for resolvers that never answer UDP.
                _ => "auto",
            }
            .to_string(),
        );
        if self.method.uses_ssh() {
            let ssh_port = if self.ssh.port == 0 { 22 } else { self.ssh.port };
            argv.push("-forward".to_string());
            argv.push(format!("127.0.0.1:{listen_port}"));
            argv.push("-forward-target".to_string());
            argv.push(format!("{}:{ssh_port}", self.ssh.host.trim()));
        } else {
            argv.push("-socks".to_string());
            argv.push(format!("127.0.0.1:{listen_port}"));
        }
        argv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eleven_methods_round_trip() {
        assert_eq!(DnsTunnelMethod::ALL.len(), 11);
        for m in DnsTunnelMethod::ALL {
            assert_eq!(DnsTunnelMethod::from_wire_name(m.wire_name()), Some(m));
        }
        assert_eq!(
            DnsTunnelMethod::from_wire_name("DNSTT + SSH"),
            Some(DnsTunnelMethod::DnsttSsh)
        );
        assert_eq!(DnsTunnelMethod::from_wire_name("slipstream"), None);
    }

    #[test]
    fn domain_validation() {
        assert!(valid_tunnel_domain("v.example.com"));
        assert!(valid_tunnel_domain("t.example.com."));
        assert!(!valid_tunnel_domain("localhost"));
        assert!(!valid_tunnel_domain("-bad.example.com"));
        assert!(!valid_tunnel_domain("bad_domain.example.com"));
        assert!(!valid_tunnel_domain(""));
    }

    #[test]
    fn resolver_parsing() {
        assert_eq!(parse_resolver("8.8.8.8").as_deref(), Some("8.8.8.8"));
        assert_eq!(parse_resolver("1.1.1.1:53").as_deref(), Some("1.1.1.1:53"));
        assert_eq!(
            parse_resolver("[2001:4860:4860::8888]:53").as_deref(),
            Some("[2001:4860:4860::8888]:53")
        );
        assert_eq!(parse_resolver("192.0.2.0/30").as_deref(), Some("192.0.2.0/30"));
        assert_eq!(parse_resolver("not-an-ip"), None);
        assert_eq!(parse_resolver("192.0.2.0/33"), None);
    }

    #[test]
    fn prerequisites_and_config_generation() {
        let mut s = DnsTunnelSettings::default();
        assert_eq!(s.missing_prerequisites(), vec!["domain", "key"]);
        s.domain = "v.example.com".into();
        s.key = "secret-key".into();
        s.resolvers = vec!["8.8.8.8".into(), "bad".into()];
        assert!(s.validate().is_err());
        s.resolvers = vec!["8.8.8.8".into()];
        assert!(s.validate().is_ok());
        assert!(s.missing_prerequisites().is_empty());
        let toml = s.master_lineage_toml(DNS_TUNNEL_SOCKS_PORT);
        assert!(toml.contains("DOMAINS = [\"v.example.com\"]"));
        assert!(toml.contains("LISTEN_PORT = 1824"));
        let argv = s.dnstt_argv(DNS_TUNNEL_SOCKS_PORT);
        assert_eq!(argv[0], "-udp");
        assert_eq!(argv[1], "8.8.8.8:53");
        assert_eq!(argv.last().unwrap(), "127.0.0.1:1824");
    }

    #[test]
    fn soar_argv_shapes() {
        let mut s = DnsTunnelSettings {
            method: DnsTunnelMethod::Soar,
            domain: "t.example.com".into(),
            key: "cHVia2V5".into(),
            resolvers: vec!["8.8.8.8".into(), "1.1.1.1:5353".into()],
            ..Default::default()
        };
        let argv = s.soar_argv(DNS_TUNNEL_SOCKS_PORT);
        assert_eq!(
            argv,
            vec![
                "-domain", "t.example.com", "-pubkey", "cHVia2V5",
                "-resolvers", "8.8.8.8,1.1.1.1:5353",
                "-tcp", "auto", "-socks", "127.0.0.1:1824",
            ]
        );
        // No resolvers: wrapper seeds + discovery, no flag.
        s.resolvers.clear();
        s.resolver_transport = ResolverTransport::Tcp;
        let argv = s.soar_argv(DNS_TUNNEL_SOCKS_PORT);
        assert!(!argv.iter().any(|a| a == "-resolvers"));
        assert!(argv.windows(2).any(|w| w == ["-tcp", "only"]));
        // Soar + SSH forwards to the SSH endpoint instead of SOCKS.
        s.method = DnsTunnelMethod::SoarSsh;
        s.ssh.host = "203.0.113.10".into();
        s.ssh.port = 2222;
        let argv = s.soar_argv(DNS_TUNNEL_SOCKS_PORT);
        assert!(argv.windows(2).any(|w| w == ["-forward", "127.0.0.1:1824"]));
        assert!(argv
            .windows(2)
            .any(|w| w == ["-forward-target", "203.0.113.10:2222"]));
        assert!(!argv.iter().any(|a| a == "-socks"));
    }

    #[test]
    fn ssh_variant_needs_ssh_material() {
        let mut s = DnsTunnelSettings {
            method: DnsTunnelMethod::SoarSsh,
            domain: "t.example.com".into(),
            key: "abcd".into(),
            ..Default::default()
        };
        assert_eq!(s.missing_prerequisites(), vec!["ssh_host", "ssh_user"]);
        s.ssh.host = "203.0.113.10".into();
        s.ssh.user = "tunnel".into();
        assert!(s.missing_prerequisites().is_empty());
    }
}

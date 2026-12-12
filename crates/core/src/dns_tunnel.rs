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
use sha2::{Digest, Sha256};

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
/// CIDR or `CIDR:port` (Master lineage expands ranges; the
/// `CIDR:port` form is documented in MasterDnsVPN's README).
/// Returns normalized text. Port 0 is never a usable resolver.
pub fn parse_resolver(entry: &str) -> Option<String> {
    let e = entry.trim();
    if e.is_empty() || e.len() > 64 {
        return None;
    }
    // CIDR forms a.b.c.d/n and a.b.c.d/n:port
    if let Some((ip, rest)) = e.split_once('/') {
        let ok_ip = ip.parse::<std::net::Ipv4Addr>().is_ok();
        let (prefix, port_ok) = match rest.split_once(':') {
            Some((prefix, port)) => (
                prefix,
                port.parse::<u16>().map(|p| p != 0).unwrap_or(false),
            ),
            None => (rest, true),
        };
        let ok_prefix = prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false);
        return if ok_ip && ok_prefix && port_ok {
            Some(e.to_string())
        } else {
            None
        };
    }
    if e.parse::<std::net::IpAddr>().is_ok() {
        return Some(e.to_string());
    }
    if let Ok(addr) = e.parse::<std::net::SocketAddr>() {
        if addr.port() != 0 {
            return Some(e.to_string());
        }
    }
    None
}

/// `host:port` text for engines that take a single resolver socket
/// address (dnstt/VayDNS `-udp`/`-dot`, Soar `-resolvers`). Bare
/// IPv6 gets brackets + the default port; CIDR ranges have no
/// single socket address and return `None`.
pub fn resolver_socket_addr(entry: &str, default_port: u16) -> Option<String> {
    let parsed = parse_resolver(entry)?;
    if parsed.contains('/') {
        return None;
    }
    if let Ok(ip) = parsed.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}:{default_port}"),
            std::net::IpAddr::V6(v6) => format!("[{v6}]:{default_port}"),
        });
    }
    // Already ip:port / [ipv6]:port (validated above).
    Some(parsed)
}

/// Minimal base64 decoder (standard + URL alphabets, padded or
/// raw). Used for Soar keys and SSH host-key blobs; no new dep.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .trim()
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            acc |= value(*b)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

fn base64_encode_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            acc |= (*b as u32) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((acc >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
    }
    out
}

/// OpenSSH SHA256 host-key fingerprint (`SHA256:<base64-nopad>`)
/// for a base64 key blob as printed by `ssh-keyscan`/`known_hosts`.
pub fn ssh_host_key_fingerprint(key_blob_b64: &str) -> Option<String> {
    let blob = base64_decode(key_blob_b64)?;
    if blob.is_empty() {
        return None;
    }
    let digest = Sha256::digest(&blob);
    Some(format!("SHA256:{}", base64_encode_nopad(&digest)))
}

/// Compare a user-pinned fingerprint with a computed one; the
/// `SHA256:` prefix and base64 padding are optional on the pin.
pub fn ssh_fingerprint_matches(pin: &str, computed: &str) -> bool {
    fn norm(s: &str) -> &str {
        s.trim()
            .strip_prefix("SHA256:")
            .unwrap_or(s.trim())
            .trim_end_matches('=')
    }
    !norm(pin).is_empty() && norm(pin) == norm(computed)
}

/// Parse one `ssh-keyscan` output line into
/// `(host_pattern, key_type, key_blob_b64)`; comment/blank lines
/// and malformed lines return `None`.
pub fn parse_ssh_keyscan_line(line: &str) -> Option<(String, String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let host = parts.next()?;
    let key_type = parts.next()?;
    let blob = parts.next()?;
    if !key_type.starts_with("ssh-") && !key_type.starts_with("ecdsa-") {
        return None;
    }
    base64_decode(blob)?;
    Some((host.to_string(), key_type.to_string(), blob.to_string()))
}

impl DnsTunnelSettings {
    /// Domain as engines expect it: trimmed, no trailing dot
    /// (a trailing dot is valid DNS but breaks exact-match checks
    /// against the server's configured domain in this lineage).
    pub fn normalized_domain(&self) -> &str {
        self.domain.trim().trim_end_matches('.')
    }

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
        // Master lineage starts from client_resolvers.txt
        // (STARTUP_MODE="resolvers"); an empty list can never
        // connect, so say so instead of spawning a doomed engine.
        // dnstt/VayDNS fall back to a default resolver and Soar
        // seeds + discovers, so they do not require the list.
        if self.method.family() == EngineFamily::MasterLineage
            && !self.resolvers.iter().any(|r| parse_resolver(r).is_some())
        {
            missing.push("resolvers");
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

    /// One resolver entry in the shape this method+transport
    /// actually consumes: IP/CIDR for Master lineage, a single
    /// socket address for dnstt/VayDNS/Soar, an https URL for
    /// dnstt/VayDNS DoH, host[:port] for their DoT.
    fn valid_resolver_entry(&self, entry: &str) -> bool {
        let e = entry.trim();
        match (self.method.family(), self.resolver_transport) {
            (EngineFamily::DnsttLineage, ResolverTransport::Doh) => {
                e.starts_with("https://") && e.len() > "https://".len() && !e.contains(char::is_whitespace)
            }
            (EngineFamily::DnsttLineage, ResolverTransport::Dot) => {
                // hostname or IP, optional :port (default 853).
                if parse_resolver(e).is_some() && !e.contains('/') {
                    return true;
                }
                let host = e.rsplit_once(':').map(|(h, p)| {
                    if p.parse::<u16>().map(|p| p != 0).unwrap_or(false) {
                        h
                    } else {
                        e
                    }
                }).unwrap_or(e);
                valid_tunnel_domain(host)
            }
            (EngineFamily::MasterLineage, _) => parse_resolver(e).is_some(),
            _ => resolver_socket_addr(e, 53).is_some(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.domain.is_empty() && !valid_tunnel_domain(&self.domain) {
            return Err(format!("invalid tunnel domain: {}", self.domain));
        }
        for r in &self.resolvers {
            // Lenient shape check only: config.validate() runs for
            // every protocol, so stale DNS-tunnel settings must not
            // block e.g. WireGuard. Per-method strictness lives in
            // validate_for_connect(), called by the DNS transport.
            let e = r.trim();
            let basic = parse_resolver(e).is_some()
                || e.starts_with("https://")
                || valid_tunnel_domain(e);
            if !basic {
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
        if !rt.is_empty()
            && !["TXT", "NULL", "CNAME", "MX", "A", "AAAA", "NS", "SRV", "CAA"]
                .contains(&rt.as_str())
        {
            return Err(format!("unsupported record type: {rt}"));
        }
        Ok(())
    }

    /// Strict per-method checks, run only when actually connecting
    /// a DNS tunnel (see validate() for why these are separate).
    pub fn validate_for_connect(&self) -> Result<(), String> {
        self.validate()?;
        for r in &self.resolvers {
            if !self.valid_resolver_entry(r) {
                return Err(format!(
                    "invalid resolver for {}: {r}",
                    self.method.display_name()
                ));
            }
        }
        let rt = self.record_type.trim().to_ascii_uppercase();
        // Key shape per family (empty key is a missing-prerequisite
        // report, not a format error).
        let key = self.key.trim();
        if !key.is_empty() {
            match self.method.family() {
                EngineFamily::DnsttLineage => {
                    let hex_ok = key.len() == 64
                        && key.chars().all(|c| c.is_ascii_hexdigit());
                    if !hex_ok {
                        return Err(format!(
                            "{} server public key must be 64 hex digits",
                            self.method.display_name()
                        ));
                    }
                }
                EngineFamily::Soar => {
                    let ok = (key.len() == 64
                        && key.chars().all(|c| c.is_ascii_hexdigit()))
                        || base64_decode(key).map(|b| b.len()) == Some(32);
                    if !ok {
                        return Err(
                            "Soar server public key must be a 32-byte Ed25519 key in base64 or hex"
                                .into(),
                        );
                    }
                }
                EngineFamily::MasterLineage => {}
            }
        }
        // Resolver transport support, verified against upstream
        // docs/source (docs/dns-tunnels.md): refuse combinations
        // the engine cannot honour instead of silently using UDP.
        let transport_ok = match self.method {
            // CottenDNS RESOLVER_TRANSPORT: udp/tcp/dot/doh.
            DnsTunnelMethod::CottenDns => true,
            // Master/Storm clients are UDP/53 only.
            DnsTunnelMethod::StormDns | DnsTunnelMethod::MasterDns => {
                self.resolver_transport == ResolverTransport::Udp
            }
            // dnstt/VayDNS: -udp / -doh / -dot, no plain TCP DNS.
            DnsTunnelMethod::Dnstt
            | DnsTunnelMethod::DnsttSsh
            | DnsTunnelMethod::VayDns
            | DnsTunnelMethod::VayDnsSsh
            | DnsTunnelMethod::NoizDns
            | DnsTunnelMethod::NoizDnsSsh => {
                self.resolver_transport != ResolverTransport::Tcp
            }
            // Soar library: UDP/TCP paths only.
            DnsTunnelMethod::Soar | DnsTunnelMethod::SoarSsh => matches!(
                self.resolver_transport,
                ResolverTransport::Udp | ResolverTransport::Tcp
            ),
        };
        if !transport_ok {
            return Err(format!(
                "{} does not support {:?} resolver transport",
                self.method.display_name(),
                self.resolver_transport
            ));
        }
        // Advanced wire tuning exists only on VayDNS
        // (-max-qname-len/-record-type/-rps). Stock dnstt-client
        // rejects those flags outright; the other engines ignore
        // them, which would silently mislead. Refuse instead.
        let vay = matches!(
            self.method,
            DnsTunnelMethod::VayDns | DnsTunnelMethod::VayDnsSsh
        );
        if !vay
            && (self.max_qname_len != 0
                || self.rate_limit_qps != 0
                || !self.record_type.trim().is_empty())
        {
            return Err(format!(
                "max QNAME length / record type / rate limit are VayDNS-only settings; \
                 clear them for {}",
                self.method.display_name()
            ));
        }
        if vay
            && !rt.is_empty()
            && !["TXT", "NULL", "CNAME", "A", "AAAA", "MX", "NS", "SRV", "CAA"]
                .contains(&rt.as_str())
        {
            return Err(format!("VayDNS record type not supported: {rt}"));
        }
        // SSH material ends up in ssh.exe argv; keep it to shapes
        // that cannot be read as options or split into extra args.
        if self.method.uses_ssh() {
            let user = self.ssh.user.trim();
            if !user.is_empty()
                && (user.starts_with('-')
                    || !user
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
            {
                return Err(format!("invalid SSH user: {user}"));
            }
            let host = self.ssh.host.trim();
            if !host.is_empty()
                && host.parse::<std::net::IpAddr>().is_err()
                && !valid_tunnel_domain(host)
            {
                return Err(format!("invalid SSH host: {host}"));
            }
        }
        Ok(())
    }

    /// Master-lineage `client_config.toml` (StormDNS/MasterDNS/
    /// CottenDNS share the schema lineage; unknown keys are the
    /// risk documented in docs/dns-tunnels.md).
    pub fn master_lineage_toml(&self, listen_port: u16) -> String {
        let mut out = String::new();
        out.push_str(&format!("DOMAINS = [{:?}]\n", self.normalized_domain()));
        out.push_str(&format!(
            "DATA_ENCRYPTION_METHOD = {}\n",
            self.encryption_method
        ));
        out.push_str(&format!("ENCRYPTION_KEY = {:?}\n", self.key.trim()));
        out.push_str("PROTOCOL_TYPE = \"SOCKS5\"\n");
        out.push_str("LISTEN_IP = \"127.0.0.1\"\n");
        out.push_str(&format!("LISTEN_PORT = {listen_port}\n"));
        // The TUN bridge speaks no-auth SOCKS5 to loopback only;
        // never inherit a sample/default that enables SOCKS auth,
        // a local DNS listener on :53, or (Storm/Cotten) the local
        // HTTP API, whose sample default is enabled on :9157.
        out.push_str("SOCKS5_AUTH = false\n");
        out.push_str("LOCAL_DNS_ENABLED = false\n");
        if matches!(
            self.method,
            DnsTunnelMethod::StormDns | DnsTunnelMethod::CottenDns
        ) {
            out.push_str("API_ENABLED = false\n");
        }
        if self.method == DnsTunnelMethod::CottenDns {
            // CottenDNS-only knob (verified in its sample config):
            // udp/tcp/dot/doh carrier to the resolvers. DoT/DoH
            // need the matching server listener + a cert the
            // client can verify for the resolver IP.
            let transport = match self.resolver_transport {
                ResolverTransport::Udp => "udp",
                ResolverTransport::Tcp => "tcp",
                ResolverTransport::Doh => "doh",
                ResolverTransport::Dot => "dot",
            };
            out.push_str(&format!("RESOLVER_TRANSPORT = {transport:?}\n"));
        }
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

    /// dnstt-lineage client argv. Verified against upstream:
    /// stock dnstt-client accepts exactly one of
    /// `-udp ADDR`/`-doh URL`/`-dot ADDR` plus `-pubkey HEX
    /// DOMAIN LOCALADDR` — it has no `-max-qname-len`,
    /// `-record-type` or rate-limit flag, and Go's flag package
    /// exits on unknown flags, so those are VayDNS-only here
    /// (`validate` refuses them for other methods). VayDNS
    /// record-type values are lowercase.
    pub fn dnstt_argv(&self, listen_port: u16) -> Vec<String> {
        let first = self.resolvers.first().map(|r| r.trim());
        let (flag, resolver) = match self.resolver_transport {
            ResolverTransport::Doh => (
                "-doh",
                first
                    .filter(|r| r.starts_with("https://"))
                    .unwrap_or("https://dns.google/dns-query")
                    .to_string(),
            ),
            ResolverTransport::Dot => (
                "-dot",
                first
                    .and_then(|r| {
                        resolver_socket_addr(r, 853).or_else(|| {
                            // hostname[:port] form
                            if r.contains(':') {
                                Some(r.to_string())
                            } else if valid_tunnel_domain(r) {
                                Some(format!("{r}:853"))
                            } else {
                                None
                            }
                        })
                    })
                    .unwrap_or_else(|| "dns.google:853".to_string()),
            ),
            // UDP (TCP is refused in validate: no such mode).
            _ => (
                "-udp",
                first
                    .and_then(|r| resolver_socket_addr(r, 53))
                    .unwrap_or_else(|| "8.8.8.8:53".to_string()),
            ),
        };
        let mut argv = vec![
            flag.to_string(),
            resolver,
            "-pubkey".to_string(),
            self.key.trim().to_string(),
        ];
        if matches!(
            self.method,
            DnsTunnelMethod::VayDns | DnsTunnelMethod::VayDnsSsh
        ) {
            if self.max_qname_len > 0 {
                argv.push("-max-qname-len".to_string());
                argv.push(self.max_qname_len.to_string());
            }
            if !self.record_type.trim().is_empty() {
                argv.push("-record-type".to_string());
                argv.push(self.record_type.trim().to_ascii_lowercase());
            }
            if self.rate_limit_qps > 0 {
                argv.push("-rps".to_string());
                argv.push(self.rate_limit_qps.to_string());
            }
        }
        argv.push(self.normalized_domain().to_string());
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
            self.normalized_domain().to_string(),
            "-pubkey".to_string(),
            self.key.trim().to_string(),
        ];
        // Wrapper takes host[:port] entries; CIDR ranges (a
        // Master-lineage form) have no meaning here and are
        // rejected by validate(), filtered here defensively.
        let resolvers: Vec<String> = self
            .resolvers
            .iter()
            .filter_map(|r| resolver_socket_addr(r, 53))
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
        // Default method is StormDNS: resolvers are required too.
        assert_eq!(s.missing_prerequisites(), vec!["domain", "key", "resolvers"]);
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
                "-resolvers", "8.8.8.8:53,1.1.1.1:5353",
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

    const HEX_KEY: &str =
        "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff";

    #[test]
    fn dnstt_argv_has_no_vaydns_only_flags() {
        // Stock dnstt-client exits on unknown flags; even if the
        // advanced fields are set, its argv must not carry them
        // (validate() refuses the combination upstream of spawn).
        let s = DnsTunnelSettings {
            method: DnsTunnelMethod::Dnstt,
            domain: "t.example.com.".into(),
            key: HEX_KEY.into(),
            resolvers: vec!["2001:4860:4860::8888".into()],
            max_qname_len: 101,
            record_type: "TXT".into(),
            rate_limit_qps: 10,
            ..Default::default()
        };
        assert!(s.validate_for_connect().is_err());
        let argv = s.dnstt_argv(DNS_TUNNEL_SOCKS_PORT);
        assert_eq!(
            argv,
            vec![
                "-udp", "[2001:4860:4860::8888]:53", "-pubkey", HEX_KEY,
                "t.example.com", "127.0.0.1:1824",
            ]
        );
    }

    #[test]
    fn vaydns_argv_wire_flags_and_transports() {
        let mut s = DnsTunnelSettings {
            method: DnsTunnelMethod::VayDns,
            domain: "t.example.com".into(),
            key: HEX_KEY.into(),
            resolvers: vec!["8.8.8.8".into()],
            max_qname_len: 101,
            record_type: "NULL".into(),
            rate_limit_qps: 25,
            ..Default::default()
        };
        assert!(s.validate_for_connect().is_ok());
        let argv = s.dnstt_argv(DNS_TUNNEL_SOCKS_PORT);
        assert!(argv.windows(2).any(|w| w == ["-max-qname-len", "101"]));
        // VayDNS record-type values are lowercase upstream.
        assert!(argv.windows(2).any(|w| w == ["-record-type", "null"]));
        assert!(argv.windows(2).any(|w| w == ["-rps", "25"]));
        // DoH takes a URL resolver; DoT a host[:port].
        s.resolver_transport = ResolverTransport::Doh;
        s.resolvers = vec!["https://dns.google/dns-query".into()];
        assert!(s.validate_for_connect().is_ok());
        assert_eq!(s.dnstt_argv(1824)[..2], ["-doh", "https://dns.google/dns-query"]);
        s.resolver_transport = ResolverTransport::Dot;
        s.resolvers = vec!["dns.google".into()];
        assert!(s.validate_for_connect().is_ok());
        assert_eq!(s.dnstt_argv(1824)[..2], ["-dot", "dns.google:853"]);
        // Plain TCP DNS does not exist in this lineage.
        s.resolver_transport = ResolverTransport::Tcp;
        s.resolvers = vec!["8.8.8.8".into()];
        assert!(s.validate_for_connect().is_err());
        // CIDR resolvers are Master-lineage only.
        s.resolver_transport = ResolverTransport::Udp;
        s.resolvers = vec!["192.0.2.0/30".into()];
        assert!(s.validate_for_connect().is_err());
    }

    #[test]
    fn key_shapes_and_transport_support() {
        let mut s = DnsTunnelSettings {
            method: DnsTunnelMethod::Dnstt,
            domain: "t.example.com".into(),
            key: "not-hex".into(),
            ..Default::default()
        };
        assert!(s.validate_for_connect().is_err());
        s.key = HEX_KEY.into();
        assert!(s.validate_for_connect().is_ok());
        // Storm is UDP-only; Cotten carries RESOLVER_TRANSPORT.
        s.method = DnsTunnelMethod::StormDns;
        s.key = "shared".into();
        s.resolvers = vec!["8.8.8.8".into()];
        s.resolver_transport = ResolverTransport::Tcp;
        assert!(s.validate_for_connect().is_err());
        s.method = DnsTunnelMethod::CottenDns;
        assert!(s.validate_for_connect().is_ok());
        let toml = s.master_lineage_toml(DNS_TUNNEL_SOCKS_PORT);
        assert!(toml.contains("RESOLVER_TRANSPORT = \"tcp\""));
        assert!(toml.contains("API_ENABLED = false"));
        assert!(toml.contains("LOCAL_DNS_ENABLED = false"));
        // Soar key: 32-byte base64 or hex.
        s.method = DnsTunnelMethod::Soar;
        s.resolver_transport = ResolverTransport::Udp;
        s.resolvers.clear();
        s.key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
        assert!(s.validate_for_connect().is_ok());
        s.key = "cHVia2V5".into();
        assert!(s.validate_for_connect().is_err());
    }

    #[test]
    fn resolver_forms() {
        assert_eq!(
            parse_resolver("192.0.2.0/30:5300").as_deref(),
            Some("192.0.2.0/30:5300")
        );
        assert_eq!(parse_resolver("8.8.8.8:0"), None);
        assert_eq!(
            resolver_socket_addr("8.8.8.8", 53).as_deref(),
            Some("8.8.8.8:53")
        );
        assert_eq!(
            resolver_socket_addr("2001:4860:4860::8888", 853).as_deref(),
            Some("[2001:4860:4860::8888]:853")
        );
        assert_eq!(resolver_socket_addr("192.0.2.0/30", 53), None);
    }

    #[test]
    fn ssh_host_key_fingerprint_and_keyscan_parse() {
        // Blob of 32 zero bytes; fingerprint computed independently
        // (sha256 of the raw blob, base64-nopad).
        let blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let fp = ssh_host_key_fingerprint(blob).unwrap();
        assert!(fp.starts_with("SHA256:"));
        assert!(ssh_fingerprint_matches(&fp, &fp));
        assert!(ssh_fingerprint_matches(
            fp.strip_prefix("SHA256:").unwrap(),
            &fp
        ));
        assert!(!ssh_fingerprint_matches("SHA256:AAAA", &fp));
        let line = format!("[127.0.0.1]:1824 ssh-ed25519 {blob}");
        let (host, key_type, parsed_blob) = parse_ssh_keyscan_line(&line).unwrap();
        assert_eq!(host, "[127.0.0.1]:1824");
        assert_eq!(key_type, "ssh-ed25519");
        assert_eq!(parsed_blob, blob);
        assert!(parse_ssh_keyscan_line("# 127.0.0.1 SSH-2.0-OpenSSH").is_none());
        assert!(parse_ssh_keyscan_line("garbage").is_none());
    }

    #[test]
    fn ssh_user_cannot_be_an_option() {
        let mut s = DnsTunnelSettings {
            method: DnsTunnelMethod::VayDnsSsh,
            domain: "t.example.com".into(),
            key: HEX_KEY.into(),
            ..Default::default()
        };
        s.ssh.host = "203.0.113.10".into();
        s.ssh.user = "-oProxyCommand=evil".into();
        assert!(s.validate_for_connect().is_err());
        s.ssh.user = "tunnel.user-1".into();
        assert!(s.validate_for_connect().is_ok());
    }
}

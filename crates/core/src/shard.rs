//! SHARD node-pool logic, ported from upstream MSN-GUARD Android
//! (`Shard*.kt`, `shard/*`, `SmartSplit*.kt` @ bfb48bd).
//!
//! SHARD is not a wire protocol of its own: Android fetches a
//! third-party subscription of share links, races slices of nodes
//! through a local Xray process with a real HTTP request through
//! each, then relaunches Xray with only the winner. This module is
//! the pure part of that pipeline — share-link parsing, health
//! ranking, probe classification and Xray JSON rendering. The
//! service owns the `xray.exe` sidecar (see docs/foxy-shard.md).
//!
//! Honesty / ownership notes:
//! - The nodes are NOT our servers. They are public configs
//!   aggregated by third parties with shared credentials; operators
//!   can log/throttle/revoke, and `security=none` nodes expose the
//!   payload on the CDN path. Shipping a bundled seed redistributes
//!   other people's credentials — that is a product/legal decision
//!   recorded in docs/foxy-shard.md, not made here.
//! - `fm`/`cs`/`fp`/`extra`/ECH/REALITY fields are carried verbatim:
//!   upstream documents them as numerically interlocked (fragment
//!   lengths land on byte boundaries of the pinned cipher list).
//!   Never normalise, default or reorder them.
//! - Deliberate deviations from Android bugs: health keys are
//!   hashed (Android stores the credential in the prefs key), the
//!   race winner is chosen by per-node latency (Android uses slice
//!   wall-clock), and fetch hardening follows `RemotePolicy`
//!   (bounded + atomic) for every feed.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Live winner SOCKS listener (Android `ShardManager.SOCKS_PORT`).
pub const SHARD_SOCKS_PORT: u16 = 1824;
/// SOCKS front adapting tun2socks/udpgw (Android `LISTEN_PORT`).
/// The Rust TUN bridge may not need the front; its UDP/DNS
/// semantics (500-byte cap, resolver racing) must live somewhere.
pub const SHARD_FRONT_PORT: u16 = 1825;
/// First probe inbound port; candidate i binds `+i`.
pub const PROBE_BASE_PORT: u16 = 21100;
/// Candidates raced per slice (Android `RACE_WIDTH`).
pub const RACE_WIDTH: usize = 24;
/// Per-candidate probe budget, ms (Android `PROBE_TIMEOUT_MS`).
pub const PROBE_TIMEOUT_MS: u64 = 5_000;
/// Whole-slice budget, ms (Android `RACE_BUDGET_MS`).
pub const RACE_BUDGET_MS: u64 = 12_000;
/// Subscription refresh floor (Android `MIN_INTERVAL_MS`, 6 h).
pub const REFRESH_MIN_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// Node subscription (third-party; see module docs).
pub const SUBSCRIPTION_URL: &str =
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt";
/// Remote policy (edges / geoblocked / sanctioned additions).
pub const POLICY_URL: &str =
    "https://raw.githubusercontent.com/mbm110/MSN-GUARD/master/remote/policy.json";
/// SmartSplit fragment-profile mirror.
pub const SMART_SPLIT_URL: &str =
    "https://raw.githubusercontent.com/mbm110/MSN-GUARD/master/remote/smart-split.json";
/// UDP payload cap before the association is dropped to force TCP
/// fallback (Android `UDP_MAX_PAYLOAD`).
pub const UDP_MAX_PAYLOAD: usize = 500;
/// DNS resolvers raced through the node (Android `DNS_UPSTREAMS`).
pub const DNS_UPSTREAMS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

/// One parsed node (Android `ShardNode`, narrow runtime model).
/// Fields Android parses then drops (SOCKS username, gRPC
/// serviceName/authority, SS obfs header, hysteria obfs/port-hopping)
/// are kept here so the port does not silently lose them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ShardNode {
    /// vless | trojan | shadowsocks | socks | hysteria2
    pub protocol: String,
    pub credential: String,
    pub username: String,
    pub address: String,
    pub port: u16,
    pub network: String,
    pub security: String,
    pub path: String,
    pub host: String,
    pub server_name: String,
    pub fingerprint: String,
    pub cipher_suites: String,
    pub final_mask: String,
    pub alpn: String,
    pub ech_config_list: String,
    pub ech_outbound: String,
    pub allow_insecure: bool,
    pub verify_peer_cert_by_name: String,
    pub pinned_peer_cert_sha256: String,
    pub flow: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub reality_spider_x: String,
    pub reality_mldsa65_verify: String,
    /// xhttp `extra` JSON, verbatim.
    pub extra: String,
    pub label: String,
    /// SS method / VLESS encryption.
    pub method: String,
    pub header_type: String,
    pub service_name: String,
    pub authority: String,
    pub obfs_password: String,
    pub port_hopping: String,
}

impl ShardNode {
    /// Health/dedupe identity (Android `ShardNode.key`): excludes
    /// the label because publishers rotate label suffixes daily.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.protocol,
            self.credential,
            self.address,
            self.port,
            self.network,
            self.security,
            self.path,
            self.host,
            self.ech_config_list,
            self.ech_outbound,
            self.flow
        )
    }

    /// Persisted health key: FNV-1a hash of [`Self::key`] so the
    /// credential never lands in a prefs key (Android stores it
    /// in plaintext; we deliberately do not).
    pub fn health_key(&self) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in self.key().bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("shard:{hash:016x}")
    }

    /// Display name: address only — labels carry third-party ads.
    pub fn display_name(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }

    /// Country hint from the label (leading ISO pair or flag
    /// emoji). Says nothing about the real exit country.
    pub fn country_code(&self) -> String {
        let label = self.label.trim();
        let bytes = label.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_uppercase()
            && bytes[1].is_ascii_uppercase()
            && (bytes.len() == 2 || bytes[2] == b' ' || bytes[2] == b'|')
        {
            return label[..2].to_ascii_lowercase();
        }
        let mut chars = label.chars();
        let mut code = String::new();
        for _ in 0..2 {
            match chars.next() {
                Some(c) if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c) => {
                    let letter = (c as u32 - 0x1F1E6) as u8 + b'A';
                    code.push(letter as char);
                }
                _ => return String::new(),
            }
        }
        code.to_ascii_lowercase()
    }
}

// ---------------------------------------------------------------------
// Share-link parsing (Android ShardImport / ShardFmts)
// ---------------------------------------------------------------------

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = &text[i + 1..i + 3];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Minimal base64 decoder (standard + URL-safe, padding optional).
/// Returns `None` on any invalid character, mirroring Android's
/// try-and-fall-back behaviour.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let cleaned: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    for chunk in cleaned.chunks(4) {
        let mut acc: u32 = 0;
        for (index, byte) in chunk.iter().enumerate() {
            acc |= value(*byte)? << (18 - 6 * index);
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

struct ParsedUri {
    userinfo: String,
    host: String,
    port: Option<u16>,
    query: Vec<(String, String)>,
    fragment: String,
}

impl ParsedUri {
    fn query_get(&self, key: &str) -> Option<&str> {
        // Last duplicate wins (Android query handling).
        self.query
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn parse_uri(rest: &str) -> Option<ParsedUri> {
    let fixed = rest.replace(' ', "%20").replace('|', "%7C");
    let (before_fragment, fragment) = match fixed.split_once('#') {
        Some((head, tail)) => (head.to_string(), percent_decode(tail)),
        None => (fixed, String::new()),
    };
    let (authority, query_text) = match before_fragment.split_once('?') {
        Some((head, tail)) => (head.to_string(), tail.to_string()),
        None => (before_fragment, String::new()),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (percent_decode(user), host.to_string()),
        None => (String::new(), authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (inside, tail) = stripped.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        (inside.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) => (
                host.to_string(),
                port_text.parse::<u16>().ok(),
            ),
            None => (host_port, None),
        }
    };
    let mut query = Vec::new();
    for pair in query_text.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            query.push((key.to_string(), percent_decode(value)));
        }
    }
    Some(ParsedUri {
        userinfo,
        host,
        port,
        query,
        fragment,
    })
}

fn apply_common_query(node: &mut ShardNode, uri: &ParsedUri) {
    let get = |key: &str| uri.query_get(key).unwrap_or("").to_string();
    node.network = {
        let value = get("type");
        if value.is_empty() {
            "tcp".to_string()
        } else {
            value
        }
    };
    node.header_type = get("headerType");
    node.host = get("host");
    node.path = {
        let value = get("path");
        if value.is_empty() {
            "/".to_string()
        } else {
            value
        }
    };
    node.service_name = get("serviceName");
    node.authority = get("authority");
    node.extra = get("extra");
    node.final_mask = get("fm");
    let security = get("security");
    node.security = if security == "tls" || security == "reality" {
        security
    } else {
        "none".to_string()
    };
    let insecure = ["insecure", "allowInsecure", "allow_insecure"]
        .iter()
        .any(|key| uri.query_get(key) == Some("1"));
    node.pinned_peer_cert_sha256 = get("pcs");
    node.allow_insecure = insecure && node.pinned_peer_cert_sha256.is_empty();
    node.server_name = {
        let sni = get("sni");
        if sni.is_empty() {
            node.host.clone()
        } else {
            sni
        }
    };
    node.fingerprint = get("fp");
    node.alpn = get("alpn");
    node.cipher_suites = get("cs");
    node.ech_config_list = get("ech");
    node.ech_outbound = get("echOutbound");
    node.verify_peer_cert_by_name = get("vcn");
    node.reality_public_key = get("pbk");
    node.reality_short_id = get("sid");
    node.reality_spider_x = get("spx");
    node.reality_mldsa65_verify = get("pqv");
    node.flow = get("flow");
    // Android fixImportedAlpn: ws/httpupgrade over TLS must pin
    // http/1.1 or the CDN leg negotiates h2 and breaks.
    if node.security == "tls"
        && matches!(node.protocol.as_str(), "vless" | "trojan" | "shadowsocks")
        && matches!(node.network.as_str(), "ws" | "httpupgrade")
        && !node.alpn.is_empty()
        && node.alpn != "http/1.1"
    {
        node.alpn = "http/1.1".to_string();
    }
}

fn base_node(protocol: &str, uri: &ParsedUri) -> ShardNode {
    ShardNode {
        protocol: protocol.to_string(),
        credential: uri.userinfo.clone(),
        address: uri.host.clone(),
        port: uri.port.unwrap_or(443),
        label: if uri.fragment.is_empty() {
            "none".to_string()
        } else {
            uri.fragment.clone()
        },
        network: "tcp".to_string(),
        security: "none".to_string(),
        path: "/".to_string(),
        ..ShardNode::default()
    }
}

/// Parse one share link. `vmess://` and `wireguard://` return
/// `None`, exactly like Android (VMess excluded, WireGuard stub).
pub fn parse_one(line: &str) -> Option<ShardNode> {
    let line = line.trim();
    let (scheme, rest) = line.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => {
            let uri = parse_uri(rest)?;
            if uri.query.is_empty() {
                return None; // Android requires the query.
            }
            let mut node = base_node("vless", &uri);
            node.method = uri
                .query_get("encryption")
                .unwrap_or("none")
                .to_string();
            apply_common_query(&mut node, &uri);
            Some(node)
        }
        "trojan" => {
            let uri = parse_uri(rest)?;
            let mut node = base_node("trojan", &uri);
            if uri.query.is_empty() {
                node.security = "tls".to_string();
            } else {
                apply_common_query(&mut node, &uri);
                if uri.query_get("security").is_none() {
                    node.security = "tls".to_string();
                } else if uri.query_get("security") == Some("none") {
                    node.security = "none".to_string();
                }
            }
            Some(node)
        }
        "ss" => parse_shadowsocks(rest),
        "socks" | "socks5" => {
            let uri = parse_uri(rest)?;
            uri.port?;
            if uri.host.is_empty() {
                return None;
            }
            let mut node = base_node("socks", &uri);
            let userinfo = if uri.userinfo.contains(':') {
                uri.userinfo.clone()
            } else {
                base64_decode(&uri.userinfo)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_else(|| uri.userinfo.clone())
            };
            if let Some((user, pass)) = userinfo.split_once(':') {
                node.username = user.to_string();
                node.credential = pass.to_string();
            } else {
                node.credential = userinfo;
            }
            Some(node)
        }
        "hysteria2" | "hysteria" => {
            let uri = parse_uri(rest)?;
            let mut node = base_node("hysteria2", &uri);
            node.security = "tls".to_string();
            node.network = "hysteria".to_string();
            if !uri.query.is_empty() {
                apply_common_query(&mut node, &uri);
                if uri.query_get("type").is_none() {
                    // Android overwrites network with type ?: tcp,
                    // which breaks hysteria links without type=.
                    // We keep "hysteria" — deliberate bug fix.
                    node.network = "hysteria".to_string();
                }
                if uri.query_get("security").is_none() {
                    node.security = "tls".to_string();
                }
                node.obfs_password = uri
                    .query_get("obfs-password")
                    .unwrap_or("")
                    .to_string();
                node.port_hopping = uri.query_get("mport").unwrap_or("").to_string();
                if let Some(pin) = uri.query_get("pinSHA256") {
                    node.pinned_peer_cert_sha256 = pin.to_string();
                    node.allow_insecure = false;
                }
            }
            Some(node)
        }
        _ => None,
    }
}

fn parse_shadowsocks(rest: &str) -> Option<ShardNode> {
    // SIP002: ss://userinfo@host:port[?plugin=...]#label
    if rest.contains('@') {
        let uri = parse_uri(rest)?;
        if uri.host.is_empty() || uri.port.is_none() || uri.userinfo.is_empty() {
            return None;
        }
        let decoded = if uri.userinfo.contains(':') {
            uri.userinfo.clone()
        } else {
            base64_decode(&uri.userinfo)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())?
        };
        let (method, password) = decoded.split_once(':')?;
        let mut node = base_node("shadowsocks", &uri);
        node.method = method.to_ascii_lowercase();
        node.credential = password.to_string();
        if let Some(plugin) = uri.query_get("plugin") {
            if plugin.contains("obfs=http") {
                node.network = "tcp".to_string();
                node.header_type = "http".to_string();
                for part in plugin.split(';') {
                    if let Some((key, value)) = part.split_once('=') {
                        match key {
                            "obfs-host" => node.host = value.to_string(),
                            "path" => node.path = value.to_string(),
                            _ => {}
                        }
                    }
                }
            }
        }
        return Some(node);
    }
    // Legacy: ss://base64(method:password@host:port)#label
    let (encoded, fragment) = match rest.split_once('#') {
        Some((head, tail)) => (head, percent_decode(tail)),
        None => (rest, String::new()),
    };
    let decoded = base64_decode(encoded.trim_end_matches('/'))?;
    let text = String::from_utf8_lossy(&decoded).into_owned();
    let (method, tail) = text.split_once(':')?;
    let (password, host_port) = tail.rsplit_once('@')?;
    let (host, port_text) = host_port.rsplit_once(':')?;
    let port: u16 = port_text.trim_end_matches('/').parse().ok()?;
    Some(ShardNode {
        protocol: "shadowsocks".to_string(),
        credential: password.to_string(),
        address: host.trim_matches(|c| c == '[' || c == ']').to_string(),
        port,
        label: if fragment.is_empty() {
            "none".to_string()
        } else {
            fragment
        },
        network: "tcp".to_string(),
        security: "none".to_string(),
        path: "/".to_string(),
        method: method.to_ascii_lowercase(),
        ..ShardNode::default()
    })
}

fn try_parse_batch(text: &str) -> Vec<ShardNode> {
    let mut seen: Vec<&str> = Vec::new();
    let mut lines: Vec<&str> = Vec::new();
    for line in text.lines() {
        if !seen.contains(&line) {
            seen.push(line);
            lines.push(line);
        }
    }
    let mut out = Vec::new();
    // Android processes lines reversed (publisher order inverted);
    // ranking later is stable, so this order is observable.
    for raw in lines.iter().rev() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("vmess://") {
            continue;
        }
        if let Some(node) = parse_one(line) {
            out.push(node);
        }
    }
    out
}

/// Parse a subscription body: whole-body base64 first (Android
/// order), then plain text. Dedupes by node key, drops bracketed
/// addresses and out-of-range ports.
pub fn parse_batch(body: &str) -> Vec<ShardNode> {
    let decoded = base64_decode(body.trim())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let mut nodes = if decoded.is_empty() {
        Vec::new()
    } else {
        try_parse_batch(&decoded)
    };
    if nodes.is_empty() {
        nodes = try_parse_batch(body);
    }
    let mut out: Vec<ShardNode> = Vec::new();
    for node in nodes {
        if node.address.contains('[') || node.address.contains(']') {
            continue;
        }
        if node.port == 0 {
            continue;
        }
        if out.iter().any(|existing| existing.key() == node.key()) {
            continue;
        }
        out.push(node);
    }
    out
}

// ---------------------------------------------------------------------
// Health memory + ranking (Android ShardHealth)
// ---------------------------------------------------------------------

/// Remembered per-node health. Persisted by the service keyed by
/// [`ShardNode::health_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Health {
    pub latency_ms: u32,
    pub streak: u32,
    pub failures: u32,
    pub kbps: u32,
}

/// Latency above this counts as failure (Android ceiling).
pub const LATENCY_CEILING_MS: u32 = 8_000;
/// Failures at/above this sink a node to the bottom.
pub const FAILURE_TOLERANCE: u32 = 2;

impl Health {
    pub fn record_success(&mut self, latency_ms: u32) {
        if latency_ms > LATENCY_CEILING_MS {
            self.record_failure();
            return;
        }
        self.latency_ms = if self.latency_ms == 0 {
            latency_ms
        } else {
            (self.latency_ms + 2 * latency_ms) / 3
        };
        self.streak += 1;
        self.failures = 0;
    }

    pub fn record_failure(&mut self) {
        self.streak = 0;
        self.failures += 1;
    }

    pub fn record_throughput(&mut self, kbps: u32) {
        if kbps == 0 {
            return;
        }
        self.kbps = if self.kbps == 0 {
            kbps
        } else {
            (self.kbps + 2 * kbps) / 3
        };
    }

    /// Lower ranks earlier (Android `Score.rank`).
    pub fn rank(&self) -> i64 {
        if self.failures >= FAILURE_TOLERANCE {
            return 900_000 + self.latency_ms as i64;
        }
        if self.latency_ms == 0 && self.streak == 0 {
            return 500_000; // never worked
        }
        self.latency_ms as i64
            - (self.streak.min(5) * 500) as i64
            - ((self.kbps / 1000).min(30) * 50) as i64
    }
}

/// Stable rank sort; untried nodes keep publisher order.
pub fn rank_nodes(nodes: Vec<ShardNode>, health: &dyn Fn(&ShardNode) -> Health) -> Vec<ShardNode> {
    let mut scored: Vec<(i64, usize, ShardNode)> = nodes
        .into_iter()
        .enumerate()
        .map(|(index, node)| (health(&node).rank(), index, node))
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, node)| node).collect()
}

/// Diversify (Android `ShardManager.diversify`): group by endpoint
/// identity (address excluded), fm-bearing first then ECH-bearing
/// inside a group, round-robin across groups so one dead endpoint
/// family cannot fill the whole first race slice.
pub fn diversify(nodes: Vec<ShardNode>) -> Vec<ShardNode> {
    let mut groups: Vec<(String, Vec<ShardNode>)> = Vec::new();
    for node in nodes {
        let identity = format!(
            "{}|{}|{}|{}|{}",
            node.protocol, node.credential, node.host, node.path, node.port
        );
        match groups.iter_mut().find(|(key, _)| *key == identity) {
            Some((_, group)) => group.push(node),
            None => groups.push((identity, vec![node])),
        }
    }
    for (_, group) in groups.iter_mut() {
        group.sort_by_key(|node| {
            (
                if node.final_mask.is_empty() { 1 } else { 0 },
                if node.ech_config_list.is_empty() { 1 } else { 0 },
            )
        });
    }
    let mut out = Vec::new();
    loop {
        let mut progressed = false;
        for (_, group) in groups.iter_mut() {
            if !group.is_empty() {
                out.push(group.remove(0));
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------
// Probe classification (Android ShardProbe)
// ---------------------------------------------------------------------

/// Probe targets in order: (host, path, expected status).
pub const PROBE_TARGETS: [(&str, &str, u16); 3] = [
    ("cp.cloudflare.com", "/generate_204", 204),
    ("www.gstatic.com", "/generate_204", 204),
    ("captive.apple.com", "/hotspot-detect.html", 200),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Pass,
    /// SOCKS/connect layer failed: node is dead, stop the ladder.
    NodeDead,
    /// HTTP layer failed: try the next target.
    EndpointBad,
}

/// Classify one probe exchange. `status_line` is `None` when the
/// SOCKS CONNECT itself failed.
pub fn classify_probe(status_line: Option<&str>, expected: u16) -> ProbeOutcome {
    match status_line {
        None => ProbeOutcome::NodeDead,
        Some(line) => {
            let needle = format!(" {expected}");
            if line.contains(&needle) {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::EndpointBad
            }
        }
    }
}

// ---------------------------------------------------------------------
// Xray config rendering (Android ShardOutboundBuilder / ShardConfigs)
// ---------------------------------------------------------------------

fn is_domain_like(host: &str) -> bool {
    !host.is_empty()
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
}

/// Render one node as an Xray outbound. `custom_cf_ip` replaces
/// the address for every node when set (Android behaviour).
/// `mux` only ever for VLESS tunnel configs (Trojan+mux is broken
/// upstream, verified there).
pub fn outbound_json(node: &ShardNode, custom_cf_ip: &str, mux: bool) -> Value {
    let address = if custom_cf_ip.trim().is_empty() {
        node.address.clone()
    } else {
        custom_cf_ip.trim().to_string()
    };
    let mut outbound = Map::new();
    outbound.insert("tag".to_string(), json!("proxy"));
    match node.protocol.as_str() {
        "vless" => {
            outbound.insert("protocol".to_string(), json!("vless"));
            let mut user = Map::new();
            user.insert("id".to_string(), json!(node.credential));
            user.insert(
                "encryption".to_string(),
                json!(if node.method.is_empty() {
                    "none"
                } else {
                    node.method.as_str()
                }),
            );
            if !node.flow.is_empty() {
                user.insert("flow".to_string(), json!(node.flow));
            }
            outbound.insert(
                "settings".to_string(),
                json!({"vnext": [{"address": address, "port": node.port, "users": [user]}]}),
            );
        }
        "trojan" | "shadowsocks" => {
            outbound.insert("protocol".to_string(), json!(node.protocol));
            let mut server = Map::new();
            server.insert("address".to_string(), json!(address));
            server.insert("port".to_string(), json!(node.port));
            server.insert("password".to_string(), json!(node.credential));
            if node.protocol == "shadowsocks" {
                server.insert("method".to_string(), json!(node.method));
            }
            if !node.flow.is_empty() {
                server.insert("flow".to_string(), json!(node.flow));
            }
            outbound.insert("settings".to_string(), json!({"servers": [server]}));
        }
        "socks" => {
            outbound.insert("protocol".to_string(), json!("socks"));
            let mut server = Map::new();
            server.insert("address".to_string(), json!(address));
            server.insert(
                "port".to_string(),
                json!(if node.port == 0 { 1080 } else { node.port }),
            );
            if !node.username.is_empty() {
                server.insert(
                    "users".to_string(),
                    json!([{"user": node.username, "pass": node.credential}]),
                );
            }
            outbound.insert("settings".to_string(), json!({"servers": [server]}));
            return Value::Object(outbound);
        }
        "hysteria2" => {
            outbound.insert("protocol".to_string(), json!("hysteria"));
            outbound.insert(
                "settings".to_string(),
                json!({"address": address, "port": node.port, "version": 2}),
            );
        }
        _ => {
            outbound.insert("protocol".to_string(), json!(node.protocol));
            outbound.insert("settings".to_string(), json!({}));
        }
    }
    outbound.insert(
        "streamSettings".to_string(),
        stream_settings_json(node),
    );
    if mux && node.protocol == "vless" {
        outbound.insert(
            "mux".to_string(),
            json!({
                "enabled": true,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "skip"
            }),
        );
    }
    Value::Object(outbound)
}

fn stream_settings_json(node: &ShardNode) -> Value {
    let mut stream = Map::new();
    stream.insert("network".to_string(), json!(node.network));
    match node.network.as_str() {
        "tcp" => {
            if node.header_type == "http" {
                stream.insert(
                    "tcpSettings".to_string(),
                    json!({"header": {
                        "type": "http",
                        "request": {
                            "path": node.path.split(',').collect::<Vec<_>>(),
                            "headers": {"Host": node.host.split(',').collect::<Vec<_>>()}
                        }
                    }}),
                );
            }
        }
        "ws" => {
            stream.insert(
                "wsSettings".to_string(),
                json!({"host": node.host, "path": node.path}),
            );
        }
        "httpupgrade" => {
            stream.insert(
                "httpupgradeSettings".to_string(),
                json!({"host": node.host, "path": node.path}),
            );
        }
        "xhttp" => {
            let mut settings = Map::new();
            settings.insert("host".to_string(), json!(node.host));
            settings.insert("path".to_string(), json!(node.path));
            if !node.extra.is_empty() {
                if let Ok(extra) = serde_json::from_str::<Value>(&node.extra) {
                    settings.insert("extra".to_string(), extra);
                }
            }
            stream.insert("xhttpSettings".to_string(), Value::Object(settings));
        }
        "h2" => {
            stream.insert(
                "http2Settings".to_string(),
                json!({"host": node.host.split(',').collect::<Vec<_>>(), "path": node.path}),
            );
        }
        "grpc" => {
            stream.insert(
                "grpcSettings".to_string(),
                json!({
                    "serviceName": node.service_name,
                    "authority": node.authority,
                    "idle_timeout": 60,
                    "health_check_timeout": 20
                }),
            );
        }
        "hysteria" => {
            stream.insert(
                "hysteriaSettings".to_string(),
                json!({"version": 2, "auth": node.credential}),
            );
        }
        _ => {}
    }
    if !node.final_mask.is_empty() {
        if let Ok(mask) = serde_json::from_str::<Value>(&node.final_mask) {
            stream.insert("finalmask".to_string(), mask);
        }
    }
    if node.security == "tls" || node.security == "reality" {
        let server_name = if !node.server_name.is_empty() {
            node.server_name.clone()
        } else if is_domain_like(&node.host) {
            node.host.clone()
        } else if is_domain_like(&node.address) {
            node.address.clone()
        } else {
            node.host.clone()
        };
        let mut tls = Map::new();
        tls.insert("serverName".to_string(), json!(server_name));
        if node.allow_insecure {
            tls.insert("allowInsecure".to_string(), json!(true));
        }
        if !node.fingerprint.is_empty() {
            tls.insert("fingerprint".to_string(), json!(node.fingerprint));
        }
        let alpn: Vec<&str> = if node.alpn.is_empty() {
            if node.network == "xhttp" && node.security == "tls" {
                vec!["h2"]
            } else {
                Vec::new()
            }
        } else {
            node.alpn.split(',').collect()
        };
        if !alpn.is_empty() {
            tls.insert("alpn".to_string(), json!(alpn));
        }
        if !node.cipher_suites.is_empty() {
            tls.insert("cipherSuites".to_string(), json!(node.cipher_suites));
        }
        if !node.ech_config_list.is_empty() {
            tls.insert("echConfigList".to_string(), json!(node.ech_config_list));
        }
        if node.security == "tls" && !node.ech_outbound.is_empty() {
            tls.insert("echOutbound".to_string(), json!(node.ech_outbound));
        }
        if !node.verify_peer_cert_by_name.is_empty() {
            tls.insert(
                "verifyPeerCertByName".to_string(),
                json!(node.verify_peer_cert_by_name),
            );
        }
        if !node.pinned_peer_cert_sha256.is_empty() {
            tls.insert(
                "pinnedPeerCertSha256".to_string(),
                json!(node.pinned_peer_cert_sha256),
            );
        }
        if node.security == "reality" {
            tls.insert("publicKey".to_string(), json!(node.reality_public_key));
            tls.insert("shortId".to_string(), json!(node.reality_short_id));
            if !node.reality_spider_x.is_empty() {
                tls.insert("spiderX".to_string(), json!(node.reality_spider_x));
            }
            if !node.reality_mldsa65_verify.is_empty() {
                tls.insert(
                    "mldsa65Verify".to_string(),
                    json!(node.reality_mldsa65_verify),
                );
            }
        }
        stream.insert("security".to_string(), json!(node.security));
        let key = if node.security == "reality" {
            "realitySettings"
        } else {
            "tlsSettings"
        };
        stream.insert(key.to_string(), Value::Object(tls));
    }
    Value::Object(stream)
}

/// Probe config: one loopback SOCKS inbound per candidate, rule
/// `in-i -> out-i`, blackhole first so unmatched traffic drops.
pub fn probe_config_json(nodes: &[ShardNode], base_port: u16, custom_cf_ip: &str) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({"tag": "blackhole", "protocol": "blackhole"})];
    let mut rules = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        inbounds.push(json!({
            "tag": format!("in-{index}"),
            "listen": "127.0.0.1",
            "port": base_port as u32 + index as u32,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }));
        let mut outbound = outbound_json(node, custom_cf_ip, false);
        if let Value::Object(map) = &mut outbound {
            map.insert("tag".to_string(), json!(format!("out-{index}")));
        }
        outbounds.push(outbound);
        rules.push(json!({
            "type": "field",
            "inboundTag": [format!("in-{index}")],
            "outboundTag": format!("out-{index}")
        }));
    }
    json!({
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules}
    })
}

/// Live tunnel config (plain SHARD; SmartSplit adds direct legs —
/// see [`smart_split_outbounds`] and docs/foxy-shard.md).
pub fn tunnel_config_json(
    node: &ShardNode,
    listen_port: u16,
    lan_sharing: bool,
    custom_cf_ip: &str,
    verbose_log: bool,
) -> Value {
    let listen = if lan_sharing { "0.0.0.0" } else { "127.0.0.1" };
    json!({
        "log": {
            "loglevel": if verbose_log { "info" } else { "warning" },
            "access": "none"
        },
        "inbounds": [{
            "tag": "socks-in",
            "listen": listen,
            "port": listen_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true, "ip": listen},
            "sniffing": {
                "enabled": true,
                "destOverride": ["tls", "http", "quic", "fakedns"],
                "routeOnly": false
            }
        }],
        "outbounds": [
            outbound_json(node, custom_cf_ip, true),
            {"tag": "dns-out", "protocol": "dns", "settings": {"userLevel": 1}},
            {"tag": "blackhole", "protocol": "blackhole"}
        ],
        "dns": {
            "queryStrategy": "UseIP",
            "servers": ["fakedns"]
        },
        "fakedns": {"ipPool": "198.18.0.0/16", "poolSize": 1024},
        "routing": {"rules": [
            {"type": "field", "port": "53", "outboundTag": "dns-out"}
        ]},
        "policy": {"levels": {
            "0": {"uplinkOnly": 0, "downlinkOnly": 0},
            "1": {"uplinkOnly": 0, "downlinkOnly": 0, "connIdle": 12}
        }}
    })
}

/// SmartSplit direct legs. `masks` are the profile's finalmask.tcp
/// entries verbatim (third-party tuning; see docs).
pub fn smart_split_outbounds(masks: &Value) -> Vec<Value> {
    vec![
        json!({
            "tag": "direct-frag",
            "protocol": "freedom",
            "settings": {"domainStrategy": "ForceIP"},
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "ForceIP",
                    "happyEyeballs": {
                        "tryDelayMs": 300,
                        "prioritizeIPv6": true,
                        "interleave": 2,
                        "maxConcurrentTry": 20
                    }
                },
                "finalmask": {"tcp": masks}
            }
        }),
        json!({"tag": "direct-plain", "protocol": "freedom"}),
    ]
}

/// SmartSplit probe budget from mask delays (Android
/// `SmartSplit.budgetFor`): clamp(max(stall+8000, 12000), .., 45000).
pub fn smart_split_budget_ms(masks: &Value) -> u64 {
    let mut stall: u64 = 0;
    if let Some(entries) = masks.as_array() {
        for entry in entries {
            if let Some(delays) = entry
                .get("settings")
                .and_then(|s| s.get("delays"))
                .and_then(|d| d.as_array())
            {
                for delay in delays {
                    let value = delay
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .or_else(|| delay.as_u64())
                        .unwrap_or(0);
                    if value > 1 {
                        stall += value;
                    }
                }
            }
        }
    }
    (stall + 8_000).max(12_000).min(45_000)
}

/// Settings surface mirroring Android keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShardSettings {
    /// `shard_custom_cf_ip`: pin every node to one Cloudflare IP.
    pub custom_cf_ip: String,
    /// `smart_split_enabled` (opt-in, default off).
    pub smart_split_enabled: bool,
}

impl Default for ShardSettings {
    fn default() -> Self {
        ShardSettings {
            custom_cf_ip: String::new(),
            smart_split_enabled: false,
        }
    }
}

impl ShardSettings {
    pub fn validate(&self) -> Result<(), String> {
        let ip = self.custom_cf_ip.trim();
        if !ip.is_empty() && ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(format!("custom Cloudflare IP {ip:?} is not a valid IPv4 address"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_ws_verbatim_fields() {
        let node = parse_one(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&type=ws&host=example.com&path=%2Fws&sni=example.com&fp=unsafe&cs=TLS_AES&fm=%7B%22tcp%22%3A%5B%5D%7D#US%20node",
        )
        .unwrap();
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.path, "/ws");
        assert_eq!(node.fingerprint, "unsafe");
        assert_eq!(node.cipher_suites, "TLS_AES");
        assert_eq!(node.final_mask, "{\"tcp\":[]}");
        assert_eq!(node.country_code(), "us");
        assert_eq!(node.alpn, ""); // empty stays empty
    }

    #[test]
    fn vless_requires_query_and_vmess_is_excluded() {
        assert!(parse_one("vless://uuid@203.0.113.10:443#x").is_none());
        assert!(parse_one("vmess://eyJhZGQiOiJ4In0=").is_none());
        assert!(parse_one("wireguard://key@203.0.113.10:51820").is_none());
    }

    #[test]
    fn trojan_defaults_tls() {
        let node = parse_one("trojan://secret@203.0.113.10:443#x").unwrap();
        assert_eq!(node.security, "tls");
        assert_eq!(node.credential, "secret");
    }

    #[test]
    fn shadowsocks_sip002_and_legacy() {
        // base64("aes-256-gcm:pass") = YWVzLTI1Ni1nY206cGFzcw==
        let node = parse_one("ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.10:8388#x").unwrap();
        assert_eq!(node.method, "aes-256-gcm");
        assert_eq!(node.credential, "pass");
        // base64("aes-128-gcm:pw@203.0.113.11:8389")
        let legacy = parse_one("ss://YWVzLTEyOC1nY206cHdAMjAzLjAuMTEzLjExOjgzODk=#y").unwrap();
        assert_eq!(legacy.address, "203.0.113.11");
        assert_eq!(legacy.port, 8389);
    }

    #[test]
    fn socks_keeps_username() {
        let node = parse_one("socks5://user:pass@203.0.113.10:1080#x").unwrap();
        assert_eq!(node.username, "user");
        assert_eq!(node.credential, "pass");
    }

    #[test]
    fn batch_reverses_dedupes_and_skips_comments() {
        let body = "#profile-title: x\ntrojan://a@203.0.113.1:443#one\ntrojan://b@203.0.113.2:443#two\ntrojan://a@203.0.113.1:443#one\n";
        let nodes = parse_batch(body);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].address, "203.0.113.2");
    }

    #[test]
    fn health_ranking_matches_android() {
        let mut good = Health::default();
        good.record_success(200);
        good.record_success(200);
        assert!(good.rank() < 500_000);
        let mut dead = Health::default();
        dead.record_failure();
        dead.record_failure();
        assert!(dead.rank() >= 900_000);
        assert_eq!(Health::default().rank(), 500_000);
        let mut slow = Health::default();
        slow.record_success(9_000); // over ceiling = failure
        assert_eq!(slow.failures, 1);
    }

    #[test]
    fn health_key_hides_credential() {
        let node = parse_one("trojan://topsecret@203.0.113.10:443#x").unwrap();
        assert!(!node.health_key().contains("topsecret"));
        assert!(node.key().contains("topsecret")); // identity only
    }

    #[test]
    fn probe_classification() {
        assert_eq!(classify_probe(None, 204), ProbeOutcome::NodeDead);
        assert_eq!(
            classify_probe(Some("HTTP/1.1 204 No Content"), 204),
            ProbeOutcome::Pass
        );
        assert_eq!(
            classify_probe(Some("HTTP/1.1 403 Forbidden"), 204),
            ProbeOutcome::EndpointBad
        );
    }

    #[test]
    fn outbound_mux_only_for_vless() {
        let vless = parse_one(
            "vless://uuid@203.0.113.10:443?encryption=none&security=tls&type=ws&host=example.com&path=%2Fws",
        )
        .unwrap();
        assert!(outbound_json(&vless, "", true).get("mux").is_some());
        let trojan = parse_one("trojan://secret@203.0.113.10:443#x").unwrap();
        assert!(outbound_json(&trojan, "", true).get("mux").is_none());
        // Custom CF IP replaces the address.
        let pinned = outbound_json(&trojan, "198.51.100.7", false);
        assert_eq!(
            pinned["settings"]["servers"][0]["address"],
            json!("198.51.100.7")
        );
    }

    #[test]
    fn probe_config_blackhole_first() {
        let nodes = parse_batch("trojan://a@203.0.113.1:443#one\ntrojan://b@203.0.113.2:443#two\n");
        let config = probe_config_json(&nodes, PROBE_BASE_PORT, "");
        assert_eq!(config["outbounds"][0]["tag"], json!("blackhole"));
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn smart_split_budget_clamps() {
        let masks = json!([{"type":"fragment","settings":{"delays":["0"]}}]);
        assert_eq!(smart_split_budget_ms(&masks), 12_000);
        let slow = json!([{"type":"fragment","settings":{"delays":["60000"]}}]);
        assert_eq!(smart_split_budget_ms(&slow), 45_000);
    }

    #[test]
    fn settings_validate_custom_ip() {
        assert!(ShardSettings::default().validate().is_ok());
        let bad = ShardSettings {
            custom_cf_ip: "not-an-ip".to_string(),
            smart_split_enabled: false,
        };
        assert!(bad.validate().is_err());
    }
}

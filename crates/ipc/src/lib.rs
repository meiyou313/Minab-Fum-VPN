//! Named-pipe IPC protocol shared by the Minab Fum VPN Tauri app and
//! the privileged Windows service.
//!
//! Transport: a local Windows named pipe ([`PIPE_NAME`]). Framing is
//! newline-delimited JSON — one complete JSON object per line, UTF-8,
//! terminated by `\n`. `serde_json` never emits a raw newline inside a
//! value (control characters are escaped), so a line is always exactly
//! one frame. The same framing is used over stdin/stdout by the
//! service's `--console` mode, which is how the protocol is exercised
//! in tests and on non-Windows machines.
//!
//! Security (enforced by the pipe server, designed in
//! `docs/service-design.md`): the pipe ACL must allow only the
//! interactive user who owns the app session plus Administrators /
//! SYSTEM. The protocol carries no credentials; identity material
//! crosses IPC only as a passphrase-encrypted export bundle (and the
//! passphrase the user typed for that explicit export/import action)
//! — never as cleartext keys. See `docs/identity-packaging.md`.

pub mod client;

use std::io::{self, BufRead};

pub use minab_fum_core::traffic::TrafficSample;
pub use minab_fum_core::{config_from_settings, mtu_scan, scanner, CoreConfig};
pub use minab_fum_core::identity::{IdentityMethod, IdentityStrategy};
use serde::{Deserialize, Serialize};

/// Windows named-pipe path the service listens on and the app dials.
pub const PIPE_NAME: &str = r"\\.\pipe\minab-fum-vpn-service";

/// IPC protocol version, returned in `Pong` so app/service skew after
/// an update is diagnosable instead of mysterious.
pub const PROTOCOL_VERSION: u32 = 1;

/// Hard cap on one frame. A `Connect` config is a few KB; 1 MiB leaves
/// generous headroom while bounding memory a broken/hostile client can
/// make the service allocate per line.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Tunnel lifecycle state, mirroring Android `TunnelStatus` semantics
/// and the phase-1 Tauri `TunnelStatus` struct. `Connected` may only
/// be reported after real traffic moved through the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Degraded,
    Failed,
}

/// Status snapshot the UI polls/renders. Field names match the
/// phase-1 Tauri command's camelCase JSON when serialised with the
/// rename below, so the frontend shape does not change when it starts
/// reading this struct via the service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TunnelStatus {
    pub state: TunnelState,
    /// Wire name of the selected/last protocol (e.g. `"wireguard"`).
    pub protocol: String,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub latency_ms: Option<u32>,
    pub session_secs: u64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub session_down_bytes: u64,
    pub session_up_bytes: u64,
    /// This-calendar-month total (UTC bucket, service-accumulated
    /// across sessions; 0 until traffic is observed).
    pub traffic_month_bytes: u64,
    /// `YYYY-MM` bucket `traffic_month_bytes` belongs to.
    pub traffic_month_key: String,
    /// Peak rates this session (Traffic monitor).
    pub peak_down_bps: u64,
    pub peak_up_bps: u64,
    /// Cumulative bytes since the service started, all sessions.
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    /// Kill switch the user asked for.
    pub kill_switch_desired: bool,
    /// Kill switch actually enforced by WFP right now. Kept separate
    /// from `kill_switch_desired` so the UI can never claim protection
    /// that is not in place.
    pub kill_switch_enforced: bool,
    /// Human-readable detail (failure reason, degraded note).
    pub message: Option<String>,
}

impl Default for TunnelStatus {
    fn default() -> Self {
        TunnelStatus {
            state: TunnelState::Disconnected,
            protocol: "wireguard".to_string(),
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
            session_secs: 0,
            down_bps: 0,
            up_bps: 0,
            session_down_bytes: 0,
            session_up_bytes: 0,
            traffic_month_bytes: 0,
            traffic_month_key: String::new(),
            peak_down_bps: 0,
            peak_up_bps: 0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            kill_switch_desired: false,
            kill_switch_enforced: false,
            message: None,
        }
    }
}

/// One service log line. `seq` is monotonic per service run; clients
/// pass the last seen `seq` as `since` to `GetLogs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    /// Milliseconds since the Unix epoch (service clock).
    pub unix_ms: u64,
    /// `"error"`, `"warn"`, `"info"`, `"debug"`, `"trace"`.
    pub level: String,
    /// `"app"`, `"core"` (engine/transport) or `"service"`
    /// (orchestration) — the Logs screen tab split. Defaults to
    /// `"core"` for frames from older services.
    #[serde(default = "default_log_source")]
    pub source: String,
    pub message: String,
}

fn default_log_source() -> String {
    "core".to_string()
}

/// Identity Vault operations. One `Request::Identity` variant wraps
/// these so the service match grows by exactly one arm
/// (`crate::identity::handle_identity_action` in the service).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IdentityAction {
    /// Which methods have a stored, usable identity right now.
    Status,
    /// Provision (register) an identity for `method` via `strategy`.
    /// Runs the engine's `--register` mode in the service; may take
    /// minutes on restricted networks. Existing identities are kept,
    /// never silently replaced.
    Provision {
        method: IdentityMethod,
        strategy: IdentityStrategy,
    },
    /// Export all stored identities as a passphrase-encrypted bundle
    /// (see `minab_fum_core::identity::export_bundle`).
    Export { passphrase: String },
    /// Import a bundle from `Export`, replacing same-named identity
    /// files. The service should refuse while a tunnel is active.
    Import { bundle: String, passphrase: String },
    /// Delete every stored identity (WARP + MASQUE accounts).
    Reset,
}

impl std::fmt::Debug for IdentityAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Passphrases and bundles must never reach a log line via a
        // derived Debug print of a request.
        match self {
            IdentityAction::Status => write!(f, "Status"),
            IdentityAction::Provision { method, strategy } => f
                .debug_struct("Provision")
                .field("method", method)
                .field("strategy", strategy)
                .finish(),
            IdentityAction::Export { .. } => write!(f, "Export {{ passphrase: <redacted> }}"),
            IdentityAction::Import { .. } => {
                write!(f, "Import {{ bundle: <redacted>, passphrase: <redacted> }}")
            }
            IdentityAction::Reset => write!(f, "Reset"),
        }
    }
}

/// Per-method Identity Vault state. A method is `true` only when its
/// identity file(s) exist, parse, and are usable (MASQUE/MiM also
/// need enrolled credentials) — never merely because provisioning
/// was attempted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityStatus {
    pub masque: bool,
    pub mim: bool,
    pub wireguard: bool,
    pub gool: bool,
    /// An encrypted-at-rest vault copy (DPAPI on Windows) exists in
    /// the service state directory.
    pub store_encrypted: bool,
    /// Human-readable detail (already stored, sidecar missing, ...).
    pub message: Option<String>,
}

impl IdentityStatus {
    pub fn stored(&self, method: IdentityMethod) -> bool {
        match method {
            IdentityMethod::Masque => self.masque,
            IdentityMethod::Mim => self.mim,
            IdentityMethod::Wireguard => self.wireguard,
            IdentityMethod::Gool => self.gool,
        }
    }
}

/// One Foxy country with its measured TCP ping (`None` = did not
/// answer; never invented).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct FoxyCountryPing {
    pub code: String,
    pub name: String,
    pub ping_ms: Option<i64>,
}

/// Foxy account state for the Foxy screen. `signed_in` is true
/// only when the service holds a stored access token; quota
/// fields come from a Guardian pass mint (Android
/// `fetchFoxyQuota`) and stay `None` when signed out or when the
/// mint failed — `message` then says why, honestly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct FoxyStatus {
    pub signed_in: bool,
    /// Sign-in started but verification still pending.
    pub pending: bool,
    pub quota_remaining_gib: Option<f64>,
    pub quota_limit_bytes: Option<i64>,
    pub quota_remaining_bytes: Option<i64>,
    pub quota_reset_unix: Option<i64>,
    pub countries: Vec<FoxyCountryPing>,
    pub message: Option<String>,
}

/// SHARD user-node actions (settings UI). Import text and the
/// subscription URL cross IPC only for these explicit user
/// actions; the service owns the files (see shard_transport).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ShardNodesAction {
    Status,
    /// Replace the user import file with this pasted/file text.
    Import { text: String },
    /// Delete the user import file (fall back to subscription /
    /// default pool precedence).
    ClearImport,
    /// Set (`Some`, https) or clear (`None`) the user's own
    /// subscription URL. Persisted service-side, never in app
    /// settings/backups.
    SetSubscription { url: Option<String> },
    /// Manual update: force-refresh the active subscription /
    /// default pool now, ignoring the 6 h floor.
    Update,
}

impl std::fmt::Debug for ShardNodesAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Import text and subscription URLs carry credentials.
        match self {
            ShardNodesAction::Status => write!(f, "Status"),
            ShardNodesAction::Import { .. } => write!(f, "Import {{ text: <redacted> }}"),
            ShardNodesAction::ClearImport => write!(f, "ClearImport"),
            ShardNodesAction::SetSubscription { url } => write!(
                f,
                "SetSubscription {{ url: {} }}",
                if url.is_some() { "<redacted>" } else { "None" }
            ),
            ShardNodesAction::Update => write!(f, "Update"),
        }
    }
}

/// SHARD node-source state for the settings UI. Counts are from
/// actually parsing the active source's stored body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ShardNodesStatus {
    /// `user_file` | `user_subscription` | `default_pool`.
    pub source: String,
    pub node_count: u32,
    pub unsupported: u32,
    pub duplicates: u32,
    /// The user's subscription URL when one is configured (their
    /// own value, shown back for editing; never logged).
    pub subscription_url: Option<String>,
    pub message: Option<String>,
}

/// Requests the app sends to the service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    GetStatus,
    Connect { config: CoreConfig },
    Disconnect,
    /// Log entries with `seq > since` (0 = everything retained).
    GetLogs { since: u64 },
    /// Filtered log query (Logs screen tabs / verbosity / search).
    /// `limit` keeps the newest matches; 0/absent = all retained.
    GetLogsFiltered {
        #[serde(default)]
        since: u64,
        #[serde(default)]
        min_level: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        limit: u32,
    },
    /// Clear the service log ring (sequence numbers keep rising).
    ClearLogs,
    /// Redacted plain-text log export for copy/save.
    ExportLogs {
        #[serde(default)]
        min_level: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        query: Option<String>,
    },
    /// Traffic-monitor history samples (newest `limit`, 0 = all).
    GetTrafficHistory {
        #[serde(default)]
        limit: u32,
    },
    /// Delete saved gateway-cache files beside the identity so the
    /// next connect scans fresh. Refused while connected (the
    /// engine owns the file mid-session).
    ClearGatewayCache,
    SetKillSwitch { enabled: bool },
    Identity { action: IdentityAction },
    /// Store Foxy OAuth tokens from the app's FxA sign-in window.
    /// The service DPAPI-protects them; plaintext never rests on disk.
    FoxyStoreTokens {
        access_token: String,
        refresh_token: Option<String>,
        expires_in_secs: u64,
    },
    /// Delete stored Foxy tokens (sign out).
    FoxySignOut,
    /// Foxy screen state: sign-in, quota (Guardian mint) and
    /// per-country ping. May block on network for seconds.
    FoxyStatus,
    /// SHARD user-node settings actions (see ShardNodesAction).
    ShardNodes { action: ShardNodesAction },
    /// Psiphon picker regions: bundled merged with the live
    /// `AvailableEgressRegions` list persisted by the service.
    PsiphonRegions,
    Ping,
}

/// Machine-readable error category; `message` in the response is for
/// humans/logs and may change wording between versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Feature exists in the protocol but is not implemented in this
    /// build (e.g. connect before the core lands). Never a fake Ok.
    NotImplemented,
    InvalidConfig,
    /// Another operation is in progress.
    Busy,
    UnsupportedPlatform,
    Internal,
}

/// Responses the service sends back, one per request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status { status: TunnelStatus },
    Logs {
        entries: Vec<LogEntry>,
        next_seq: u64,
        /// Lines evicted from the ring before this query; with
        /// `oldest_seq` a client can tell its cursor missed lines.
        #[serde(default)]
        dropped: u64,
        #[serde(default)]
        oldest_seq: u64,
    },
    /// Answer to `ExportLogs`: redacted text ready to copy/save.
    LogExport {
        text: String,
        entries: u64,
        #[serde(default)]
        dropped: u64,
    },
    /// Answer to `GetTrafficHistory`.
    TrafficHistory {
        samples: Vec<TrafficSample>,
        #[serde(default)]
        peak_down_bps: u64,
        #[serde(default)]
        peak_up_bps: u64,
        #[serde(default)]
        average_down_bps: u64,
        #[serde(default)]
        average_up_bps: u64,
        #[serde(default)]
        traffic_month_bytes: u64,
        #[serde(default)]
        traffic_month_key: String,
    },
    /// Answer to `ClearGatewayCache`: files actually removed.
    GatewayCacheCleared { removed: u32 },
    /// Answer to `FoxyStatus`.
    Foxy { status: FoxyStatus },
    /// Answer to `ShardNodes`.
    ShardNodes { status: ShardNodesStatus },
    /// Answer to `PsiphonRegions`: `regions` is the merged
    /// picker list, `live` only what the core last reported.
    PsiphonRegions {
        regions: Vec<String>,
        live: Vec<String>,
    },
    Pong { protocol_version: u32, service_version: String },
    /// Answer to `IdentityAction::Status/Provision/Import/Reset`.
    Identity { status: IdentityStatus },
    /// Answer to `IdentityAction::Export`: the encrypted bundle text.
    IdentityExport { bundle: String },
    Ack,
    Error { code: ErrorCode, message: String },
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Response {
        Response::Error {
            code,
            message: message.into(),
        }
    }

    pub fn is_error(&self) -> bool {
        matches!(self, Response::Error { .. })
    }
}

/// Request plus a client-chosen correlation id, echoed in the reply.
/// Ids let the app pipeline requests on one pipe connection later;
/// today the service answers strictly in order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub id: u64,
    pub response: Response,
}

/// Why a frame could not be encoded/decoded.
#[derive(Debug)]
pub enum FrameError {
    Empty,
    TooLarge(usize),
    /// Embedded newline: more than one frame (or a raw control
    /// character) in a single line.
    EmbeddedNewline,
    Json(serde_json::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Empty => write!(f, "empty frame"),
            FrameError::TooLarge(n) => {
                write!(f, "frame of {n} bytes exceeds limit {MAX_FRAME_BYTES}")
            }
            FrameError::EmbeddedNewline => write!(f, "frame contains an embedded newline"),
            FrameError::Json(e) => write!(f, "invalid JSON frame: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Encode one value as a newline-terminated JSON frame.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<String, FrameError> {
    let mut line = serde_json::to_string(value).map_err(FrameError::Json)?;
    if line.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(line.len()));
    }
    line.push('\n');
    Ok(line)
}

/// Decode one frame. Accepts the line with or without its trailing
/// `\n`/`\r\n`; rejects empty, oversized, multi-frame and non-JSON
/// input.
pub fn decode_frame<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, FrameError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return Err(FrameError::Empty);
    }
    if trimmed.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(trimmed.len()));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(FrameError::EmbeddedNewline);
    }
    serde_json::from_str(trimmed).map_err(FrameError::Json)
}

pub fn encode_request(envelope: &RequestEnvelope) -> Result<String, FrameError> {
    encode_frame(envelope)
}

pub fn decode_request(line: &str) -> Result<RequestEnvelope, FrameError> {
    decode_frame(line)
}

pub fn encode_response(envelope: &ResponseEnvelope) -> Result<String, FrameError> {
    encode_frame(envelope)
}

pub fn decode_response(line: &str) -> Result<ResponseEnvelope, FrameError> {
    decode_frame(line)
}

/// Read one raw frame line from a buffered reader. Returns `Ok(None)`
/// on clean EOF at a frame boundary. The returned string includes the
/// trailing newline if present; pass it to [`decode_frame`].
///
/// Note: `read_line` will happily buffer an unbounded line from a
/// hostile client before we can check its length. The pipe ACL (same
/// user only) bounds who can connect; a length-capped reader is still
/// planned with the real named-pipe server — see
/// `docs/service-design.md`.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut line = String::new();
    let read = reader.read_line(&mut line)?;
    if read == 0 {
        Ok(None)
    } else {
        Ok(Some(line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minab_fum_core::Protocol;

    #[test]
    fn request_framing_round_trip() {
        let requests = vec![
            Request::GetStatus,
            Request::Disconnect,
            Request::GetLogs { since: 42 },
            Request::GetLogsFiltered {
                since: 1,
                min_level: Some("warn".to_string()),
                source: Some("core".to_string()),
                query: Some("scan".to_string()),
                limit: 50,
            },
            Request::ClearLogs,
            Request::ExportLogs {
                min_level: None,
                source: None,
                query: None,
            },
            Request::GetTrafficHistory { limit: 120 },
            Request::ClearGatewayCache,
            Request::SetKillSwitch { enabled: true },
            Request::Identity {
                action: IdentityAction::Status,
            },
            Request::Identity {
                action: IdentityAction::Provision {
                    method: IdentityMethod::Gool,
                    strategy: IdentityStrategy::Ech,
                },
            },
            Request::Identity {
                action: IdentityAction::Export {
                    passphrase: "hunter2".to_string(),
                },
            },
            Request::Ping,
            Request::FoxyStatus,
            Request::PsiphonRegions,
            Request::ShardNodes {
                action: ShardNodesAction::Status,
            },
            Request::ShardNodes {
                action: ShardNodesAction::Update,
            },
            Request::Connect {
                config: CoreConfig {
                    protocol: Protocol::Masque,
                    mim: true,
                    dns_resolvers: vec!["1.1.1.1".to_string()],
                    ..CoreConfig::default()
                },
            },
        ];
        for (i, request) in requests.into_iter().enumerate() {
            let envelope = RequestEnvelope {
                id: i as u64 + 1,
                request,
            };
            let frame = encode_request(&envelope).unwrap();
            assert!(frame.ends_with('\n'));
            assert_eq!(frame.matches('\n').count(), 1);
            let decoded = decode_request(&frame).unwrap();
            assert_eq!(decoded, envelope);
        }
    }

    #[test]
    fn response_framing_round_trip() {
        let envelope = ResponseEnvelope {
            id: 7,
            response: Response::Status {
                status: TunnelStatus::default(),
            },
        };
        let frame = encode_response(&envelope).unwrap();
        assert_eq!(decode_response(&frame).unwrap(), envelope);

        let envelope = ResponseEnvelope {
            id: 8,
            response: Response::error(ErrorCode::NotImplemented, "no engine yet"),
        };
        let frame = encode_response(&envelope).unwrap();
        let decoded = decode_response(&frame).unwrap();
        assert_eq!(decoded, envelope);
        assert!(decoded.response.is_error());
    }

    #[test]
    fn old_frames_still_decode() {
        // Pre-source LogEntry and pre-dropped Logs response.
        let entry: LogEntry = serde_json::from_str(
            r#"{"seq":3,"unix_ms":1,"level":"info","message":"hi"}"#,
        )
        .unwrap();
        assert_eq!(entry.source, "core");
        let response: Response =
            serde_json::from_str(r#"{"type":"logs","entries":[],"next_seq":4}"#).unwrap();
        match response {
            Response::Logs {
                dropped,
                oldest_seq,
                ..
            } => assert_eq!((dropped, oldest_seq), (0, 0)),
            other => panic!("expected Logs, got {other:?}"),
        }
        // Status without the traffic fields (older service).
        let status: TunnelStatus =
            serde_json::from_str(r#"{"state":"disconnected"}"#).unwrap();
        assert_eq!(status.traffic_month_bytes, 0);
        assert_eq!(status.peak_down_bps, 0);
    }

    #[test]
    fn identity_action_debug_redacts_secrets() {
        let action = IdentityAction::Import {
            bundle: "secret-bundle".to_string(),
            passphrase: "hunter2".to_string(),
        };
        let printed = format!("{action:?}");
        assert!(!printed.contains("hunter2"));
        assert!(!printed.contains("secret-bundle"));
    }

    #[test]
    fn status_defaults_to_disconnected() {
        let status = TunnelStatus::default();
        assert_eq!(status.state, TunnelState::Disconnected);
        assert!(!status.kill_switch_enforced);
        assert_eq!(status.exit_ip, None);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(matches!(
            decode_request(""),
            Err(FrameError::Empty)
        ));
        assert!(matches!(
            decode_request("not json\n"),
            Err(FrameError::Json(_))
        ));
        assert!(matches!(
            decode_request("{\"id\":1}\n{\"id\":2}\n"),
            Err(FrameError::EmbeddedNewline)
        ));
        let huge = "x".repeat(MAX_FRAME_BYTES + 1);
        assert!(matches!(
            decode_request(&huge),
            Err(FrameError::TooLarge(_))
        ));
    }

    #[test]
    fn read_frame_eof_and_lines() {
        let data = b"{\"a\":1}\n{\"b\":2}\n".to_vec();
        let mut reader = io::BufReader::new(&data[..]);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), "{\"a\":1}\n");
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), "{\"b\":2}\n");
        assert!(read_frame(&mut reader).unwrap().is_none());
    }
}

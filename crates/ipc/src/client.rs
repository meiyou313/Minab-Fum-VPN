//! Blocking IPC client used by the Tauri app to talk to the service.
//!
//! On Windows the client end of a named pipe is just a file:
//! `OpenOptions::new().read(true).write(true).open(PIPE_NAME)` works
//! once the service has created the pipe with an ACL that admits the
//! interactive user. (Creating the *server* end with that ACL is the
//! part std cannot do — see the service's `ipc_server` module.)
//!
//! One short-lived connection per request keeps the app side trivially
//! correct across service restarts; status polling at UI rates does
//! not need a persistent connection. If polling ever becomes hot, a
//! persistent client can reuse the same framing.

use std::io::{self, BufRead, BufReader, Write};

use crate::{
    decode_response, encode_request, read_frame, LogEntry, Request, RequestEnvelope,
    Response, PIPE_NAME,
};

/// Why a client request failed. `Unavailable` is the normal
/// "service not installed / not running" case and must render as an
/// honest disconnected state, never as an error dialog loop.
#[derive(Debug)]
pub enum ClientError {
    Unavailable(String),
    Io(io::Error),
    Protocol(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Unavailable(m) => write!(f, "service unavailable: {m}"),
            ClientError::Io(e) => write!(f, "service IPC I/O error: {e}"),
            ClientError::Protocol(m) => write!(f, "service IPC protocol error: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Send one request to the service and wait for its response.
pub fn request(request: Request) -> Result<Response, ClientError> {
    request_on_pipe(PIPE_NAME, request)
}

/// [`request`] against an explicit pipe path (tests / diagnostics).
pub fn request_on_pipe(pipe: &str, request: Request) -> Result<Response, ClientError> {
    #[cfg(not(windows))]
    {
        let _ = (pipe, request);
        Err(ClientError::Unavailable(
            "named pipes are Windows-only".to_string(),
        ))
    }
    #[cfg(windows)]
    {
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut attempts = 0u32;
        let mut file = loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(pipe) {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    attempts += 1;
                    if attempts >= 20 {
                        return Err(ClientError::Io(e));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(ClientError::Unavailable(format!(
                        "cannot open {pipe} ({e}); the Minab Fum VPN service \
                         is not installed or not running"
                    )));
                }
            }
        };
        let envelope = RequestEnvelope { id: 1, request };
        let frame = encode_request(&envelope)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        file.write_all(frame.as_bytes()).map_err(ClientError::Io)?;
        file.flush().map_err(ClientError::Io)?;

        // Read the single response frame. Clone the handle so the
        // buffered reader does not borrow the writer half.
        let read_half = file.try_clone().map_err(ClientError::Io)?;
        let mut reader = BufReader::new(read_half);
        let line = read_frame(&mut reader)
            .map_err(ClientError::Io)?
            .ok_or_else(|| {
                ClientError::Protocol(
                    "service closed the pipe without responding".to_string(),
                )
            })?;
        let response = decode_response(&line)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        if response.id != envelope.id {
            return Err(ClientError::Protocol(format!(
                "response id {} does not match request id {}",
                response.id, envelope.id
            )));
        }
        Ok(response.response)
    }
}

/// Convenience: `Ping`, returning (protocol_version, service_version).
pub fn ping() -> Result<(u32, String), ClientError> {
    match request(Request::Ping)? {
        Response::Pong {
            protocol_version,
            service_version,
        } => Ok((protocol_version, service_version)),
        other => Err(ClientError::Protocol(format!(
            "expected Pong, got {other:?}"
        ))),
    }
}

/// Convenience: current tunnel status snapshot from the service.
pub fn status() -> Result<crate::TunnelStatus, ClientError> {
    match request(Request::GetStatus)? {
        Response::Status { status } => Ok(status),
        other => Err(ClientError::Protocol(format!(
            "expected Status, got {other:?}"
        ))),
    }
}

// Keep BufRead in scope on non-Windows too (read_frame bound).
#[allow(dead_code)]
fn _assert_bufread<R: BufRead>(_: &R) {}

/// Convenience: filtered service logs. Returns
/// `(entries, next_seq, dropped, oldest_seq)`.
pub fn logs_filtered(
    since: u64,
    min_level: Option<String>,
    source: Option<String>,
    query: Option<String>,
    limit: u32,
) -> Result<(Vec<LogEntry>, u64, u64, u64), ClientError> {
    match request(Request::GetLogsFiltered {
        since,
        min_level,
        source,
        query,
        limit,
    })? {
        Response::Logs {
            entries,
            next_seq,
            dropped,
            oldest_seq,
        } => Ok((entries, next_seq, dropped, oldest_seq)),
        other => Err(ClientError::Protocol(format!(
            "expected Logs, got {other:?}"
        ))),
    }
}

/// Convenience: redacted plain-text log export.
pub fn export_logs(
    min_level: Option<String>,
    source: Option<String>,
    query: Option<String>,
) -> Result<String, ClientError> {
    match request(Request::ExportLogs {
        min_level,
        source,
        query,
    })? {
        Response::LogExport { text, .. } => Ok(text),
        other => Err(ClientError::Protocol(format!(
            "expected LogExport, got {other:?}"
        ))),
    }
}

/// Convenience: clear saved gateway cache; returns files removed.
pub fn clear_gateway_cache() -> Result<u32, ClientError> {
    match request(Request::ClearGatewayCache)? {
        Response::GatewayCacheCleared { removed } => Ok(removed),
        Response::Error { message, .. } => Err(ClientError::Protocol(message)),
        other => Err(ClientError::Protocol(format!(
            "expected GatewayCacheCleared, got {other:?}"
        ))),
    }
}

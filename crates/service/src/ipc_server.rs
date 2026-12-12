//! IPC server loops.
//!
//! Two transports share the same newline-JSON framing
//! (`minab_fum_ipc`):
//!
//! - [`serve_lines`]: generic reader/writer loop. Used by `--console`
//!   mode over stdin/stdout today, and by tests. This part is real and
//!   fully working.
//! - [`run_named_pipe_server`]: the production Windows named-pipe
//!   server. **Not implemented yet, on purpose**: creating a named-pipe
//!   *server* instance with a restrictive ACL requires Win32
//!   `CreateNamedPipeW` + a security descriptor. `std::fs::OpenOptions`
//!   on `\\.\pipe\...` can only open an *existing* pipe as a client; it
//!   cannot create the server end or set its ACL, so a std-only
//!   "server" would either not work or silently run with default
//!   (world-accessible) pipe permissions — unacceptable for a
//!   privileged service. The real implementation needs a Windows API
//!   binding (`windows-sys`, feature-gated) and is designed in
//!   `docs/service-design.md`. Until then this returns a clear error
//!   instead of pretending to listen.

use std::io::{self, BufRead, Write};

use minab_fum_ipc::{
    decode_request, encode_response, read_frame, ErrorCode, Response, ResponseEnvelope, PIPE_NAME,
};

use crate::state::ServiceState;

/// Serve newline-JSON IPC frames from `reader`, writing one response
/// frame per request to `writer`, until EOF. Malformed frames get an
/// `Internal` error response with id 0 and the loop continues — one
/// bad line must not kill the service.
pub fn serve_lines<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut ServiceState,
) -> io::Result<()> {
    while let Some(line) = read_frame(reader)? {
        if line.trim().is_empty() {
            continue;
        }
        let envelope = match decode_request(&line) {
            Ok(request) => {
                let id = request.id;
                ResponseEnvelope {
                    id,
                    response: state.handle(request.request),
                }
            }
            Err(error) => ResponseEnvelope {
                id: 0,
                response: Response::error(
                    ErrorCode::Internal,
                    format!("malformed IPC frame: {error}"),
                ),
            },
        };
        let frame = encode_response(&envelope)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        writer.write_all(frame.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

/// Production entry point for `--service` mode.
///
/// Windows: returns `Err` until the `CreateNamedPipeW` server with a
/// same-user ACL lands (see module docs). Non-Windows: named pipes do
/// not exist; use `--console` for development.
pub fn run_named_pipe_server() -> Result<(), String> {
    #[cfg(windows)]
    return Err(format!(
            "named-pipe server on {PIPE_NAME} is not implemented yet: it requires \
             Win32 CreateNamedPipeW with a same-user security descriptor \
             (std cannot create a pipe server or set its ACL). \
             Use --console for protocol testing."
    ));
    #[cfg(not(windows))]
    return Err(format!(
            "named pipes ({PIPE_NAME}) are Windows-only; this build cannot run \
             the service transport. Use --console for protocol testing."
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use minab_fum_ipc::{decode_response, TunnelState};

    #[test]
    fn serve_lines_handles_ping_status_and_garbage() {
        let input = concat!(
            "{\"id\":1,\"request\":{\"cmd\":\"ping\"}}\n",
            "this is not json\n",
            "{\"id\":2,\"request\":{\"cmd\":\"get_status\"}}\n",
        );
        let mut reader = io::BufReader::new(input.as_bytes());
        let mut output: Vec<u8> = Vec::new();
        let mut state = ServiceState::new();
        serve_lines(&mut reader, &mut output, &mut state).unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);

        let pong = decode_response(lines[0]).unwrap();
        assert_eq!(pong.id, 1);
        assert!(matches!(pong.response, Response::Pong { .. }));

        let garbage = decode_response(lines[1]).unwrap();
        assert_eq!(garbage.id, 0);
        assert!(garbage.response.is_error());

        let status = decode_response(lines[2]).unwrap();
        assert_eq!(status.id, 2);
        match status.response {
            Response::Status { status } => {
                assert_eq!(status.state, TunnelState::Disconnected)
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }
}

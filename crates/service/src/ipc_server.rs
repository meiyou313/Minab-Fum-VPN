//! IPC server loops.
//!
//! Two transports share the same newline-JSON framing
//! (`minab_fum_ipc`):
//!
//! - [`serve_lines`]: generic reader/writer loop, used by `--console`
//!   mode over stdin/stdout and by tests.
//! - [`run_named_pipe_server`]: the production Windows named-pipe
//!   server (phase 6). It creates `\\.\pipe\minab-fum-vpn-service`
//!   with `CreateNamedPipeW` and an explicit security descriptor —
//!   LocalSystem + Administrators full access, the interactive
//!   console user read/write, nobody else — plus
//!   `PIPE_REJECT_REMOTE_CLIENTS`. Every connecting client is then
//!   verified again (process session + token SID must match the
//!   interactive user) as defence in depth. Frames are read with a
//!   hard size cap, so a hostile/broken client cannot make the
//!   service buffer an unbounded line.
//!
//! The interactive user's SID is resolved per pipe instance (via
//! `WTSGetActiveConsoleSessionId` + `WTSQueryUserToken`), so a user
//! who logs on after the service started is admitted by the next
//! instance without a service restart. If nobody is logged on, the
//! ACL admits only SYSTEM/Administrators and the app simply cannot
//! connect yet — the honest state, reported as "service unavailable"
//! by the client.
//!
//! Not yet run on a real Windows machine; first compile is Windows
//! CI. No behaviour here is claimed tested until then.

use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use minab_fum_ipc::{
    decode_request, encode_response, read_frame, ErrorCode, Request, Response, ResponseEnvelope,
    PIPE_NAME,
};

use crate::state::ServiceState;

fn encode_envelope(envelope: &ResponseEnvelope) -> String {
    encode_response(envelope).unwrap_or_else(|_| {
        "{\"id\":0,\"response\":{\"type\":\"error\",\"code\":\"internal\",\
         \"message\":\"response encode failed\"}}\n"
            .to_string()
    })
}

/// Handle one raw frame line and return the response frame.
/// Malformed frames get an `Internal` error with id 0 — one bad line
/// must not kill the service or the connection.
fn handle_frame(line: &str, state: &mut ServiceState) -> String {
    let envelope = match decode_request(line) {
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
    encode_envelope(&envelope)
}

#[cfg(windows)]
fn handle_frame_shared(line: &str, state: &Arc<Mutex<ServiceState>>) -> String {
    let envelope = match decode_request(line) {
        Ok(req) => {
            let id = req.id;
            let response = match req.request {
                Request::Connect { config } => ServiceState::start_connect_async(state, config),
                other => match state.lock() {
                    Ok(mut guard) => guard.handle(other),
                    Err(_) => Response::error(
                        ErrorCode::Internal,
                        "service state poisoned".to_string(),
                    ),
                },
            };
            ResponseEnvelope { id, response }
        }
        Err(error) => ResponseEnvelope {
            id: 0,
            response: Response::error(
                ErrorCode::Internal,
                format!("malformed IPC frame: {error}"),
            ),
        },
    };
    encode_envelope(&envelope)
}

/// Serve newline-JSON IPC frames from `reader`, writing one response
/// frame per request to `writer`, until EOF.
pub fn serve_lines<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut ServiceState,
) -> io::Result<()> {
    while let Some(line) = read_frame(reader)? {
        if line.trim().is_empty() {
            continue;
        }
        let frame = handle_frame(&line, state);
        writer.write_all(frame.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

/// SDDL for the pipe ACL: protected DACL, SYSTEM + Administrators
/// full, optionally the interactive user read/write. Pure function,
/// unit-tested off-Windows. The SID is validated character-wise so a
/// malformed value can never inject extra ACEs into the descriptor.
pub fn build_pipe_sddl(interactive_user_sid: Option<&str>) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = interactive_user_sid {
        if is_valid_sid_text(sid) {
            sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
        }
    }
    sddl
}

/// `S-1-5-21-...` shape check (digits and dashes after the `S-`).
pub fn is_valid_sid_text(sid: &str) -> bool {
    sid.len() >= 5
        && sid.starts_with("S-")
        && sid[2..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-')
        && !sid.ends_with('-')
}

/// Production entry point for `--service` mode. Blocks serving pipe
/// clients until the process is stopped by the SCM / killed.
///
/// Non-Windows: named pipes do not exist; use `--console`.
pub fn run_named_pipe_server(state: Arc<Mutex<ServiceState>>) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::serve(state)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(format!(
            "named pipes ({PIPE_NAME}) are Windows-only; this build cannot run \
             the service transport. Use --console for protocol testing."
        ))
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use minab_fum_ipc::{MAX_FRAME_BYTES, PIPE_NAME};
    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
        GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // Not exposed by windows-sys 0.59 under the enabled features;
    // declared directly (kernel32, winbase.h).
    extern "system" {
        fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
    }

    /// PIPE_ACCESS_DUPLEX (winbase.h); not in windows-sys 0.59's
    /// System::Pipes module.
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;

    use super::{build_pipe_sddl, handle_frame_shared};
    use crate::state::ServiceState;
    use crate::win_util::win::{last_error, OwnedHandle};
    use crate::win_util::wide;

    /// Bounded concurrent clients (app + diagnostics). The app opens
    /// one short-lived connection per request.
    const MAX_INSTANCES: u32 = 16;
    const TARGET_IDLE_LISTENERS: usize = 2;
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

    pub fn serve(state: Arc<Mutex<ServiceState>>) -> Result<(), String> {
        let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
        let idle_listeners = Arc::new(AtomicUsize::new(0));
        let mut first = true;
        loop {
            workers.retain(|w| !w.is_finished());
            if workers.len() >= MAX_INSTANCES as usize
                || idle_listeners.load(Ordering::SeqCst) >= TARGET_IDLE_LISTENERS
            {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            let (pipe, user_sid) = create_instance(first)?;
            first = false;
            idle_listeners.fetch_add(1, Ordering::SeqCst);
            let state = Arc::clone(&state);
            let idle = Arc::clone(&idle_listeners);
            workers.push(std::thread::spawn(move || {
                serve_instance(pipe, user_sid, state, idle);
            }));
        }
    }

    /// Create one pipe instance with a fresh ACL (the interactive
    /// user may have changed since the last instance).
    fn create_instance(
        first: bool,
    ) -> Result<(OwnedHandle, Option<String>), String> {
        let user_sid = interactive_user_sid();
        let sddl = build_pipe_sddl(user_sid.as_deref());
        let sddl_wide = wide(&sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                (sddl_wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(last_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let name = wide(PIPE_NAME);
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first {
            // Refuse to join a pipe somebody else squatted first.
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let handle = unsafe {
            CreateNamedPipeW(
                (name.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                    | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                &attributes,
            )
        };
        unsafe {
            LocalFree(descriptor as *mut c_void);
        }
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(last_error(&format!("CreateNamedPipeW({PIPE_NAME})")));
        }
        Ok((OwnedHandle(handle), user_sid))
    }

    fn serve_instance(
        pipe: OwnedHandle,
        expected_user_sid: Option<String>,
        state: Arc<Mutex<ServiceState>>,
        idle_listeners: Arc<AtomicUsize>,
    ) {
        let connected = unsafe { ConnectNamedPipe(pipe.raw(), std::ptr::null_mut()) };
        idle_listeners.fetch_sub(1, Ordering::SeqCst);
        if connected == 0 {
            // ERROR_PIPE_CONNECTED: client connected between create
            // and ConnectNamedPipe — that is success, not failure.
            let code = unsafe { GetLastError() };
            if code != ERROR_PIPE_CONNECTED {
                return;
            }
        }
        if let Err(reason) = verify_client(pipe.raw(), expected_user_sid.as_deref()) {
            if let Ok(mut guard) = state.lock() {
                guard.log(
                    "warn",
                    format!("rejected IPC client: {reason}"),
                );
            }
            unsafe {
                DisconnectNamedPipe(pipe.raw());
            }
            return;
        }
        let _ = serve_client(&pipe, &state);
        unsafe {
            DisconnectNamedPipe(pipe.raw());
        }
    }

    /// Defence in depth behind the ACL: the client process must be
    /// in the active console session and (when known) run as the
    /// interactive user whose SID is on the ACL.
    fn verify_client(pipe: HANDLE, expected_user_sid: Option<&str>) -> Result<(), String> {
        let mut pid: u32 = 0;
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
            return Err(last_error("GetNamedPipeClientProcessId"));
        }
        let console_session = unsafe { WTSGetActiveConsoleSessionId() };
        if console_session != 0xFFFF_FFFF {
            let mut client_session: u32 = 0;
            if unsafe { ProcessIdToSessionId(pid, &mut client_session) } == 0 {
                return Err(last_error("ProcessIdToSessionId"));
            }
            if client_session != console_session {
                return Err(format!(
                    "client pid {pid} is in session {client_session}, \
                     not the console session {console_session}"
                ));
            }
        }
        if let Some(expected) = expected_user_sid {
            let actual = process_user_sid(pid)
                .ok_or_else(|| format!("cannot read token SID of client pid {pid}"))?;
            if actual != expected {
                return Err(format!(
                    "client pid {pid} runs as {actual}, not the interactive user"
                ));
            }
        }
        Ok(())
    }

    fn process_user_sid(pid: u32) -> Option<String> {
        let process = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        };
        if process.is_null() {
            return None;
        }
        let process = OwnedHandle(process);
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let token = OwnedHandle(token);
        token_user_sid(token.raw())
    }

    /// SID string of the interactive console user, if someone is
    /// logged on. Requires the service to run as LocalSystem
    /// (`WTSQueryUserToken`); returns None otherwise, which narrows
    /// the ACL to SYSTEM/Administrators rather than widening it.
    fn interactive_user_sid() -> Option<String> {
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session == 0xFFFF_FFFF {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(session, &mut token) } == 0 || token.is_null() {
            return None;
        }
        let token = OwnedHandle(token);
        token_user_sid(token.raw())
    }

    fn token_user_sid(token: HANDLE) -> Option<String> {
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: buffer holds a TOKEN_USER written by the API above.
        let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        let mut sid_text: PWSTR = (std::ptr::null_mut());
        let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_text) };
        if ok == 0 || sid_text.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *sid_text.add(len) } != 0 {
            len += 1;
        }
        let text =
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_text, len) });
        unsafe {
            LocalFree(sid_text as *mut c_void);
        }
        Some(text)
    }

    /// Read capped newline frames until EOF, answering each in order.
    fn serve_client(
        pipe: &OwnedHandle,
        state: &Arc<Mutex<ServiceState>>,
    ) -> Result<(), String> {
        let mut pending: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            // Drain every complete frame already buffered.
            while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line);
                if text.trim().is_empty() {
                    continue;
                }
                let response = handle_frame_shared(&text, state);
                write_all(pipe, response.as_bytes())?;
            }
            if pending.len() > MAX_FRAME_BYTES {
                return Err(format!(
                    "IPC frame exceeds {MAX_FRAME_BYTES} bytes; closing connection"
                ));
            }
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    pipe.raw(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                // ERROR_BROKEN_PIPE / EOF: client went away.
                return Ok(());
            }
            pending.extend_from_slice(&chunk[..read as usize]);
        }
    }

    fn write_all(pipe: &OwnedHandle, bytes: &[u8]) -> Result<(), String> {
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    pipe.raw(),
                    bytes[written_total..].as_ptr(),
                    (bytes.len() - written_total) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                return Err(last_error("WriteFile(pipe)"));
            }
            written_total += written as usize;
        }
        Ok(())
    }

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

    #[test]
    fn pipe_sddl_admits_only_system_admins_and_user() {
        assert_eq!(
            build_pipe_sddl(None),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert_eq!(
            build_pipe_sddl(Some("S-1-5-21-100-200-300-1001")),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)"
        );
        // Injection attempts and garbage never reach the descriptor.
        assert_eq!(
            build_pipe_sddl(Some("S-1-5-18)(A;;GA;;;WD")),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert!(!is_valid_sid_text("WD"));
        assert!(!is_valid_sid_text("S-"));
        assert!(is_valid_sid_text("S-1-5-18"));
    }
}

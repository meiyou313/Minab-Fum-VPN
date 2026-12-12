//! Identity directory custody, encrypted vault store, and Identity
//! Vault operations (provision / export / import / reset).
//!
//! Custody model: the vendored engine stores WARP/MASQUE identity
//! material (private keys, access tokens) as plaintext TOML
//! (`aether.toml` + siblings, see `minab_fum_core::identity`).
//! Upstream tightens permissions only on Unix (`0600`); on Windows
//! there is no ACL handling in `config.rs`. The service therefore
//! owns the directory and restricts it before the sidecar first
//! writes:
//!
//! - Directory: `%ProgramData%\MinabFum\identity` (see
//!   `supervisor::SidecarPaths::resolve`).
//! - ACL: inheritance removed; `SYSTEM` and `Administrators` full
//!   control; nobody else. The unelevated UI never reads identity
//!   files — export/import goes through the service (Identity Vault).
//!
//! On top of that the service keeps an **encrypted-at-rest vault
//! copy** (`identity-store.dpapi` in the same directory): every
//! identity file's record, JSON-encoded and protected with Windows
//! DPAPI (`CryptProtectData`, user scope = the LocalSystem service
//! account, with a fixed application entropy string). It is a
//! backup/restore copy that survives accidental deletion of the
//! engine's TOML files; the TOML files themselves remain plaintext
//! under the ACL because the engine requires them in that form —
//! that residual exposure is documented, not hidden. On
//! non-Windows there is no DPAPI, so the store honestly reports
//! itself unavailable instead of writing plaintext and calling it
//! encrypted.
//!
//! Provisioning runs the engine's own `--register` mode
//! (`AETHER_REGISTER=masque|wg|gool|mim`, see upstream
//! `register_identities`): the engine performs the Cloudflare
//! registration/enrollment calls with its TLS fingerprint, ECH and
//! upstream-proxy handling, writes the identity files, and exits
//! without opening a tunnel. The service then verifies the files
//! parse and are usable before reporting the method as stored —
//! a green vault card always means a real identity on disk.
//! Relay/SHARD strategies have no carrier configured in this build
//! and fail honestly (see `IdentityStrategy::register_env`).
//!
//! Export/import uses the passphrase-encrypted bundle from
//! `minab_fum_core::identity` (PBKDF2-HMAC-SHA256 +
//! ChaCha20-Poly1305). Only the encrypted bundle and the user's
//! passphrase cross IPC, and only for that explicit action.
//!
//! Implementation notes: the ACL is applied with `icacls.exe`
//! (always present on Windows) using well-known SIDs. DPAPI and
//! BCrypt RNG are loaded dynamically from System32 (`crypt32.dll`,
//! `bcrypt.dll`) following the `wintun.rs` loader pattern, because
//! the `Win32_Security_Cryptography` windows-sys feature is not
//! enabled in this crate. Nothing here has been run on Windows yet;
//! first compile is Windows CI, runtime verification needs a real
//! machine.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use minab_fum_core::config::{CoreConfig, Protocol};
use minab_fum_core::shard::SHARD_SOCKS_PORT;
use minab_fum_core::transport::{Transport, TransportState};

use minab_fum_core::identity::{
    export_bundle, import_bundle, IdentityMethod, IdentityStrategy, WarpIdentity,
    ALL_IDENTITY_FILES,
};
use minab_fum_ipc::{ErrorCode, IdentityAction, IdentityStatus, Response};

/// Encrypted vault copy file name inside the identity directory.
pub const STORE_FILE_NAME: &str = "identity-store.dpapi";

/// How long one `--register` run may take before it is killed.
/// Registration retries inside the engine (5 attempts with backoff)
/// plus MASQUE enrollment; Android allows minutes on bad networks.
pub const PROVISION_TIMEOUT: Duration = Duration::from_secs(300);

/// Create the identity directory if needed and restrict its ACL.
/// Idempotent; called before every sidecar spawn.
pub fn ensure_identity_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|error| format!("could not create identity directory {}: {error}", dir.display()))?;
    restrict_acl(dir)
}

#[cfg(windows)]
fn restrict_acl(dir: &Path) -> Result<(), String> {
    // SIDs: S-1-5-18 = LocalSystem, S-1-5-32-544 = Administrators.
    // /inheritance:r drops inherited ACEs (ProgramData defaults would
    // otherwise let standard users read), then grant full control to
    // SYSTEM + Administrators only, recursively for existing files.
    let status = std::process::Command::new("icacls.exe")
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "/T",
            "/C",
            "/Q",
        ])
        .status()
        .map_err(|error| format!("could not run icacls for identity ACL: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "icacls failed to restrict identity directory {} ({status}); \
             refusing to start the core with a world-readable identity",
            dir.display()
        ))
    }
}

#[cfg(unix)]
fn restrict_acl(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("could not chmod identity directory {}: {error}", dir.display()))
}

#[cfg(not(any(windows, unix)))]
fn restrict_acl(_dir: &Path) -> Result<(), String> {
    Err("no ACL implementation for this platform; refusing to store identity".to_string())
}

// ---------------------------------------------------------------------
// OS entropy (export salt/nonce)
// ---------------------------------------------------------------------

/// Fill `buf` from the operating system RNG. Windows: BCrypt
/// system-preferred RNG. Unix: `/dev/urandom`. Anything else is an
/// honest error — identity code never falls back to a weak source.
#[cfg(windows)]
pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    win_crypto::bcrypt_random(buf)
}

#[cfg(unix)]
pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("could not open /dev/urandom: {e}"))?;
    file.read_exact(buf)
        .map_err(|e| format!("could not read /dev/urandom: {e}"))
}

#[cfg(not(any(windows, unix)))]
pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    let _ = buf;
    Err("no OS RNG implementation for this platform".to_string())
}

// ---------------------------------------------------------------------
// Encrypted-at-rest vault store (DPAPI on Windows)
// ---------------------------------------------------------------------

/// Protect/unprotect bytes at rest. The production implementation
/// is DPAPI on Windows and an honest unavailable stub elsewhere;
/// tests inject a fake to exercise store logic off-Windows.
pub trait Protector {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String>;
    fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>, String>;
}

/// Production protector for this platform.
pub struct PlatformProtector;

#[cfg(windows)]
impl Protector for PlatformProtector {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        win_crypto::dpapi_protect(plaintext)
    }

    fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>, String> {
        win_crypto::dpapi_unprotect(protected)
    }
}

#[cfg(not(windows))]
impl Protector for PlatformProtector {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let _ = plaintext;
        Err(
            "encrypted identity store is Windows-only in this build (DPAPI); \
             refusing to write a plaintext copy and call it encrypted"
                .to_string(),
        )
    }

    fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>, String> {
        let _ = protected;
        Err("encrypted identity store is Windows-only in this build (DPAPI)".to_string())
    }
}

/// The vault copy: identity file name -> record, JSON-encoded,
/// protected, written atomically (write-then-rename) inside the
/// ACL-restricted identity directory.
pub struct IdentityStore {
    path: PathBuf,
}

impl IdentityStore {
    pub fn new(identity_dir: &Path) -> IdentityStore {
        IdentityStore {
            path: identity_dir.join(STORE_FILE_NAME),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    pub fn save(
        &self,
        identities: &BTreeMap<String, WarpIdentity>,
        protector: &dyn Protector,
    ) -> Result<(), String> {
        let plaintext = serde_json::to_vec(identities)
            .map_err(|e| format!("identity store encode failed: {e}"))?;
        let protected = protector.protect(&plaintext)?;
        write_atomically(&self.path, &protected)
    }

    pub fn load(
        &self,
        protector: &dyn Protector,
    ) -> Result<Option<BTreeMap<String, WarpIdentity>>, String> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let protected = std::fs::read(&self.path)
            .map_err(|e| format!("could not read identity store {}: {e}", self.path.display()))?;
        let plaintext = protector.unprotect(&protected)?;
        let identities: BTreeMap<String, WarpIdentity> = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("identity store contents are damaged: {e}"))?;
        for (name, identity) in &identities {
            if !ALL_IDENTITY_FILES.contains(&name.as_str()) {
                return Err(format!("identity store contains unknown file {name}"));
            }
            identity.validate()?;
        }
        Ok(Some(identities))
    }

    pub fn delete(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!(
                "could not delete identity store {}: {e}",
                self.path.display()
            )),
        }
    }
}

fn write_atomically(path: &Path, contents: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)
        .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("could not replace {}: {e}", path.display()))
}

// ---------------------------------------------------------------------
// Identity files on disk
// ---------------------------------------------------------------------

/// Read every identity file that exists and parses. Files that
/// exist but do not parse are reported in the error list rather
/// than silently treated as absent (the engine quarantines them
/// as `.corrupt` on next load; the vault should say so).
pub fn read_identity_files(
    dir: &Path,
) -> (BTreeMap<String, WarpIdentity>, Vec<String>) {
    let mut identities = BTreeMap::new();
    let mut problems = Vec::new();
    for name in ALL_IDENTITY_FILES {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(text) => match WarpIdentity::parse_aether_toml(&text) {
                Ok(identity) => {
                    identities.insert(name.to_string(), identity);
                }
                Err(e) => problems.push(format!("{name}: {e}")),
            },
            Err(e) => problems.push(format!("{name}: could not read ({e})")),
        }
    }
    (identities, problems)
}

fn method_stored(
    identities: &BTreeMap<String, WarpIdentity>,
    method: IdentityMethod,
) -> bool {
    method.identity_files().iter().all(|name| {
        identities
            .get(*name)
            .map(|identity| identity.usable_for(method))
            .unwrap_or(false)
    })
}

/// Current vault state from the identity files on disk. This is the
/// only source of "stored" truth the UI renders.
pub fn identity_status(dir: &Path) -> IdentityStatus {
    let (identities, problems) = read_identity_files(dir);
    IdentityStatus {
        masque: method_stored(&identities, IdentityMethod::Masque),
        mim: method_stored(&identities, IdentityMethod::Mim),
        wireguard: method_stored(&identities, IdentityMethod::Wireguard),
        gool: method_stored(&identities, IdentityMethod::Gool),
        store_encrypted: IdentityStore::new(dir).exists(),
        message: if problems.is_empty() {
            None
        } else {
            Some(format!(
                "identity file problem: {}",
                problems.join("; ")
            ))
        },
    }
}

/// Refresh the encrypted vault copy from the identity files.
/// Best-effort on platforms without DPAPI: the caller decides
/// whether failure is fatal (import) or a warning (provision,
/// where the identity itself is already safely on disk).
fn sync_store(dir: &Path, protector: &dyn Protector) -> Result<(), String> {
    let (identities, _) = read_identity_files(dir);
    if identities.is_empty() {
        return IdentityStore::new(dir).delete();
    }
    IdentityStore::new(dir).save(&identities, protector)
}

// ---------------------------------------------------------------------
// Vault operations
// ---------------------------------------------------------------------

/// Provision an identity for `method` by running the engine sidecar
/// in `--register` mode. Existing usable identities are kept (the
/// engine never replaces a file that is already there); the result
/// is verified from disk before success is reported.
/// Parse an HTTP CONNECT request head; returns (host, port).
fn parse_connect_head(head: &str) -> Option<(String, u16)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let authority = parts.next()?;
    let (host, port) = authority.rsplit_once(':')?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// SOCKS5 CONNECT request bytes for `host:port` (domain form).
fn socks5_connect_request(host: &str, port: u16) -> Vec<u8> {
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    req
}

fn bridge_one(mut client: TcpStream, socks_port: u16) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 16384 {
                    return;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let Some((host, port)) = parse_connect_head(&head) else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return;
    };
    let Ok(mut socks) = TcpStream::connect(("127.0.0.1", socks_port)) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    };
    let _ = socks.set_read_timeout(Some(Duration::from_secs(30)));
    // SOCKS5 greeting (no auth) + CONNECT.
    if socks.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return;
    }
    let mut greet = [0u8; 2];
    if socks.read_exact(&mut greet).is_err() || greet != [0x05, 0x00] {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }
    if socks
        .write_all(&socks5_connect_request(&host, port))
        .is_err()
    {
        return;
    }
    let mut reply = [0u8; 4];
    if socks.read_exact(&mut reply).is_err() || reply[0] != 0x05 || reply[1] != 0x00 {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }
    // Consume bound-address tail per ATYP.
    let tail = match reply[3] {
        0x01 => 6,
        0x03 => {
            let mut len = [0u8; 1];
            if socks.read_exact(&mut len).is_err() {
                return;
            }
            len[0] as usize + 2
        }
        0x04 => 18,
        _ => return,
    };
    let mut sink = vec![0u8; tail];
    if socks.read_exact(&mut sink).is_err() {
        return;
    }
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let _ = socks.set_read_timeout(None);
    let mut socks_clone = match socks.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut client_clone = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_clone, &mut socks_clone);
        let _ = socks_clone.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut socks, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

/// Local HTTP CONNECT → SOCKS5 bridge so the engine (HTTP proxy
/// only) can register through a SOCKS carrier such as SHARD.
pub struct HttpSocksBridge {
    pub addr: String,
    stop: Arc<AtomicBool>,
    listener_thread: Option<std::thread::JoinHandle<()>>,
}

impl HttpSocksBridge {
    pub fn start(socks_port: u16) -> Result<HttpSocksBridge, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| format!("could not bind local HTTP→SOCKS bridge: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("bridge address unavailable: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("bridge listener setup failed: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let listener_thread = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        std::thread::spawn(move || bridge_one(stream, socks_port));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(HttpSocksBridge {
            addr,
            stop,
            listener_thread: Some(listener_thread),
        })
    }
}

impl Drop for HttpSocksBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.listener_thread.take() {
            let _ = t.join();
        }
    }
}

/// Carrier for Relay/SHARD provisioning. Holds the SHARD transport
/// and bridge alive for the whole `--register` run.
struct ProvisionCarrier {
    proxy: String,
    _bridge: Option<HttpSocksBridge>,
    shard: Option<crate::shard_transport::ShardTransport>,
}

impl Drop for ProvisionCarrier {
    fn drop(&mut self) {
        if let Some(shard) = self.shard.as_mut() {
            let _ = shard.stop();
        }
    }
}

fn start_carrier(strategy: IdentityStrategy) -> Result<Option<ProvisionCarrier>, String> {
    match strategy {
        IdentityStrategy::Plain | IdentityStrategy::Ech => Ok(None),
        IdentityStrategy::Relay => {
            let proxy = std::env::var("MINAB_FUM_RELAY_PROXY").unwrap_or_default();
            // register_env_with validates; empty fails honestly there.
            Ok(Some(ProvisionCarrier {
                proxy,
                _bridge: None,
                shard: None,
            }))
        }
        IdentityStrategy::Shard => {
            let mut shard = crate::shard_transport::ShardTransport::new(
                crate::shard_transport::ShardPaths::resolve(),
            );
            let mut config = CoreConfig::default();
            config.protocol = Protocol::Shard;
            shard
                .start(&config)
                .map_err(|e| format!("SHARD carrier could not start: {e}"))?;
            // SHARD start is synchronous through the real-traffic
            // probe; still verify Connected before registering.
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let status = shard.poll_status();
                match status.state {
                    TransportState::Connected => break,
                    TransportState::Failed | TransportState::Disconnected => {
                        let msg = status.message.unwrap_or_default();
                        let _ = shard.stop();
                        return Err(format!(
                            "SHARD carrier did not connect; no identity was created. {msg}"
                        ));
                    }
                    _ if Instant::now() >= deadline => {
                        let _ = shard.stop();
                        return Err(
                            "SHARD carrier timed out; no identity was created".to_string()
                        );
                    }
                    _ => std::thread::sleep(Duration::from_millis(250)),
                }
            }
            let bridge = HttpSocksBridge::start(SHARD_SOCKS_PORT)?;
            let proxy = bridge.addr.clone();
            Ok(Some(ProvisionCarrier {
                proxy,
                _bridge: Some(bridge),
                shard: Some(shard),
            }))
        }
    }
}

pub fn provision_identity(
    dir: &Path,
    sidecar_exe: &Path,
    method: IdentityMethod,
    strategy: IdentityStrategy,
) -> Result<IdentityStatus, String> {
    // Carrier first: Relay/SHARD fail honestly before any sidecar
    // spawn when no proxy/carrier can be provided. `_carrier` stays
    // alive until the register run finishes.
    let _carrier = start_carrier(strategy)?;
    let extra_env =
        strategy.register_env_with(_carrier.as_ref().map(|c| c.proxy.as_str()))?;
    ensure_identity_dir(dir)?;
    let before = identity_status(dir);
    if before.stored(method) {
        return Ok(IdentityStatus {
            message: Some(format!(
                "{} identity is already stored; keeping it",
                method.wire_name()
            )),
            ..before
        });
    }
    if !sidecar_exe.is_file() {
        return Err(format!(
            "identity provisioning unavailable: engine sidecar {} not found beside the \
             service in this build; no identity was created",
            sidecar_exe.display()
        ));
    }
    let mut command = Command::new(sidecar_exe);
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(dir);
    for key in crate::supervisor::SYSTEM_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .env("AETHER_CONFIG", dir.join("aether.toml"))
        .env("AETHER_REGISTER", method.register_value())
        .env("AETHER_QUICK_RECONNECT", "0");
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("could not start engine sidecar for registration: {e}"))?;
    // Drain stdout/stderr on threads so a chatty engine cannot block
    // on a full pipe; output is used only for a bounded error tail.
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(std::thread::spawn(move || read_tail(stdout)));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(std::thread::spawn(move || read_tail(stderr)));
    }
    let deadline = Instant::now() + PROVISION_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "identity provisioning timed out after {}s; no identity was stored",
                        PROVISION_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("could not wait for engine sidecar: {e}")),
        }
    };
    let tail: Vec<String> = readers
        .into_iter()
        .filter_map(|reader| reader.join().ok())
        .collect();
    if !status.success() {
        return Err(format!(
            "identity provisioning failed: engine exited with {status}{}",
            last_log_line(&tail)
        ));
    }
    let after = identity_status(dir);
    if !after.stored(method) {
        return Err(format!(
            "engine reported success but no usable {} identity is on disk{}",
            method.wire_name(),
            last_log_line(&tail)
        ));
    }
    // Encrypted backup copy; failure here does not undo a real
    // identity, so it is reported in the message, not as an error.
    let message = match sync_store(dir, &PlatformProtector) {
        Ok(()) => Some(format!("{} identity stored", method.wire_name())),
        Err(e) => Some(format!(
            "{} identity stored; encrypted vault copy not updated: {e}",
            method.wire_name()
        )),
    };
    Ok(IdentityStatus {
        message,
        ..identity_status(dir)
    })
}

/// Read a stream to EOF, keeping only the last few KB.
fn read_tail<R: Read>(mut stream: R) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 16_384 {
                    buf.drain(..buf.len() - 16_384);
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Bounded, single-line tail of engine output for error messages.
/// Engine log lines name device ids and addresses; those are the
/// user's own, but keep the surface small anyway.
fn last_log_line(tails: &[String]) -> String {
    for tail in tails {
        if let Some(line) = tail.lines().rev().find(|line| !line.trim().is_empty()) {
            let line = line.trim();
            let shown: String = line.chars().take(200).collect();
            return format!("; last engine log: {shown}");
        }
    }
    String::new()
}

/// Export every stored identity as a passphrase-encrypted bundle.
pub fn export_identity(dir: &Path, passphrase: &str) -> Result<String, String> {
    let (identities, problems) = read_identity_files(dir);
    if identities.is_empty() {
        return Err(if problems.is_empty() {
            "no identity is stored yet; provision or import one first".to_string()
        } else {
            format!("no usable identity to export: {}", problems.join("; "))
        });
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    export_bundle(&identities, passphrase, salt, nonce)
}

/// Import a bundle, replacing same-named identity files, then
/// refresh the encrypted vault copy. All-or-nothing: the bundle is
/// fully decrypted and validated before any file is touched.
pub fn import_identity(
    dir: &Path,
    bundle: &str,
    passphrase: &str,
) -> Result<IdentityStatus, String> {
    let identities = import_bundle(bundle, passphrase)?;
    ensure_identity_dir(dir)?;
    for (name, identity) in &identities {
        write_atomically(&dir.join(name), identity.to_aether_toml().as_bytes())?;
    }
    let message = match sync_store(dir, &PlatformProtector) {
        Ok(()) => Some(format!(
            "imported {} identity file(s)",
            identities.len()
        )),
        Err(e) => Some(format!(
            "imported {} identity file(s); encrypted vault copy not updated: {e}",
            identities.len()
        )),
    };
    Ok(IdentityStatus {
        message,
        ..identity_status(dir)
    })
}

/// Delete every identity file and the encrypted vault copy. The
/// next connect/provision registers fresh accounts.
pub fn reset_identity(dir: &Path) -> Result<IdentityStatus, String> {
    for name in ALL_IDENTITY_FILES {
        match std::fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not delete {name}: {e}")),
        }
    }
    IdentityStore::new(dir).delete()?;
    Ok(IdentityStatus {
        message: Some("identity reset; WARP and MASQUE accounts deleted".to_string()),
        ..identity_status(dir)
    })
}

/// IPC entry point. The service state machine needs exactly one new
/// match arm:
///
/// ```ignore
/// Request::Identity { action } => crate::identity::handle_identity_action(action),
/// ```
///
/// Paths are service-resolved (never IPC input), matching the
/// supervisor's layout. Callers should gate Provision/Import/Reset
/// with `Busy` while a tunnel session is active.
pub fn handle_identity_action(action: IdentityAction) -> Response {
    let paths = crate::supervisor::SidecarPaths::resolve();
    let dir = &paths.data_dir;
    let result: Result<Response, String> = match action {
        IdentityAction::Status => Ok(Response::Identity {
            status: identity_status(dir),
        }),
        IdentityAction::Provision { method, strategy } => {
            provision_identity(dir, &paths.exe, method, strategy)
                .map(|status| Response::Identity { status })
        }
        IdentityAction::Export { passphrase } => export_identity(dir, &passphrase)
            .map(|bundle| Response::IdentityExport { bundle }),
        IdentityAction::Import { bundle, passphrase } => {
            import_identity(dir, &bundle, &passphrase)
                .map(|status| Response::Identity { status })
        }
        IdentityAction::Reset => {
            reset_identity(dir).map(|status| Response::Identity { status })
        }
    };
    match result {
        Ok(response) => response,
        Err(message) => Response::error(ErrorCode::Internal, message),
    }
}

// ---------------------------------------------------------------------
// Windows DPAPI + BCrypt RNG via dynamic loading
// ---------------------------------------------------------------------

#[cfg(windows)]
pub(crate) mod win_crypto {
    use std::ffi::c_void;

    use crate::win_util::wide;

    // Kernel32 entry points declared directly (the `wintun.rs`
    // FreeLibrary precedent): the windows-sys features enabled in
    // this crate do not cover DPAPI/BCrypt, and these signatures
    // are stable documented Win32 ABI.
    extern "system" {
        fn LoadLibraryExW(
            file_name: *const u16,
            file: *mut c_void,
            flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *mut c_void;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    /// Fixed application entropy: binds the blob to this app's store
    /// format. Not a secret; DPAPI provides the secrecy.
    const ENTROPY: &[u8] = b"MinabFum identity store v1";

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    type CryptProtectDataFn = unsafe extern "system" fn(
        *const DataBlob,
        *const u16,
        *const DataBlob,
        *mut c_void,
        *mut c_void,
        u32,
        *mut DataBlob,
    ) -> i32;
    type CryptUnprotectDataFn = unsafe extern "system" fn(
        *const DataBlob,
        *mut *mut u16,
        *const DataBlob,
        *mut c_void,
        *mut c_void,
        u32,
        *mut DataBlob,
    ) -> i32;
    type BCryptGenRandomFn =
        unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;

    fn last_error(what: &str) -> String {
        let code = unsafe { GetLastError() };
        format!("{what}: Win32 error {code}")
    }

    fn load_system_library(name: &str) -> Result<*mut c_void, String> {
        let wide_name = wide(name);
        let module = unsafe {
            LoadLibraryExW(
                wide_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(last_error(&format!("LoadLibraryExW({name})")));
        }
        Ok(module)
    }

    fn resolve(module: *mut c_void, name: &str) -> Result<*mut c_void, String> {
        let cname = std::ffi::CString::new(name).unwrap();
        let proc = unsafe { GetProcAddress(module, cname.as_ptr() as *const u8) };
        if proc.is_null() {
            Err(format!("system library is missing export {name}"))
        } else {
            Ok(proc)
        }
    }

    fn dpapi_call(protect: bool, input: &[u8]) -> Result<Vec<u8>, String> {
        let module = load_system_library("crypt32.dll")?;
        let entropy = DataBlob {
            cb_data: ENTROPY.len() as u32,
            pb_data: ENTROPY.as_ptr() as *mut u8,
        };
        let input_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        // Flags 0 = user scope. The service runs as LocalSystem, so
        // the blob is bound to the SYSTEM account on this machine;
        // the passphrase export bundle is the transfer path.
        let ok = unsafe {
            if protect {
                let f: CryptProtectDataFn =
                    std::mem::transmute(resolve(module, "CryptProtectData")?);
                f(
                    &input_blob,
                    std::ptr::null(),
                    &entropy,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut output,
                )
            } else {
                let f: CryptUnprotectDataFn =
                    std::mem::transmute(resolve(module, "CryptUnprotectData")?);
                f(
                    &input_blob,
                    std::ptr::null_mut(),
                    &entropy,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut output,
                )
            }
        };
        if ok == 0 {
            return Err(last_error(if protect {
                "CryptProtectData"
            } else {
                "CryptUnprotectData"
            }));
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(output.pb_data as *mut c_void);
        }
        Ok(bytes)
    }

    pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        dpapi_call(true, plaintext)
    }

    pub fn dpapi_unprotect(protected: &[u8]) -> Result<Vec<u8>, String> {
        dpapi_call(false, protected)
    }

    pub fn bcrypt_random(buf: &mut [u8]) -> Result<(), String> {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let module = load_system_library("bcrypt.dll")?;
        let f: BCryptGenRandomFn =
            unsafe { std::mem::transmute(resolve(module, "BCryptGenRandom")?) };
        let status = unsafe {
            f(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed with NTSTATUS {status:#010x}"));
        }
        Ok(())
    }
}

/// Off-Windows stub: DPAPI does not exist there, so token storage
/// fails honestly instead of silently storing plaintext. This also
/// keeps the service crate compiling/testing on Linux CI/dev boxes.
#[cfg(not(windows))]
pub(crate) mod win_crypto {
    pub fn dpapi_protect(_plaintext: &[u8]) -> Result<Vec<u8>, String> {
        Err("DPAPI token storage is Windows-only; nothing was stored".to_string())
    }

    pub fn dpapi_unprotect(_protected: &[u8]) -> Result<Vec<u8>, String> {
        Err("DPAPI token storage is Windows-only; nothing was read".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minab_fum_core::identity::base64_encode;

    /// Test-only protector: reversible XOR so store logic can be
    /// exercised off-Windows. Never used in production paths.
    struct FakeProtector;
    impl Protector for FakeProtector {
        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
            Ok(plaintext.iter().map(|b| b ^ 0xA5).collect())
        }
        fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>, String> {
            Ok(protected.iter().map(|b| b ^ 0xA5).collect())
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "minab-fum-identity-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_identity(with_masque: bool) -> WarpIdentity {
        WarpIdentity {
            device_id: "device-1".to_string(),
            access_token: "token-1".to_string(),
            cert_pem: if with_masque {
                "cert".to_string()
            } else {
                String::new()
            },
            key_pem: if with_masque {
                "key".to_string()
            } else {
                String::new()
            },
            cert_issued_at: 1_700_000_000,
            ipv4: "172.16.0.2".to_string(),
            ipv6: "2606:4700::2".to_string(),
            wg_private_key: base64_encode(&[7u8; 32]),
            wg_peer_public_key: base64_encode(&[9u8; 32]),
            client_id: base64_encode(&[1, 2, 3]),
            organization: String::new(),
            gateway_proxy: String::new(),
            assigned_endpoint: String::new(),
        }
    }

    #[test]
    fn status_reflects_files_on_disk() {
        let dir = scratch("status");
        let empty = identity_status(&dir);
        assert!(!empty.wireguard && !empty.masque && !empty.gool && !empty.mim);
        std::fs::write(
            dir.join("aether.toml"),
            sample_identity(false).to_aether_toml(),
        )
        .unwrap();
        let status = identity_status(&dir);
        assert!(status.wireguard);
        assert!(!status.gool, "gool also needs the inner identity");
        assert!(!status.masque);
        std::fs::write(
            dir.join("aether-masque.toml"),
            sample_identity(true).to_aether_toml(),
        )
        .unwrap();
        let status = identity_status(&dir);
        assert!(status.masque);
        assert!(!status.mim, "mim also needs the inner masque identity");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_round_trip_with_fake_protector() {
        let dir = scratch("store");
        let store = IdentityStore::new(&dir);
        assert_eq!(store.load(&FakeProtector).unwrap(), None);
        let mut identities = BTreeMap::new();
        identities.insert("aether.toml".to_string(), sample_identity(false));
        store.save(&identities, &FakeProtector).unwrap();
        assert!(store.exists());
        // The protected bytes must not contain the cleartext token.
        let raw = std::fs::read(dir.join(STORE_FILE_NAME)).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"token-1".as_slice()));
        assert_eq!(store.load(&FakeProtector).unwrap(), Some(identities));
        store.delete().unwrap();
        assert!(!store.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_import_reset_cycle() {
        let dir = scratch("cycle");
        assert!(export_identity(&dir, "pw").is_err());
        std::fs::write(
            dir.join("aether.toml"),
            sample_identity(false).to_aether_toml(),
        )
        .unwrap();
        let bundle = export_identity(&dir, "pw").unwrap();
        let status = reset_identity(&dir).unwrap();
        assert!(!status.wireguard);
        assert!(import_identity(&dir, &bundle, "wrong").is_err());
        assert!(!identity_status(&dir).wireguard);
        let status = import_identity(&dir, &bundle, "pw").unwrap();
        assert!(status.wireguard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provision_without_sidecar_is_honest_error() {
        let dir = scratch("provision");
        let missing = dir.join("aether.exe");
        let error = provision_identity(
            &dir,
            &missing,
            IdentityMethod::Wireguard,
            IdentityStrategy::Plain,
        )
        .unwrap_err();
        assert!(error.contains("not found"), "got: {error}");
        assert!(!identity_status(&dir).wireguard);
        // Relay strategy fails before touching the sidecar.
        let error = provision_identity(
            &dir,
            &missing,
            IdentityMethod::Wireguard,
            IdentityStrategy::Relay,
        )
        .unwrap_err();
        assert!(error.contains("Relay"), "got: {error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_head_and_socks_request() {
        assert_eq!(
            parse_connect_head("CONNECT api.cloudflareclient.com:443 HTTP/1.1\r\nHost: x\r\n"),
            Some(("api.cloudflareclient.com".to_string(), 443))
        );
        assert_eq!(parse_connect_head("GET http://x/ HTTP/1.1"), None);
        let req = socks5_connect_request("example.com", 443);
        assert_eq!(&req[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
        assert_eq!(&req[req.len() - 2..], &[0x01, 0xbb]);
    }

    #[test]
    fn fill_random_fills() {
        let mut buf = [0u8; 32];
        fill_random(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0));
    }
}

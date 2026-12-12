//! Identity directory custody.
//!
//! The aether engine stores WARP/MASQUE identity material (private
//! keys, access tokens) as plaintext TOML (`aether.toml` + siblings).
//! Upstream tightens permissions only on Unix (`0600`); on Windows
//! there is no ACL handling in `config.rs`. The service therefore owns
//! the directory and restricts it before the sidecar first writes:
//!
//! - Directory: `%ProgramData%\MinabFum\identity` (see
//!   `supervisor::SidecarPaths::resolve`).
//! - ACL: inheritance removed; `SYSTEM` and `Administrators` full
//!   control; nobody else. The unelevated UI never reads identity
//!   files — export/import goes through the service (Identity Vault).
//!
//! Implementation note: the ACL is applied with `icacls.exe` (always
//! present on Windows) using well-known SIDs, so no extra crate is
//! needed this phase. Replacing this with direct Win32 security APIs
//! (`SetNamedSecurityInfoW`) is planned with the named-pipe ACL work;
//! the policy (who gets what) will not change. On non-Windows the
//! directory is created `0700`, matching upstream Unix behaviour.
//! Nothing here has been run on Windows yet.

use std::path::Path;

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

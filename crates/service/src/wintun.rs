//! Wintun adapter lifecycle: types, validation and state machine.
//!
//! Design decision (full reasoning in `docs/service-design.md`):
//! `wintun.dll` is loaded **dynamically** at runtime from the service's
//! own install directory — never linked at build time, never searched
//! on `PATH`. That keeps the build free of a vendored binary, lets the
//! installer ship the exact signed DLL, and makes a missing/tampered
//! DLL a clean startup error instead of a loader failure.
//!
//! Phase 2 status: the state machine and validation below are real;
//! the actual DLL calls are **not** implemented (no vendored DLL, no
//! Windows API binding yet), so [`WintunAdapter::open`] returns
//! [`WintunError::NotImplemented`] on every platform. Nothing here
//! creates an adapter or claims one exists.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Adapter name shown in Windows network settings.
pub const DEFAULT_ADAPTER_NAME: &str = "Minab Fum VPN";
/// Wintun adapter pool name passed to `WintunCreateAdapter`.
pub const ADAPTER_POOL: &str = "MinabFum";
/// Session ring-buffer capacity bounds from the Wintun API: a power of
/// two between 128 KiB and 64 MiB. (Design constant — verify against
/// the vendored `wintun.h` when the DLL lands; see service-design.md.)
pub const MIN_RING_CAPACITY: u32 = 0x2_0000;
pub const MAX_RING_CAPACITY: u32 = 0x400_0000;
pub const DEFAULT_RING_CAPACITY: u32 = 0x20_0000;
/// Largest IP packet Wintun hands us; buffers must hold this plus the
/// session ring alignment.
pub const MAX_PACKET_SIZE: usize = 0xFFFF;

/// Exports the dynamic loader must resolve from `wintun.dll`, in load
/// order. Kept as data so the loader (and its tests) have one list.
pub const REQUIRED_EXPORTS: [&str; 12] = [
    "WintunCreateAdapter",
    "WintunOpenAdapter",
    "WintunCloseAdapter",
    "WintunDeleteDriver",
    "WintunGetAdapterLUID",
    "WintunGetRunningDriverVersion",
    "WintunSetLogger",
    "WintunStartSession",
    "WintunEndSession",
    "WintunGetReadWaitEvent",
    "WintunReceivePacket",
    "WintunReleaseReceivePacket",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterConfig {
    pub name: String,
    /// Stable adapter GUID (string form). Pinning it keeps the NLA
    /// identity / firewall profile stable across reconnects; `None`
    /// lets Wintun allocate one (not recommended for production).
    pub guid: Option<String>,
    pub mtu: u16,
    pub ipv4: Option<(Ipv4Addr, u8)>,
    pub ipv6: Option<(Ipv6Addr, u8)>,
    pub ring_capacity: u32,
}

impl Default for AdapterConfig {
    fn default() -> Self {
        AdapterConfig {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            guid: None,
            mtu: 1440,
            ipv4: None,
            ipv6: None,
            ring_capacity: DEFAULT_RING_CAPACITY,
        }
    }
}

impl AdapterConfig {
    pub fn validate(&self) -> Result<(), WintunError> {
        if self.name.trim().is_empty() {
            return Err(WintunError::InvalidConfig(
                "adapter name must not be empty".to_string(),
            ));
        }
        if !(68..=1500).contains(&self.mtu) {
            return Err(WintunError::InvalidConfig(format!(
                "adapter MTU {} outside 68..=1500",
                self.mtu
            )));
        }
        if !self.ring_capacity.is_power_of_two()
            || !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&self.ring_capacity)
        {
            return Err(WintunError::InvalidConfig(format!(
                "ring capacity {} must be a power of two in {MIN_RING_CAPACITY}..={MAX_RING_CAPACITY}",
                self.ring_capacity
            )));
        }
        if let Some((_, prefix)) = self.ipv4 {
            if prefix > 32 {
                return Err(WintunError::InvalidConfig(
                    "IPv4 prefix length > 32".to_string(),
                ));
            }
        }
        if let Some((_, prefix)) = self.ipv6 {
            if prefix > 128 {
                return Err(WintunError::InvalidConfig(
                    "IPv6 prefix length > 128".to_string(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterState {
    Closed,
    Open,
    SessionActive,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WintunError {
    NotImplemented(String),
    InvalidConfig(String),
    InvalidState(String),
    /// DLL missing/unloadable/wrong signature (future loader).
    Dll(String),
    Os(String),
}

impl fmt::Display for WintunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WintunError::NotImplemented(m) => write!(f, "wintun not implemented yet: {m}"),
            WintunError::InvalidConfig(m) => write!(f, "invalid adapter config: {m}"),
            WintunError::InvalidState(m) => write!(f, "invalid adapter state: {m}"),
            WintunError::Dll(m) => write!(f, "wintun.dll error: {m}"),
            WintunError::Os(m) => write!(f, "wintun OS error: {m}"),
        }
    }
}

impl std::error::Error for WintunError {}

/// Adapter handle + lifecycle state machine.
///
/// Transitions: `Closed --open--> Open --start_session-->
/// SessionActive --end_session--> Open --close--> Closed`.
/// `close` is valid (idempotent) from any state and always lands in
/// `Closed`, because teardown paths must never fail to release.
pub struct WintunAdapter {
    config: AdapterConfig,
    state: AdapterState,
}

impl WintunAdapter {
    pub fn new(config: AdapterConfig) -> Self {
        WintunAdapter {
            config,
            state: AdapterState::Closed,
        }
    }

    pub fn state(&self) -> AdapterState {
        self.state
    }

    pub fn config(&self) -> &AdapterConfig {
        &self.config
    }

    /// Create/open the adapter. Phase 2: validates, then honestly
    /// fails — the dynamic DLL loader and `WintunCreateAdapter` call
    /// land with DLL vendoring (see docs/service-design.md).
    pub fn open(&mut self) -> Result<(), WintunError> {
        self.config.validate()?;
        if self.state != AdapterState::Closed {
            return Err(WintunError::InvalidState(format!(
                "open called while adapter is {:?}",
                self.state
            )));
        }
        #[cfg(windows)]
        return Err(WintunError::NotImplemented(
            "wintun.dll is not vendored/loaded in this build; no adapter was created"
                .to_string(),
        ));
        #[cfg(not(windows))]
        return Err(WintunError::NotImplemented(
            "Wintun is Windows-only; no adapter was created".to_string(),
        ));
    }

    pub fn start_session(&mut self) -> Result<(), WintunError> {
        if self.state != AdapterState::Open {
            return Err(WintunError::InvalidState(format!(
                "start_session requires an open adapter, currently {:?}",
                self.state
            )));
        }
        // Unreachable in phase 2 (open never succeeds), kept correct
        // for when the loader lands.
        self.state = AdapterState::SessionActive;
        Ok(())
    }

    pub fn end_session(&mut self) -> Result<(), WintunError> {
        if self.state != AdapterState::SessionActive {
            return Err(WintunError::InvalidState(format!(
                "end_session requires an active session, currently {:?}",
                self.state
            )));
        }
        self.state = AdapterState::Open;
        Ok(())
    }

    /// Idempotent teardown; always ends `Closed`.
    pub fn close(&mut self) {
        self.state = AdapterState::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation() {
        assert!(AdapterConfig::default().validate().is_ok());
        let mut cfg = AdapterConfig::default();
        cfg.ring_capacity = 1000;
        assert!(cfg.validate().is_err());
        cfg = AdapterConfig::default();
        cfg.mtu = 9000;
        assert!(cfg.validate().is_err());
        cfg = AdapterConfig::default();
        cfg.ipv4 = Some((Ipv4Addr::new(10, 0, 0, 2), 33));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn open_fails_honestly_and_state_stays_closed() {
        let mut adapter = WintunAdapter::new(AdapterConfig::default());
        let err = adapter.open().unwrap_err();
        assert!(matches!(err, WintunError::NotImplemented(_)));
        assert_eq!(adapter.state(), AdapterState::Closed);
        assert!(adapter.start_session().is_err());
        adapter.close();
        assert_eq!(adapter.state(), AdapterState::Closed);
    }
}

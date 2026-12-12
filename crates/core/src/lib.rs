//! Minab Fum VPN core surface: configuration types mirroring the
//! Android MSN-GUARD settings inventory, plus the transport trait the
//! privileged service drives.
//!
//! Phase 2 status: configuration, validation, `AETHER_*` environment
//! projection and stub transports are implemented. No real engine is
//! integrated yet — every transport returns `NotImplemented` and
//! reports `Disconnected`. See `docs/core-integration.md` for the
//! aether integration plan.

pub mod config;
pub mod dns_tunnel;
pub mod lantern;
pub mod foxy;
pub mod shard;
pub mod psiphon;
pub mod tor;
pub mod transport;

pub use config::{
    ChainOuterMode, CoreConfig, IpVersion, MasqueTransport, MtuSettings, ObfuscationAdvanced,
    ObfuscationProfile, Protocol, ScanMode, TunnelMode, WarpScannerMode,
    CHAIN_SOCKS_PORT, DEFAULT_PROXY_PORT, HTTP_PROXY_PORT, INTERNAL_SOCKS_PORT,
};
pub use transport::{
    transport_for, StatusEvent, StubTransport, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

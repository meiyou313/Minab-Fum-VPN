//! Minab Fum VPN core surface: configuration types mirroring the
//! Android MSN-GUARD settings inventory, plus the transport trait the
//! privileged service drives.
//!
//! Phase 2 status: configuration, validation, `AETHER_*` environment
//! projection and stub transports are implemented. No real engine is
//! integrated yet — every transport returns `NotImplemented` and
//! reports `Disconnected`. See `docs/core-integration.md` for the
//! aether integration plan.

pub mod auto_scan;
pub mod config;
pub mod dns_tunnel;
pub mod lantern;
pub mod logs;
pub mod mtu_scan;
pub mod foxy;
pub mod identity;
pub mod shard;
pub mod shard_fetch;
pub mod psiphon;
pub mod scanner;
pub mod settings_projection;
pub mod tor;
pub mod traffic;
pub mod transport;

pub use config::{
    ChainOuterMode, CoreConfig, IpVersion, MasqueTransport, MtuSettings, ObfuscationAdvanced,
    SplitTunnelMode, SplitTunnelSettings,
    ObfuscationProfile, Protocol, ScanMode, TunnelMode, WarpScannerMode,
    CHAIN_SOCKS_PORT, DEFAULT_PROXY_PORT, HTTP_PROXY_PORT, INTERNAL_SOCKS_PORT,
};
pub use identity::{
    export_bundle, generate_wg_keypair, import_bundle, IdentityMethod, IdentityStrategy,
    WarpIdentity, ALL_IDENTITY_FILES,
};
pub use logs::{LogFilter, LogLevel, LogLine, LogRing};
pub use scanner::{plan_scan, EndpointDiscovery, ScanPlan};
pub use settings_projection::config_from_settings;
pub use traffic::{MonthAccumulator, TrafficHistory, TrafficSample};
pub use transport::{
    transport_for, StatusEvent, StubTransport, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

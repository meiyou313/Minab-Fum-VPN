//! Kill-switch design: WFP (Windows Filtering Platform) filter-spec
//! generation as pure logic.
//!
//! Phase 6 status: [`generate_filters`] plus the WFP installer
//! ([`KillSwitchSession::install`]: provider + sublayer + filters in
//! a **dynamic** session inside one transaction, so a service crash
//! removes the filters with the session instead of leaving the
//! machine offline). The watchdog decision logic and kill-switch
//! intent persistence (re-arm on service start) are pure and
//! unit-tested. The WFP calls compile first in Windows CI and are
//! not claimed runtime-tested; `kill_switch_enforced` is only ever
//! true while a session is actually installed.
//! Full design, including crash-safety/watchdog reasoning, is in
//! `docs/service-design.md`.
//!
//! Policy shape (when enabled):
//! - Permit the service/core process itself (it must reach the VPN
//!   endpoint over the physical network).
//! - Permit traffic on the TUN interface (that *is* the tunnel).
//! - Permit loopback (local IPC, SOCKS listener, DNS front).
//! - Optionally permit LAN destinations (user setting; off by
//!   default — LAN access is a leak on hostile networks).
//! - Block DNS/DoT (remote ports 53/853) off-TUN even when LAN is
//!   allowed: a LAN resolver query is the classic leak, so the DNS
//!   block outranks the LAN and split-exclude permits but not the
//!   service/TUN permits (resolution inside the tunnel still works).
//! - Block everything else, IPv4 and IPv6, at ALE auth-connect /
//!   auth-receive layers so both outbound connects and inbound
//!   accepts are covered. Loopback and (opt-in) LAN permits cover
//!   the receive-accept layers too, or local IPC/SOCKS listeners
//!   and LAN services would be blocked by our own block-all.
//!
//! Split-tunnel include mode is *partial* protection: block-all is
//! suppressed so non-listed apps can go direct, and the global DNS
//! block is suppressed with it (direct apps keep their resolver);
//! included apps get per-app DNS blocks instead
//! (`split_tunnel::app_filter_specs`). [`ProtectionLevel`] names
//! this honestly; nothing may report include mode as full
//! kill-switch protection.
//!
//! WFP evaluates higher-weight filters first within a sublayer, so
//! permits carry higher weights than the block-all. All filters live
//! in one provider/sublayer owned by the service, installed in a
//! *dynamic* WFP session so a service crash removes them with the
//! session instead of leaving the machine permanently offline; the
//! watchdog design in the doc covers the opposite failure (tunnel
//! dies, traffic must stay blocked until reconnect or user action).

use std::net::IpAddr;

/// WFP layer a filter attaches to (subset we use).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

/// What a filter matches on (subset we use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterCondition {
    /// Executable path (resolved to an app-id blob by the executor).
    AppPath(String),
    /// Traffic on this interface LUID (the TUN adapter).
    InterfaceLuid(u64),
    /// Remote address is loopback.
    RemoteLoopback,
    /// Remote address inside this CIDR (LAN permit).
    RemoteNet { addr: IpAddr, prefix: u8 },
    /// Remote port equals this (DNS-leak block: 53 / 853).
    RemotePort(u16),
    /// Matches everything (block-all). Only valid as the sole
    /// condition; an empty condition list means the same.
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub name: String,
    pub layer: WfpLayer,
    pub action: FilterAction,
    /// ANDed conditions (WFP semantics). Empty = match all.
    /// Conjunctions express what one condition cannot, e.g.
    /// "this app AND remote port 53" for per-app DNS blocks.
    pub conditions: Vec<FilterCondition>,
    /// Higher wins within the sublayer.
    pub weight: u64,
}

impl FilterSpec {
    pub fn new(
        name: &str,
        layer: WfpLayer,
        action: FilterAction,
        condition: FilterCondition,
        weight: u64,
    ) -> FilterSpec {
        FilterSpec::with_conditions(name, layer, action, vec![condition], weight)
    }

    pub fn with_conditions(
        name: &str,
        layer: WfpLayer,
        action: FilterAction,
        conditions: Vec<FilterCondition>,
        weight: u64,
    ) -> FilterSpec {
        FilterSpec {
            name: name.to_string(),
            layer,
            action,
            conditions,
            weight,
        }
    }

    pub fn has_condition(&self, condition: &FilterCondition) -> bool {
        self.conditions.contains(condition)
    }

    /// The app-id path condition, if this spec is app-scoped.
    pub fn app_path(&self) -> Option<&str> {
        self.conditions.iter().find_map(|c| match c {
            FilterCondition::AppPath(path) => Some(path.as_str()),
            _ => None,
        })
    }

    pub fn is_block_all(&self) -> bool {
        self.action == FilterAction::Block
            && (self.conditions.is_empty()
                || self.conditions == [FilterCondition::Any])
    }
}

// Weight bands. Permits must outrank block-all; app/interface permits
// outrank the broader loopback/LAN permits so intent stays readable in
// `netsh wfp show filters` dumps.
pub const WEIGHT_BLOCK_ALL: u64 = 0x1000;
pub const WEIGHT_LAN_PERMIT: u64 = 0x2000;
// Split-tunnel app rules (split_tunnel::WEIGHT_SPLIT_APP = 0x2800)
// sit between LAN and loopback.
pub const WEIGHT_LOOPBACK_PERMIT: u64 = 0x3000;
/// DNS/DoT leak block: above loopback/LAN/split permits (a query
/// to the LAN router or a local stub that forwards direct must not
/// slip past), below TUN/service permits (in-tunnel resolution and
/// the service's own endpoint resolution keep working).
pub const WEIGHT_DNS_BLOCK: u64 = 0x3800;
pub const WEIGHT_TUN_PERMIT: u64 = 0x4000;
pub const WEIGHT_SERVICE_PERMIT: u64 = 0x5000;

/// Remote ports blocked off-TUN by the DNS-leak rule: plain DNS
/// and DNS-over-TLS. DoH (443) cannot be port-blocked without
/// breaking HTTPS; it is covered by block-all / TUN capture.
pub const DNS_LEAK_PORTS: [u16; 2] = [53, 853];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillSwitchConfig {
    pub enabled: bool,
    /// Permit RFC1918 / link-local destinations outside the tunnel.
    pub allow_lan: bool,
}

const CONNECT_LAYERS: [WfpLayer; 2] = [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6];
const ALL_LAYERS: [WfpLayer; 4] = [
    WfpLayer::AleAuthConnectV4,
    WfpLayer::AleAuthConnectV6,
    WfpLayer::AleAuthRecvAcceptV4,
    WfpLayer::AleAuthRecvAcceptV6,
];

fn is_v6(layer: WfpLayer) -> bool {
    matches!(
        layer,
        WfpLayer::AleAuthConnectV6 | WfpLayer::AleAuthRecvAcceptV6
    )
}

/// Generate the complete filter set for one connect. Pure function:
/// same inputs, same specs, no OS calls.
///
/// - `service_exe`: absolute path of the service/core binary allowed
///   to talk to the endpoint directly.
/// - `tun_luid`: LUID of the Wintun adapter, once known. `None`
///   (adapter not up yet) omits the TUN permit — callers must not
///   install a kill switch without it while claiming the tunnel
///   works; the state machine sequences adapter-first.
#[allow(dead_code)] // kept as the simple entry point; state uses generate_wfp_filters
pub fn generate_filters(
    config: &KillSwitchConfig,
    service_exe: &str,
    tun_luid: Option<u64>,
) -> Vec<FilterSpec> {
    generate_wfp_filters(
        &WfpPolicy {
            kill_switch: config.enabled,
            allow_lan: config.allow_lan,
            block_all: true,
            block_dns_leak: true,
        },
        service_exe,
        tun_luid,
        &[],
    )
}

/// Combined WFP policy for one session: kill switch and/or
/// split-tunnel app rules in a single dynamic session, so the
/// weights interleave correctly and teardown is one close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WfpPolicy {
    pub kill_switch: bool,
    pub allow_lan: bool,
    /// Install the block-all set. Suppressed in split-tunnel
    /// include mode, where non-listed apps must go direct (the
    /// included apps are still blocked off-TUN by their app
    /// filters); protection is then [`ProtectionLevel::Partial`],
    /// never full block-all protection.
    pub block_all: bool,
    /// Block remote ports 53/853 off-TUN. Only applied with
    /// `block_all`: in include mode the global block would break
    /// direct apps' resolution, so included apps carry per-app
    /// DNS blocks from `split_tunnel::app_filter_specs` instead.
    pub block_dns_leak: bool,
}

/// How much of the machine the installed set actually protects.
/// Reported/logged verbatim; include mode must never be sold as
/// [`ProtectionLevel::Full`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionLevel {
    /// Kill switch + block-all (v4+v6, connect+accept).
    Full,
    /// Kill switch on but block-all suppressed (split include):
    /// listed apps are confined to the TUN, everything else can
    /// go direct by design.
    Partial,
    /// No kill switch; only split-tunnel app rules installed.
    SplitOnly,
    /// Nothing installed.
    Off,
}

impl WfpPolicy {
    pub fn protection_level(&self, has_split_specs: bool) -> ProtectionLevel {
        match (self.kill_switch, self.block_all, has_split_specs) {
            (true, true, _) => ProtectionLevel::Full,
            (true, false, _) => ProtectionLevel::Partial,
            (false, _, true) => ProtectionLevel::SplitOnly,
            (false, _, false) => ProtectionLevel::Off,
        }
    }

    pub fn is_partial(&self) -> bool {
        self.kill_switch && !self.block_all
    }
}

/// LAN nets permitted when `allow_lan` is on, per address family.
/// Includes link-local, multicast (mDNS/SSDP discovery) and the
/// IPv4 limited broadcast; deliberately excludes CGNAT
/// 100.64.0.0/10 (that is ISP space, not the user's LAN) and any
/// public range. DNS to these nets is still blocked by the
/// higher-weight DNS-leak rule.
fn lan_nets(v6: bool) -> Vec<(IpAddr, u8)> {
    if v6 {
        vec![
            ("fc00::".parse().unwrap(), 7),   // unique-local
            ("fe80::".parse().unwrap(), 10),  // link-local
            ("ff02::".parse().unwrap(), 10),  // link-local multicast
            ("::1".parse().unwrap(), 128),    // loopback
        ]
    } else {
        vec![
            ("10.0.0.0".parse().unwrap(), 8),
            ("172.16.0.0".parse().unwrap(), 12),
            ("192.168.0.0".parse().unwrap(), 16),
            ("169.254.0.0".parse().unwrap(), 16), // link-local
            ("224.0.0.0".parse().unwrap(), 4),    // multicast
            ("255.255.255.255".parse().unwrap(), 32),
        ]
    }
}

/// Generate the complete filter set for one session. Pure.
///
/// Split specs come from `split_tunnel::app_filter_specs`
/// (weights between LAN and loopback permits). Whenever split
/// specs are present the TUN permit is included even without
/// the kill switch: an include-mode app block matches on every
/// interface, so without the higher-weight TUN permit it would
/// block the tunnel itself.
pub fn generate_wfp_filters(
    policy: &WfpPolicy,
    service_exe: &str,
    tun_luid: Option<u64>,
    split: &[FilterSpec],
) -> Vec<FilterSpec> {
    let mut filters = Vec::new();
    if policy.kill_switch {
        // Service permit: connect layers only (the service dials
        // the endpoint; nothing needs to dial the service).
        for layer in CONNECT_LAYERS {
            filters.push(FilterSpec::new(
                "MinabFum killswitch: permit service",
                layer,
                FilterAction::Permit,
                FilterCondition::AppPath(service_exe.to_string()),
                WEIGHT_SERVICE_PERMIT,
            ));
        }
        // Loopback + LAN permits on ALL layers: block-all also
        // covers receive-accept, and without these our own SOCKS
        // front / IPC listeners (loopback accepts) and opt-in LAN
        // services (inbound) would be blocked by the kill switch.
        for layer in ALL_LAYERS {
            filters.push(FilterSpec::new(
                "MinabFum killswitch: permit loopback",
                layer,
                FilterAction::Permit,
                FilterCondition::RemoteLoopback,
                WEIGHT_LOOPBACK_PERMIT,
            ));
            if policy.allow_lan {
                for (addr, prefix) in lan_nets(is_v6(layer)) {
                    filters.push(FilterSpec::new(
                        "MinabFum killswitch: permit LAN",
                        layer,
                        FilterAction::Permit,
                        FilterCondition::RemoteNet { addr, prefix },
                        WEIGHT_LAN_PERMIT,
                    ));
                }
            }
        }
        // DNS-leak block (connect layers, v4+v6). Suppressed with
        // block-all in include mode; see WfpPolicy::block_dns_leak.
        if policy.block_all && policy.block_dns_leak {
            for layer in CONNECT_LAYERS {
                for port in DNS_LEAK_PORTS {
                    filters.push(FilterSpec::new(
                        "MinabFum killswitch: block DNS leak",
                        layer,
                        FilterAction::Block,
                        FilterCondition::RemotePort(port),
                        WEIGHT_DNS_BLOCK,
                    ));
                }
            }
        }
    }

    if (policy.kill_switch || !split.is_empty()) && tun_luid.is_some() {
        let luid = tun_luid.unwrap();
        for layer in ALL_LAYERS {
            filters.push(FilterSpec::new(
                "MinabFum killswitch: permit TUN interface",
                layer,
                FilterAction::Permit,
                FilterCondition::InterfaceLuid(luid),
                WEIGHT_TUN_PERMIT,
            ));
        }
    }

    filters.extend(split.iter().cloned());

    if policy.kill_switch && policy.block_all {
        for layer in ALL_LAYERS {
            filters.push(FilterSpec::new(
                "MinabFum killswitch: block all",
                layer,
                FilterAction::Block,
                FilterCondition::Any,
                WEIGHT_BLOCK_ALL,
            ));
        }
    }

    filters
}

/// Validate specs before they reach the WFP executor. Pure; the
/// installer runs this first so a malformed app-id / port / prefix
/// fails with a named reason instead of aborting the whole WFP
/// transaction mid-install (which would also drop the permits).
pub fn validate_filter_specs(filters: &[FilterSpec]) -> Result<(), String> {
    for spec in filters {
        if spec.weight == 0 {
            return Err(format!("filter '{}' has weight 0", spec.name));
        }
        if spec.conditions.len() > 1
            && spec.conditions.contains(&FilterCondition::Any)
        {
            return Err(format!(
                "filter '{}' combines Any with other conditions",
                spec.name
            ));
        }
        for condition in &spec.conditions {
            match condition {
                FilterCondition::AppPath(path) => {
                    crate::split_tunnel::validate_app_path(path).map_err(|e| {
                        format!("filter '{}': {e}", spec.name)
                    })?;
                }
                FilterCondition::RemotePort(0) => {
                    return Err(format!(
                        "filter '{}' matches remote port 0",
                        spec.name
                    ));
                }
                FilterCondition::RemoteNet { addr, prefix } => {
                    let max = if addr.is_ipv6() { 128 } else { 32 };
                    if *prefix > max {
                        return Err(format!(
                            "filter '{}' prefix /{prefix} exceeds /{max}",
                            spec.name
                        ));
                    }
                    if addr.is_ipv6() != is_v6(spec.layer) {
                        return Err(format!(
                            "filter '{}' address family does not match its layer",
                            spec.name
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// What the watchdog should do on each health tick. Pure decision
/// logic, unit-tested; the state machine executes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    /// Nothing to change.
    Hold,
    /// Filters should be installed but are not (tunnel up or
    /// dropped while desired): install/re-install block-all.
    Install,
    /// User turned the kill switch off or disconnected with it off:
    /// remove filters.
    Remove,
}

/// Decide from (desired, enforced, tunnel_healthy, user_disconnected).
///
/// The safety invariant: while the user wants the kill switch, a
/// dropped tunnel must stay blocked — `Install`/`Hold`, never
/// `Remove`. Filters only come down on explicit user action
/// (toggle off, or disconnect with the toggle off).
#[allow(dead_code)] // decision table kept + tested; state sequences teardown explicitly
pub fn watchdog_decide(
    desired: bool,
    enforced: bool,
    tunnel_healthy: bool,
    user_disconnected: bool,
) -> WatchdogAction {
    if !desired {
        return if enforced {
            WatchdogAction::Remove
        } else {
            WatchdogAction::Hold
        };
    }
    if user_disconnected {
        // Desired + explicit disconnect: keep holding if installed
        // (armed state), do not install fresh filters over a
        // deliberate disconnect.
        return WatchdogAction::Hold;
    }
    let _ = tunnel_healthy; // healthy or dropped: desired means blocked outside TUN
    if enforced {
        WatchdogAction::Hold
    } else {
        WatchdogAction::Install
    }
}

/// Persisted kill-switch intent, re-armed on service start so a
/// crash does not silently come up unprotected (docs/service-design.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct KillSwitchIntent {
    pub desired: bool,
    pub allow_lan: bool,
}

fn intent_path() -> std::path::PathBuf {
    crate::routes_win::state_dir().join("killswitch-intent.json")
}

pub fn save_intent(intent: KillSwitchIntent) {
    let path = intent_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string(&intent) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

pub fn load_intent() -> KillSwitchIntent {
    std::fs::read_to_string(intent_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// An installed WFP dynamic session. Dropping/removing it closes
/// the engine handle, which removes every filter in the session.
pub struct KillSwitchSession {
    filter_count: usize,
    #[cfg(windows)]
    engine: usize, // HANDLE as usize; uniquely owned
}

impl KillSwitchSession {
    pub fn filter_count(&self) -> usize {
        self.filter_count
    }

    /// Install `filters` atomically (one WFP transaction). On any
    /// failure the transaction is aborted and the engine closed, so
    /// a half-installed kill switch can never be reported enforced.
    pub fn install(filters: &[FilterSpec]) -> Result<KillSwitchSession, String> {
        if filters.is_empty() {
            return Err("no kill-switch filters to install".to_string());
        }
        validate_filter_specs(filters)?;
        #[cfg(windows)]
        {
            win::install(filters)
        }
        #[cfg(not(windows))]
        {
            let _ = filters;
            Err(
                "WFP kill-switch enforcement is Windows-only;                  no filters were installed and traffic is NOT being blocked"
                    .to_string(),
            )
        }
    }

    /// Remove all filters by closing the dynamic session.
    pub fn remove(self) {
        #[cfg(windows)]
        {
            win::close_engine(self.engine);
        }
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::net::IpAddr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SUBLAYER0, FWP_ACTION_BLOCK,
        FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL, FWP_UINT16,
        FWP_UINT64, FWP_VALUE0, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
        FWP_V4_ADDR_MASK, FWP_V6_ADDR_MASK,
    };

    use super::{FilterAction, FilterCondition, FilterSpec, KillSwitchSession, WfpLayer};
    use crate::win_util::{guid_parse, wide, Guid};

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

    fn to_guid(g: Guid) -> GUID {
        GUID {
            data1: g.data1,
            data2: g.data2,
            data3: g.data3,
            data4: g.data4,
        }
    }

    fn provider_guid() -> GUID {
        to_guid(guid_parse("7f3a2c11-4b5d-4e6f-8a9b-0c1d2e3f4051").unwrap())
    }

    fn sublayer_guid() -> GUID {
        to_guid(guid_parse("7f3a2c12-4b5d-4e6f-8a9b-0c1d2e3f4051").unwrap())
    }

    fn layer_guid(layer: WfpLayer) -> GUID {
        match layer {
            WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            WfpLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    pub fn close_engine(engine: usize) {
        if engine != 0 {
            unsafe {
                FwpmEngineClose0(engine as HANDLE);
            }
        }
    }

    pub fn install(filters: &[FilterSpec]) -> Result<KillSwitchSession, String> {
        let session_name = wide("Minab Fum VPN kill switch");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = (session_name.as_ptr() as *mut u16);
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: HANDLE = std::ptr::null_mut();
        let status = unsafe {
            FwpmEngineOpen0(
                (std::ptr::null()),
                RPC_C_AUTHN_WINNT,
                std::ptr::null_mut(),
                &session,
                &mut engine,
            )
        };
        if status != 0 || engine.is_null() {
            return Err(format!("FwpmEngineOpen0 failed: status {status:#x}"));
        }
        match install_in_session(engine, filters) {
            Ok(()) => Ok(KillSwitchSession {
                filter_count: filters.len(),
                engine: engine as usize,
            }),
            Err(e) => {
                close_engine(engine as usize);
                Err(e)
            }
        }
    }

    fn install_in_session(engine: HANDLE, filters: &[FilterSpec]) -> Result<(), String> {
        let status = unsafe { FwpmTransactionBegin0(engine, 0) };
        if status != 0 {
            return Err(format!("FwpmTransactionBegin0 failed: status {status:#x}"));
        }
        let result = add_provider_sublayer_filters(engine, filters);
        match result {
            Ok(()) => {
                let status = unsafe { FwpmTransactionCommit0(engine) };
                if status != 0 {
                    unsafe {
                        FwpmTransactionAbort0(engine);
                    }
                    return Err(format!(
                        "FwpmTransactionCommit0 failed: status {status:#x}"
                    ));
                }
                Ok(())
            }
            Err(e) => {
                unsafe {
                    FwpmTransactionAbort0(engine);
                }
                Err(e)
            }
        }
    }

    fn add_provider_sublayer_filters(
        engine: HANDLE,
        filters: &[FilterSpec],
    ) -> Result<(), String> {
        let provider_name = wide("Minab Fum VPN");
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = provider_guid();
        provider.displayData.name = (provider_name.as_ptr() as *mut u16);
        let status = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmProviderAdd0 failed: status {status:#x}"));
        }

        let sublayer_name = wide("Minab Fum VPN kill switch");
        let mut provider_key = provider_guid();
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = sublayer_guid();
        sublayer.displayData.name = (sublayer_name.as_ptr() as *mut u16);
        sublayer.providerKey = &mut provider_key;
        sublayer.weight = 0x8000;
        let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmSubLayerAdd0 failed: status {status:#x}"));
        }

        for spec in filters {
            add_filter(engine, spec)?;
        }
        Ok(())
    }

    /// Storage that must outlive one FwpmFilterAdd0 call.
    struct ConditionStorage {
        weight: Box<u64>,
        luids: Vec<Box<u64>>,
        v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
        v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
        app_blobs: Vec<*mut FWP_BYTE_BLOB>,
        conditions: Vec<FWPM_FILTER_CONDITION0>,
    }

    impl Drop for ConditionStorage {
        fn drop(&mut self) {
            for blob in self.app_blobs.drain(..) {
                let mut ptr = blob as *mut c_void;
                unsafe {
                    FwpmFreeMemory0(&mut ptr);
                }
            }
        }
    }

    fn v4_mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix as u32)
        }
    }

    fn build_conditions(
        spec: &FilterSpec,
        storage: &mut ConditionStorage,
    ) -> Result<(), String> {
        for condition in &spec.conditions {
            build_one_condition(spec, condition, storage)?;
        }
        Ok(())
    }

    fn build_one_condition(
        spec: &FilterSpec,
        cond: &FilterCondition,
        storage: &mut ConditionStorage,
    ) -> Result<(), String> {
        let is_v6 = matches!(
            spec.layer,
            WfpLayer::AleAuthConnectV6 | WfpLayer::AleAuthRecvAcceptV6
        );
        let mut condition: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        condition.matchType = FWP_MATCH_EQUAL;
        match cond {
            FilterCondition::Any => return Ok(()),
            FilterCondition::AppPath(path) => {
                let path_wide = wide(path);
                let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                let status = unsafe {
                    FwpmGetAppIdFromFileName0((path_wide.as_ptr()), &mut blob)
                };
                if status != 0 || blob.is_null() {
                    return Err(format!(
                        "FwpmGetAppIdFromFileName0({path}) failed: status {status:#x}"
                    ));
                }
                storage.app_blobs.push(blob);
                condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                condition.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                condition.conditionValue.Anonymous.byteBlob = blob;
            }
            FilterCondition::InterfaceLuid(luid) => {
                let boxed = Box::new(*luid);
                condition.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                condition.conditionValue.r#type = FWP_UINT64;
                condition.conditionValue.Anonymous.uint64 = &*boxed as *const u64 as *mut u64;
                storage.luids.push(boxed);
            }
            FilterCondition::RemoteLoopback => {
                condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                if is_v6 {
                    let boxed = Box::new(FWP_V6_ADDR_AND_MASK {
                        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                        prefixLength: 128,
                    });
                    condition.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    condition.conditionValue.Anonymous.v6AddrMask =
                        &*boxed as *const _ as *mut _;
                    storage.v6_masks.push(boxed);
                } else {
                    // WFP IPv4 addresses/masks are host byte order.
                    let boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: 0x7F00_0000,
                        mask: 0xFF00_0000,
                    });
                    condition.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    condition.conditionValue.Anonymous.v4AddrMask =
                        &*boxed as *const _ as *mut _;
                    storage.v4_masks.push(boxed);
                }
            }
            FilterCondition::RemoteNet { addr, prefix } => {
                condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                match addr {
                    IpAddr::V4(v4) => {
                        let boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                            addr: u32::from_be_bytes(v4.octets()),
                            mask: v4_mask(*prefix),
                        });
                        condition.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        condition.conditionValue.Anonymous.v4AddrMask =
                            &*boxed as *const _ as *mut _;
                        storage.v4_masks.push(boxed);
                    }
                    IpAddr::V6(v6) => {
                        let boxed = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: *prefix,
                        });
                        condition.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        condition.conditionValue.Anonymous.v6AddrMask =
                            &*boxed as *const _ as *mut _;
                        storage.v6_masks.push(boxed);
                    }
                }
            }
            FilterCondition::RemotePort(port) => {
                condition.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                condition.conditionValue.r#type = FWP_UINT16;
                condition.conditionValue.Anonymous.uint16 = *port;
            }
        }
        storage.conditions.push(condition);
        Ok(())
    }

    fn add_filter(engine: HANDLE, spec: &FilterSpec) -> Result<(), String> {
        let mut storage = ConditionStorage {
            weight: Box::new(spec.weight),
            luids: Vec::new(),
            v4_masks: Vec::new(),
            v6_masks: Vec::new(),
            app_blobs: Vec::new(),
            conditions: Vec::new(),
        };
        build_conditions(spec, &mut storage)?;

        let name = wide(&spec.name);
        let mut provider_key = provider_guid();
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = (name.as_ptr() as *mut u16);
        filter.providerKey = &mut provider_key;
        filter.layerKey = layer_guid(spec.layer);
        filter.subLayerKey = sublayer_guid();
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                uint64: &*storage.weight as *const u64 as *mut u64,
            },
        };
        filter.numFilterConditions = storage.conditions.len() as u32;
        filter.filterCondition = if storage.conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            storage.conditions.as_mut_ptr()
        };
        filter.action.r#type = match spec.action {
            FilterAction::Permit => FWP_ACTION_PERMIT,
            FilterAction::Block => FWP_ACTION_BLOCK,
        };
        let status = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), std::ptr::null_mut()) };
        if status != 0 {
            return Err(format!(
                "FwpmFilterAdd0({}) failed: status {status:#x}",
                spec.name
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_means_no_filters() {
        let cfg = KillSwitchConfig::default();
        assert!(generate_filters(&cfg, "C:\\svc.exe", Some(1)).is_empty());
    }

    #[test]
    fn enabled_set_blocks_all_and_permits_service_and_tun() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: false,
        };
        let filters = generate_filters(&cfg, "C:\\MinabFum\\minab-fum-service.exe", Some(99));

        let blocks: Vec<_> = filters.iter().filter(|f| f.is_block_all()).collect();
        assert_eq!(blocks.len(), 4, "block-all on connect+accept, v4+v6");
        // IPv6 is covered on every layer, not just v4.
        for layer in ALL_LAYERS {
            assert!(blocks.iter().any(|f| f.layer == layer), "{layer:?}");
        }

        assert!(filters.iter().any(|f| f
            .app_path()
            .is_some_and(|p| p.ends_with("minab-fum-service.exe"))));
        assert!(filters
            .iter()
            .any(|f| f.has_condition(&FilterCondition::InterfaceLuid(99))));

        // Every permit outranks block-all, or the tunnel/service
        // would be blocked by our own kill switch. (The DNS block
        // intentionally outranks loopback/LAN permits.)
        let min_permit = filters
            .iter()
            .filter(|f| f.action == FilterAction::Permit)
            .map(|f| f.weight)
            .min()
            .unwrap();
        assert!(min_permit > WEIGHT_BLOCK_ALL);
        assert!(WEIGHT_TUN_PERMIT > WEIGHT_DNS_BLOCK);
        assert!(WEIGHT_SERVICE_PERMIT > WEIGHT_DNS_BLOCK);
        assert!(WEIGHT_DNS_BLOCK > WEIGHT_LOOPBACK_PERMIT);

        // No LAN permits unless asked.
        assert!(!filters.iter().any(|f| f
            .conditions
            .iter()
            .any(|c| matches!(c, FilterCondition::RemoteNet { .. }))));
    }

    #[test]
    fn lan_permit_is_opt_in() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: true,
        };
        let filters = generate_filters(&cfg, "C:\\svc.exe", Some(1));
        assert!(filters.iter().any(|f| f
            .conditions
            .iter()
            .any(|c| matches!(c, FilterCondition::RemoteNet { .. }))));
    }

    #[test]
    fn install_empty_is_honest() {
        assert!(KillSwitchSession::install(&[]).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn install_off_windows_is_honest() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: false,
        };
        let filters = generate_filters(&cfg, "C:\\svc.exe", Some(1));
        assert!(KillSwitchSession::install(&filters).is_err());
    }

    #[test]
    fn watchdog_never_unblocks_while_desired() {
        use WatchdogAction::*;
        // Desired + tunnel dropped + enforced: hold the block.
        assert_eq!(watchdog_decide(true, true, false, false), Hold);
        // Desired + dropped + not enforced: re-install.
        assert_eq!(watchdog_decide(true, false, false, false), Install);
        // Desired + healthy + not enforced: install.
        assert_eq!(watchdog_decide(true, false, true, false), Install);
        // Explicit disconnect while desired: hold armed state.
        assert_eq!(watchdog_decide(true, true, false, true), Hold);
        // Toggle off: remove. Already off: hold.
        assert_eq!(watchdog_decide(false, true, false, false), Remove);
        assert_eq!(watchdog_decide(false, false, false, false), Hold);
    }

    #[test]
    fn wfp_filters_merge_split_and_suppress_block_all() {
        use crate::split_tunnel::{app_filter_specs, SplitMode, SplitTunnelConfig};
        let split = app_filter_specs(
            &SplitTunnelConfig::new(
                SplitMode::Include,
                vec!["C:\\Apps\\foo.exe".to_string()],
            ),
            Some(99),
        );
        // Include mode + kill switch: no block-all (direct apps
        // must pass), TUN permit present and outranking the app
        // block, service permit present.
        let filters = generate_wfp_filters(
            &WfpPolicy {
                kill_switch: true,
                allow_lan: false,
                block_all: false,
                block_dns_leak: true,
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        assert!(!filters.iter().any(|f| f.is_block_all()));
        let tun_weight = filters
            .iter()
            .find(|f| f.has_condition(&FilterCondition::InterfaceLuid(99)))
            .unwrap()
            .weight;
        let app_block = filters
            .iter()
            .find(|f| f.app_path().is_some_and(|p| p.contains("foo.exe")) && f.action == FilterAction::Block)
            .unwrap();
        assert_eq!(app_block.action, FilterAction::Block);
        assert!(tun_weight > app_block.weight);
        assert!(app_block.weight > WEIGHT_BLOCK_ALL);

        // Split without kill switch: only TUN permit + split
        // specs, no service/loopback/block-all.
        let filters = generate_wfp_filters(
            &WfpPolicy {
                kill_switch: false,
                allow_lan: false,
                block_all: false,
                block_dns_leak: true,
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        assert_eq!(filters.len(), 4 + split.len());
        assert!(filters
            .iter()
            .all(|f| !f.app_path().is_some_and(|p| p.contains("svc.exe"))));

        // Exclude permit outranks block-all.
        let split = app_filter_specs(
            &SplitTunnelConfig::new(
                SplitMode::Exclude,
                vec!["C:\\Apps\\foo.exe".to_string()],
            ),
            Some(99),
        );
        let filters = generate_wfp_filters(
            &WfpPolicy {
                kill_switch: true,
                allow_lan: false,
                block_all: true,
                block_dns_leak: true,
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        let permit = filters
            .iter()
            .find(|f| f.app_path().is_some_and(|p| p.contains("foo.exe")))
            .unwrap();
        assert_eq!(permit.action, FilterAction::Permit);
        assert!(permit.weight > WEIGHT_BLOCK_ALL);
        assert!(filters.iter().any(|f| f.is_block_all()));
    }
    #[test]
    fn dns_leak_block_covers_v4_v6_and_outranks_lan() {
        let cfg = KillSwitchConfig { enabled: true, allow_lan: true };
        let filters = generate_filters(&cfg, "C:\\svc.exe", Some(1));
        for layer in CONNECT_LAYERS {
            for port in DNS_LEAK_PORTS {
                assert!(filters.iter().any(|f| f.layer == layer
                    && f.action == FilterAction::Block
                    && f.has_condition(&FilterCondition::RemotePort(port))),
                    "dns block {layer:?} port {port}");
            }
        }
        // LAN DNS (router resolver) must not slip past allow_lan.
        assert!(WEIGHT_DNS_BLOCK > WEIGHT_LAN_PERMIT);
        // Loopback/LAN permits also cover receive-accept, or our
        // own SOCKS/IPC listeners would be blocked inbound.
        for layer in ALL_LAYERS {
            assert!(filters.iter().any(|f| f.layer == layer
                && f.has_condition(&FilterCondition::RemoteLoopback)), "{layer:?}");
            assert!(filters.iter().any(|f| f.layer == layer
                && f.conditions.iter().any(|c| matches!(c, FilterCondition::RemoteNet { .. }))),
                "lan {layer:?}");
        }
        // No CGNAT in the LAN set (ISP space, not the user's LAN).
        assert!(!lan_nets(false).iter().any(|(a, _)| a.to_string() == "100.64.0.0"));
        assert!(validate_filter_specs(&filters).is_ok());
    }

    #[test]
    fn include_mode_is_partial_and_suppresses_global_dns_block() {
        use crate::split_tunnel::{app_filter_specs, SplitMode, SplitTunnelConfig};
        let split = app_filter_specs(
            &SplitTunnelConfig::new(SplitMode::Include, vec!["C:\\Apps\\foo.exe".to_string()]),
            Some(99),
        );
        let policy = WfpPolicy {
            kill_switch: true, allow_lan: true, block_all: false, block_dns_leak: true,
        };
        assert_eq!(policy.protection_level(true), ProtectionLevel::Partial);
        assert!(policy.is_partial());
        let filters = generate_wfp_filters(&policy, "C:\\svc.exe", Some(99), &split);
        assert!(!filters.iter().any(|f| f.is_block_all()));
        // No global (app-less) DNS block: direct apps keep DNS.
        assert!(!filters.iter().any(|f| f.conditions
            == [FilterCondition::RemotePort(53)]));
        // But the included app carries its own DNS block.
        assert!(filters.iter().any(|f| f.app_path().is_some_and(|p| p.contains("foo.exe"))
            && f.has_condition(&FilterCondition::RemotePort(53))));
        // Full / split-only / off naming.
        let full = WfpPolicy { block_all: true, ..policy };
        assert_eq!(full.protection_level(false), ProtectionLevel::Full);
        let off = WfpPolicy { kill_switch: false, ..policy };
        assert_eq!(off.protection_level(true), ProtectionLevel::SplitOnly);
        assert_eq!(off.protection_level(false), ProtectionLevel::Off);
    }

    #[test]
    fn validate_specs_rejects_bad_app_ids_and_conditions() {
        let bad_app = vec![FilterSpec::new("x", WfpLayer::AleAuthConnectV4,
            FilterAction::Permit,
            FilterCondition::AppPath("relative\\foo.exe".to_string()), 0x2800)];
        assert!(validate_filter_specs(&bad_app).is_err());
        let wildcard = vec![FilterSpec::new("x", WfpLayer::AleAuthConnectV4,
            FilterAction::Permit,
            FilterCondition::AppPath("C:\\Apps\\*.exe".to_string()), 0x2800)];
        assert!(validate_filter_specs(&wildcard).is_err());
        let bad_port = vec![FilterSpec::new("x", WfpLayer::AleAuthConnectV4,
            FilterAction::Block, FilterCondition::RemotePort(0), WEIGHT_DNS_BLOCK)];
        assert!(validate_filter_specs(&bad_port).is_err());
        let wrong_family = vec![FilterSpec::new("x", WfpLayer::AleAuthConnectV4,
            FilterAction::Permit,
            FilterCondition::RemoteNet { addr: "fc00::".parse().unwrap(), prefix: 7 },
            WEIGHT_LAN_PERMIT)];
        assert!(validate_filter_specs(&wrong_family).is_err());
        let any_plus = vec![FilterSpec::with_conditions("x", WfpLayer::AleAuthConnectV4,
            FilterAction::Block,
            vec![FilterCondition::Any, FilterCondition::RemotePort(53)], WEIGHT_DNS_BLOCK)];
        assert!(validate_filter_specs(&any_plus).is_err());
        // Install refuses malformed specs before any OS call.
        assert!(KillSwitchSession::install(&bad_app).is_err());
    }

}

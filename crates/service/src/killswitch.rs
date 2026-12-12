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
//! - Block everything else, IPv4 and IPv6, at ALE auth-connect /
//!   auth-receive layers so both outbound connects and inbound
//!   accepts are covered.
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
    /// Matches everything (block-all).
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
    pub condition: FilterCondition,
    /// Higher wins within the sublayer.
    pub weight: u64,
}

// Weight bands. Permits must outrank block-all; app/interface permits
// outrank the broader loopback/LAN permits so intent stays readable in
// `netsh wfp show filters` dumps.
pub const WEIGHT_BLOCK_ALL: u64 = 0x1000;
pub const WEIGHT_LAN_PERMIT: u64 = 0x2000;
pub const WEIGHT_LOOPBACK_PERMIT: u64 = 0x3000;
pub const WEIGHT_TUN_PERMIT: u64 = 0x4000;
pub const WEIGHT_SERVICE_PERMIT: u64 = 0x5000;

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
    /// Install the block-all pair. Suppressed in split-tunnel
    /// include mode, where non-listed apps must go direct (the
    /// included apps are still blocked off-TUN by their app
    /// filters); the caller logs that the kill switch is then
    /// partial, never claiming full block-all protection.
    pub block_all: bool,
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
        for layer in CONNECT_LAYERS {
            filters.push(FilterSpec {
                name: "MinabFum killswitch: permit service".to_string(),
                layer,
                action: FilterAction::Permit,
                condition: FilterCondition::AppPath(service_exe.to_string()),
                weight: WEIGHT_SERVICE_PERMIT,
            });
            filters.push(FilterSpec {
                name: "MinabFum killswitch: permit loopback".to_string(),
                layer,
                action: FilterAction::Permit,
                condition: FilterCondition::RemoteLoopback,
                weight: WEIGHT_LOOPBACK_PERMIT,
            });
            if policy.allow_lan {
                let nets: [(IpAddr, u8); 4] = if is_v6(layer) {
                    [
                        ("fc00::".parse().unwrap(), 7),
                        ("fe80::".parse().unwrap(), 10),
                        ("ff02::".parse().unwrap(), 10),
                        ("::1".parse().unwrap(), 128),
                    ]
                } else {
                    [
                        ("10.0.0.0".parse().unwrap(), 8),
                        ("172.16.0.0".parse().unwrap(), 12),
                        ("192.168.0.0".parse().unwrap(), 16),
                        ("169.254.0.0".parse().unwrap(), 16),
                    ]
                };
                for (addr, prefix) in nets {
                    filters.push(FilterSpec {
                        name: "MinabFum killswitch: permit LAN".to_string(),
                        layer,
                        action: FilterAction::Permit,
                        condition: FilterCondition::RemoteNet { addr, prefix },
                        weight: WEIGHT_LAN_PERMIT,
                    });
                }
            }
        }
    }

    if (policy.kill_switch || !split.is_empty()) && tun_luid.is_some() {
        let luid = tun_luid.unwrap();
        for layer in ALL_LAYERS {
            filters.push(FilterSpec {
                name: "MinabFum killswitch: permit TUN interface".to_string(),
                layer,
                action: FilterAction::Permit,
                condition: FilterCondition::InterfaceLuid(luid),
                weight: WEIGHT_TUN_PERMIT,
            });
        }
    }

    filters.extend(split.iter().cloned());

    if policy.kill_switch && policy.block_all {
        for layer in ALL_LAYERS {
            filters.push(FilterSpec {
                name: "MinabFum killswitch: block all".to_string(),
                layer,
                action: FilterAction::Block,
                condition: FilterCondition::Any,
                weight: WEIGHT_BLOCK_ALL,
            });
        }
    }

    filters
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
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SUBLAYER0, FWP_ACTION_BLOCK,
        FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL,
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
        luid: Option<Box<u64>>,
        v4_mask: Option<Box<FWP_V4_ADDR_AND_MASK>>,
        v6_mask: Option<Box<FWP_V6_ADDR_AND_MASK>>,
        app_blob: Option<*mut FWP_BYTE_BLOB>,
        conditions: Vec<FWPM_FILTER_CONDITION0>,
    }

    impl Drop for ConditionStorage {
        fn drop(&mut self) {
            if let Some(blob) = self.app_blob.take() {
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

    fn build_condition(
        spec: &FilterSpec,
        storage: &mut ConditionStorage,
    ) -> Result<(), String> {
        let is_v6 = matches!(
            spec.layer,
            WfpLayer::AleAuthConnectV6 | WfpLayer::AleAuthRecvAcceptV6
        );
        let mut condition: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        condition.matchType = FWP_MATCH_EQUAL;
        match &spec.condition {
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
                storage.app_blob = Some(blob);
                condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                condition.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                condition.conditionValue.Anonymous.byteBlob = blob;
            }
            FilterCondition::InterfaceLuid(luid) => {
                let boxed = Box::new(*luid);
                condition.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                condition.conditionValue.r#type = FWP_UINT64;
                condition.conditionValue.Anonymous.uint64 = &*boxed as *const u64 as *mut u64;
                storage.luid = Some(boxed);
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
                    storage.v6_mask = Some(boxed);
                } else {
                    // WFP IPv4 addresses/masks are host byte order.
                    let boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: 0x7F00_0000,
                        mask: 0xFF00_0000,
                    });
                    condition.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    condition.conditionValue.Anonymous.v4AddrMask =
                        &*boxed as *const _ as *mut _;
                    storage.v4_mask = Some(boxed);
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
                        storage.v4_mask = Some(boxed);
                    }
                    IpAddr::V6(v6) => {
                        let boxed = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: *prefix,
                        });
                        condition.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        condition.conditionValue.Anonymous.v6AddrMask =
                            &*boxed as *const _ as *mut _;
                        storage.v6_mask = Some(boxed);
                    }
                }
            }
        }
        storage.conditions.push(condition);
        Ok(())
    }

    fn add_filter(engine: HANDLE, spec: &FilterSpec) -> Result<(), String> {
        let mut storage = ConditionStorage {
            weight: Box::new(spec.weight),
            luid: None,
            v4_mask: None,
            v6_mask: None,
            app_blob: None,
            conditions: Vec::new(),
        };
        build_condition(spec, &mut storage)?;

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

        let blocks: Vec<_> = filters
            .iter()
            .filter(|f| f.action == FilterAction::Block)
            .collect();
        assert_eq!(blocks.len(), 4, "block-all on connect+accept, v4+v6");

        assert!(filters.iter().any(|f| matches!(
            &f.condition,
            FilterCondition::AppPath(p) if p.ends_with("minab-fum-service.exe")
        )));
        assert!(filters
            .iter()
            .any(|f| f.condition == FilterCondition::InterfaceLuid(99)));

        // Every permit outranks every block, or the tunnel/service
        // would be blocked by our own kill switch.
        let min_permit = filters
            .iter()
            .filter(|f| f.action == FilterAction::Permit)
            .map(|f| f.weight)
            .min()
            .unwrap();
        let max_block = blocks.iter().map(|f| f.weight).max().unwrap();
        assert!(min_permit > max_block);

        // No LAN permits unless asked.
        assert!(!filters
            .iter()
            .any(|f| matches!(f.condition, FilterCondition::RemoteNet { .. })));
    }

    #[test]
    fn lan_permit_is_opt_in() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: true,
        };
        let filters = generate_filters(&cfg, "C:\\svc.exe", Some(1));
        assert!(filters
            .iter()
            .any(|f| matches!(f.condition, FilterCondition::RemoteNet { .. })));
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
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        assert!(!filters
            .iter()
            .any(|f| f.condition == FilterCondition::Any));
        let tun_weight = filters
            .iter()
            .find(|f| f.condition == FilterCondition::InterfaceLuid(99))
            .unwrap()
            .weight;
        let app_block = filters
            .iter()
            .find(|f| matches!(&f.condition, FilterCondition::AppPath(p) if p.contains("foo.exe")))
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
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        assert_eq!(filters.len(), 4 + split.len());
        assert!(filters
            .iter()
            .all(|f| !matches!(&f.condition, FilterCondition::AppPath(p) if p.contains("svc.exe"))));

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
            },
            "C:\\svc.exe",
            Some(99),
            &split,
        );
        let permit = filters
            .iter()
            .find(|f| matches!(&f.condition, FilterCondition::AppPath(p) if p.contains("foo.exe")))
            .unwrap();
        assert_eq!(permit.action, FilterAction::Permit);
        assert!(permit.weight > WEIGHT_BLOCK_ALL);
        assert!(filters
            .iter()
            .any(|f| f.condition == FilterCondition::Any));
    }
}

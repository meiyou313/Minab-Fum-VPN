//! Wintun adapter lifecycle: types, validation and state machine.
//!
//! Design decision (full reasoning in `docs/service-design.md`):
//! `wintun.dll` is loaded **dynamically** at runtime from the service's
//! own install directory — never linked at build time, never searched
//! on `PATH`. That keeps the build free of a vendored binary, lets the
//! installer ship the exact signed DLL, and makes a missing/tampered
//! DLL a clean startup error instead of a loader failure.
//!
//! Phase 6 status: the dynamic loader is implemented —
//! `LoadLibraryExW` on the `wintun.dll` beside the service exe
//! (application-dir + System32 search only), every export resolved
//! by name, adapter create/open with a pinned GUID, session
//! start/end, and [`PacketIo`] over the session ring
//! (`WintunReceivePacket`/`WintunAllocateSendPacket`+`WintunSendPacket`).
//! The DLL itself is fetched pinned+hashed in CI packaging and is
//! never committed (docs/wintun-licence.md); when it is absent,
//! `open` fails with a clear [`WintunError::Dll`] and no adapter is
//! claimed. Authenticode verification of the DLL before load is
//! still pending (docs/windows-executors.md) — the install
//! directory being admin-writable-only is the interim control.
//! Nothing here has run on a real Windows machine yet.

use std::ffi::c_void;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::tun_bridge::PacketIo;
use crate::win_util::{guid_parse, Guid};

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
pub const REQUIRED_EXPORTS: [&str; 14] = [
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
    "WintunAllocateSendPacket",
    "WintunSendPacket",
];

/// Pinned adapter GUID (stable NLA identity across reconnects).
pub const DEFAULT_ADAPTER_GUID: &str = "7f3a2c10-4b5d-4e6f-8a9b-0c1d2e3f4051";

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

/// Function-pointer table resolved from `wintun.dll` (the documented
/// `wintun.h` API — the only surface the prebuilt-binaries licence
/// permits). Handles are opaque pointers.
struct WintunDll {
    #[cfg(windows)]
    module: *mut c_void,
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> *mut c_void,
    open_adapter: unsafe extern "system" fn(*const u16, *const u16) -> *mut c_void,
    close_adapter: unsafe extern "system" fn(*mut c_void),
    #[allow(dead_code)]
    delete_driver: unsafe extern "system" fn() -> i32,
    get_adapter_luid: unsafe extern "system" fn(*mut c_void, *mut u64),
    get_running_driver_version: unsafe extern "system" fn() -> u32,
    #[allow(dead_code)]
    set_logger: *const c_void,
    start_session: unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void,
    end_session: unsafe extern "system" fn(*mut c_void),
    get_read_wait_event: unsafe extern "system" fn(*mut c_void) -> *mut c_void,
    receive_packet: unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(*mut c_void, *const u8),
    allocate_send_packet: unsafe extern "system" fn(*mut c_void, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(*mut c_void, *const u8),
}

/// FreeLibrary (kernel32, libloaderapi.h); windows-sys 0.59 does
/// not expose it under System::LibraryLoader with our features.
#[cfg(windows)]
pub(crate) fn free_library(module: *mut std::ffi::c_void) {
    extern "system" {
        fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
    }
    unsafe {
        FreeLibrary(module);
    }
}

#[cfg(windows)]
impl Drop for WintunDll {
    fn drop(&mut self) {
        if !self.module.is_null() {
            free_library(self.module);
        }
    }
}

/// Adapter handle + lifecycle state machine.
///
/// Transitions: `Closed --open--> Open --start_session-->
/// SessionActive --end_session--> Open --close--> Closed`.
/// `close` is valid (idempotent) from any state and always lands in
/// `Closed`, because teardown paths must never fail to release.
pub struct WintunAdapter {
    config: AdapterConfig,
    state: AdapterState,
    dll: Option<WintunDll>,
    adapter: *mut c_void,
    session: *mut c_void,
    luid: Option<u64>,
}

// SAFETY: the adapter/session handles are uniquely owned by this
// struct and only touched through &mut self; the pump thread may
// own the whole adapter.
unsafe impl Send for WintunAdapter {}

impl WintunAdapter {
    pub fn new(config: AdapterConfig) -> Self {
        WintunAdapter {
            config,
            state: AdapterState::Closed,
            dll: None,
            adapter: std::ptr::null_mut(),
            session: std::ptr::null_mut(),
            luid: None,
        }
    }

    pub fn state(&self) -> AdapterState {
        self.state
    }

    pub fn config(&self) -> &AdapterConfig {
        &self.config
    }

    /// Adapter LUID once open (route/WFP executors key on it).
    pub fn luid(&self) -> Option<u64> {
        self.luid
    }

    /// Running Wintun driver version, once the DLL is loaded.
    pub fn driver_version(&self) -> Option<u32> {
        self.dll
            .as_ref()
            .map(|dll| unsafe { (dll.get_running_driver_version)() })
    }

    /// Create/open the adapter via the dynamically loaded DLL.
    pub fn open(&mut self) -> Result<(), WintunError> {
        self.config.validate()?;
        if self.state != AdapterState::Closed {
            return Err(WintunError::InvalidState(format!(
                "open called while adapter is {:?}",
                self.state
            )));
        }
        #[cfg(windows)]
        {
            let dll = win::load_dll()?;
            let pool = crate::win_util::wide(ADAPTER_POOL);
            let name = crate::win_util::wide(&self.config.name);
            let guid_text = self
                .config
                .guid
                .clone()
                .unwrap_or_else(|| DEFAULT_ADAPTER_GUID.to_string());
            let guid = guid_parse(&guid_text).ok_or_else(|| {
                WintunError::InvalidConfig(format!("bad adapter GUID {guid_text:?}"))
            })?;
            let mut adapter = unsafe {
                (dll.create_adapter)(pool.as_ptr(), name.as_ptr(), &guid)
            };
            if adapter.is_null() {
                // Adapter may already exist (previous run); open it.
                adapter = unsafe { (dll.open_adapter)(pool.as_ptr(), name.as_ptr()) };
            }
            if adapter.is_null() {
                return Err(WintunError::Os(crate::win_util::win::last_error(
                    "WintunCreateAdapter/WintunOpenAdapter",
                )));
            }
            let mut luid: u64 = 0;
            unsafe { (dll.get_adapter_luid)(adapter, &mut luid) };
            self.dll = Some(dll);
            self.adapter = adapter;
            self.luid = if luid == 0 { None } else { Some(luid) };
            self.state = AdapterState::Open;
            Ok(())
        }
        #[cfg(not(windows))]
        Err(WintunError::NotImplemented(
            "Wintun is Windows-only; no adapter was created".to_string(),
        ))
    }

    pub fn start_session(&mut self) -> Result<(), WintunError> {
        if self.state != AdapterState::Open {
            return Err(WintunError::InvalidState(format!(
                "start_session requires an open adapter, currently {:?}",
                self.state
            )));
        }
        let dll = self
            .dll
            .as_ref()
            .ok_or_else(|| WintunError::InvalidState("DLL not loaded".to_string()))?;
        let session = unsafe { (dll.start_session)(self.adapter, self.config.ring_capacity) };
        if session.is_null() {
            return Err(WintunError::Os(
                "WintunStartSession returned NULL".to_string(),
            ));
        }
        self.session = session;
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
        if let Some(dll) = self.dll.as_ref() {
            if !self.session.is_null() {
                unsafe { (dll.end_session)(self.session) };
            }
        }
        self.session = std::ptr::null_mut();
        self.state = AdapterState::Open;
        Ok(())
    }

    /// Block until packets are readable or `timeout_ms` passes.
    /// Returns true when the read event is signalled.
    pub fn wait_readable(&self, timeout_ms: u32) -> bool {
        #[cfg(windows)]
        {
            if let Some(dll) = self.dll.as_ref() {
                if !self.session.is_null() {
                    let event = unsafe { (dll.get_read_wait_event)(self.session) };
                    if !event.is_null() {
                        let result = unsafe {
                            windows_sys::Win32::System::Threading::WaitForSingleObject(
                                event as windows_sys::Win32::Foundation::HANDLE,
                                timeout_ms,
                            )
                        };
                        return result == 0; // WAIT_OBJECT_0
                    }
                }
            }
            false
        }
        #[cfg(not(windows))]
        {
            let _ = timeout_ms;
            false
        }
    }

    /// Idempotent teardown; always ends `Closed`.
    pub fn close(&mut self) {
        if self.state == AdapterState::SessionActive {
            let _ = self.end_session();
        }
        if let Some(dll) = self.dll.as_ref() {
            if !self.adapter.is_null() {
                unsafe { (dll.close_adapter)(self.adapter) };
            }
        }
        self.adapter = std::ptr::null_mut();
        self.session = std::ptr::null_mut();
        self.luid = None;
        self.dll = None;
        self.state = AdapterState::Closed;
    }
}

impl Drop for WintunAdapter {
    fn drop(&mut self) {
        self.close();
    }
}

impl PacketIo for WintunAdapter {
    fn wait_readable(&self, timeout_ms: u32) -> bool {
        // Inherent method (Wintun read-wait event).
        WintunAdapter::wait_readable(self, timeout_ms)
    }

    fn receive(&mut self) -> Option<Vec<u8>> {
        let dll = self.dll.as_ref()?;
        if self.session.is_null() {
            return None;
        }
        let mut size: u32 = 0;
        let packet = unsafe { (dll.receive_packet)(self.session, &mut size) };
        if packet.is_null() || size == 0 {
            return None;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(packet, size as usize) }.to_vec();
        unsafe { (dll.release_receive_packet)(self.session, packet) };
        Some(bytes)
    }

    fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        let dll = self
            .dll
            .as_ref()
            .ok_or_else(|| "wintun.dll not loaded".to_string())?;
        if self.session.is_null() {
            return Err("Wintun session not active".to_string());
        }
        if packet.len() > MAX_PACKET_SIZE {
            return Err(format!("packet of {} bytes exceeds Wintun max", packet.len()));
        }
        let buffer =
            unsafe { (dll.allocate_send_packet)(self.session, packet.len() as u32) };
        if buffer.is_null() {
            return Err("WintunAllocateSendPacket returned NULL (ring full?)".to_string());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (dll.send_packet)(self.session, buffer);
        }
        Ok(())
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::path::PathBuf;

    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    use super::{WintunDll, WintunError, REQUIRED_EXPORTS};
    use crate::win_util::win::last_error;
    use crate::win_util::wide;

    /// `wintun.dll` beside the service executable — never PATH,
    /// never the current directory.
    fn dll_path() -> Result<PathBuf, WintunError> {
        let exe = std::env::current_exe()
            .map_err(|e| WintunError::Dll(format!("current_exe: {e}")))?;
        let dir = exe
            .parent()
            .ok_or_else(|| WintunError::Dll("service exe has no directory".into()))?;
        Ok(dir.join("wintun.dll"))
    }

    /// Authenticode-verify the DLL before loading it into the
    /// privileged service (WinVerifyTrust, generic verify v2,
    /// no UI, no revocation network fetch). The shipped
    /// wintun.dll is signed by WireGuard LLC; an unsigned or
    /// tampered copy fails closed and is never loaded.
    fn verify_authenticode(path_wide: &[u16]) -> Result<(), WintunError> {
        #[repr(C)]
        struct WintrustFileInfo {
            cb_struct: u32,
            pcwsz_file_path: *const u16,
            h_file: *mut c_void,
            pg_known_subject: *mut c_void,
        }
        #[repr(C)]
        struct WintrustData {
            cb_struct: u32,
            p_policy_callback_data: *mut c_void,
            p_sip_client_data: *mut c_void,
            dw_ui_choice: u32,
            fdw_revocation_checks: u32,
            dw_union_choice: u32,
            p_file: *mut WintrustFileInfo,
            dw_state_action: u32,
            h_wvt_state_data: *mut c_void,
            pwsz_url_reference: *mut u16,
            dw_prov_flags: u32,
            dw_ui_context: u32,
            p_signature_settings: *mut c_void,
        }
        #[link(name = "wintrust")]
        extern "system" {
            fn WinVerifyTrust(
                hwnd: *mut c_void,
                action_id: *mut [u8; 16],
                data: *mut WintrustData,
            ) -> i32;
        }
        // WINTRUST_ACTION_GENERIC_VERIFY_V2
        // {00AAC56B-CD44-11D0-8CC2-00C04FC295EE} in GUID layout.
        let mut action: [u8; 16] = [
            0x6B, 0xC5, 0xAA, 0x00, 0x44, 0xCD, 0xD0, 0x11, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2,
            0x95, 0xEE,
        ];
        let mut file_info = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
            pcwsz_file_path: path_wide.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null_mut(),
        };
        let mut data = WintrustData {
            cb_struct: std::mem::size_of::<WintrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: 2,          // WTD_UI_NONE
            fdw_revocation_checks: 0, // WTD_REVOKE_NONE (offline-safe)
            dw_union_choice: 1,       // WTD_CHOICE_FILE
            p_file: &mut file_info,
            dw_state_action: 1, // WTD_STATEACTION_VERIFY
            h_wvt_state_data: std::ptr::null_mut(),
            pwsz_url_reference: std::ptr::null_mut(),
            dw_prov_flags: 0x1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };
        let status = unsafe {
            WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data)
        };
        // Always release state data.
        data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        unsafe {
            WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data);
        }
        if status != 0 {
            return Err(WintunError::Dll(format!(
                "wintun.dll Authenticode verification failed (WinVerifyTrust status {status:#010x}); refusing to load an unsigned/tampered driver DLL into the service"
            )));
        }
        Ok(())
    }

    pub fn load_dll() -> Result<WintunDll, WintunError> {
        let path = dll_path()?;
        if !path.is_file() {
            return Err(WintunError::Dll(format!(
                "{} not found; the signed wintun.dll ships beside the                  service in the installer (fetched pinned in CI,                  docs/wintun-licence.md) — no adapter was created",
                path.display()
            )));
        }
        let path_wide = wide(&path.to_string_lossy());
        verify_authenticode(&path_wide)?;
        let module = unsafe {
            LoadLibraryExW(
                (path_wide.as_ptr()),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(WintunError::Dll(last_error("LoadLibraryExW(wintun.dll)")));
        }
        // Resolve every required export by name; a missing one is a
        // clean error naming it, never a null call.
        let mut resolved: Vec<*const c_void> = Vec::new();
        for name in REQUIRED_EXPORTS {
            let cname = std::ffi::CString::new(name).unwrap();
            let proc = unsafe {
                GetProcAddress(module, (cname.as_ptr() as *const u8))
            };
            match proc {
                Some(f) => resolved.push(f as *const c_void),
                None => {
                    unsafe {
                        super::free_library(module);
                    }
                    return Err(WintunError::Dll(format!(
                        "wintun.dll is missing required export {name}"
                    )));
                }
            }
        }
        // SAFETY: exports resolved above in REQUIRED_EXPORTS order;
        // signatures are the documented wintun.h prototypes.
        unsafe {
            Ok(WintunDll {
                module: module as *mut c_void,
                create_adapter: std::mem::transmute(resolved[0]),
                open_adapter: std::mem::transmute(resolved[1]),
                close_adapter: std::mem::transmute(resolved[2]),
                delete_driver: std::mem::transmute(resolved[3]),
                get_adapter_luid: std::mem::transmute(resolved[4]),
                get_running_driver_version: std::mem::transmute(resolved[5]),
                set_logger: resolved[6],
                start_session: std::mem::transmute(resolved[7]),
                end_session: std::mem::transmute(resolved[8]),
                get_read_wait_event: std::mem::transmute(resolved[9]),
                receive_packet: std::mem::transmute(resolved[10]),
                release_receive_packet: std::mem::transmute(resolved[11]),
                allocate_send_packet: std::mem::transmute(resolved[12]),
                send_packet: std::mem::transmute(resolved[13]),
            })
        }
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
        // Non-Windows: NotImplemented. Windows without the shipped
        // DLL beside the test exe: a clear Dll error. Either way no
        // adapter is claimed.
        let mut adapter = WintunAdapter::new(AdapterConfig::default());
        let err = adapter.open().unwrap_err();
        assert!(matches!(
            err,
            WintunError::NotImplemented(_) | WintunError::Dll(_) | WintunError::Os(_)
        ));
        assert_eq!(adapter.state(), AdapterState::Closed);
        assert!(adapter.start_session().is_err());
        adapter.close();
        assert_eq!(adapter.state(), AdapterState::Closed);
    }
}

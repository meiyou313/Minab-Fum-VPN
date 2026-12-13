//! Windows service registration (SCM) and the service-mode entry
//! point.
//!
//! Phase 6. `--install` / `--uninstall` (run elevated by the
//! installer, or via the app's elevation helper) register/remove
//! `MinabFumService`: auto-start, LocalSystem, quoted binary path
//! with `--service`, description, and failure actions (restart
//! after 5 s, reset daily — the kill-switch crash-recovery balance
//! in docs/service-design.md). Install is idempotent.
//!
//! Service mode: when launched by the SCM, `StartServiceCtrl
//! DispatcherW` succeeds and the service main registers a control
//! handler (stop/shutdown), reports Running, and serves the named
//! pipe on a worker thread. When launched manually from a console
//! (dispatcher fails with ERROR_FAILED_SERVICE_CONTROLLER_CONNECT),
//! it serves the pipe directly — useful for elevated debugging, and
//! the ACL still applies. On stop, the handler signals the main
//! thread, which reports Stopped and exits the process; dynamic WFP
//! filters die with the process and any persisted route plan is
//! rolled back on next start.
//!
//! Non-Windows: honest errors. Nothing here has run on a real
//! Windows machine yet; first compile is Windows CI.

pub const SERVICE_NAME: &str = "MinabFumService";
pub const SERVICE_DISPLAY_NAME: &str = "Minab Fum VPN Service";
pub const SERVICE_DESCRIPTION: &str =
    "Privileged tunnel service for Minab Fum VPN (Wintun adapter, routes, DNS, kill switch).";

/// Quoted binary path + `--service`, as registered with the SCM.
/// Quoting matters: an unquoted path with spaces is a classic
/// privilege-escalation hole. Pure, unit-tested.
pub fn service_binary_path(exe: &std::path::Path) -> String {
    format!("\"{}\" --service", exe.display())
}

pub fn install() -> Result<String, String> {
    #[cfg(windows)]
    {
        win::install()
    }
    #[cfg(not(windows))]
    {
        Err("service install is Windows-only; nothing was registered".to_string())
    }
}

pub fn uninstall() -> Result<String, String> {
    #[cfg(windows)]
    {
        win::uninstall()
    }
    #[cfg(not(windows))]
    {
        Err("service uninstall is Windows-only; nothing was removed".to_string())
    }
}

/// `--service` entry: SCM dispatcher when available, direct pipe
/// serving otherwise. `serve` is the pipe-server closure (state
/// already recovered: route plan rolled back, kill switch re-armed).
pub fn run_service_mode<F>(serve: F) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String> + Send + 'static,
{
    #[cfg(windows)]
    {
        win::run_service_mode(serve)
    }
    #[cfg(not(windows))]
    {
        let _ = serve;
        Err("service mode is Windows-only; use --console".to_string())
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_SERVICE_ALREADY_RUNNING, HANDLE,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService,
        CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, RegisterServiceCtrlHandlerExW, StartServiceW,
        SC_ACTION, SERVICE_DESCRIPTIONW, SERVICE_FAILURE_ACTIONSW,
        SERVICE_STATUS, SERVICE_TABLE_ENTRYW, SetServiceStatus,
        StartServiceCtrlDispatcherW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, SetEvent, WaitForSingleObject,
    };

    use super::{service_binary_path, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
    use crate::win_util::win::last_error;
    use crate::win_util::wide;

    // SCM constants (winsvc.h).
    const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
    const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_AUTO_START: u32 = 0x0000_0002;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
    const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
    const SC_ACTION_RESTART: i32 = 1;

    const SERVICE_CONTROL_STOP: u32 = 1;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_START_PENDING: u32 = 2;
    const SERVICE_STOP_PENDING: u32 = 3;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const INFINITE: u32 = 0xFFFF_FFFF;

    struct ScHandle(HANDLE);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn open_scm() -> Result<ScHandle, String> {
        let handle = unsafe {
            OpenSCManagerW((std::ptr::null()), (std::ptr::null()), SC_MANAGER_ALL_ACCESS)
        };
        if handle.is_null() {
            return Err(last_error(
                "OpenSCManagerW (install/uninstall needs Administrator)",
            ));
        }
        Ok(ScHandle(handle))
    }

    pub fn install() -> Result<String, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("current_exe: {e}"))?;
        let binary_path = wide(&service_binary_path(&exe));
        let name = wide(SERVICE_NAME);
        let display = wide(SERVICE_DISPLAY_NAME);
        // LocalSystem account name; password NULL for system accounts.
        let account = wide("LocalSystem");

        let scm = open_scm()?;
        let mut created = true;
        let service = unsafe {
            CreateServiceW(
                scm.0,
                (name.as_ptr()),
                (display.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                (binary_path.as_ptr()),
                (std::ptr::null()),
                std::ptr::null_mut(),
                (std::ptr::null()),
                (account.as_ptr()),
                (std::ptr::null()),
            )
        };
        let service = if service.is_null() {
            let code = unsafe { GetLastError() };
            if code == windows_sys::Win32::Foundation::ERROR_SERVICE_EXISTS {
                created = false;
                let existing = unsafe {
                    OpenServiceW(scm.0, (name.as_ptr()), SERVICE_ALL_ACCESS)
                };
                if existing.is_null() {
                    return Err(last_error("OpenServiceW(existing)"));
                }
                ScHandle(existing)
            } else {
                return Err(last_error("CreateServiceW"));
            }
        } else {
            ScHandle(service)
        };

        // Description + failure actions (restart after 5 s, three
        // times, reset count daily). Best effort with honest report:
        // registration itself already succeeded.
        let mut notes = Vec::new();
        let description_text = wide(SERVICE_DESCRIPTION);
        let description = SERVICE_DESCRIPTIONW {
            lpDescription: (description_text.as_ptr() as *mut u16),
        };
        let ok = unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_DESCRIPTION,
                &description as *const _ as *const c_void,
            )
        };
        if ok == 0 {
            notes.push(last_error("set service description"));
        }
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
        ];
        let failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: (std::ptr::null_mut()),
            lpCommand: (std::ptr::null_mut()),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let ok = unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                &failure as *const _ as *const c_void,
            )
        };
        if ok == 0 {
            notes.push(last_error("set service failure actions"));
        }

        // Start the service immediately so "Install / repair service"
        // in the app makes it usable right away without a reboot.
        let started = unsafe { StartServiceW(service.0, 0, std::ptr::null()) };
        if started == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_SERVICE_ALREADY_RUNNING {
                notes.push(format!("start service: Win32 error {code}"));
            }
        } else {
            for _ in 0..25 {
                let mut current: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                if unsafe { QueryServiceStatus(service.0, &mut current) } != 0
                    && current.dwCurrentState == SERVICE_RUNNING
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }

        Ok(format!(
            "{} {} ({}){}",
            if created { "installed" } else { "already installed:" },
            SERVICE_NAME,
            exe.display(),
            if notes.is_empty() {
                String::new()
            } else {
                format!("; warnings: {}", notes.join("; "))
            }
        ))
    }

    pub fn uninstall() -> Result<String, String> {
        let name = wide(SERVICE_NAME);
        let scm = open_scm()?;
        let service = unsafe { OpenServiceW(scm.0, (name.as_ptr()), SERVICE_ALL_ACCESS) };
        if service.is_null() {
            let code = unsafe { GetLastError() };
            if code == windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(format!("{SERVICE_NAME} is not installed; nothing to remove"));
            }
            return Err(last_error("OpenServiceW"));
        }
        let service = ScHandle(service);

        // Stop first if running; deletion of a running service only
        // marks it for deletion, which confuses reinstalls.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(service.0, &mut status) } != 0
            && status.dwCurrentState != SERVICE_STOPPED
        {
            let mut stop_status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            unsafe {
                ControlService(service.0, SERVICE_CONTROL_STOP, &mut stop_status);
            }
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(200));
                let mut current: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                if unsafe { QueryServiceStatus(service.0, &mut current) } == 0
                    || current.dwCurrentState == SERVICE_STOPPED
                {
                    break;
                }
            }
        }
        if unsafe { DeleteService(service.0) } == 0 {
            return Err(last_error("DeleteService"));
        }
        Ok(format!("uninstalled {SERVICE_NAME}"))
    }

    // --- Service-mode dispatcher -----------------------------------
    //
    // The SCM calls service_main on its own thread; the pipe server
    // runs on a worker thread while service_main waits for the stop
    // event. Globals are the standard pattern for the C callbacks.

    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static STOP_EVENT: AtomicUsize = AtomicUsize::new(0);
    static SERVE: std::sync::Mutex<Option<Box<dyn FnOnce() -> Result<(), String> + Send>>> =
        std::sync::Mutex::new(None);
    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

    fn report_status(state: u32, exit_code: u32) {
        let handle = STATUS_HANDLE.load(Ordering::SeqCst);
        if handle == 0 {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_START_PENDING
                || state == SERVICE_STOP_PENDING
            {
                5_000
            } else {
                0
            },
        };
        unsafe {
            SetServiceStatus(handle as HANDLE, &status);
        }
    }

    unsafe extern "system" fn control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            report_status(SERVICE_STOP_PENDING, 0);
            let event = STOP_EVENT.load(Ordering::SeqCst);
            if event != 0 {
                SetEvent(event as HANDLE);
            }
        }
        0 // NO_ERROR
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = wide(SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(
            (name.as_ptr()),
            Some(control_handler),
            std::ptr::null_mut(),
        );
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
        report_status(SERVICE_START_PENDING, 0);

        let event = CreateEventW(std::ptr::null(), 1, 0, (std::ptr::null()));
        if event.is_null() {
            report_status(SERVICE_STOPPED, 1);
            return;
        }
        STOP_EVENT.store(event as usize, Ordering::SeqCst);

        let serve = SERVE.lock().ok().and_then(|mut slot| slot.take());
        let worker = serve.map(|serve| std::thread::spawn(serve));
        report_status(SERVICE_RUNNING, 0);

        // Wait for stop; the pipe worker is daemon-like (blocked in
        // ConnectNamedPipe), so process exit is the teardown: WFP
        // dynamic filters die with the process, persisted route
        // plans roll back on next start.
        WaitForSingleObject(event, INFINITE);
        let _ = worker;
        report_status(SERVICE_STOPPED, 0);
        std::process::exit(0);
    }

    pub fn run_service_mode<F>(serve: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<(), String> + Send + 'static,
    {
        if let Ok(mut slot) = SERVE.lock() {
            *slot = Some(Box::new(serve));
        }
        let name = wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: (name.as_ptr() as *mut u16),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: (std::ptr::null_mut()),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            // Dispatcher ran service_main to completion (it exits
            // the process on stop, so this is rarely reached).
            return Ok(());
        }
        let code = unsafe { GetLastError() };
        if code == windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            // Launched from a console, not the SCM: serve directly.
            eprintln!(
                "minab-fum-service: not launched by the SCM; serving the \
                 named pipe directly (elevated console mode)"
            );
            let serve = SERVE
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or_else(|| "service closure already consumed".to_string())?;
            return serve();
        }
        Err(last_error("StartServiceCtrlDispatcherW"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn binary_path_is_quoted() {
        assert_eq!(
            service_binary_path(Path::new(
                "C:\\Program Files\\Minab Fum VPN\\minab-fum-service.exe"
            )),
            "\"C:\\Program Files\\Minab Fum VPN\\minab-fum-service.exe\" --service"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_is_honest() {
        assert!(install().is_err());
        assert!(uninstall().is_err());
    }
}

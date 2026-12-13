//! Small shared helpers for the Windows executors: wide-string
//! conversion, last-error formatting, and an owning HANDLE wrapper.
//!
//! Everything Win32 here is `cfg(windows)`; the pure helpers
//! ([`wide`], [`guid_parse`]) compile and are unit-tested everywhere
//! so their logic is proven even though the OS calls only run in CI /
//! on a real machine.

/// NUL-terminated UTF-16 for Win32 `*W` APIs.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Suppress flashing console windows when spawning helper processes on Windows.
pub fn no_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// A GUID in Win32 layout (`GUID` in windows-sys has the same
/// repr(C) shape). Kept as our own type so parsing/formatting is
/// pure and testable off-Windows; callers transmute the pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// Parse `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (braces optional).
pub fn guid_parse(text: &str) -> Option<Guid> {
    let t = text.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    if parts[3].len() != 4 || parts[4].len() != 12 {
        return None;
    }
    let mut data4 = [0u8; 8];
    let tail = format!("{}{}", parts[3], parts[4]);
    for i in 0..8 {
        data4[i] = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Guid {
        data1,
        data2,
        data3,
        data4,
    })
}

impl Guid {
    pub fn to_string_braced(&self) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }
}

#[cfg(windows)]
pub mod win {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};

    /// `"what failed: Win32 error N"` using the thread's last error.
    /// Call immediately after the failing API.
    pub fn last_error(what: &str) -> String {
        let code = unsafe { GetLastError() };
        format!("{what}: Win32 error {code:?}")
    }

    /// Owning wrapper for a Win32 HANDLE: closes on drop, `Send` so
    /// pipe instances can move to their serving thread. The raw
    /// handle must be uniquely owned (never a pseudo-handle like
    /// GetCurrentProcess, never INVALID_HANDLE_VALUE).
    pub struct OwnedHandle(pub HANDLE);

    // SAFETY: the handle is uniquely owned and only used through
    // &self/&mut self methods; moving it between threads is fine.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        pub fn raw(&self) -> HANDLE {
            self.0
        }
        pub fn is_invalid(&self) -> bool {
            self.0.is_null() || self.0 == INVALID_HANDLE_VALUE
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.is_invalid() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Pointer-sized null for APIs taking `*mut c_void` optionals.
    pub const NULL_PTR: *mut c_void = std::ptr::null_mut();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_is_nul_terminated_utf16() {
        assert_eq!(wide("AB"), vec![0x41, 0x42, 0]);
        assert_eq!(wide(""), vec![0]);
    }

    #[test]
    fn guid_round_trip() {
        let text = "7f3a2c10-4b5d-4e6f-8a9b-0c1d2e3f4051";
        let guid = guid_parse(text).unwrap();
        assert_eq!(guid.data1, 0x7f3a2c10);
        assert_eq!(guid.data4[0], 0x8a);
        assert_eq!(guid.to_string_braced(), format!("{{{text}}}"));
        assert_eq!(guid_parse(&format!("{{{text}}}")), Some(guid));
        assert!(guid_parse("not-a-guid").is_none());
        assert!(guid_parse("7f3a2c10-4b5d-4e6f-8a9b-0c1d").is_none());
    }
}

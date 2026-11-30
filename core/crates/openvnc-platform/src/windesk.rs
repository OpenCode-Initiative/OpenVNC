//! Windows: following the input desktop (Default, Winlogon,
//! UAC) and Ctrl+Alt+Del through `SendSAS`.
//!
//! When the server runs as the service helper (LocalSystem in the console
//! session), the login screen and the UAC prompt live on the `Winlogon`
//! desktop. Every thread that captures or injects must be
//! on it (`SetThreadDesktop`); that is why the threads call
//! [`sync_thread_desktop`] before working and recreate the capture when the
//! desktop changes. Without [`set_follow_input_desktop`] nothing changes.
#![allow(unsafe_code)]

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use openvnc_core::{KeyEvent, Result};
use openvnc_framebuffer::Framebuffer;
use windows_sys::Win32::Foundation::GENERIC_ALL;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop,
    DESKTOP_READOBJECTS, HDESK, UOI_NAME,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

use crate::ScreenCapture;

static FOLLOW: AtomicBool = AtomicBool::new(false);

/// Turns on (or off) following the input desktop.
pub fn set_follow_input_desktop(on: bool) {
    FOLLOW.store(on, Ordering::Relaxed);
}

/// Is following turned on?
pub fn follow_input_desktop() -> bool {
    FOLLOW.load(Ordering::Relaxed)
}

thread_local! {
    /// Desktop this thread opened and associated; closed on switch.
    static OWNED: Cell<HDESK> = const { Cell::new(std::ptr::null_mut()) };
}

/// Name of a window object (`Default`, `Winlogon`...).
fn desktop_name(h: HDESK) -> Option<String> {
    let mut buf = [0u16; 128];
    let mut need = 0u32;
    // SAFETY: `h` is a valid HDESK from the caller; the buffer has the size
    // given in bytes and the API only writes to it.
    let ok = unsafe {
        GetUserObjectInformationW(
            h,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut need,
        )
    };
    if ok == 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// Puts the current thread on the desktop that receives input, if
/// following is turned on. `true` = switched (the caller recreates what
/// depended on the previous desktop, such as the capture).
pub fn sync_thread_desktop() -> bool {
    if !follow_input_desktop() {
        return false;
    }
    // SAFETY: no preconditions; returns null without permission (regular user
    // on the login screen), in which case nothing changes.
    let input = unsafe { OpenInputDesktop(0, 0, GENERIC_ALL) };
    if input.is_null() {
        return false;
    }
    // SAFETY: GetThreadDesktop of the current thread does not need to be closed.
    let cur = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    let same = !cur.is_null() && desktop_name(cur) == desktop_name(input);
    if same {
        // SAFETY: `input` was opened above and was not associated with the thread.
        unsafe { CloseDesktop(input) };
        return false;
    }
    // SAFETY: `input` is valid; fails if the thread already has windows/hooks
    // (the capture and input threads do not).
    if unsafe { SetThreadDesktop(input) } == 0 {
        tracing::warn!(
            desktop = desktop_name(input).unwrap_or_default(),
            "could not switch to the input desktop"
        );
        // SAFETY: not associated; closes the handle opened above.
        unsafe { CloseDesktop(input) };
        return false;
    }
    let old = OWNED.with(|o| o.replace(input));
    if !old.is_null() {
        // SAFETY: `old` was opened by this thread and is no longer associated.
        unsafe { CloseDesktop(old) };
    }
    tracing::info!(
        desktop = desktop_name(input).unwrap_or_default(),
        "input desktop switched"
    );
    true
}

/// Name of the desktop of the current thread (where its capture draws from).
fn thread_desktop_name() -> Option<String> {
    // SAFETY: GetThreadDesktop of the current thread does not need to be closed.
    let cur = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    if cur.is_null() {
        return None;
    }
    desktop_name(cur)
}

/// Value of the `SoftwareSASGeneration` policy (None = missing). 1 = services,
/// 2 = accessibility applications, 3 = both.
fn software_sas_policy() -> Option<u32> {
    let key: Vec<u16> = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\0"
        .encode_utf16()
        .collect();
    let name: Vec<u16> = "SoftwareSASGeneration\0".encode_utf16().collect();
    let mut v = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    // SAFETY: zero terminated names; `v` has `len` bytes; RRF_RT_REG_DWORD
    // ensures only a DWORD is written.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut v as *mut u32).cast(),
            &mut len,
        )
    };
    (r == 0).then_some(v)
}

/// Name of the desktop that receives input; None if it cannot be
/// opened (no permission: regular user with the secure screen active).
fn input_desktop_name() -> Option<String> {
    // SAFETY: no preconditions; handle closed right below.
    let h = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if h.is_null() {
        return None;
    }
    let n = desktop_name(h);
    // SAFETY: `h` opened above and not associated with any thread.
    unsafe { CloseDesktop(h) };
    n
}

/// Maximum time waiting for the secure screen to show up after `SendSAS`.
const SAS_WAIT: std::time::Duration = std::time::Duration::from_millis(2500);

/// Asks Windows for the secure attention sequence (Ctrl+Alt+Del). Requires
/// LocalSystem or the `SoftwareSASGeneration` policy. `SendSAS` returns no
/// error: the result is verified by watching the input desktop move
/// to `Winlogon`. Error = Ctrl+Alt+Del did not happen (the caller warns the
/// operator); `Ok` also when it cannot be verified (it was already on the secure
/// screen).
pub fn send_sas() -> std::result::Result<(), String> {
    let lib: Vec<u16> = "sas.dll\0".encode_utf16().collect();
    // SAFETY: zero terminated name; only searches System32 (never the
    // current directory nor PATH, against a planted DLL); the DLL stays
    // loaded (rare use).
    let h = unsafe {
        LoadLibraryExW(
            lib.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if h.is_null() {
        return Err("sas.dll unavailable on this Windows".into());
    }
    // SAFETY: zero terminated ASCII name; `h` valid.
    let Some(f) = (unsafe { GetProcAddress(h, c"SendSAS".as_ptr().cast()) }) else {
        return Err("SendSAS missing from sas.dll".into());
    };
    // SAFETY: the documented signature is `void SendSAS(BOOL AsUser)`.
    let send: unsafe extern "system" fn(i32) = unsafe { std::mem::transmute(f) };
    let before = input_desktop_name();
    let already_secure = before
        .as_deref()
        .is_none_or(|n| n.eq_ignore_ascii_case("Winlogon"));
    // SAFETY: FALSE = as a service (the helper runs as LocalSystem).
    unsafe { send(0) };
    if already_secure {
        // login or lock screen: there is no switch to verify
        tracing::info!("Ctrl+Alt+Del sent (SendSAS) on the secure screen");
        return Ok(());
    }
    let t0 = std::time::Instant::now();
    while t0.elapsed() < SAS_WAIT {
        std::thread::sleep(std::time::Duration::from_millis(100));
        match input_desktop_name() {
            // no access also indicates the secure screen (Winlogon is protected)
            None => return Ok(()),
            Some(n) if n.eq_ignore_ascii_case("Winlogon") => {
                tracing::info!("Ctrl+Alt+Del sent (SendSAS)");
                return Ok(());
            }
            Some(_) => {}
        }
    }
    let why = match (follow_input_desktop(), software_sas_policy()) {
        (true, _) | (false, Some(1 | 3)) => "Windows ignored the request".to_string(),
        (false, p) => format!(
            "the server does not run as a service and the SoftwareSASGeneration policy \
             (HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System) \
             is {}",
            p.map_or("missing".to_string(), |v| format!("set to {v}"))
        ),
    };
    Err(format!("the secure screen did not appear: {why}"))
}

/// Detects Ctrl+Alt+Del in incoming keysyms.
#[derive(Debug, Default)]
pub struct SasDetector {
    ctrl: u8,
    alt: u8,
}

impl SasDetector {
    /// Records the key; `true` when it is Delete pressed with Ctrl and Alt.
    pub fn on_key(&mut self, ev: KeyEvent) -> bool {
        let bit = |ks: u32| -> u8 {
            if ks & 1 == 1 {
                1
            } else {
                2
            }
        };
        match ev.keysym {
            k @ (0xffe3 | 0xffe4) => set(&mut self.ctrl, bit(k), ev.down),
            k @ (0xffe9 | 0xffea) => set(&mut self.alt, bit(k), ev.down),
            0xffff | 0xff9f => return ev.down && self.ctrl != 0 && self.alt != 0,
            _ => {}
        }
        false
    }
}

fn set(v: &mut u8, bit: u8, down: bool) {
    if down {
        *v |= bit;
    } else {
        *v &= !bit;
    }
}

/// Capture that follows the input desktop: on a switch
/// (Default to Winlogon and back) it recreates the inner capture, since
/// DXGI and GDI are bound to the desktop they were created on.
pub struct FollowDesktop {
    inner: Box<dyn ScreenCapture>,
    make: fn() -> Result<Box<dyn ScreenCapture>>,
    /// Desktop the inner capture was created on. The capture can be created
    /// on one thread and used on another: comparing with the thread's
    /// desktop, not only with the last switch, catches that.
    on: Option<String>,
}

impl FollowDesktop {
    /// Wraps `inner`; `make` recreates the capture on the current desktop.
    pub fn new(
        inner: Box<dyn ScreenCapture>,
        make: fn() -> Result<Box<dyn ScreenCapture>>,
    ) -> Self {
        Self {
            inner,
            make,
            on: thread_desktop_name(),
        }
    }
}

impl ScreenCapture for FollowDesktop {
    fn size(&self) -> (u16, u16) {
        self.inner.size()
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        sync_thread_desktop();
        let now = thread_desktop_name();
        if now != self.on {
            tracing::info!(
                from = self.on.as_deref().unwrap_or(""),
                to = now.as_deref().unwrap_or(""),
                "capture follows the desktop"
            );
            self.on = now;
            match (self.make)() {
                Ok(c) => self.inner = c,
                Err(e) => tracing::warn!(%e, "recreating the capture after a desktop switch"),
            }
            if self.inner.size() != (fb.width(), fb.height()) {
                return Ok(false);
            }
        }
        match self.inner.capture(fb) {
            // common failure right after the switch: tries to recreate on the next round
            Err(e) if follow_input_desktop() => {
                tracing::debug!(%e, "capture failed; recreating");
                match (self.make)() {
                    Ok(c) => {
                        self.inner = c;
                        Ok(self.inner.size() == (fb.width(), fb.height()))
                    }
                    Err(_) => Err(e),
                }
            }
            r => r,
        }
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn screens(&self) -> (u8, u8) {
        self.inner.screens()
    }

    fn select_screen(&mut self, index: u8) -> Result<()> {
        self.inner.select_screen(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(keysym: u32, down: bool) -> KeyEvent {
        KeyEvent { keysym, down }
    }

    #[test]
    fn detects_ctrl_alt_del() {
        let mut d = SasDetector::default();
        assert!(!d.on_key(k(0xffff, true)), "Delete alone");
        assert!(!d.on_key(k(0xffe3, true)));
        assert!(!d.on_key(k(0xffff, true)), "Ctrl only");
        assert!(!d.on_key(k(0xffe9, true)));
        assert!(d.on_key(k(0xffff, true)), "Ctrl+Alt+Del");
        assert!(!d.on_key(k(0xffff, false)), "release does not repeat");
        assert!(!d.on_key(k(0xffe3, false)));
        assert!(!d.on_key(k(0xffff, true)), "Ctrl released");
        // different sides: right Ctrl + left Alt
        assert!(!d.on_key(k(0xffe4, true)));
        assert!(d.on_key(k(0xff9f, true)), "KP_Delete counts too");
    }

    #[test]
    fn no_follow_does_not_switch() {
        set_follow_input_desktop(false);
        assert!(!sync_thread_desktop());
    }
}

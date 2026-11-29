//! Windows backend: capture through GDI `BitBlt` and input through `SendInput`.
//!
//! `unsafe` is allowed only in this module: they are Win32 FFI calls. Each
//! block has a `SAFETY` comment with the invariant it relies on.
#![allow(unsafe_code)]

use std::ptr;

use openvnc_core::{Error, KeyEvent, PointerEvent, Result};
use openvnc_framebuffer::Framebuffer;
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HBITMAP, HDC,
    HGDIOBJ, SRCCOPY,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MapVirtualKeyW, SendInput, VkKeyScanW, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY,
};
use windows_sys::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_RUNNING_D3D_FULL_SCREEN};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClipCursor, GetCursorInfo, GetDesktopWindow, GetForegroundWindow, GetShellWindow,
    GetWindowRect, CURSORINFO,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

use crate::{button_changes, InputInjector, ScreenCapture};

/// Rectangle (in the virtual area) of the captured monitor, when the capture is of
/// a single monitor (DXGI). `None`: the image is the whole virtual area (GDI).
static VIEW: std::sync::Mutex<Option<(i32, i32)>> = std::sync::Mutex::new(None);

/// Reports the origin (top left corner, virtual area coordinates)
/// of the monitor the capture is showing.
pub fn set_view(origin: Option<(i32, i32)>) {
    if let Ok(mut v) = VIEW.lock() {
        *v = origin;
    }
}

fn virtual_screen() -> (i32, i32, i32, i32) {
    // SAFETY: GetSystemMetrics has no preconditions.
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    }
}

/// Capture of the whole virtual desktop through GDI.
pub struct GdiCapture {
    screen: HDC,
    mem: HDC,
    bmp: HBITMAP,
    old: HGDIOBJ,
    bits: *mut u8,
    x: i32,
    y: i32,
    w: u16,
    h: u16,
    row: Vec<[u8; 4]>,
}

// SAFETY: the GDI handles and the DIB pointer belong only to this struct and
// are used by one thread at a time (&mut self).
unsafe impl Send for GdiCapture {}

impl GdiCapture {
    /// Opens the capture at the current screen size.
    pub fn new() -> Result<Self> {
        let (x, y, w, h) = virtual_screen();
        set_view(None);
        let (w16, h16) = (
            u16::try_from(w).map_err(|_| Error::Unsupported("screen too wide".into()))?,
            u16::try_from(h).map_err(|_| Error::Unsupported("screen too tall".into()))?,
        );
        if w16 == 0 || h16 == 0 {
            return Err(Error::Unsupported("no interactive desktop".into()));
        }
        // SAFETY: GetDC(null) returns the screen DC; return values are checked
        // and released in Drop. BITMAPINFO is fully initialized.
        unsafe {
            let screen = GetDC(ptr::null_mut());
            if screen.is_null() {
                return Err(Error::Unsupported("GetDC failed".into()));
            }
            let mem = CreateCompatibleDC(screen);
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..std::mem::zeroed()
            };
            let mut bits: *mut core::ffi::c_void = ptr::null_mut();
            let bmp = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
            if mem.is_null() || bmp.is_null() || bits.is_null() {
                if !bmp.is_null() {
                    DeleteObject(bmp);
                }
                if !mem.is_null() {
                    DeleteDC(mem);
                }
                ReleaseDC(ptr::null_mut(), screen);
                return Err(Error::Unsupported("CreateDIBSection failed".into()));
            }
            let old = SelectObject(mem, bmp);
            Ok(GdiCapture {
                screen,
                mem,
                bmp,
                old,
                bits: bits.cast(),
                x,
                y,
                w: w16,
                h: h16,
                row: vec![[0; 4]; usize::from(w16)],
            })
        }
    }
}

impl Drop for GdiCapture {
    fn drop(&mut self) {
        // SAFETY: handles created in `new` and still valid.
        unsafe {
            SelectObject(self.mem, self.old);
            DeleteObject(self.bmp);
            DeleteDC(self.mem);
            ReleaseDC(ptr::null_mut(), self.screen);
        }
    }
}

impl ScreenCapture for GdiCapture {
    fn size(&self) -> (u16, u16) {
        (self.w, self.h)
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        let (_, _, w, h) = virtual_screen();
        if (w, h) != (i32::from(self.w), i32::from(self.h)) {
            *self = GdiCapture::new()?;
            return Ok(false);
        }
        if (fb.width(), fb.height()) != (self.w, self.h) {
            return Ok(false);
        }
        let (wi, hi) = (i32::from(self.w), i32::from(self.h));
        // SAFETY: mem has the w x h DIB selected; screen is the screen DC.
        let ok = unsafe {
            BitBlt(
                self.mem,
                0,
                0,
                wi,
                hi,
                self.screen,
                self.x,
                self.y,
                SRCCOPY | CAPTUREBLT,
            )
        };
        if ok == 0 {
            // e.g. locked screen / UAC (secure desktop)
            return Err(Error::Unsupported("BitBlt failed".into()));
        }
        let stride = usize::from(self.w) * 4;
        // SAFETY: the DIB has exactly stride*h bytes and lives as long as self.
        let data = unsafe { std::slice::from_raw_parts(self.bits, stride * usize::from(self.h)) };
        for (y, src) in data.chunks_exact(stride).enumerate() {
            for (p, s) in self.row.iter_mut().zip(src.chunks_exact(4)) {
                *p = [s[2], s[1], s[0], 255];
            }
            fb.put_rgba_row(0, y as u16, &self.row);
        }
        Ok(true)
    }

    fn name(&self) -> &'static str {
        "gdi"
    }
}

/// Keyboard and mouse injection with `SendInput`.
#[derive(Debug, Default)]
pub struct SendInputInjector {
    buttons: u8,
    sas: crate::windesk::SasDetector,
}

impl SendInputInjector {
    /// New injector.
    pub fn new() -> Self {
        Self::default()
    }
}

fn send(inputs: &[INPUT]) -> Result<()> {
    // SAFETY: valid slice of initialized INPUTs.
    let n = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
    if n as usize != inputs.len() {
        return Err(Error::Unsupported("SendInput blocked (UIPI?)".into()));
    }
    Ok(())
}

fn key_input(vk: VIRTUAL_KEY, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn mouse_input(dx: i32, dy: i32, data: i32, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// Button and wheel events between two button masks.
fn push_buttons(v: &mut Vec<INPUT>, old: u8, new: u8) {
    for (b, down) in button_changes(old, new) {
        let f = match (b, down) {
            (0, true) => MOUSEEVENTF_LEFTDOWN,
            (0, false) => MOUSEEVENTF_LEFTUP,
            (1, true) => MOUSEEVENTF_MIDDLEDOWN,
            (1, false) => MOUSEEVENTF_MIDDLEUP,
            (2, true) => MOUSEEVENTF_RIGHTDOWN,
            (2, false) => MOUSEEVENTF_RIGHTUP,
            (3, true) => {
                v.push(mouse_input(0, 0, 120, MOUSEEVENTF_WHEEL));
                continue;
            }
            (4, true) => {
                v.push(mouse_input(0, 0, -120, MOUSEEVENTF_WHEEL));
                continue;
            }
            _ => continue,
        };
        v.push(mouse_input(0, 0, 0, f));
    }
}

/// X11 keysym -> (virtual key, extended).
fn keysym_to_vk(ks: u32) -> Option<(u16, bool)> {
    Some(match ks {
        0xff08 => (0x08, false),                                   // BackSpace
        0xff09 => (0x09, false),                                   // Tab
        0xff0d => (0x0d, false),                                   // Return
        0xff1b => (0x1b, false),                                   // Escape
        0xff50 => (0x24, true),                                    // Home
        0xff51 => (0x25, true),                                    // Left
        0xff52 => (0x26, true),                                    // Up
        0xff53 => (0x27, true),                                    // Right
        0xff54 => (0x28, true),                                    // Down
        0xff55 => (0x21, true),                                    // Prior
        0xff56 => (0x22, true),                                    // Next
        0xff57 => (0x23, true),                                    // End
        0xff63 => (0x2d, true),                                    // Insert
        0xffff => (0x2e, true),                                    // Delete
        0xffe1 => (0xa0, false),                                   // Shift_L
        0xffe2 => (0xa1, false),                                   // Shift_R
        0xffe3 => (0xa2, false),                                   // Control_L
        0xffe4 => (0xa3, true),                                    // Control_R
        0xffe9 | 0xff7e => (0xa4, false),                          // Alt_L
        0xffea | 0xfe03 => (0xa5, true),                           // Alt_R / AltGr
        0xffeb => (0x5b, true),                                    // Super_L
        0xffec => (0x5c, true),                                    // Super_R
        0xff67 => (0x5d, true),                                    // Menu
        0xffe5 => (0x14, false),                                   // Caps_Lock
        0xff61 => (0x2c, true),                                    // Print
        0xff13 => (0x13, false),                                   // Pause
        0xffbe..=0xffc9 => ((0x70 + (ks - 0xffbe)) as u16, false), // F1..F12
        0x20 => (0x20, false),
        _ => return None,
    })
}

impl InputInjector for SendInputInjector {
    fn key(&mut self, ev: KeyEvent) -> Result<()> {
        crate::windesk::sync_thread_desktop();
        // Ctrl+Alt+Del does not go through SendInput: asks Windows for the SAS
        if self.sas.on_key(ev) {
            // Delete does not go on to SendInput: a synthetic Ctrl+Alt+Del does not
            // work and would only leave the key stuck on the target
            return crate::windesk::send_sas().map_err(|m| {
                tracing::warn!("Ctrl+Alt+Del failed: {m}");
                Error::Unsupported(format!("{}: {m}", crate::SAS_FAILED))
            });
        }
        let up = if ev.down { 0 } else { KEYEVENTF_KEYUP };
        if let Some((vk, ext)) = keysym_to_vk(ev.keysym) {
            // SAFETY: MapVirtualKeyW has no preconditions.
            let scan = unsafe { MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC) } as u16;
            let flags = up | if ext { KEYEVENTF_EXTENDEDKEY } else { 0 };
            return send(&[key_input(vk, scan, flags)]);
        }
        // Latin-1 directly or Unicode keysym (0x01000000 + cp)
        let cp = match ev.keysym {
            k @ 0x20..=0xff => k,
            k if k & 0xff00_0000 == 0x0100_0000 => k & 0x00ff_ffff,
            _ => return Ok(()), // unknown keysym: ignored
        };
        let Some(c) = char::from_u32(cp) else {
            return Ok(());
        };
        let mut units = [0u16; 2];
        let units = c.encode_utf16(&mut units);
        if units.len() == 1 {
            // real key of the current layout when there is one (Ctrl shortcuts work)
            // SAFETY: VkKeyScanW has no preconditions.
            let r = unsafe { VkKeyScanW(units[0]) };
            if r != -1 && (r >> 8) & 0x6 == 0 {
                let vk = (r & 0xff) as u16;
                // SAFETY: same.
                let scan = unsafe { MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC) } as u16;
                return send(&[key_input(vk, scan, up)]);
            }
        }
        let v: Vec<INPUT> = units
            .iter()
            .map(|u| key_input(0, *u, KEYEVENTF_UNICODE | up))
            .collect();
        send(&v)
    }

    fn pointer(&mut self, ev: PointerEvent) -> Result<()> {
        crate::windesk::sync_thread_desktop();
        // RFB coordinates are relative to the captured virtual area, which is
        // exactly the 0..65535 space of MOUSEEVENTF_VIRTUALDESK
        // With a single monitor, shifts to its position in the virtual area
        let (vx, vy, vw, vh) = virtual_screen();
        let (ox, oy) = VIEW
            .lock()
            .ok()
            .and_then(|v| *v)
            .map_or((0, 0), |(x, y)| (x - vx, y - vy));
        let norm =
            |v: i32, span: i32| ((i64::from(v) * 65535) / i64::from((span - 1).max(1))) as i32;
        let mut v = vec![mouse_input(
            norm(i32::from(ev.x) + ox, vw),
            norm(i32::from(ev.y) + oy, vh),
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )];
        push_buttons(&mut v, self.buttons, ev.buttons);
        self.buttons = ev.buttons;
        send(&v)
    }

    fn motion(&mut self, dx: i16, dy: i16, buttons: u8) -> Result<()> {
        crate::windesk::sync_thread_desktop();
        let mut v = Vec::new();
        if dx != 0 || dy != 0 {
            // relative: what games that capture the mouse expect
            v.push(mouse_input(
                i32::from(dx),
                i32::from(dy),
                0,
                MOUSEEVENTF_MOVE,
            ));
        }
        push_buttons(&mut v, self.buttons, buttons);
        self.buttons = buttons;
        if v.is_empty() {
            return Ok(());
        }
        send(&v)
    }
}

/// A full screen Direct3D program, or a window that covers its monitor while
/// hiding or confining the cursor.
pub(crate) fn game_running() -> bool {
    crate::windesk::sync_thread_desktop();
    let mut state = 0;
    // SAFETY: valid out pointer.
    if unsafe { SHQueryUserNotificationState(&mut state) } == 0
        && state == QUNS_RUNNING_D3D_FULL_SCREEN
    {
        return true;
    }
    // SAFETY: every structure is initialized with its size before the call,
    // and a null window only makes the calls fail.
    unsafe {
        let window = GetForegroundWindow();
        if window.is_null() || window == GetDesktopWindow() || window == GetShellWindow() {
            return false;
        }
        let mut rect: RECT = std::mem::zeroed();
        let mut monitor: MONITORINFO = std::mem::zeroed();
        monitor.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetWindowRect(window, &mut rect) == 0
            || GetMonitorInfoW(
                MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST),
                &mut monitor,
            ) == 0
        {
            return false;
        }
        let m = monitor.rcMonitor;
        if rect.left > m.left || rect.top > m.top || rect.right < m.right || rect.bottom < m.bottom
        {
            return false;
        }
        let mut cursor: CURSORINFO = std::mem::zeroed();
        cursor.cbSize = std::mem::size_of::<CURSORINFO>() as u32;
        let hidden = GetCursorInfo(&mut cursor) != 0 && cursor.flags == 0;
        let mut clip: RECT = std::mem::zeroed();
        let (_, _, width, _) = virtual_screen();
        let confined = GetClipCursor(&mut clip) != 0 && clip.right - clip.left < width;
        hidden || confined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_table() {
        assert_eq!(keysym_to_vk(0xff0d), Some((0x0d, false)));
        assert_eq!(keysym_to_vk(0xffc9), Some((0x7b, false))); // F12
        assert_eq!(keysym_to_vk(0x61), None);
    }
}

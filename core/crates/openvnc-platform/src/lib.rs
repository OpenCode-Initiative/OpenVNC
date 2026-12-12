//! Screen capture and input injection, isolated behind traits.
//!
//! Backends:
//!
//! | OS | Capture | Input |
//! |---|---|---|
//! | Any | [`TestPattern`] (synthetic, for CI and benchmarks) | [`NullInjector`] |
//! | Windows | DXGI Desktop Duplication ([`dxgi::DxgiCapture`]), GDI `BitBlt` ([`windows::GdiCapture`]) as fallback | `SendInput` ([`windows::SendInputInjector`]) |
//! | Linux X11 | `GetImage` ([`x11::X11Capture`]) | XTest ([`x11::XTestInjector`]) |
//! | Wayland (feature `wayland`) | portal ScreenCast + PipeWire ([`wayland::WaylandCapture`]) | portal RemoteDesktop ([`wayland::PortalInjector`]) |
//! | macOS (compiled only, not tested) | CoreGraphics `CGDisplayCreateImage` ([`macos::CgCapture`]) | `CGEventPost` ([`macos::CgEventInjector`]) |
//!
//! MIT-SHM/Damage (X11) and ScreenCaptureKit (macOS) are left for later;
//! the backends copy the whole frame and the server finds the changed
//! regions by comparing tiles.

use openvnc_core::{Error, KeyEvent, PointerEvent, Rect, Result};
use openvnc_framebuffer::Framebuffer;

#[cfg(windows)]
pub mod dxgi;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windesk;
#[cfg(windows)]
pub mod windows;

#[cfg(all(unix, not(target_os = "macos")))]
pub mod x11;

#[cfg(all(unix, not(target_os = "macos"), feature = "wayland"))]
pub mod wayland;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Start of the [`Error::Unsupported`] message when the remote Ctrl+Alt+Del
/// did not happen; the server uses it to warn the operator and the tray.
pub const SAS_FAILED: &str = "Ctrl+Alt+Del not sent";

/// Source of screen frames.
pub trait ScreenCapture: Send {
    /// Current screen size.
    fn size(&self) -> (u16, u16);
    /// Copies the current frame into `fb` (same size as [`size`](Self::size)).
    /// If the screen size changed, returns `Ok(false)` without copying; the
    /// caller recreates the framebuffer.
    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool>;
    /// Backend name (for logs).
    fn name(&self) -> &'static str;
    /// Captured monitor and total monitors (default: just one).
    fn screens(&self) -> (u8, u8) {
        (0, 1)
    }
    /// Switches to capturing monitor `index` (out of range: ignored).
    /// After that, `capture` returns `Ok(false)` if the size changed.
    fn select_screen(&mut self, index: u8) -> Result<()> {
        let _ = index;
        Ok(())
    }
}

/// Target of input events.
pub trait InputInjector: Send {
    /// Key (X11 keysym).
    fn key(&mut self, ev: KeyEvent) -> Result<()>;
    /// Pointer in screen coordinates.
    fn pointer(&mut self, ev: PointerEvent) -> Result<()>;
    /// Relative mouse movement and button mask, for games that capture the
    /// mouse. Only where [`RELATIVE_MOTION`] is true.
    fn motion(&mut self, _dx: i16, _dy: i16, _buttons: u8) -> Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
pub mod loopback;

/// Does the native injector implement [`InputInjector::motion`]?
pub const RELATIVE_MOTION: bool = cfg!(windows);

/// Does a full screen program that looks like a game have the focus?
/// Detected only on Windows.
pub fn game_running() -> bool {
    #[cfg(windows)]
    return windows::game_running();
    #[cfg(not(windows))]
    false
}

/// Injector that discards everything (view only mode, tests).
#[derive(Debug, Default)]
pub struct NullInjector;

impl InputInjector for NullInjector {
    fn key(&mut self, _ev: KeyEvent) -> Result<()> {
        Ok(())
    }
    fn pointer(&mut self, _ev: PointerEvent) -> Result<()> {
        Ok(())
    }
}

/// Animated synthetic screen: fixed background, a square that moves every
/// frame and a bar that follows the received pointer. Deterministic.
#[derive(Debug)]
pub struct TestPattern {
    width: u16,
    height: u16,
    frame: u64,
    /// Frames per animation step (0 = still).
    pub speed: u32,
}

impl TestPattern {
    /// New synthetic screen.
    pub fn new(width: u16, height: u16) -> Self {
        TestPattern {
            width,
            height,
            frame: 0,
            speed: 1,
        }
    }

    /// Square position in frame `n`.
    fn square(&self, n: u64) -> Rect {
        let s = 48u16.min(self.width).min(self.height);
        let span_x = u64::from(self.width - s).max(1);
        let span_y = u64::from(self.height - s).max(1);
        let bounce = |v: u64, span: u64| {
            let p = v % (2 * span);
            (if p < span { p } else { 2 * span - p }) as u16
        };
        Rect::new(bounce(n * 4, span_x), bounce(n * 3, span_y), s, s)
    }

    fn background(fb: &mut Framebuffer) {
        let (w, h) = (fb.width(), fb.height());
        let mut row = vec![[0u8; 4]; usize::from(w)];
        for y in 0..h {
            for (x, p) in row.iter_mut().enumerate() {
                let checker = ((x / 32) + usize::from(y / 32)) % 2 == 0;
                let g = if checker { 40 } else { 56 };
                *p = [g, g, (g + 30), 255];
            }
            fb.put_rgba_row(0, y, &row);
        }
    }
}

impl ScreenCapture for TestPattern {
    fn size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        if (fb.width(), fb.height()) != (self.width, self.height) {
            return Ok(false);
        }
        Self::background(fb);
        let n = self.frame / u64::from(self.speed.max(1));
        let sq = self.square(n);
        let c = (n % 256) as u8;
        fb.fill_rect(sq, [230, c, 255 - c, 255]);
        if self.speed > 0 {
            self.frame += 1;
        }
        Ok(true)
    }

    fn name(&self) -> &'static str {
        "test-pattern"
    }
}

/// Native capture for the current OS, if any.
pub fn native_capture() -> Result<Box<dyn ScreenCapture>> {
    #[cfg(windows)]
    {
        // service helper: follows Default/Winlogon (login, UAC)
        if windesk::follow_input_desktop() {
            let inner = windows_capture()?;
            return Ok(Box::new(windesk::FollowDesktop::new(
                inner,
                windows_capture,
            )));
        }
        windows_capture()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        unix_capture()
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::CgCapture::new()?))
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err(Error::Unsupported("OS without a capture backend".into()))
    }
}

/// DXGI, with GDI as fallback.
#[cfg(windows)]
fn windows_capture() -> Result<Box<dyn ScreenCapture>> {
    // DXGI first; GDI when there is no GPU/interactive session, or with
    // OPENVNC_CAPTURE=gdi (captures the virtual area of all monitors)
    if std::env::var("OPENVNC_CAPTURE").as_deref() != Ok("gdi") {
        match dxgi::DxgiCapture::new() {
            Ok(c) => return Ok(Box::new(c)),
            Err(e) => tracing::warn!(%e, "DXGI unavailable; using GDI"),
        }
    }
    Ok(Box::new(windows::GdiCapture::new()?))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_capture() -> Result<Box<dyn ScreenCapture>> {
    if wayland_session() {
        #[cfg(feature = "wayland")]
        return Ok(Box::new(wayland::WaylandCapture::new()?));
        #[cfg(not(feature = "wayland"))]
        return Err(Error::Unsupported(
            "Wayland session: build with the feature `wayland` (portal + PipeWire)".into(),
        ));
    }
    Ok(Box::new(x11::X11Capture::new()?))
}

/// Whether the session is Wayland. `OPENVNC_CAPTURE` (`wayland` or `x11`) wins.
#[cfg(all(unix, not(target_os = "macos")))]
fn wayland_session() -> bool {
    let var = |name| std::env::var(name).ok();
    is_wayland(
        var("OPENVNC_CAPTURE").as_deref(),
        var("XDG_SESSION_TYPE").as_deref(),
        var("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()),
    )
}

/// `DISPLAY` is not considered: Wayland desktops also set it, for XWayland,
/// whose root window cannot be captured.
#[cfg(all(unix, not(target_os = "macos")))]
fn is_wayland(forced: Option<&str>, session_type: Option<&str>, wayland_display: bool) -> bool {
    match (forced, session_type) {
        (Some("wayland"), _) => true,
        (Some("x11"), _) => false,
        (_, Some("wayland")) => true,
        (_, Some("x11")) => false,
        _ => wayland_display,
    }
}

/// Directory where the backends keep state between runs (on Wayland, the
/// screen sharing permission). Call it before opening the capture; without
/// it nothing is stored.
pub fn set_state_dir(dir: &std::path::Path) {
    #[cfg(all(unix, not(target_os = "macos"), feature = "wayland"))]
    wayland::set_state_dir(dir);
    #[cfg(not(all(unix, not(target_os = "macos"), feature = "wayland")))]
    let _ = dir;
}

/// Native injector for the current OS, if any.
pub fn native_injector() -> Result<Box<dyn InputInjector>> {
    #[cfg(windows)]
    {
        Ok(Box::new(windows::SendInputInjector::new()))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if wayland_session() {
            #[cfg(feature = "wayland")]
            return Ok(Box::new(wayland::PortalInjector::new()?));
            #[cfg(not(feature = "wayland"))]
            return Err(Error::Unsupported(
                "Wayland session: build with the feature `wayland` (portal + PipeWire)".into(),
            ));
        }
        Ok(Box::new(x11::XTestInjector::new()?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::CgEventInjector::new()))
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err(Error::Unsupported("OS without an input backend".into()))
    }
}

/// Converts the RFB mask into transitions (button, pressed) since `prev`.
/// RFB buttons: 0 left, 1 middle, 2 right, 3/4 wheel.
pub fn button_changes(prev: u8, now: u8) -> impl Iterator<Item = (u8, bool)> {
    (0..8u8).filter_map(move |b| {
        let (was, is) = (prev >> b & 1 == 1, now >> b & 1 == 1);
        (was != is).then_some((b, is))
    })
}

#[allow(dead_code)]
fn unsupported<T>(what: &str) -> Result<T> {
    Err(Error::Unsupported(what.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvnc_framebuffer::DEFAULT_MAX_BYTES;

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn detects_wayland_sessions() {
        // GNOME and KDE, whatever DISPLAY says
        assert!(is_wayland(None, Some("wayland"), true));
        // a service may not have WAYLAND_DISPLAY, and the portal does not need it
        assert!(is_wayland(None, Some("wayland"), false));
        // compositor started by hand
        assert!(is_wayland(None, None, true));
        assert!(is_wayland(None, Some("tty"), true));
        assert!(!is_wayland(None, Some("x11"), true));
        assert!(!is_wayland(None, None, false));
        assert!(is_wayland(Some("wayland"), Some("x11"), false));
        assert!(!is_wayland(Some("x11"), Some("wayland"), true));
    }

    #[test]
    fn test_pattern_moves() {
        let mut tp = TestPattern::new(320, 200);
        let mut a = Framebuffer::new(320, 200, DEFAULT_MAX_BYTES).unwrap();
        let mut b = a.clone();
        assert!(tp.capture(&mut a).unwrap());
        assert!(tp.capture(&mut b).unwrap());
        assert_ne!(a.data(), b.data());
        let mut small = Framebuffer::new(10, 10, DEFAULT_MAX_BYTES).unwrap();
        assert!(!tp.capture(&mut small).unwrap());
    }

    #[test]
    fn test_pattern_static_when_speed_zero() {
        let mut tp = TestPattern::new(64, 64);
        tp.speed = 0;
        let mut a = Framebuffer::new(64, 64, DEFAULT_MAX_BYTES).unwrap();
        let mut b = a.clone();
        tp.capture(&mut a).unwrap();
        tp.capture(&mut b).unwrap();
        assert_eq!(a.data(), b.data());
    }

    #[test]
    fn buttons() {
        let v: Vec<_> = button_changes(0b001, 0b100).collect();
        assert_eq!(v, vec![(0, false), (2, true)]);
    }
}

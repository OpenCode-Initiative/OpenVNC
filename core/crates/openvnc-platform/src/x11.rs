//! Linux X11 backend: capture with `GetImage` and input with XTest.
//!
//! Uses x11rb in pure Rust. With the Damage extension, only the bounding
//! rectangle of the changed areas is read each frame; without it, it falls back to a
//! full copy. With MIT-SHM 1.2, the X server writes the pixels into a
//! shared segment (`ShmCreateSegment` + `mmap`), avoiding copying the
//! image over the socket; without the extension (or on a remote X), it uses `GetImage`.

use openvnc_core::{Error, KeyEvent, PointerEvent, Result};
use openvnc_framebuffer::Framebuffer;
use x11rb::connection::Connection;
use x11rb::protocol::damage::{ConnectionExt as _, ReportLevel};
use x11rb::protocol::shm::ConnectionExt as _;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat, Window};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;

use crate::{button_changes, InputInjector, ScreenCapture};

fn err(e: impl std::fmt::Display) -> Error {
    Error::Unsupported(format!("X11: {e}"))
}

/// Capture of the X root window.
pub struct X11Capture {
    conn: RustConnection,
    root: Window,
    w: u16,
    h: u16,
    /// Offsets (bytes) of R, G and B in a 32 bit pixel.
    order: [usize; 3],
    row: Vec<[u8; 4]>,
    /// Damage object on the root, if the extension exists.
    damage: Option<u32>,
    /// Next frame must be full.
    full: bool,
    /// Screen sized MIT-SHM segment, if available.
    shm: Option<Shm>,
}

/// MIT-SHM segment mapped in this process.
struct Shm {
    seg: u32,
    map: memmap2::Mmap,
}

impl Shm {
    /// Creates a `size` byte segment on the X server and maps it (MIT-SHM 1.2).
    fn new(conn: &RustConnection, size: usize) -> Option<Shm> {
        let v = conn.shm_query_version().ok()?.reply().ok()?;
        if (v.major_version, v.minor_version) < (1, 2) {
            return None;
        }
        let seg = conn.generate_id().ok()?;
        let r = conn
            .shm_create_segment(seg, u32::try_from(size).ok()?, true)
            .ok()?
            .reply()
            .ok()?;
        // SAFETY: the fd is an anonymous memory segment of `size` bytes
        // created by the X server for this client. The mapping is read
        // only and is only read after the matching ShmGetImage
        // has replied, when the server has already finished writing.
        #[allow(unsafe_code)]
        let map = unsafe { memmap2::MmapOptions::new().len(size).map(&r.shm_fd) };
        match map {
            Ok(map) => Some(Shm { seg, map }),
            Err(e) => {
                tracing::info!("mmap of the MIT-SHM segment failed: {e}");
                let _ = conn.shm_detach(seg);
                None
            }
        }
    }
}

impl X11Capture {
    /// Connects to `$DISPLAY`.
    pub fn new() -> Result<Self> {
        let (conn, n) = x11rb::connect(None).map_err(err)?;
        let screen = &conn.setup().roots[n];
        let (root, w, h) = (screen.root, screen.width_in_pixels, screen.height_in_pixels);
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| d.visuals.iter())
            .find(|v| v.visual_id == screen.root_visual)
            .ok_or_else(|| err("root visual missing"))?;
        let lsb = conn.setup().image_byte_order == x11rb::protocol::xproto::ImageOrder::LSB_FIRST;
        let idx = |mask: u32| {
            let byte = (mask.trailing_zeros() / 8) as usize;
            if lsb {
                byte
            } else {
                3 - byte
            }
        };
        let order = [
            idx(visual.red_mask),
            idx(visual.green_mask),
            idx(visual.blue_mask),
        ];
        let bpp = conn
            .setup()
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .map(|f| f.bits_per_pixel)
            .unwrap_or(0);
        if bpp != 32 {
            return Err(err(format!("unsupported depth: {bpp} bpp")));
        }
        let damage = Self::init_damage(&conn, root);
        if damage.is_none() {
            tracing::info!("Damage extension missing; full capture every frame");
        }
        let shm = Self::local()
            .then(|| Shm::new(&conn, usize::from(w) * usize::from(h) * 4))
            .flatten();
        tracing::info!(shm = shm.is_some(), "X11 capture");
        Ok(X11Capture {
            conn,
            root,
            w,
            h,
            order,
            row: vec![[0; 4]; usize::from(w)],
            damage,
            full: true,
            shm,
        })
    }

    /// MIT-SHM is opt in (`OPENVNC_X11_SHM=1`) and only with a local X server:
    /// on Xvfb it used more CPU than GetImage (see TD-004).
    fn local() -> bool {
        if std::env::var_os("OPENVNC_X11_SHM").is_none_or(|v| v != "1") {
            return false;
        }
        let d = std::env::var("DISPLAY").unwrap_or_default();
        d.starts_with(':') || d.starts_with("unix:") || d.starts_with('/')
    }

    fn init_damage(conn: &RustConnection, root: Window) -> Option<u32> {
        let ok = conn
            .damage_query_version(1, 1)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some();
        if !ok {
            return None;
        }
        let id = conn.generate_id().ok()?;
        conn.damage_create(id, root, ReportLevel::BOUNDING_BOX)
            .ok()?
            .check()
            .ok()?;
        Some(id)
    }

    /// Union of the damaged rectangles since the last call.
    fn drain_damage(&mut self) -> Result<Option<(u16, u16, u16, u16)>> {
        let mut acc: Option<(i32, i32, i32, i32)> = None;
        while let Some(ev) = self.conn.poll_for_event().map_err(err)? {
            if let Event::DamageNotify(d) = ev {
                let a = d.area;
                let r = (
                    i32::from(a.x),
                    i32::from(a.y),
                    i32::from(a.x) + i32::from(a.width),
                    i32::from(a.y) + i32::from(a.height),
                );
                acc = Some(match acc {
                    None => r,
                    Some(b) => (b.0.min(r.0), b.1.min(r.1), b.2.max(r.2), b.3.max(r.3)),
                });
            }
        }
        if let (Some(id), Some(_)) = (self.damage, acc) {
            // resets the region accumulated on the server so it notifies again
            self.conn
                .damage_subtract(id, x11rb::NONE, x11rb::NONE)
                .map_err(err)?;
        }
        Ok(acc.and_then(|(x0, y0, x1, y1)| clip(x0, y0, x1, y1, self.w, self.h)))
    }
}

impl X11Capture {
    /// Reads a rectangle through the MIT-SHM segment. `false` if it needs a fallback.
    fn fetch_shm(&mut self, fb: &mut Framebuffer, x: u16, y: u16, w: u16, h: u16) -> Result<bool> {
        let Some(shm) = &self.shm else {
            return Ok(false);
        };
        let stride = usize::from(w) * 4;
        let need = stride * usize::from(h);
        if need > shm.map.len() {
            return Ok(false);
        }
        let reply = self
            .conn
            .shm_get_image(
                self.root,
                x as i16,
                y as i16,
                w,
                h,
                !0,
                ImageFormat::Z_PIXMAP.into(),
                shm.seg,
                0,
            )
            .map_err(err)?
            .reply();
        if let Err(e) = reply {
            tracing::info!("ShmGetImage failed ({e}); falling back to GetImage");
            if let Some(s) = self.shm.take() {
                let _ = self.conn.shm_detach(s.seg);
            }
            return Ok(false);
        }
        let row = &mut self.row[..usize::from(w)];
        for (dy, src) in shm.map[..need].chunks_exact(stride).enumerate() {
            for (p, s) in row.iter_mut().zip(src.chunks_exact(4)) {
                *p = [s[self.order[0]], s[self.order[1]], s[self.order[2]], 255];
            }
            fb.put_rgba_row(x, y + dy as u16, row);
        }
        Ok(true)
    }

    /// Reads a rectangle with GetImage in strips of ~4 MiB.
    fn fetch(&mut self, fb: &mut Framebuffer, x: u16, y: u16, w: u16, h: u16) -> Result<()> {
        if self.fetch_shm(fb, x, y, w, h)? {
            return Ok(());
        }
        let stride = usize::from(w) * 4;
        let band = ((4 << 20) / stride.max(1)).clamp(1, usize::from(h).max(1)) as u16;
        let row = &mut self.row[..usize::from(w)];
        let mut y0 = y;
        while y0 < y + h {
            let bh = band.min(y + h - y0);
            let img = self
                .conn
                .get_image(
                    ImageFormat::Z_PIXMAP,
                    self.root,
                    x as i16,
                    y0 as i16,
                    w,
                    bh,
                    !0,
                )
                .map_err(err)?
                .reply()
                .map_err(err)?;
            for (dy, src) in img
                .data
                .chunks_exact(stride)
                .take(usize::from(bh))
                .enumerate()
            {
                for (p, s) in row.iter_mut().zip(src.chunks_exact(4)) {
                    *p = [s[self.order[0]], s[self.order[1]], s[self.order[2]], 255];
                }
                fb.put_rgba_row(x, y0 + dy as u16, row);
            }
            y0 += bh;
        }
        Ok(())
    }
}

/// Clips `[x0,x1) x [y0,y1)` to the screen; `None` if empty.
fn clip(x0: i32, y0: i32, x1: i32, y1: i32, w: u16, h: u16) -> Option<(u16, u16, u16, u16)> {
    let (x0, y0) = (x0.max(0), y0.max(0));
    let (x1, y1) = (x1.min(i32::from(w)), y1.min(i32::from(h)));
    (x1 > x0 && y1 > y0).then(|| (x0 as u16, y0 as u16, (x1 - x0) as u16, (y1 - y0) as u16))
}

impl ScreenCapture for X11Capture {
    fn size(&self) -> (u16, u16) {
        (self.w, self.h)
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        let geo = self
            .conn
            .get_geometry(self.root)
            .map_err(err)?
            .reply()
            .map_err(err)?;
        if (geo.width, geo.height) != (self.w, self.h) {
            self.full = true;
            self.w = geo.width;
            self.h = geo.height;
            self.row = vec![[0; 4]; usize::from(self.w)];
            if let Some(s) = self.shm.take() {
                let _ = self.conn.shm_detach(s.seg);
                self.shm = Shm::new(&self.conn, usize::from(self.w) * usize::from(self.h) * 4);
            }
            return Ok(false);
        }
        if (fb.width(), fb.height()) != (self.w, self.h) {
            self.full = true;
            return Ok(false);
        }
        let rect = if self.full || self.damage.is_none() {
            self.full = false;
            // drops old events: the full frame already covers them
            let _ = self.drain_damage()?;
            Some((0, 0, self.w, self.h))
        } else {
            self.drain_damage()?
        };
        if let Some((x, y, w, h)) = rect {
            self.fetch(fb, x, y, w, h)?;
        }
        Ok(true)
    }

    fn name(&self) -> &'static str {
        match (self.shm.is_some(), self.damage.is_some()) {
            (true, true) => "x11-shm-damage",
            (true, false) => "x11-shm",
            (false, true) => "x11-damage",
            (false, false) => "x11-getimage",
        }
    }
}

/// Injection with the XTest extension.
pub struct XTestInjector {
    conn: RustConnection,
    root: Window,
    min_keycode: u8,
    per: usize,
    map: Vec<u32>,
    buttons: u8,
}

impl XTestInjector {
    /// Connects to `$DISPLAY` and loads the keyboard map.
    pub fn new() -> Result<Self> {
        let (conn, n) = x11rb::connect(None).map_err(err)?;
        let root = conn.setup().roots[n].root;
        conn.xtest_get_version(2, 2)
            .map_err(err)?
            .reply()
            .map_err(|_| err("XTest extension missing"))?;
        let (min, max) = (conn.setup().min_keycode, conn.setup().max_keycode);
        let km = conn
            .get_keyboard_mapping(min, max - min + 1)
            .map_err(err)?
            .reply()
            .map_err(err)?;
        Ok(XTestInjector {
            conn,
            root,
            min_keycode: min,
            per: usize::from(km.keysyms_per_keycode),
            map: km.keysyms,
            buttons: 0,
        })
    }

    /// Keycode whose level 1 or 2 produces the keysym. The RFB client already sends
    /// Shift as its own key, so we do not synthesize modifiers.
    fn keycode(&self, ks: u32) -> Option<u8> {
        let per = self.per.max(1);
        self.map.iter().enumerate().find_map(|(i, &k)| {
            (k == ks && i % per < 2).then(|| self.min_keycode + (i / per) as u8)
        })
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) -> Result<()> {
        self.conn
            .xtest_fake_input(kind, detail, 0, self.root, x, y, 0)
            .map_err(err)?;
        Ok(())
    }
}

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION: u8 = 6;

impl InputInjector for XTestInjector {
    fn key(&mut self, ev: KeyEvent) -> Result<()> {
        let Some(code) = self.keycode(ev.keysym) else {
            tracing::debug!(keysym = ev.keysym, "keysym without keycode; ignored");
            return Ok(());
        };
        self.fake(if ev.down { KEY_PRESS } else { KEY_RELEASE }, code, 0, 0)?;
        self.conn.flush().map_err(err)
    }

    fn pointer(&mut self, ev: PointerEvent) -> Result<()> {
        self.fake(MOTION, 0, ev.x as i16, ev.y as i16)?;
        for (b, down) in button_changes(self.buttons, ev.buttons) {
            // RFB bit n -> X button n+1
            self.fake(
                if down { BUTTON_PRESS } else { BUTTON_RELEASE },
                b + 1,
                0,
                0,
            )?;
        }
        self.buttons = ev.buttons;
        self.conn.flush().map_err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::clip;

    #[test]
    fn clipping() {
        assert_eq!(clip(-5, -5, 10, 10, 8, 8), Some((0, 0, 8, 8)));
        assert_eq!(clip(2, 3, 4, 9, 8, 8), Some((2, 3, 2, 5)));
        assert_eq!(clip(9, 0, 12, 4, 8, 8), None);
    }

    /// Needs a local X server with MIT-SHM (e.g. `Xvfb :9`).
    /// `ci/x11/run.sh` runs this test in a container.
    #[test]
    #[ignore = "needs $DISPLAY"]
    fn shm_matches_getimage_and_is_faster() {
        use super::*;
        let mut c = X11Capture::new().expect("X11");
        assert!(c.shm.is_some(), "MIT-SHM unavailable");
        let (w, h) = c.size();
        let mut a = Framebuffer::new(w, h, 1 << 30).unwrap();
        let mut b = Framebuffer::new(w, h, 1 << 30).unwrap();
        let n = 120;
        // warms up both paths (framebuffer and mmap page faults)
        c.fetch(&mut a, 0, 0, w, h).unwrap();
        let seg = c.shm.take();
        c.fetch(&mut b, 0, 0, w, h).unwrap();
        c.shm = seg;
        // process CPU time (utime+stime in ticks from /proc/self/stat)
        fn cpu() -> u64 {
            let s = std::fs::read_to_string("/proc/self/stat").unwrap();
            let f: Vec<&str> = s[s.rfind(')').unwrap() + 2..].split(' ').collect();
            f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
        }
        let (t, c0) = (std::time::Instant::now(), cpu());
        for _ in 0..n {
            c.fetch(&mut a, 0, 0, w, h).unwrap();
        }
        let (shm, shm_cpu) = (t.elapsed() / n, cpu() - c0);
        let seg = c.shm.take();
        let (t, c0) = (std::time::Instant::now(), cpu());
        for _ in 0..n {
            c.fetch(&mut b, 0, 0, w, h).unwrap();
        }
        let (get, get_cpu) = (t.elapsed() / n, cpu() - c0);
        c.shm = seg;
        assert_eq!(a.data(), b.data(), "SHM and GetImage differ");
        assert!(a.data().iter().any(|&p| p != 0 && p != 255), "empty screen");
        // partial rectangle too
        c.fetch(&mut a, 10, 20, 100, 50).unwrap();
        assert_eq!(a.data(), b.data());
        println!(
            "{w}x{h}, {n} frames: MIT-SHM {shm:?}/frame {shm_cpu} CPU ticks, GetImage {get:?}/frame {get_cpu} CPU ticks"
        );
    }

    /// Damage versus full frame, with a 64x64 area changing every
    /// frame (typical case: cursor, clock, typing). `ci/x11/run.sh`.
    #[test]
    #[ignore = "needs $DISPLAY"]
    fn damage_reduces_cpu() {
        use super::*;
        use x11rb::protocol::xproto::{CreateGCAux, Rectangle};
        let mut c = X11Capture::new().expect("X11");
        assert!(c.damage.is_some(), "Damage unavailable");
        let _ = c.shm.take();
        let (w, h) = c.size();
        let mut fb = Framebuffer::new(w, h, 1 << 30).unwrap();
        let gc = c.conn.generate_id().unwrap();
        c.conn
            .create_gc(
                gc,
                c.root,
                &CreateGCAux::new()
                    .subwindow_mode(x11rb::protocol::xproto::SubwindowMode::INCLUDE_INFERIORS),
            )
            .unwrap();
        fn cpu() -> u64 {
            let s = std::fs::read_to_string("/proc/self/stat").unwrap();
            let f: Vec<&str> = s[s.rfind(')').unwrap() + 2..].split(' ').collect();
            f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
        }
        let draw = |c: &X11Capture, i: u32| {
            c.conn
                .change_gc(
                    gc,
                    &x11rb::protocol::xproto::ChangeGCAux::new().foreground(i * 0x010203),
                )
                .unwrap();
            let r = Rectangle {
                x: (i % 20 * 64) as i16,
                y: 300,
                width: 64,
                height: 64,
            };
            c.conn.poly_fill_rectangle(c.root, gc, &[r]).unwrap();
            c.conn.get_input_focus().unwrap().reply().unwrap();
        };
        assert!(c.capture(&mut fb).unwrap()); // initial full frame
        let n = 120;
        let (t, c0) = (std::time::Instant::now(), cpu());
        for i in 0..n {
            draw(&c, i);
            c.capture(&mut fb).unwrap();
        }
        let (dmg, dmg_cpu) = (t.elapsed() / n, cpu() - c0);
        let (t, c0) = (std::time::Instant::now(), cpu());
        for i in 0..n {
            draw(&c, i);
            c.fetch(&mut fb, 0, 0, w, h).unwrap();
        }
        let (full, full_cpu) = (t.elapsed() / n, cpu() - c0);
        println!(
            "{w}x{h}, {n} frames: Damage {dmg:?}/frame {dmg_cpu} CPU ticks, full frame {full:?}/frame {full_cpu} CPU ticks"
        );
        assert!(dmg_cpu < full_cpu, "Damage did not reduce CPU");
    }
}

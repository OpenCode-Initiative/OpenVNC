//! Turns desktop effects off while an optimized session is open (Windows).
//!
//! Wallpaper, animations and shadows make the screen change more and compress
//! worse. Nothing is written to the user profile: the settings are changed in
//! memory only, restored when the last optimized session ends and, if the host
//! is killed before that, at the next sign-in.

use std::sync::Mutex;

/// Open sessions that want the effects off, and what to restore.
static STATE: Mutex<(usize, Option<imp::Saved>)> = Mutex::new((0, None));

/// Keeps the effects off until dropped.
#[derive(Debug)]
pub struct Hold(());

/// Turns the effects off (shared by all optimized sessions).
pub fn hold() -> Hold {
    let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    s.0 += 1;
    if s.0 == 1 {
        s.1 = as_user(imp::off);
    }
    Hold(())
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
        s.0 -= 1;
        if s.0 == 0 {
            if let Some(saved) = s.1.take() {
                as_user(|| imp::restore(&saved));
            }
        }
    }
}

/// The settings belong to the signed-in user, not to the service account.
fn as_user<T>(f: impl FnOnce() -> T) -> Option<T> {
    crate::userctx::FileUser::for_connection()
        .run(f)
        .map_err(|e| tracing::debug!("desktop effects unchanged: {e}"))
        .ok()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, ANIMATIONINFO, SPI_GETANIMATION, SPI_GETCLIENTAREAANIMATION,
        SPI_GETDESKWALLPAPER, SPI_GETDRAGFULLWINDOWS, SPI_GETDROPSHADOW, SPI_SETANIMATION,
        SPI_SETCLIENTAREAANIMATION, SPI_SETDESKWALLPAPER, SPI_SETDRAGFULLWINDOWS,
        SPI_SETDROPSHADOW,
    };

    pub struct Saved {
        wallpaper: Vec<u16>,
        client_animation: i32,
        drag_full: i32,
        drop_shadow: i32,
        minimize_animation: i32,
    }

    /// `false` when Windows refuses the call.
    fn spi(action: u32, param: u32, data: *mut c_void) -> bool {
        // SAFETY: each caller passes the buffer type that `action` documents.
        // No flags: the user profile is not written.
        unsafe { SystemParametersInfoW(action, param, data, 0) != 0 }
    }

    fn get(action: u32) -> i32 {
        let mut v = 0i32;
        spi(action, 0, std::ptr::addr_of_mut!(v).cast());
        v
    }

    fn animation(on: Option<i32>) -> i32 {
        let size = std::mem::size_of::<ANIMATIONINFO>() as u32;
        let mut info = ANIMATIONINFO {
            cbSize: size,
            iMinAnimate: on.unwrap_or(0),
        };
        let action = if on.is_some() {
            SPI_SETANIMATION
        } else {
            SPI_GETANIMATION
        };
        spi(action, size, std::ptr::addr_of_mut!(info).cast());
        info.iMinAnimate
    }

    fn apply(client_animation: i32, drag_full: i32, drop_shadow: i32, minimize: i32) {
        // these two take the value itself in the pointer argument
        spi(
            SPI_SETCLIENTAREAANIMATION,
            0,
            client_animation as usize as *mut c_void,
        );
        spi(SPI_SETDROPSHADOW, 0, drop_shadow as usize as *mut c_void);
        spi(SPI_SETDRAGFULLWINDOWS, drag_full as u32, null_mut());
        animation(Some(minimize));
    }

    fn set_wallpaper(path: &mut [u16]) {
        spi(SPI_SETDESKWALLPAPER, 0, path.as_mut_ptr().cast());
    }

    pub fn off() -> Saved {
        let mut wallpaper = vec![0u16; 520];
        if !spi(
            SPI_GETDESKWALLPAPER,
            wallpaper.len() as u32,
            wallpaper.as_mut_ptr().cast(),
        ) {
            wallpaper[0] = 0;
        }
        let saved = Saved {
            wallpaper,
            client_animation: get(SPI_GETCLIENTAREAANIMATION),
            drag_full: get(SPI_GETDRAGFULLWINDOWS),
            drop_shadow: get(SPI_GETDROPSHADOW),
            minimize_animation: animation(None),
        };
        apply(0, 0, 0, 0);
        // only remove a wallpaper that can be put back
        if saved.wallpaper[0] != 0 {
            set_wallpaper(&mut [0]);
        }
        saved
    }

    pub fn restore(s: &Saved) {
        apply(
            s.client_animation,
            s.drag_full,
            s.drop_shadow,
            s.minimize_animation,
        );
        if s.wallpaper[0] != 0 {
            set_wallpaper(&mut s.wallpaper.clone());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct Saved;

    pub fn off() -> Saved {
        Saved
    }

    pub fn restore(_: &Saved) {}
}

//! Android app: reuses the whole desktop client GUI (`clients/desktop`)
//! and wires up the virtual mouse and the system keyboard.

// `unused_attributes`: the desktop main.rs `#![windows_subsystem]` only
// applies at the crate root, and here it is a module
#[allow(dead_code, unused_imports, unused_attributes)]
#[path = "../../desktop/src/main.rs"]
mod desktop;
// the desktop modules use `crate::explorer` and `crate::transfer`
#[allow(unused_imports)]
use desktop::{explorer, transfer};

/// Entry point called by `android-activity` (NativeActivity).
#[cfg(target_os = "android")]
// `no_mangle` counts as unsafe_code: the symbol must have exactly this
// name for android-activity to find it, and no other symbol uses it
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    // known_hosts and downloads go to the app's private folder
    if let Some(p) = app.internal_data_path() {
        std::env::set_var("HOME", &p);
        std::env::set_var("USERPROFILE", &p);
    }
    let _ = tracing_subscriber::fmt().with_ansi(false).try_init();

    let kb = app.clone();
    let opts = eframe::NativeOptions {
        android_app: Some(app),
        // OpenGL ES works on any phone GPU (and in the emulator)
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let mut shown = false;
    let hook = Box::new(move |ctx: &eframe::egui::Context| {
        let want = desktop::wants_soft_keyboard(ctx);
        if want != shown {
            shown = want;
            if want {
                kb.show_soft_input(true);
            } else {
                kb.hide_soft_input(true);
            }
        }
        // area free of the system bars (pixels) -> insets in points;
        // reads the current window size every frame (it changes on rotation)
        let r = kb.content_rect();
        let (w, h) = kb
            .native_window()
            .map(|w| (w.width(), w.height()))
            .unwrap_or((0, 0));
        let ppp = ctx.pixels_per_point().max(0.1);
        let px = |v: i32| v.max(0) as f32 / ppp;
        // empty rectangle or one from another orientation (not updated yet): no insets
        if w <= 0 || h <= 0 || r.right <= r.left || r.bottom <= r.top || r.right > w || r.bottom > h
        {
            return [0.0; 4];
        }
        [px(r.top), px(h - r.bottom), px(r.left), px(w - r.right)]
    });
    if let Err(e) = desktop::run_mobile(opts, hook) {
        tracing::error!("OpenVNC: {e}");
    }
}

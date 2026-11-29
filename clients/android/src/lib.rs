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

/// Connection link (`openvnc://enroll?...`) that opened the app, if any.
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
fn launch_link(app: &winit::platform::android::activity::AndroidApp) -> Option<String> {
    use jni::objects::{JObject, JString};

    /// `Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY`
    const FROM_HISTORY: i32 = 0x0010_0000;

    // SAFETY: `vm_as_ptr` is the JavaVM of this process, valid while it runs
    let vm = unsafe { jni::JavaVM::from_raw(app.vm_as_ptr().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    // SAFETY: `activity_as_ptr` is a reference to the running Activity, owned
    // by android-activity; `JObject` does not delete it when dropped
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };
    let link = env.with_local_frame(8, |env| -> jni::errors::Result<Option<String>> {
        let intent = env
            .call_method(&activity, "getIntent", "()Landroid/content/Intent;", &[])?
            .l()?;
        // reopening from the recent apps list must not import the link again
        if intent.is_null()
            || env.call_method(&intent, "getFlags", "()I", &[])?.i()? & FROM_HISTORY != 0
        {
            return Ok(None);
        }
        let data = env
            .call_method(&intent, "getDataString", "()Ljava/lang/String;", &[])?
            .l()?;
        if data.is_null() {
            return Ok(None);
        }
        let data = JString::from(data);
        let text: String = env.get_string(&data)?.into();
        Ok(Some(text))
    });
    if link.is_err() {
        let _ = env.exception_clear();
    }
    link.ok().flatten()
}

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

    let link = launch_link(&app);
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
                // not "implicit": Android ignores implicit requests in
                // landscape, where the remote screen is usually used
                kb.show_soft_input(false);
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
    if let Err(e) = desktop::run_mobile(opts, hook, link) {
        tracing::error!("OpenVNC: {e}");
    }
}

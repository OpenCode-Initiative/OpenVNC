//! Locks the local mouse and keyboard during remote access.
//!
//! On Windows it uses low-level hooks (WH_KEYBOARD_LL and WH_MOUSE_LL) that
//! drop physical events and let only injected ones through (OpenVNC's own,
//! via SendInput). It does not use BlockInput, which would block injection.
//! Ctrl+Alt+Del (Secure Attention Sequence) is never blocked by the system,
//! so the local user can always take the machine back.
//!
//! Release is guaranteed by [`Hold`]: when it is dropped (end of session,
//! dropped connection, panic or normal process exit) the counter goes down
//! and, at zero, the hooks are removed. If the process dies, the system
//! removes the hooks along with the thread.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// With no client traffic for this long, the lock is released.
pub const IDLE_RELEASE: Duration = Duration::from_secs(10);

/// Lock implementation (swappable in tests).
pub trait LockBackend: Send {
    /// Turns the lock on.
    fn engage(&mut self) -> Result<(), String>;
    /// Turns the lock off (idempotent).
    fn release(&mut self);
}

struct State {
    backend: Box<dyn LockBackend>,
    holders: usize,
}

/// Count of sessions that requested the lock.
pub struct Manager {
    st: Mutex<State>,
}

impl Manager {
    /// Creates with a backend.
    pub fn new(backend: Box<dyn LockBackend>) -> Arc<Self> {
        Arc::new(Manager {
            st: Mutex::new(State {
                backend,
                holders: 0,
            }),
        })
    }

    /// Requests the lock; released when the `Hold` drops.
    pub fn acquire(this: &Arc<Self>) -> Result<Hold, String> {
        let mut st = this.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.holders == 0 {
            st.backend.engage()?;
        }
        st.holders += 1;
        Ok(Hold { m: this.clone() })
    }

    /// How many sessions hold the lock.
    #[cfg(test)]
    pub fn holders(&self) -> usize {
        self.st.lock().unwrap_or_else(|e| e.into_inner()).holders
    }
}

/// Lock ownership by a session.
pub struct Hold {
    m: Arc<Manager>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut st = self.m.st.lock().unwrap_or_else(|e| e.into_inner());
        st.holders = st.holders.saturating_sub(1);
        if st.holders == 0 {
            st.backend.release();
        }
    }
}

/// Global manager with the platform backend.
pub fn global() -> &'static Arc<Manager> {
    static G: OnceLock<Arc<Manager>> = OnceLock::new();
    G.get_or_init(|| Manager::new(platform()))
}

/// Idle release deadline.
pub fn idle_deadline(last_seen: Instant) -> Instant {
    last_seen + IDLE_RELEASE
}

/// Idle time expired.
#[cfg(test)]
pub fn idle_expired(last_seen: Instant, now: Instant) -> bool {
    now >= idle_deadline(last_seen)
}

#[cfg(not(windows))]
fn platform() -> Box<dyn LockBackend> {
    struct Unsupported;
    impl LockBackend for Unsupported {
        fn engage(&mut self) -> Result<(), String> {
            Err("not supported on this system".into())
        }
        fn release(&mut self) {}
    }
    Box::new(Unsupported)
}

#[cfg(windows)]
fn platform() -> Box<dyn LockBackend> {
    Box::new(win::Hooks::default())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use super::LockBackend;
    use std::sync::mpsc;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    #[derive(Default)]
    pub struct Hooks {
        th: Option<(isize, std::thread::JoinHandle<()>)>,
    }

    unsafe extern "system" fn kb(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        if code == HC_ACTION as i32 {
            let k = &*(l as *const KBDLLHOOKSTRUCT);
            if k.flags & LLKHF_INJECTED == 0 {
                return 1;
            }
        }
        CallNextHookEx(std::ptr::null_mut(), code, w, l)
    }

    unsafe extern "system" fn ms(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        if code == HC_ACTION as i32 {
            let m = &*(l as *const MSLLHOOKSTRUCT);
            if m.flags & LLMHF_INJECTED == 0 {
                return 1;
            }
        }
        CallNextHookEx(std::ptr::null_mut(), code, w, l)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    impl LockBackend for Hooks {
        fn engage(&mut self) -> Result<(), String> {
            if self.th.is_some() {
                return Ok(());
            }
            let (tx, rx) = mpsc::channel::<Result<isize, String>>();
            // SAFETY: the hooks, window and message loop all live on this new thread, which removes the hooks and destroys the window before it returns; the strings outlive the calls.
            let th = std::thread::spawn(move || unsafe {
                let hk = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb), std::ptr::null_mut(), 0);
                let hm = SetWindowsHookExW(WH_MOUSE_LL, Some(ms), std::ptr::null_mut(), 0);
                if hk.is_null() || hm.is_null() {
                    if !hk.is_null() {
                        UnhookWindowsHookEx(hk);
                    }
                    if !hm.is_null() {
                        UnhookWindowsHookEx(hm);
                    }
                    let _ = tx.send(Err("failed to install the input hooks".into()));
                    return;
                }
                // notice on the remote machine's screen
                let cls = wide("STATIC");
                let txt = wide(
                    "  Mouse and keyboard locked by remote access (OpenVNC).  \
                     Ctrl+Alt+Del always works.",
                );
                let hwnd: HWND = CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    cls.as_ptr(),
                    txt.as_ptr(),
                    WS_POPUP | WS_VISIBLE | WS_BORDER | 0x0001 | 0x0200, /* SS_CENTER | SS_CENTERIMAGE */
                    20,
                    20,
                    640,
                    40,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                );
                let _ = tx.send(Ok(hwnd as isize));
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    if msg.message == WM_APP {
                        break;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                UnhookWindowsHookEx(hk);
                UnhookWindowsHookEx(hm);
                if !hwnd.is_null() {
                    DestroyWindow(hwnd);
                }
            });
            match rx.recv() {
                Ok(Ok(h)) => {
                    self.th = Some((h, th));
                    Ok(())
                }
                Ok(Err(e)) => {
                    let _ = th.join();
                    Err(e)
                }
                Err(_) => Err("lock thread ended".into()),
            }
        }

        fn release(&mut self) {
            if let Some((h, th)) = self.th.take() {
                // SAFETY: h is the window created by the lock thread; a stale handle only makes the call return 0.
                let tid = unsafe { GetWindowThreadProcessId(h as HWND, std::ptr::null_mut()) };
                // with no window, the id is 0: use the thread id from the handle
                let tid = if tid != 0 {
                    tid
                } else {
                    use std::os::windows::io::AsRawHandle;
                    // SAFETY: the raw handle belongs to th, which is still alive here.
                    unsafe { thread_id(th.as_raw_handle()) }
                };
                // SAFETY: posting a message to a thread id has no memory effects; an invalid id only fails.
                unsafe {
                    PostThreadMessageW(tid, WM_APP, 0, 0);
                }
                let _ = th.join();
            }
        }
    }

    impl Drop for Hooks {
        fn drop(&mut self) {
            self.release();
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetThreadId(h: *mut core::ffi::c_void) -> u32;
    }

    unsafe fn thread_id(h: *mut core::ffi::c_void) -> u32 {
        GetThreadId(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Count {
        on: AtomicUsize,
        off: AtomicUsize,
    }

    struct Mock(Arc<Count>, bool);

    impl LockBackend for Mock {
        fn engage(&mut self) -> Result<(), String> {
            if self.1 {
                return Err("failed".into());
            }
            self.0.on.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn release(&mut self) {
            self.0.off.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn releases_on_drop() {
        let c = Arc::new(Count::default());
        let m = Manager::new(Box::new(Mock(c.clone(), false)));
        let a = Manager::acquire(&m).unwrap();
        let b = Manager::acquire(&m).unwrap();
        assert_eq!(c.on.load(Ordering::SeqCst), 1);
        assert_eq!(m.holders(), 2);
        drop(a);
        assert_eq!(c.off.load(Ordering::SeqCst), 0);
        drop(b);
        assert_eq!(c.off.load(Ordering::SeqCst), 1);
        assert_eq!(m.holders(), 0);
    }

    #[test]
    fn releases_on_panic() {
        let c = Arc::new(Count::default());
        let m = Manager::new(Box::new(Mock(c.clone(), false)));
        let m2 = m.clone();
        let r = std::thread::spawn(move || {
            let _h = Manager::acquire(&m2).unwrap();
            panic!("session dropped");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(c.off.load(Ordering::SeqCst), 1);
        assert_eq!(m.holders(), 0);
    }

    #[test]
    fn failure_does_not_count() {
        let c = Arc::new(Count::default());
        let m = Manager::new(Box::new(Mock(c, true)));
        assert!(Manager::acquire(&m).is_err());
        assert_eq!(m.holders(), 0);
    }

    #[test]
    fn idle() {
        let t = Instant::now();
        assert!(!idle_expired(t, t + Duration::from_secs(9)));
        assert!(idle_expired(t, t + IDLE_RELEASE));
        // simulates the session loop: with no traffic, the lock drops on time
        let c = Arc::new(Count::default());
        let m = Manager::new(Box::new(Mock(c.clone(), false)));
        let mut hold = Some(Manager::acquire(&m).unwrap());
        let now = t + Duration::from_secs(11);
        if idle_expired(t, now) {
            hold.take();
        }
        assert!(hold.is_none());
        assert_eq!(c.off.load(Ordering::SeqCst), 1);
    }
}

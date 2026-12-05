//! Windows tray icon (`--tray`): shows the port and connected clients and
//! offers shortcuts to the client, the settings, sending files and stopping
//! the server. It also asks the local user whether to accept a connection
//! (`ask_before_accept`).
//!
//! In Windows service mode there are two roles: the helper (SYSTEM, no
//! UI) asks through the user's tray via [`crate::trayipc`]; the agent
//! (`--tray-agent`, user token) shows the icon, the menus and the prompts,
//! and reads the file to send with its own token.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

/// Connected clients (updated by the accept loops).
pub static CLIENTS: AtomicUsize = AtomicUsize::new(0);

struct Info {
    port: u16,
    name: String,
    /// There is an admin password: stopping requires the settings app.
    #[cfg_attr(not(windows), allow(dead_code))]
    admin: bool,
}
static INFO: OnceLock<Info> = OnceLock::new();
/// This process is the service mode tray agent.
static AGENT: AtomicBool = AtomicBool::new(false);
/// This process is the SYSTEM helper: prompts go through the pipe.
static HELPER: AtomicBool = AtomicBool::new(false);

/// Marks the process as the SYSTEM helper (no UI of its own).
pub fn set_helper_mode() {
    HELPER.store(true, Ordering::Relaxed);
}

#[cfg(windows)]
fn is_agent() -> bool {
    AGENT.load(Ordering::Relaxed)
}

/// Tray agent: user interface connected to the helper through the pipe.
#[cfg(windows)]
pub fn run_agent_ui() -> Result<(), String> {
    AGENT.store(true, Ordering::Relaxed);
    imp::run()
}

/// Agent prompt (text already sanitized) with the usual deadline.
#[cfg(windows)]
pub fn ask_dialog(label: &str) -> bool {
    imp::ask(label, ASK_TIMEOUT)
}

/// Server notice (text already sanitized), no reply.
#[cfg(windows)]
pub fn notice_dialog(text: &str) {
    imp::notice(text)
}

/// Sending enabled (in the agent, according to the helper).
#[cfg(windows)]
fn send_enabled() -> bool {
    if is_agent() {
        crate::trayipc::remote_status().is_some_and(|s| s.send)
    } else {
        crate::files::sending_enabled()
    }
}

/// Time for the local user to answer; with no answer, the connection is denied.
const ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the tray thread.
pub fn spawn(port: u16, name: String, admin: bool) {
    let _ = INFO.set(Info { port, name, admin });
    std::thread::Builder::new()
        .name("tray".into())
        .spawn(|| {
            if let Err(e) = imp::run() {
                tracing::warn!("tray unavailable: {e}");
            }
        })
        .ok();
}

fn tooltip() -> String {
    #[cfg(windows)]
    if AGENT.load(Ordering::Relaxed) {
        return match crate::trayipc::remote_status() {
            Some(s) => status_text(&s.name, s.port, s.clients as usize),
            None => "OpenVNC Server: waiting for the service".to_string(),
        };
    }
    let (name, port) = INFO
        .get()
        .map(|i| (i.name.as_str(), i.port))
        .unwrap_or(("", 0));
    status_text(name, port, CLIENTS.load(Ordering::Relaxed))
}

fn status_text(name: &str, port: u16, clients: usize) -> String {
    let c = match clients {
        0 => "no clients".to_string(),
        1 => "1 client connected".to_string(),
        n => format!("{n} clients connected"),
    };
    format!("OpenVNC Server ({name}), port {port}: {c}")
}

/// Text for who is asking for access: `user from ip:port`, or just the peer
/// when there is no named user (single password or unnamed device).
pub fn who_label(user: &str, peer: &str) -> String {
    let u = user.trim();
    if u.is_empty() || u == crate::config::REMOTE_USER {
        peer.to_string()
    } else {
        // limits length and strips control chars (text comes from the client)
        let u: String = u.chars().filter(|c| !c.is_control()).take(64).collect();
        format!("{u} from {peer}")
    }
}

/// Reason sent to a client without a password when nobody can approve it.
pub const NOBODY_TO_APPROVE: &str =
    "Nobody is signed in on this computer to approve the connection. Use the password.";

/// Can a local approval be asked now? In service mode only while the
/// user's tray is connected; otherwise a window is opened when needed.
pub fn can_ask() -> bool {
    if HELPER.load(Ordering::Relaxed) {
        return crate::trayipc::ASKS
            .lock()
            .map(|a| a.alive())
            .unwrap_or(false);
    }
    true
}

/// Asks the local user whether to accept the connection from `peer`. Denies
/// if nobody answers within 30 s or if there is no way to ask.
pub async fn ask_accept(peer: &str) -> bool {
    if HELPER.load(Ordering::Relaxed) {
        // SYSTEM helper: never opens a window; asks the user's tray
        return crate::trayipc::ask_with(&crate::trayipc::ASKS, peer, ASK_TIMEOUT).await;
    }
    let peer = peer.to_string();
    let task = tokio::task::spawn_blocking(move || imp::ask(&peer, ASK_TIMEOUT));
    matches!(task.await, Ok(true))
}

/// Approved sessions in progress, by IP and authenticated identity. The
/// client opens two connections (RFB screen and native file channel); with
/// this the local user approves only once: the second connection from the
/// same IP and identity reuses the approval while the first one is open.
/// Unauthenticated sessions never go in here: their second connection
/// reuses only an answer given in the last `ANON_WINDOW`.
static APPROVED: std::sync::Mutex<Vec<(std::net::IpAddr, String, usize)>> =
    std::sync::Mutex::new(Vec::new());
/// IPs with a prompt open on screen (at most one per IP).
static PENDING: std::sync::Mutex<Vec<std::net::IpAddr>> = std::sync::Mutex::new(Vec::new());
/// Prompts open at the same time; above that, refuses right away.
const MAX_PENDING: usize = 3;

/// How long an answer about an unauthenticated client also covers its
/// second connection (the client opens both right away).
const ANON_WINDOW: Duration = Duration::from_secs(10);

/// Last answer per IP for unauthenticated clients: (ip, when, allowed).
static ANON: std::sync::Mutex<Vec<(std::net::IpAddr, std::time::Instant, bool)>> =
    std::sync::Mutex::new(Vec::new());

/// Refusals per IP; a refusal ends every approved session from that IP
/// (answering No means no access at all, not only for that connection).
static DENIED: std::sync::Mutex<Vec<(std::net::IpAddr, u64)>> = std::sync::Mutex::new(Vec::new());

fn denials(ip: std::net::IpAddr) -> u64 {
    DENIED
        .lock()
        .ok()
        .and_then(|v| v.iter().find(|(a, _)| *a == ip).map(|(_, n)| *n))
        .unwrap_or(0)
}

fn deny(ip: std::net::IpAddr) {
    if let Ok(mut v) = DENIED.lock() {
        match v.iter_mut().find(|(a, _)| *a == ip) {
            Some(e) => e.1 += 1,
            None => v.push((ip, 1)),
        }
    }
}

/// Recent answer for an unauthenticated client at `ip`.
fn anon_answer(ip: std::net::IpAddr) -> Option<bool> {
    let v = ANON.lock().ok()?;
    v.iter()
        .find(|(a, t, _)| *a == ip && t.elapsed() < ANON_WINDOW)
        .map(|(_, _, ok)| *ok)
}

fn anon_record(ip: std::net::IpAddr, ok: bool) {
    if let Ok(mut v) = ANON.lock() {
        v.retain(|(a, t, _)| *a != ip && t.elapsed() < ANON_WINDOW);
        v.push((ip, std::time::Instant::now(), ok));
    }
}

/// How long a session ticket can be redeemed.
const TICKET_TTL: Duration = Duration::from_secs(10);
/// Tickets waiting to be redeemed: (ticket, ip, issued).
type Ticket = [u8; openvnc_codecs::encoding::TICKET_LEN];
static TICKETS: std::sync::Mutex<Vec<(Ticket, std::net::IpAddr, std::time::Instant)>> =
    std::sync::Mutex::new(Vec::new());

/// Issues a single-use ticket for the native channel of an approved
/// session from `ip` (handed over the TLS RFB session).
pub fn issue_ticket(ip: std::net::IpAddr) -> Option<Ticket> {
    let mut t: Ticket = [0; openvnc_codecs::encoding::TICKET_LEN];
    getrandom::getrandom(&mut t).ok()?;
    let mut v = TICKETS.lock().ok()?;
    v.retain(|(_, _, at)| at.elapsed() < TICKET_TTL);
    // bounded: a client only needs one at a time
    if v.len() >= 64 {
        v.remove(0);
    }
    v.push((t, ip, std::time::Instant::now()));
    Some(t)
}

/// Redeems a ticket: valid once, within `TICKET_TTL`, from the same IP it
/// was issued to. The approval it carries ends with the same refusals.
pub fn redeem_ticket(ip: std::net::IpAddr, secret: &[u8]) -> Option<Approval> {
    let mut v = TICKETS.lock().ok()?;
    v.retain(|(_, _, at)| at.elapsed() < TICKET_TTL);
    // constant time per entry: the comparison does not leak the ticket
    let i = v.iter().position(|(t, a, _)| {
        secret.len() == t.len()
            && t.iter().zip(secret).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
            && *a == ip
    })?;
    v.remove(i);
    drop(v);
    Some(Approval::new(None, Some(ip)))
}

/// Approval valid while the session exists.
pub struct Approval(
    Option<(std::net::IpAddr, String)>,
    Option<(std::net::IpAddr, u64)>,
);

impl Approval {
    fn new(key: Option<(std::net::IpAddr, String)>, ip: Option<std::net::IpAddr>) -> Self {
        Approval(key, ip.map(|ip| (ip, denials(ip))))
    }

    /// The local user refused a later connection from the same IP: this
    /// session must end too.
    pub fn revoked(&self) -> bool {
        self.1.is_some_and(|(ip, n)| denials(ip) > n)
    }
}

impl Drop for Approval {
    fn drop(&mut self) {
        if let (Some((ip, id)), Ok(mut v)) = (self.0.take(), APPROVED.lock()) {
            if let Some(i) = v.iter().position(|(a, u, _)| *a == ip && *u == id) {
                v[i].2 -= 1;
                if v[i].2 == 0 {
                    v.remove(i);
                }
            }
        }
    }
}

fn hold(ip: std::net::IpAddr, id: String) -> Approval {
    if let Ok(mut v) = APPROVED.lock() {
        match v.iter_mut().find(|(a, u, _)| *a == ip && *u == id) {
            Some(e) => e.2 += 1,
            None => v.push((ip, id.clone(), 1)),
        }
    }
    Approval::new(Some((ip, id)), Some(ip))
}

/// Identity used to match sessions: user without surrounding spaces; single
/// password (no named user) becomes "".
fn identity(user: &str) -> String {
    let u = user.trim();
    if u == crate::config::REMOTE_USER {
        String::new()
    } else {
        u.to_string()
    }
}

fn approved(ip: std::net::IpAddr, id: &str) -> bool {
    APPROVED
        .lock()
        .map(|v| v.iter().any(|(a, u, n)| *a == ip && u == id && *n > 0))
        .unwrap_or(false)
}

/// Reserves the IP's prompt slot; releases it on drop.
struct PendingSlot(std::net::IpAddr);

impl Drop for PendingSlot {
    fn drop(&mut self) {
        if let Ok(mut v) = PENDING.lock() {
            if let Some(i) = v.iter().position(|a| *a == self.0) {
                v.remove(i);
            }
        }
    }
}

enum Reserve {
    Ok(PendingSlot),
    /// There is already a prompt open for this IP.
    Busy,
    /// Too many prompts open.
    Full,
}

fn reserve(ip: std::net::IpAddr) -> Reserve {
    let Ok(mut v) = PENDING.lock() else {
        return Reserve::Full;
    };
    if v.contains(&ip) {
        return Reserve::Busy;
    }
    if v.len() >= MAX_PENDING {
        return Reserve::Full;
    }
    v.push(ip);
    Reserve::Ok(PendingSlot(ip))
}

/// Prompt text: always shows the address and the user (or the lack of
/// one).
fn prompt_label(user: &str, peer: &str, authenticated: bool) -> String {
    let base = who_label(user, peer);
    if !authenticated {
        format!("{base} (NO authentication)")
    } else if identity(user).is_empty() {
        format!("{base} (server password, no user)")
    } else {
        base
    }
}

/// Like `ask_accept`, but without asking again if there is already an
/// approved session from the same IP and authenticated identity. `None` =
/// refused.
pub async fn ask_once(user: &str, peer: &str, authenticated: bool) -> Option<Approval> {
    let label = prompt_label(user, peer, authenticated);
    let Some(ip) = crate::lockout::peer_ip(peer) else {
        return ask_accept(&label).await.then(|| Approval::new(None, None));
    };
    let id = identity(user);
    let deadline = tokio::time::Instant::now() + ASK_TIMEOUT + Duration::from_secs(5);
    let slot = loop {
        if authenticated && approved(ip, &id) {
            return Some(hold(ip, id));
        }
        // the other connection of the same client was just answered
        if !authenticated {
            match anon_answer(ip) {
                Some(true) => return Some(Approval::new(None, Some(ip))),
                Some(false) => return None,
                None => {}
            }
        }
        match reserve(ip) {
            Reserve::Ok(s) => break s,
            Reserve::Full => {
                tracing::warn!(peer, "too many pending prompts; refused");
                return None;
            }
            // another connection from the same IP is asking: wait for the
            // answer and only then decide (reuse it if it is the same identity)
            Reserve::Busy => {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };
    let ok = ask_accept(&label).await;
    if !authenticated {
        anon_record(ip, ok);
    }
    if !ok {
        // No ends everything already open from this IP as well
        deny(ip);
    }
    drop(slot);
    match (ok, authenticated) {
        (true, true) => Some(hold(ip, id)),
        (true, false) => Some(Approval::new(None, Some(ip))),
        (false, _) => None,
    }
}

// Win32 FFI (Shell_NotifyIcon, menus, MessageBox and file dialog)
#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::{is_agent, send_enabled, tooltip, INFO};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
        NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const WM_TRAY: u32 = WM_APP + 1;
    const ID_CLIENT: usize = 1;
    const ID_CONFIG: usize = 2;
    const ID_SEND: usize = 3;
    const ID_EXIT: usize = 4;
    static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
    static ASK_SEQ: AtomicU64 = AtomicU64::new(0);

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Icon drawn in code (32x32 BGRA): rounded blue square with a white
    /// monitor. Created once and reused.
    fn tray_icon() -> HICON {
        static ICON: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let cached = ICON.load(Ordering::Relaxed);
        if cached != 0 {
            return cached as HICON;
        }
        const N: usize = 32;
        let mut px = [0u8; N * N * 4];
        let mut mask = [0u8; N * N / 8];
        for y in 0..N {
            for x in 0..N {
                let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
                // rounded square (radius 7) with an antialiased edge
                let r = 7.0;
                let dx = (fx - fx.clamp(r, N as f32 - r)).abs();
                let dy = (fy - fy.clamp(r, N as f32 - r)).abs();
                let d = (dx * dx + dy * dy).sqrt() - r;
                let a = (0.5 - d).clamp(0.0, 1.0);
                // monitor: frame 6..26 x 7..21, inner screen, stand and base
                let frame = (6..26).contains(&x) && (7..21).contains(&y);
                let inner = (8..24).contains(&x) && (9..19).contains(&y);
                let stand = (14..18).contains(&x) && (21..24).contains(&y);
                let base = (10..22).contains(&x) && (24..26).contains(&y);
                let white = (frame && !inner) || stand || base;
                let (b, g, rr) = if white {
                    (255, 255, 255)
                } else if inner {
                    (0xC8, 0x8E, 0x1F) // darker blue on the screen
                } else {
                    (0xEB, 0x6F, 0x2F) // #2F6FEB
                };
                let i = (y * N + x) * 4;
                let al = a;
                px[i] = b;
                px[i + 1] = g;
                px[i + 2] = rr;
                px[i + 3] = (al * 255.0) as u8;
                if al == 0.0 {
                    mask[y * N / 8 + x / 8] |= 0x80 >> (x % 8);
                }
            }
        }
        // icon embedded in the .exe (resource 1, see build.rs)
        // SAFETY: GetModuleHandleW(null) returns this executable's module; LoadIconW only reads the resource id.
        let res = unsafe { LoadIconW(GetModuleHandleW(null()), 1 as _) };
        if !res.is_null() {
            ICON.store(res as usize, Ordering::Relaxed);
            return res;
        }
        // SAFETY: mask and px live for the whole call and hold N*N/8 and N*N*4 bytes, as the 1 bpp mask and 32 bpp color planes require.
        let h = unsafe {
            CreateIcon(
                GetModuleHandleW(null()),
                N as i32,
                N as i32,
                1,
                32,
                mask.as_ptr(),
                px.as_ptr(),
            )
        };
        if h.is_null() {
            // SAFETY: a null instance with IDI_APPLICATION loads a stock system icon.
            return unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
        }
        ICON.store(h as usize, Ordering::Relaxed);
        h
    }

    /// Adds, updates or removes the icon; false if the shell refused.
    fn notify(hwnd: HWND, op: u32) -> bool {
        // SAFETY: NOTIFYICONDATAW is plain data, valid when zeroed; cbSize is set and tip is truncated to fit szTip (128 units, zero kept).
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY;
            nid.hIcon = tray_icon();
            let tip: Vec<u16> = tooltip().encode_utf16().take(127).collect();
            nid.szTip[..tip.len()].copy_from_slice(&tip);
            Shell_NotifyIconW(op, &nid) != 0
        }
    }

    fn open(file: &std::path::Path, args: &str) {
        let f = w(&file.to_string_lossy());
        let a = w(args);
        let verb = w("open");
        // SAFETY: every string is zero-terminated and outlives the call; null args means no parameters.
        unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                f.as_ptr(),
                if args.is_empty() { null() } else { a.as_ptr() },
                null(),
                SW_SHOWNORMAL,
            );
        }
    }

    fn sibling(name: &str) -> Option<std::path::PathBuf> {
        std::env::current_exe().ok().map(|e| e.with_file_name(name))
    }

    /// "Open" dialog to choose the file to send.
    fn pick_file(hwnd: HWND) -> Option<std::path::PathBuf> {
        let mut buf = vec![0u16; 32 * 1024];
        let title = w("Send file to connected clients");
        // SAFETY: OPENFILENAMEW is plain data, valid when zeroed; lpstrFile points to buf with nMaxFile units, and buf and title outlive the call.
        unsafe {
            let mut ofn: OPENFILENAMEW = std::mem::zeroed();
            ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
            ofn.hwndOwner = hwnd;
            ofn.lpstrFile = buf.as_mut_ptr();
            ofn.nMaxFile = buf.len() as u32;
            ofn.lpstrTitle = title.as_ptr();
            ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            if GetOpenFileNameW(&mut ofn) == 0 {
                return None;
            }
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&buf[..n]).into())
    }

    fn info(hwnd: HWND, text: &str) {
        let t = w(text);
        let c = w("OpenVNC");
        // SAFETY: t and c are zero-terminated and outlive the call.
        unsafe {
            MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONINFORMATION);
        }
    }

    /// Server notice to the local user (e.g. Ctrl+Alt+Del refused).
    pub fn notice(text: &str) {
        let t = w(text);
        let c = w("OpenVNC: notice");
        // SAFETY: t and c are zero-terminated and outlive the call; a null owner is allowed.
        unsafe {
            MessageBoxW(
                null_mut(),
                t.as_ptr(),
                c.as_ptr(),
                MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
            );
        }
    }

    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_TRAY if matches!(lp as u32, WM_RBUTTONUP | WM_LBUTTONUP | WM_CONTEXTMENU) => {
                let menu = CreatePopupMenu();
                let title = w(&tooltip());
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, title.as_ptr());
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                let a = w("Open OpenVNC client");
                AppendMenuW(menu, MF_STRING, ID_CLIENT, a.as_ptr());
                let b = w("Settings...");
                AppendMenuW(menu, MF_STRING, ID_CONFIG, b.as_ptr());
                let s = w("Send file to client...");
                let flags = if send_enabled() {
                    MF_STRING
                } else {
                    MF_STRING | MF_GRAYED
                };
                AppendMenuW(menu, flags, ID_SEND, s.as_ptr());
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                let c = w("Stop the server");
                AppendMenuW(menu, MF_STRING, ID_EXIT, c.as_ptr());
                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                let cmd = TrackPopupMenu(
                    menu,
                    TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                ) as usize;
                DestroyMenu(menu);
                match cmd {
                    ID_CLIENT => {
                        if let Some(p) = sibling("openvnc-desktop.exe") {
                            open(&p, "");
                        }
                    }
                    ID_CONFIG => {
                        if let Some(p) = sibling("openvnc-config.exe") {
                            open(&p, "");
                        }
                    }
                    ID_SEND if is_agent() => {
                        // the file is read here, with the user's token, and
                        // only the contents go to the helper
                        if let Some(f) = pick_file(hwnd) {
                            std::thread::spawn(move || match crate::trayipc::send_file(&f) {
                                Ok(0) => info(
                                    null_mut(),
                                    "No connected client is receiving files right now.",
                                ),
                                Ok(_) => {}
                                Err(e) => info(null_mut(), &format!("Sending failed: {e}")),
                            });
                        }
                    }
                    ID_SEND => {
                        if let Some(f) = pick_file(hwnd) {
                            let n = crate::files::offer_file(f);
                            if n == 0 {
                                info(hwnd, "No connected client is receiving files right now.");
                            }
                        }
                    }
                    ID_EXIT => {
                        if is_agent() || INFO.get().is_some_and(|i| i.admin) {
                            // service mode or admin password: the app is what
                            // stops it (checks the password and the service)
                            if let Some(p) = sibling("openvnc-config.exe") {
                                open(&p, "--stop");
                            }
                        } else {
                            notify(hwnd, NIM_DELETE);
                            tracing::info!("stopped from the tray");
                            std::process::exit(0);
                        }
                    }
                    _ => {}
                }
                0
            }
            WM_TIMER => {
                // the first NIM_ADD fails when the tray starts before the
                // taskbar exists (logon, session switch): keep adding it
                if !notify(hwnd, NIM_MODIFY) {
                    notify(hwnd, NIM_ADD);
                }
                0
            }
            // Explorer restarted: the icon must be recreated
            m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
                let _ = notify(hwnd, NIM_ADD);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    /// Yes/No box; a watcher closes the box (denying) after `timeout`.
    pub fn ask(peer: &str, timeout: Duration) -> bool {
        let seq = ASK_SEQ.fetch_add(1, Ordering::Relaxed);
        let caption = format!("OpenVNC: connection request #{seq}");
        let text = format!(
            "{peer} wants to access this computer.\n\nAllow? (with no answer within {} s, the connection is denied)",
            timeout.as_secs()
        );
        let cap_w = w(&caption);
        let watcher = {
            let cap_w = cap_w.clone();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let h = std::thread::spawn(move || {
                if rx.recv_timeout(timeout).is_err() {
                    // SAFETY: cap_w is zero-terminated and owned by this thread; posting to a window that already closed is harmless.
                    unsafe {
                        let wnd = FindWindowW(null(), cap_w.as_ptr());
                        if !wnd.is_null() {
                            // MB_YESNO has no Cancel and ignores WM_CLOSE:
                            // answers "No" through the button itself
                            PostMessageW(wnd, WM_COMMAND, IDNO as WPARAM, 0);
                        }
                    }
                }
            });
            (tx, h)
        };
        let t = w(&text);
        // SAFETY: t and cap_w are zero-terminated and outlive the call.
        let r = unsafe {
            MessageBoxW(
                null_mut(),
                t.as_ptr(),
                cap_w.as_ptr(),
                MB_YESNO
                    | MB_ICONQUESTION
                    | MB_DEFBUTTON2
                    | MB_TOPMOST
                    | MB_SETFOREGROUND
                    | MB_SYSTEMMODAL,
            )
        };
        let _ = watcher.0.send(());
        let _ = watcher.1.join();
        r == IDYES
    }

    pub fn run() -> Result<(), String> {
        // SAFETY: Win32 window setup on this thread; WNDCLASSW is plain data, valid when zeroed, and the strings outlive the calls that use them.
        unsafe {
            let inst = GetModuleHandleW(null());
            let class = w("OpenVNCServerTray");
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(proc);
            wc.hInstance = inst;
            wc.lpszClassName = class.as_ptr();
            if RegisterClassW(&wc) == 0 {
                return Err("RegisterClassW failed".into());
            }
            TASKBAR_CREATED.store(
                RegisterWindowMessageW(w("TaskbarCreated").as_ptr()),
                Ordering::Relaxed,
            );
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                inst,
                null(),
            );
            if hwnd.is_null() {
                return Err("CreateWindowExW failed".into());
            }
            let _ = notify(hwnd, NIM_ADD);
            SetTimer(hwnd, 1, 2000, None);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Ok(())
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    use std::process::{Command, Stdio};
    use std::time::Instant;

    /// Asks whoever is at the machine (macOS: osascript; Linux: zenity or
    /// kdialog). With no dialog available, no answer or on timeout, it
    /// refuses.
    pub fn ask(peer: &str, timeout: Duration) -> bool {
        // text comes from the network (user and address): only ASCII
        // letters/digits and `.:[]@_-() `; no quotes, backslash or `$` (it
        // goes to osascript/zenity)
        let peer: String = peer
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || ".:[]@_-() ".contains(*c))
            .take(128)
            .collect();
        let msg = format!("{peer} wants to access this computer through OpenVNC. Allow?");
        let secs = timeout.as_secs().max(1);
        let tries: Vec<Vec<String>> = if cfg!(target_os = "macos") {
            vec![vec![
                "osascript".into(),
                "-e".into(),
                format!(
                    "display dialog \"{msg}\" with title \"OpenVNC\" buttons {{\"Deny\", \"Allow\"}} default button \"Deny\" giving up after {secs}"
                ),
            ]]
        } else {
            vec![
                vec![
                    "zenity".into(),
                    "--question".into(),
                    "--title=OpenVNC".into(),
                    format!("--text={msg}"),
                    format!("--timeout={secs}"),
                ],
                vec![
                    "kdialog".into(),
                    "--title".into(),
                    "OpenVNC".into(),
                    "--yesno".into(),
                    msg.clone(),
                ],
            ]
        };
        for t in tries {
            let Ok(mut c) = Command::new(&t[0])
                .args(&t[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            else {
                continue;
            };
            let start = Instant::now();
            loop {
                match c.try_wait() {
                    Ok(Some(st)) => {
                        if !st.success() {
                            return false;
                        }
                        let mut out = String::new();
                        if let Some(mut o) = c.stdout.take() {
                            let _ = std::io::Read::read_to_string(&mut o, &mut out);
                        }
                        // osascript prints the button; zenity/kdialog: exit code 0 = yes
                        return !cfg!(target_os = "macos")
                            || (out.contains("Allow") && !out.contains("gave up:true"));
                    }
                    Ok(None) if start.elapsed() > timeout + Duration::from_secs(2) => {
                        let _ = c.kill();
                        let _ = c.wait();
                        return false;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                    Err(_) => return false,
                }
            }
        }
        false
    }

    pub fn run() -> Result<(), String> {
        let _ = (super::tooltip, &super::AGENT);
        Err("Windows only".into())
    }
}

#[cfg(test)]
mod approval_tests {
    use super::*;

    #[test]
    fn no_revokes_every_session_from_the_ip_and_answers_cover_both_connections() {
        let ip: std::net::IpAddr = "192.0.2.77".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.78".parse().unwrap();
        // allowed: the second connection reuses the answer
        anon_record(ip, true);
        assert_eq!(anon_answer(ip), Some(true));
        let screen = Approval::new(None, Some(ip));
        let elsewhere = Approval::new(None, Some(other));
        assert!(!screen.revoked());
        // a later No ends what was already allowed from that IP only
        anon_record(ip, false);
        deny(ip);
        assert_eq!(anon_answer(ip), Some(false));
        assert!(screen.revoked());
        assert!(!elsewhere.revoked());
        // a new approval after the No is valid again
        assert!(!Approval::new(None, Some(ip)).revoked());
    }
}

#[cfg(test)]
mod ticket_tests {
    use super::*;

    #[test]
    fn ticket_is_single_use_and_bound_to_the_ip() {
        let ip: std::net::IpAddr = "192.0.2.90".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.91".parse().unwrap();
        let t = issue_ticket(ip).unwrap();
        // another IP, a wrong or truncated ticket: refused
        assert!(redeem_ticket(other, &t).is_none());
        let mut wrong = t;
        wrong[0] ^= 1;
        assert!(redeem_ticket(ip, &wrong).is_none());
        assert!(redeem_ticket(ip, &t[..31]).is_none());
        // the right one works once
        let a = redeem_ticket(ip, &t).expect("valid ticket");
        assert!(!a.revoked());
        assert!(redeem_ticket(ip, &t).is_none());
        // a No from that IP ends the session opened with it
        deny(ip);
        assert!(a.revoked());
        // tickets are random
        assert_ne!(issue_ticket(ip).unwrap(), issue_ticket(ip).unwrap());
    }
}

#[cfg(test)]
mod who_tests {
    use super::who_label;

    #[test]
    fn shows_user_and_origin() {
        assert_eq!(
            who_label("jane.doe", "10.1.2.3:5"),
            "jane.doe from 10.1.2.3:5"
        );
        assert_eq!(who_label("  ", "10.1.2.3:5"), "10.1.2.3:5");
        assert_eq!(who_label(crate::config::REMOTE_USER, "p"), "p");
        assert_eq!(who_label("a\nb", "p"), "ab from p");
        assert_eq!(who_label(&"x".repeat(200), "p").len(), 64 + " from p".len());
    }

    #[test]
    fn prompt_label_text() {
        assert!(super::prompt_label("", "1.2.3.4:5", false).contains("NO authentication"));
        assert!(super::prompt_label("", "1.2.3.4:5", true).contains("1.2.3.4:5"));
        assert_eq!(
            super::prompt_label("ana", "1.2.3.4:5", true),
            "ana from 1.2.3.4:5"
        );
    }

    #[test]
    fn approval_only_for_same_identity() {
        let ip: std::net::IpAddr = "10.9.8.7".parse().unwrap();
        let a = super::hold(ip, super::identity("ana"));
        assert!(super::approved(ip, "ana"));
        assert!(!super::approved(ip, "bob"));
        assert!(!super::approved(ip, ""));
        assert_eq!(super::identity(crate::config::REMOTE_USER), "");
        drop(a);
        assert!(!super::approved(ip, "ana"));
    }

    #[test]
    fn one_prompt_per_ip_and_total_limit() {
        let ips: Vec<std::net::IpAddr> = (1..=4)
            .map(|i| format!("10.77.0.{i}").parse().unwrap())
            .collect();
        let s0 = super::reserve(ips[0]);
        assert!(matches!(s0, super::Reserve::Ok(_)));
        assert!(matches!(super::reserve(ips[0]), super::Reserve::Busy));
        let s1 = super::reserve(ips[1]);
        let s2 = super::reserve(ips[2]);
        assert!(matches!(super::reserve(ips[3]), super::Reserve::Full));
        drop((s0, s1, s2));
        assert!(matches!(super::reserve(ips[3]), super::Reserve::Ok(_)));
    }
}

#[cfg(test)]
mod ticket_stress_tests {
    use super::*;

    /// A ticket is redeemed once, only from its own IP, even when many
    /// connections race for it.
    #[test]
    fn ticket_single_use_under_race() {
        let ip: std::net::IpAddr = [10, 99, 0, 1].into();
        let other: std::net::IpAddr = [10, 99, 0, 2].into();
        let t = issue_ticket(ip).unwrap();
        assert!(redeem_ticket(other, &t).is_none());
        assert!(redeem_ticket(ip, &t[..t.len() - 1]).is_none());
        let wins: usize = std::thread::scope(|s| {
            (0..64)
                .map(|_| s.spawn(|| usize::from(redeem_ticket(ip, &t).is_some())))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .sum()
        });
        assert_eq!(wins, 1);
        assert!(redeem_ticket(ip, &t).is_none());
        // a flood of issued tickets stays bounded and evicts the oldest
        let first = issue_ticket(ip).unwrap();
        for _ in 0..200 {
            issue_ticket(other).unwrap();
        }
        assert!(TICKETS.lock().unwrap().len() <= 64);
        assert!(redeem_ticket(ip, &first).is_none());
    }
}

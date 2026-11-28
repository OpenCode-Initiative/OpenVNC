//! Windows: system service (`openvnc-server service`) and error box.
//!
//! The service runs as LocalSystem in session 0, which has no screen. It
//! only supervises: it follows the console session
//! (`WTSGetActiveConsoleSessionId`) and launches a helper in it
//! (`--session-helper`) with a copy of its own SYSTEM token
//! (`DuplicateTokenEx` + `TokenSessionId` + `CreateProcessAsUserW` on
//! `winsta0\default`). The helper is what captures, injects and listens;
//! being SYSTEM in the console session it reaches the login screen and UAC
//! (the `Winlogon` desktop) and can call `SendSAS`.
//!
//! If the helper dies, it is relaunched with growing backoff (1 s to 60 s).
//! If the console session changes (user switch, logoff, RDP on the
//! console), the helper is terminated and another starts in the new
//! session: open connections drop and the client must reconnect.
//!
//! The SYSTEM helper has no UI at all. The tray is another process
//! (`--tray-agent`) launched with the token of the user logged on to the
//! console (`WTSQueryUserToken` + `CreateEnvironmentBlock` +
//! `CreateProcessAsUserW` on `winsta0\default`); with no logged-on user
//! there is no tray. The agent follows the same rules as the helper
//! (relaunched with growing backoff, replaced along with the console
//! session, started when someone logs on) and talks to the helper only
//! through the [`crate::trayipc`] pipe.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_CALL_NOT_IMPLEMENTED,
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_NO_TOKEN, HANDLE, NO_ERROR, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
};

/// Service name in the SCM (the same as in `setup.ps1`).
pub const SERVICE_NAME: &str = "OpenVNCServer";

/// No session on the console (`WTSGetActiveConsoleSessionId`).
const NO_SESSION: u32 = 0xFFFF_FFFF;

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Shows the error in a box when the process has no console visible to
/// the user (double click in Explorer, shortcut, no console).
pub fn error_box(msg: &str) {
    // SAFETY: no preconditions; null = no console.
    let has_console = !unsafe { GetConsoleWindow() }.is_null();
    let mut ids = [0u32; 2];
    // SAFETY: buffer with the given size; only reads the count.
    let n = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    // own console (only this process in it) vanishes on exit: show the box
    if has_console && n > 1 {
        return;
    }
    let text = wide(msg);
    let title = wide("OpenVNC Server");
    // SAFETY: zero-terminated texts that live until the return.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        )
    };
}

/// SCM request for the supervisor loop.
#[derive(Default)]
struct Signal {
    stop: bool,
    session_changed: bool,
    /// Logon or logoff (even if the session number repeats): the tray is
    /// relaunched with the new user's token.
    relogon: bool,
}

struct Ctl {
    sig: Mutex<Signal>,
    cv: Condvar,
}

static CTL: Ctl = Ctl {
    sig: Mutex::new(Signal {
        stop: false,
        session_changed: false,
        relogon: false,
    }),
    cv: Condvar::new(),
};

/// Configuration passed to the helper (read before the dispatcher).
static CONFIG: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Status handle (opaque SCM pointer, stored as usize).
static STATUS: OnceLock<usize> = OnceLock::new();

fn notify(f: impl FnOnce(&mut Signal)) {
    let mut g = CTL.sig.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g);
    CTL.cv.notify_all();
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit: u32, wait_ms: u32) {
    let Some(&h) = STATUS.get() else { return };
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
    } else {
        0
    };
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    // SAFETY: `h` came from RegisterServiceCtrlHandlerExW; `st` lives until
    // the return.
    unsafe { SetServiceStatus(h as SERVICE_STATUS_HANDLE, &st) };
}

/// `WTS_SESSION_LOGON` and `WTS_SESSION_LOGOFF` (events of
/// `SERVICE_CONTROL_SESSIONCHANGE`).
const WTS_SESSION_LOGON: u32 = 5;
const WTS_SESSION_LOGOFF: u32 = 6;

/// Does the session event change the user (so the tray must be redone)?
pub(crate) fn is_relogon(event: u32) -> bool {
    matches!(event, WTS_SESSION_LOGON | WTS_SESSION_LOGOFF)
}

unsafe extern "system" fn handler(
    control: u32,
    event: u32,
    _data: *mut core::ffi::c_void,
    _ctx: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, NO_ERROR, 10_000);
            notify(|s| s.stop = true);
            NO_ERROR
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            let relogon = is_relogon(event);
            notify(|s| {
                s.session_changed = true;
                s.relogon |= relogon;
            });
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: zero-terminated name; `handler` lives for the whole process.
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null()) };
    if h.is_null() {
        tracing::error!("RegisterServiceCtrlHandlerExW failed");
        return;
    }
    let _ = STATUS.set(h as usize);
    report(SERVICE_START_PENDING, NO_ERROR, 5_000);
    report(SERVICE_RUNNING, NO_ERROR, 0);
    tracing::info!("service started");
    let config = CONFIG.get().cloned().flatten();
    supervise(config.as_deref());
    tracing::info!("service stopped");
    report(SERVICE_STOPPED, NO_ERROR, 0);
}

/// Enters the SCM dispatcher. Only returns when the service stops.
pub fn run_service(config: Option<PathBuf>) -> anyhow::Result<()> {
    let _ = CONFIG.set(config);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table terminated by a null entry; `name` and `table` live
    // until the return (the dispatcher blocks until the service stops).
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: no preconditions.
        let e = unsafe { GetLastError() };
        if e == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            anyhow::bail!(
                "`service` only runs under the Service Control Manager (sc.exe start {SERVICE_NAME}); \
                 to test on the console, run without the subcommand"
            );
        }
        anyhow::bail!("StartServiceCtrlDispatcherW failed (error {e})");
    }
    Ok(())
}

/// Live helper process.
struct Helper {
    process: HANDLE,
    session: u32,
    started: Instant,
}

impl Helper {
    fn exited(&self) -> bool {
        // SAFETY: process handle valid until the drop.
        (unsafe { WaitForSingleObject(self.process, 0) }) != WAIT_TIMEOUT
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // SAFETY: valid handle; terminating an already dead process just fails.
        unsafe {
            if WaitForSingleObject(self.process, 0) == WAIT_TIMEOUT {
                TerminateProcess(self.process, 1);
                WaitForSingleObject(self.process, 5_000);
            }
            CloseHandle(self.process);
        }
    }
}

/// Growing backoff between relaunches: 1, 2, 4... up to 60 s.
pub(crate) fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.min(6)).min(Duration::from_secs(60))
}

/// Helper command line.
pub(crate) fn helper_cmdline(exe: &Path, config: Option<&Path>) -> String {
    let mut s = format!("\"{}\"", exe.display());
    if let Some(c) = config {
        s.push_str(&format!(" --config \"{}\"", c.display()));
    }
    // never --tray: the SYSTEM helper shows no UI
    s.push_str(" --session-helper");
    s
}

/// A supervised process (helper or tray) with growing backoff.
struct Slot {
    what: &'static str,
    proc: Option<Helper>,
    failures: u32,
    not_before: Instant,
}

impl Slot {
    fn new(what: &'static str) -> Self {
        Slot {
            what,
            proc: None,
            failures: 0,
            not_before: Instant::now(),
        }
    }

    /// Reaps the dead or other-session process and relaunches when it can.
    /// `spawn` returns `Ok(None)` when there is nothing to launch now (no
    /// logged-on user): retries in 2 s without counting a failure.
    fn tick(&mut self, console: u32, spawn: impl FnOnce(u32) -> anyhow::Result<Option<Helper>>) {
        if let Some(h) = &self.proc {
            if h.exited() {
                let ran = h.started.elapsed();
                tracing::warn!(
                    session = h.session,
                    secs = ran.as_secs(),
                    "{} exited",
                    self.what
                );
                self.proc = None;
                self.failures = if ran > Duration::from_secs(60) {
                    0
                } else {
                    self.failures + 1
                };
                self.not_before = Instant::now() + backoff(self.failures);
            } else if h.session != console {
                tracing::info!(
                    from = h.session,
                    to = console,
                    "console session changed; relaunching: {}",
                    self.what
                );
                self.proc = None;
                self.failures = 0;
                self.not_before = Instant::now();
            }
        }
        if self.proc.is_none() && console != NO_SESSION && Instant::now() >= self.not_before {
            match spawn(console) {
                Ok(Some(h)) => {
                    tracing::info!(session = console, "{} started", self.what);
                    self.proc = Some(h);
                }
                Ok(None) => self.not_before = Instant::now() + Duration::from_secs(2),
                Err(e) => {
                    self.failures += 1;
                    self.not_before = Instant::now() + backoff(self.failures);
                    tracing::error!(session = console, "{} did not start: {e}", self.what);
                }
            }
        }
    }
}

/// Supervisor loop: one helper in the console session, always.
fn supervise(config: Option<&Path>) {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("executable path: {e}");
            return;
        }
    };
    let mut helper = Slot::new("helper");
    let mut agent = Slot::new("tray");
    loop {
        {
            let g = CTL.sig.lock().unwrap_or_else(|e| e.into_inner());
            let (mut g, _) = CTL
                .cv
                .wait_timeout_while(g, Duration::from_millis(500), |s| {
                    !s.stop && !s.session_changed
                })
                .unwrap_or_else(|e| e.into_inner());
            if g.stop {
                break;
            }
            g.session_changed = false;
            if std::mem::take(&mut g.relogon) {
                // the session number can repeat after logoff and logon: the
                // old tray (token of the previous user) must not stay
                if agent.proc.take().is_some() {
                    tracing::info!("logon or logoff in the session; relaunching the tray");
                }
                agent.failures = 0;
                agent.not_before = Instant::now();
            }
        }
        // SAFETY: no preconditions.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        helper.tick(console, |s| spawn_helper(&exe, config, s).map(Some));
        agent.tick(console, |s| spawn_agent(&exe, s));
    }
    // the tray goes down before the helper
    drop(agent);
    drop(helper);
}

/// Closes the handle on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle opened by us and not yet closed.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn last_error(what: &str) -> anyhow::Error {
    // SAFETY: no preconditions.
    let e = unsafe { GetLastError() };
    anyhow::anyhow!("{what} failed (error {e})")
}

/// Launches the helper in session `session` with a copy of the SYSTEM token.
fn spawn_helper(exe: &Path, config: Option<&Path>, session: u32) -> anyhow::Result<Helper> {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: pseudo-handle of the current process; valid output pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok) }
        == 0
    {
        return Err(last_error("OpenProcessToken"));
    }
    let tok = Owned(tok);
    let mut dup: HANDLE = std::ptr::null_mut();
    // SAFETY: valid token opened with TOKEN_DUPLICATE; valid output.
    if unsafe {
        DuplicateTokenEx(
            tok.0,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            std::ptr::null(),
            SecurityIdentification,
            TokenPrimary,
            &mut dup,
        )
    } == 0
    {
        return Err(last_error("DuplicateTokenEx"));
    }
    let dup = Owned(dup);
    // SAFETY: our primary token; the value is a u32 of the given size.
    // Changing the session requires SeTcbPrivilege (LocalSystem has it).
    if unsafe {
        SetTokenInformation(
            dup.0,
            TokenSessionId,
            (&session as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    } == 0
    {
        return Err(last_error("SetTokenInformation(TokenSessionId)"));
    }
    let mut cmd = wide(helper_cmdline(exe, config));
    let mut desktop = wide("winsta0\\default");
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        // SAFETY: STARTUPINFOW is POD; zero is valid for the other fields.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: POD struct filled in by the API.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid primary token; `cmd` and `desktop` are mutable
    // zero-terminated buffers that live until the return; environment and
    // directory inherited from the service.
    if unsafe {
        CreateProcessAsUserW(
            dup.0,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    } == 0
    {
        return Err(last_error("CreateProcessAsUserW"));
    }
    drop(Owned(pi.hThread));
    Ok(Helper {
        process: pi.hProcess,
        session,
        started: Instant::now(),
    })
}

/// User environment block, destroyed on drop.
struct Env(*mut core::ffi::c_void);

impl Drop for Env {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: block created by CreateEnvironmentBlock and not yet freed.
            unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }
}

/// Launches the tray in session `session` with the logged-on user's token.
/// `Ok(None)` = nobody logged on (login screen).
/// DACL of the tray objects: SYSTEM everything; the owner (the user) only
/// synchronizes, queries basic info and terminates. Without `OW` the owner
/// would have implicit READ_CONTROL and WRITE_DAC and could reopen the DACL.
/// This way another process of the same user cannot open the tray to read
/// its memory, inject code or duplicate handles.
const AGENT_PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)";
const AGENT_THREAD_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x100801;;;OW)";

/// Security descriptor built from SDDL (freed on drop).
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn from_sddl(sddl: &str) -> Option<Sd> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: zero-terminated text; output freed on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        (ok != 0 && !sd.is_null()).then_some(Sd(sd))
    }

    fn attrs(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptor...; once.
        unsafe { LocalFree(self.0) };
    }
}

fn spawn_agent(exe: &Path, session: u32) -> anyhow::Result<Option<Helper>> {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: valid output pointer; requires SeTcbPrivilege (LocalSystem).
    if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 {
        // SAFETY: no preconditions.
        let e = unsafe { GetLastError() };
        if e == ERROR_NO_TOKEN {
            return Ok(None);
        }
        anyhow::bail!("WTSQueryUserToken failed (error {e})");
    }
    let tok = Owned(tok);
    let mut env = Env(std::ptr::null_mut());
    // SAFETY: valid token; valid output; freed by Env.
    if unsafe { CreateEnvironmentBlock(&mut env.0, tok.0, 0) } == 0 {
        return Err(last_error("CreateEnvironmentBlock"));
    }
    let mut cmd = wide(crate::trayipc::agent_cmdline(exe));
    let mut desktop = wide("winsta0\\default");
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        // SAFETY: STARTUPINFOW is POD; zero is valid for the other fields.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: POD struct filled in by the API.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // working directory: the executable's (not the service's)
    let dir = exe.parent().map(wide);
    let psd = Sd::from_sddl(AGENT_PROCESS_SDDL);
    let tsd = Sd::from_sddl(AGENT_THREAD_SDDL);
    if psd.is_none() || tsd.is_none() {
        tracing::warn!("tray DACL not built; using the user's default");
    }
    let pa = psd.as_ref().map(Sd::attrs);
    let ta = tsd.as_ref().map(Sd::attrs);
    // SAFETY: the user's primary token; `cmd`, `desktop`, `env`, `dir`,
    // `pa` and `ta` (and the descriptors) live until the return; no handle
    // inheritance (bInheritHandles = 0).
    if unsafe {
        CreateProcessAsUserW(
            tok.0,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            pa.as_ref().map_or(std::ptr::null(), |a| a as *const _),
            ta.as_ref().map_or(std::ptr::null(), |a| a as *const _),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.0,
            dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            &si,
            &mut pi,
        )
    } == 0
    {
        return Err(last_error("CreateProcessAsUserW (tray)"));
    }
    drop(Owned(pi.hThread));
    Ok(Some(Helper {
        process: pi.hProcess,
        session,
        started: Instant::now(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logon_and_logoff_relaunch_the_tray() {
        assert!(is_relogon(5));
        assert!(is_relogon(6));
        // connect, disconnect, lock: same person, the tray stays
        for e in [1, 2, 3, 4, 7, 8] {
            assert!(!is_relogon(e), "{e}");
        }
    }

    #[test]
    fn backoff_grows_and_saturates() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(5), Duration::from_secs(32));
        assert_eq!(backoff(6), Duration::from_secs(60));
        assert_eq!(backoff(100), Duration::from_secs(60));
    }

    #[test]
    fn helper_command_line() {
        let exe = Path::new(r"C:\Program Files\OpenVNC\openvnc-server.exe");
        let cfg = Path::new(r"C:\ProgramData\OpenVNC\openvnc.toml");
        assert_eq!(
            helper_cmdline(exe, Some(cfg)),
            "\"C:\\Program Files\\OpenVNC\\openvnc-server.exe\" --config \
             \"C:\\ProgramData\\OpenVNC\\openvnc.toml\" --session-helper"
        );
        assert!(helper_cmdline(exe, None).ends_with("\" --session-helper"));
        assert!(!helper_cmdline(exe, Some(cfg)).contains("--tray"));
    }
}

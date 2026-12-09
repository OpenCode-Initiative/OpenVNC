//! Who the explorer and file receiving access the disk as.
//!
//! The service helper runs as SYSTEM (it needs that for the login screen,
//! UAC and Ctrl+Alt+Del). Files, however, are never touched as SYSTEM:
//! each operation runs **impersonating the user logged on to the
//! console** (token from `WTSQueryUserToken`, only on the operation's
//! thread, with `RevertToSelf` guaranteed). So the user's NTFS permissions
//! apply (no `C:\Windows\System32\config`, other users' profiles or
//! `ProgramData\OpenVNC`), created files are owned by the user and the
//! default root is that user's profile (not SYSTEM's).
//!
//! Why impersonate instead of sending the requests to the tray over the
//! pipe: the tray may not be running (or may have crashed), and the pipe
//! would start carrying arbitrary data from the remote client into a
//! process the user controls. Impersonation stays in the same process,
//! with no new channel, and the kernel does the access check.
//!
//! With no logged-on user (login screen) or if the user changes during the
//! connection, file operations are refused. Outside the helper (the server
//! running as the user, or Linux and macOS) nothing changes: it uses the
//! process token.
//!
//! The confinement to `files_root` and the junction and symlink checks
//! remain in [`crate::fsexplorer`]; impersonation is one more layer.

use crate::config::FilesAccess;
use crate::fsexplorer::Scope;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The process is the service's SYSTEM helper.
static SESSION_HELPER: AtomicBool = AtomicBool::new(false);

/// Marks the process as the service helper (called once at startup).
pub fn set_session_helper() {
    SESSION_HELPER.store(true, Ordering::Relaxed);
}

/// Whether this process is the service helper.
pub fn is_session_helper() -> bool {
    SESSION_HELPER.load(Ordering::Relaxed)
}

/// File access context of a connection.
pub enum FileUser {
    /// Uses the process's own token (server running as the user).
    Process,
    /// SYSTEM helper: each operation impersonates the session user.
    #[cfg(windows)]
    Session(win::SessionUser),
    /// SYSTEM helper with no usable user: files disabled.
    Unavailable(String),
}

impl FileUser {
    /// Context for a new connection.
    pub fn for_connection() -> FileUser {
        if !SESSION_HELPER.load(Ordering::Relaxed) {
            return FileUser::Process;
        }
        #[cfg(windows)]
        {
            match win::SessionUser::current() {
                Ok(u) => FileUser::Session(u),
                Err(e) => {
                    tracing::info!("files disabled for this connection: {e}");
                    FileUser::Unavailable(e)
                }
            }
        }
        #[cfg(not(windows))]
        FileUser::Unavailable("the helper only exists on Windows".into())
    }

    /// Can files be accessed?
    pub fn available(&self) -> bool {
        !matches!(self, FileUser::Unavailable(_))
    }

    /// Profile of the impersonated user (None = use the process's).
    pub fn profile(&self) -> Option<&Path> {
        match self {
            #[cfg(windows)]
            FileUser::Session(u) => Some(u.profile.as_path()),
            _ => None,
        }
    }

    /// Runs `f` as the right user. `f` must be synchronous (no `await`
    /// inside): impersonation applies only to this thread.
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
        match self {
            FileUser::Process => Ok(f()),
            #[cfg(windows)]
            FileUser::Session(u) => u.run(f),
            FileUser::Unavailable(e) => Err(format!("files unavailable: {e}")),
        }
    }
}

/// Explorer scope from the configuration. `profile` = profile of the
/// impersonated user (service helper); None = the process user's folder.
///
/// - `all`: every drive;
/// - `folders`: `files_roots` plus `files_root` (none valid = explorer off);
/// - `home`: the user's folder;
/// - absent: `folders` if any root is configured, else `home`.
pub fn explorer_scope(
    access: Option<FilesAccess>,
    files_root: Option<&Path>,
    files_roots: &[PathBuf],
    profile: Option<&Path>,
) -> Scope {
    let mut folders: Vec<PathBuf> = files_root.map(Path::to_path_buf).into_iter().collect();
    folders.extend(files_roots.iter().cloned());
    let access = access.unwrap_or(if folders.is_empty() {
        FilesAccess::Home
    } else {
        FilesAccess::Folders
    });
    match access {
        FilesAccess::All => Scope::All,
        FilesAccess::Folders => Scope::Folders(folders),
        FilesAccess::Home => Scope::Home(profile.map(Path::to_path_buf)),
    }
}

/// Receive folder: the configured `files_dir`, else
/// `<profile>\Downloads\OpenVNC` of the impersonated user, else the default.
pub fn inbound_dir(files_dir: Option<&Path>, profile: Option<&Path>, default: PathBuf) -> PathBuf {
    match (files_dir, profile) {
        (Some(d), _) => d.to_path_buf(),
        (None, Some(p)) => p.join("Downloads").join("OpenVNC"),
        (None, None) => default,
    }
}

/// Minimum interval between two windows opened for the same folder: a
/// burst of dropped files opens it once.
const REVEAL_WINDOW: Duration = Duration::from_secs(10);

/// Last time each receiving folder was opened.
static REVEALED: Mutex<Option<HashMap<PathBuf, Instant>>> = Mutex::new(None);

/// Should the folder be opened now? Records the time when it says yes.
fn reveal_due(last: &mut HashMap<PathBuf, Instant>, dir: &Path, now: Instant) -> bool {
    last.retain(|_, t| now.duration_since(*t) < REVEAL_WINDOW);
    if last.contains_key(dir) {
        return false;
    }
    last.insert(dir.to_path_buf(), now);
    true
}

/// Opens the folder of a received file in the logged-on user's file
/// manager, selecting the file where the platform allows it. Debounced per
/// folder; failures are only logged.
pub fn reveal_received(fu: &FileUser, file: &Path) {
    let Some(dir) = file.parent() else { return };
    {
        let mut g = REVEALED.lock().unwrap_or_else(|e| e.into_inner());
        if !reveal_due(g.get_or_insert_with(HashMap::new), dir, Instant::now()) {
            return;
        }
    }
    if let Err(e) = open_file_manager(fu, file, dir) {
        tracing::warn!("could not open the receiving folder: {e}");
    }
}

#[cfg(windows)]
fn open_file_manager(fu: &FileUser, file: &Path, _dir: &Path) -> Result<(), String> {
    // explorer does not understand the `\\?\` prefix
    let shown = file.display().to_string();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let explorer = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
    let select = format!("/select,\"{shown}\"");
    match fu {
        FileUser::Process => {
            use std::os::windows::process::CommandExt;
            let mut child = std::process::Command::new(&explorer)
                .raw_arg(&select)
                .spawn()
                .map_err(|e| e.to_string())?;
            // reap it without blocking the connection
            std::thread::spawn(move || child.wait());
            Ok(())
        }
        // the helper is SYSTEM: start it on the user's desktop with the
        // user's token
        FileUser::Session(u) => u.spawn(&format!("\"{}\" {select}", explorer.display())),
        FileUser::Unavailable(e) => Err(format!("files unavailable: {e}")),
    }
}

#[cfg(not(windows))]
fn open_file_manager(fu: &FileUser, file: &Path, dir: &Path) -> Result<(), String> {
    if !fu.available() {
        return Err("files unavailable".into());
    }
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(file);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(dir);
        c
    };
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    // reap it without blocking the connection
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, RevertToSelf, SecurityImpersonation, TokenImpersonation, TokenPrimary,
        TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, SetThreadToken, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

    use crate::trayipc::{current_session, session_user_sid, token_sid};

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle opened by us and not yet closed.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    // SAFETY: the token handle can be used from any thread.
    unsafe impl Send for Owned {}
    // SAFETY: only read (SetThreadToken does not change the token).
    unsafe impl Sync for Owned {}

    /// Console user captured at the start of the connection.
    pub struct SessionUser {
        /// User impersonation token.
        token: Owned,
        session: u32,
        sid: String,
        /// Canonical user profile (`C:\Users\<name>`).
        pub profile: PathBuf,
    }

    impl SessionUser {
        pub fn current() -> Result<SessionUser, String> {
            let session = current_session();
            let mut primary: HANDLE = null_mut();
            // SAFETY: valid output; requires SeTcbPrivilege (the helper is SYSTEM).
            if unsafe { WTSQueryUserToken(session, &mut primary) } == 0 {
                // SAFETY: no preconditions.
                let e = unsafe { GetLastError() };
                return Err(format!(
                    "no user logged on to session {session} (error {e})"
                ));
            }
            let primary = Owned(primary);
            let sid = token_sid(primary.0).ok_or("session user SID")?;
            let mut imp: HANDLE = null_mut();
            // SAFETY: valid token; valid output; closed by Owned.
            if unsafe {
                DuplicateTokenEx(
                    primary.0,
                    TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_DUPLICATE,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut imp,
                )
            } == 0
            {
                // SAFETY: no preconditions.
                let e = unsafe { GetLastError() };
                return Err(format!("DuplicateTokenEx failed (error {e})"));
            }
            let token = Owned(imp);
            let profile = profile_dir(primary.0).ok_or("session user profile")?;
            Ok(SessionUser {
                token,
                session,
                sid,
                profile,
            })
        }

        pub fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
            // is the same user still logged on? (logoff and logon of someone
            // else during the connection do not inherit the access)
            if session_user_sid(self.session).as_deref() != Some(self.sid.as_str()) {
                return Err("the session user changed; reconnect".into());
            }
            // SAFETY: current thread (null); valid impersonation token.
            if unsafe { SetThreadToken(std::ptr::null(), self.token.0) } == 0 {
                // SAFETY: no preconditions.
                let e = unsafe { GetLastError() };
                return Err(format!("user impersonation failed (error {e})"));
            }
            let _revert = Revert;
            Ok(f())
        }

        /// Starts `cmdline` as the user on `winsta0\default` of their
        /// session, without waiting for it.
        pub fn spawn(&self, cmdline: &str) -> Result<(), String> {
            if session_user_sid(self.session).as_deref() != Some(self.sid.as_str()) {
                return Err("the session user changed".into());
            }
            let mut primary: HANDLE = null_mut();
            // SAFETY: valid token (opened with TOKEN_DUPLICATE); valid
            // output; closed by Owned.
            if unsafe {
                DuplicateTokenEx(
                    self.token.0,
                    TOKEN_ASSIGN_PRIMARY
                        | TOKEN_DUPLICATE
                        | TOKEN_QUERY
                        | TOKEN_IMPERSONATE
                        | TOKEN_ADJUST_DEFAULT
                        | TOKEN_ADJUST_SESSIONID,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenPrimary,
                    &mut primary,
                )
            } == 0
            {
                // SAFETY: no preconditions.
                let e = unsafe { GetLastError() };
                return Err(format!("DuplicateTokenEx (primary) failed (error {e})"));
            }
            let primary = Owned(primary);
            let mut env: *mut c_void = null_mut();
            // SAFETY: valid token; valid output; freed below.
            let has_env = unsafe { CreateEnvironmentBlock(&mut env, primary.0, 0) } != 0;
            let mut cmd: Vec<u16> = cmdline.encode_utf16().chain(Some(0)).collect();
            let mut desktop: Vec<u16> = "winsta0\\default".encode_utf16().chain(Some(0)).collect();
            let si = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                lpDesktop: desktop.as_mut_ptr(),
                // SAFETY: STARTUPINFOW is POD; zero is valid for the other fields.
                ..unsafe { std::mem::zeroed() }
            };
            // SAFETY: POD struct filled in by the API.
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: the user's primary token; `cmd`, `desktop` and `env`
            // live until the return; no handle inheritance.
            let ok = unsafe {
                CreateProcessAsUserW(
                    primary.0,
                    std::ptr::null(),
                    cmd.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    if has_env {
                        CREATE_UNICODE_ENVIRONMENT
                    } else {
                        0
                    },
                    if has_env {
                        env as *const c_void
                    } else {
                        std::ptr::null()
                    },
                    std::ptr::null(),
                    &si,
                    &mut pi,
                )
            };
            // SAFETY: no preconditions.
            let e = unsafe { GetLastError() };
            if has_env {
                // SAFETY: block created by CreateEnvironmentBlock; once.
                unsafe { DestroyEnvironmentBlock(env) };
            }
            if ok == 0 {
                return Err(format!("CreateProcessAsUserW failed (error {e})"));
            }
            drop(Owned(pi.hThread));
            drop(Owned(pi.hProcess));
            Ok(())
        }
    }

    /// Reverts to the process token at the end (including on panic).
    struct Revert;

    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: no preconditions.
            if unsafe { RevertToSelf() } == 0 {
                // carrying on as the user on a runtime thread would be worse
                // than crashing: the service relaunches the helper
                tracing::error!("RevertToSelf failed; terminating the helper");
                std::process::abort();
            }
        }
    }

    /// Profile of the token user, canonical.
    fn profile_dir(tok: HANDLE) -> Option<PathBuf> {
        let mut n = 0u32;
        // SAFETY: size query with a null buffer.
        unsafe { GetUserProfileDirectoryW(tok, null_mut(), &mut n) };
        if n == 0 || n > 32 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        // SAFETY: buffer with `n` slots.
        if unsafe { GetUserProfileDirectoryW(tok, buf.as_mut_ptr(), &mut n) } == 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let p = PathBuf::from(OsString::from_wide(&buf[..len]));
        std::fs::canonicalize(&p).ok().filter(|c| c.is_dir())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_process_runs_directly() {
        // the tests are not the helper: process token
        let fu = FileUser::for_connection();
        assert!(fu.available());
        assert!(fu.profile().is_none());
        assert_eq!(fu.run(|| 7).unwrap(), 7);
    }

    #[test]
    fn no_user_refuses_everything() {
        let fu = FileUser::Unavailable("no user logged on".into());
        assert!(!fu.available());
        let mut ran = false;
        let r = fu.run(|| ran = true);
        assert!(r.is_err());
        assert!(!ran, "the operation must not run without a user");
    }

    #[test]
    fn root_and_receive_folder_follow_the_user() {
        let prof = Path::new(r"C:\Users\ana");
        let cfg_root = Path::new(r"D:\Shared");
        let other = PathBuf::from(r"E:\Projects");
        // the administrator's files_root always wins when no mode is set
        assert_eq!(
            explorer_scope(None, Some(cfg_root), &[], Some(prof)),
            Scope::Folders(vec![cfg_root.to_path_buf()])
        );
        // files_root and files_roots add up
        assert_eq!(
            explorer_scope(
                None,
                Some(cfg_root),
                std::slice::from_ref(&other),
                Some(prof)
            ),
            Scope::Folders(vec![cfg_root.to_path_buf(), other.clone()])
        );
        // otherwise, the logged-on user's profile (never SYSTEM's)
        assert_eq!(
            explorer_scope(None, None, &[], Some(prof)),
            Scope::Home(Some(prof.to_path_buf()))
        );
        assert_eq!(explorer_scope(None, None, &[], None), Scope::Home(None));
        // explicit modes
        assert_eq!(
            explorer_scope(Some(FilesAccess::All), Some(cfg_root), &[], Some(prof)),
            Scope::All
        );
        assert_eq!(
            explorer_scope(
                Some(FilesAccess::Home),
                Some(cfg_root),
                &[other],
                Some(prof)
            ),
            Scope::Home(Some(prof.to_path_buf()))
        );
        // folders with nothing listed: explorer off, never the whole disk
        assert_eq!(
            explorer_scope(Some(FilesAccess::Folders), None, &[], Some(prof)),
            Scope::Folders(vec![])
        );

        let def = PathBuf::from(r"C:\Windows\System32\config\systemprofile\Downloads\OpenVNC");
        assert_eq!(
            inbound_dir(None, Some(prof), def.clone()),
            prof.join("Downloads").join("OpenVNC")
        );
        let custom = Path::new(r"E:\Received");
        assert_eq!(inbound_dir(Some(custom), Some(prof), def.clone()), custom);
        assert_eq!(inbound_dir(None, None, def.clone()), def);
    }

    #[test]
    fn a_burst_opens_the_folder_once() {
        let mut last = HashMap::new();
        let t0 = Instant::now();
        let a = Path::new("/home/ana/Downloads/OpenVNC");
        let b = Path::new("/srv/inbox");
        assert!(reveal_due(&mut last, a, t0));
        assert!(!reveal_due(&mut last, a, t0 + Duration::from_secs(2)));
        // another folder is independent
        assert!(reveal_due(&mut last, b, t0 + Duration::from_secs(3)));
        // after the window, it opens again
        assert!(reveal_due(
            &mut last,
            a,
            t0 + REVEAL_WINDOW + Duration::from_secs(1)
        ));
    }
}

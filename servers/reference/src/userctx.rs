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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The process is the service's SYSTEM helper.
static SESSION_HELPER: AtomicBool = AtomicBool::new(false);

/// Marks the process as the service helper (called once at startup).
pub fn set_session_helper() {
    SESSION_HELPER.store(true, Ordering::Relaxed);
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

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, RevertToSelf, SecurityImpersonation, TokenImpersonation, TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::SetThreadToken;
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
}

//! Maps a network share as a local drive (Windows letter) or mount point.
//!
//! - SMB: Windows `WNetAddConnection2W`, Linux `gio mount`, macOS
//!   `mount_smbfs` (keychain) or a Finder `open smb://` fallback.
//! - SFTP/SCP/FTP/FTPS: Linux `gio mount`; Windows SSHFS-Win (through WNet)
//!   or `rclone mount`; macOS `sshfs` (macFUSE) for SFTP/SCP.
//!
//! Passwords never go in argv nor in logs: they go through the API call,
//! stdin or (obscured) environment variables.

// Helpers are shared by some platforms only.
#![allow(dead_code)]

use std::path::PathBuf;

use crate::{Error, Proto, Result, Target};

/// A share mapped by [`map`].
#[derive(Clone, Debug)]
pub struct Mapped {
    /// Drive root (`Z:\`) or mount point.
    pub local: PathBuf,
    /// Remote location shown to the user (no password).
    pub remote: String,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    /// Windows network connection named by its local name (`Z:`).
    WNet(String),
    /// `rclone mount` child process.
    Rclone(u32),
    /// gvfs mount, unmounted with `gio mount -u <local>`.
    Gio,
    /// Plain mount point, unmounted with `umount`.
    Umount,
}

// ---------------------------------------------------------------- helpers

/// Letters D..=Z not set in a `GetLogicalDrives` bitmask (bit 0 = A).
pub(crate) fn free_from_mask(mask: u32) -> Vec<char> {
    (3u8..26)
        .filter(|i| mask & (1 << i) == 0)
        .map(|i| (b'A' + i) as char)
        .collect()
}

/// Picks `wanted` if free, else the last free letter.
pub(crate) fn pick_letter(mask: u32, wanted: Option<char>) -> Option<char> {
    let free = free_from_mask(mask);
    match wanted {
        Some(c) => {
            let c = c.to_ascii_uppercase();
            free.contains(&c).then_some(c)
        }
        None => free.last().copied(),
    }
}

/// Percent-encodes a URL component; `/` is kept when `keep_slash`.
pub(crate) fn pct(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let plain = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && b == b'/');
        if plain {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Splits `DOMAIN\user` (or `DOMAIN/user`) into (domain, user).
pub(crate) fn split_domain(user: &str) -> (Option<&str>, &str) {
    match user.find(['\\', '/']) {
        Some(i) => (Some(&user[..i]), &user[i + 1..]),
        None => (None, user),
    }
}

fn scheme(p: Proto) -> &'static str {
    match p {
        Proto::Smb => "smb",
        Proto::Sftp | Proto::Scp => "sftp",
        Proto::Ftp => "ftp",
        Proto::Ftps => "ftps",
    }
}

/// `scheme://[domain;]user@host[:port]/share` with every part escaped.
pub(crate) fn url(t: &Target) -> String {
    let mut s = format!("{}://", scheme(t.proto));
    if !t.user.is_empty() {
        let (dom, user) = split_domain(&t.user);
        if let (Some(d), Proto::Smb) = (dom, t.proto) {
            s.push_str(&pct(d, false));
            s.push(';');
        }
        s.push_str(&pct(
            if t.proto == Proto::Smb { user } else { &t.user },
            false,
        ));
        s.push('@');
    }
    if t.host.contains(':') {
        s.push_str(&format!("[{}]", t.host)); // IPv6 literal
    } else {
        s.push_str(&pct(&t.host, false));
    }
    if t.port != 0 && t.port != t.proto.default_port() {
        s.push_str(&format!(":{}", t.port));
    }
    s.push('/');
    s.push_str(&pct(t.share.trim_matches('/'), true));
    s
}

/// `\\host\share\sub` UNC path for SMB.
pub(crate) fn unc(t: &Target) -> String {
    let share = t.share.trim_matches(['/', '\\']).replace('/', "\\");
    format!("\\\\{}\\{}", t.host, share)
}

/// SSHFS-Win UNC path: `\\sshfs.r\user@host!port\path` (`.r` = absolute path).
pub(crate) fn sshfs_unc(t: &Target) -> String {
    let path = t.share.trim_matches(['/', '\\']).replace('/', "\\");
    let mut s = format!("\\\\sshfs.r\\{}@{}", t.user, t.host);
    if t.port != 0 && t.port != 22 {
        s.push_str(&format!("!{}", t.port));
    }
    if !path.is_empty() {
        s.push('\\');
        s.push_str(&path);
    }
    s
}

/// Folder-safe `<host>-<share>` name.
pub(crate) fn mount_name(t: &Target) -> String {
    let raw = format!("{}-{}", t.host, t.share.trim_matches('/'));
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn stderr_error(what: &str, err: &[u8]) -> Error {
    let msg = String::from_utf8_lossy(err).trim().to_string();
    let low = msg.to_lowercase();
    if low.contains("denied")
        || low.contains("password")
        || low.contains("authentic")
        || low.contains("login")
    {
        Error::Auth
    } else if low.contains("not found") || low.contains("no such") {
        Error::NotFound(msg)
    } else {
        Error::Other(format!("{what}: {msg}"))
    }
}

// ---------------------------------------------------------------- public API

/// Free drive letters (Windows); empty elsewhere.
pub fn free_letters() -> Vec<char> {
    #[cfg(windows)]
    {
        free_from_mask(win::logical_drives())
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Maps `t` as a local drive. `letter` only matters on Windows (`None` picks
/// the last free one); `persistent` restores the mapping at logon where the
/// platform supports it.
pub fn map(t: &Target, letter: Option<char>, persistent: bool) -> Result<Mapped> {
    tracing::info!(proto = ?t.proto, host = %t.host, share = %t.share, "mapping network drive");
    #[cfg(windows)]
    {
        win::map(t, letter, persistent)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (letter, persistent);
        linux::map(t)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (letter, persistent);
        mac::map(t)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (t, letter, persistent);
        Err(Error::Other(
            "mapping drives is not supported on this platform".into(),
        ))
    }
}

/// Removes a mapping made by [`map`] (or listed by [`mapped`]).
pub fn unmap(m: &Mapped) -> Result<()> {
    match &m.kind {
        #[cfg(windows)]
        Kind::WNet(name) => win::cancel(name),
        #[cfg(windows)]
        Kind::Rclone(pid) => win::kill_rclone(*pid, m),
        Kind::Gio => run_ok(
            std::process::Command::new("gio")
                .arg("mount")
                .arg("-u")
                .arg(&m.local),
            "gio mount -u",
        ),
        Kind::Umount => run_ok(std::process::Command::new("umount").arg(&m.local), "umount"),
        #[allow(unreachable_patterns)]
        _ => Err(Error::Other(
            "this mapping cannot be removed on this platform".into(),
        )),
    }
}

/// Current network drives / mounts (Windows: every network drive letter and
/// our rclone mounts; Linux: gvfs mounts of the supported schemes).
pub fn mapped() -> Vec<Mapped> {
    #[cfg(windows)]
    {
        win::mapped()
    }
    #[cfg(target_os = "linux")]
    {
        linux::mapped()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Where `t` is already mounted, if it is (Linux: its gvfs folder; macOS: our
/// mount folder or the Finder volume).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn existing(t: &Target) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        linux::find_mount(t)
    }
    #[cfg(target_os = "macos")]
    {
        mac::existing(t)
    }
}

/// Whether `p` is the root of a mounted file system (its device differs from
/// its parent's).
#[cfg(target_os = "macos")]
pub(crate) fn is_mount_point(p: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(m), Some(parent)) = (std::fs::metadata(p), p.parent()) else {
        return false;
    };
    std::fs::metadata(parent).is_ok_and(|pm| pm.dev() != m.dev())
}

fn run_ok(cmd: &mut std::process::Command, what: &str) -> Result<()> {
    let out = cmd.stdin(std::process::Stdio::null()).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(stderr_error(what, &out.stderr))
    }
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 WNet and drive calls, each with a SAFETY comment
mod win {
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, WNetCancelConnection2W, WNetGetConnectionW, CONNECT_UPDATE_PROFILE,
        NETRESOURCEW, RESOURCETYPE_DISK,
    };
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    use super::{pick_letter, sshfs_unc, unc, Kind, Mapped};
    use crate::{Error, Proto, Result, Target};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// rclone mounts started by this process.
    static RCLONE: Mutex<Vec<Mapped>> = Mutex::new(Vec::new());

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn logical_drives() -> u32 {
        // SAFETY: no arguments, only reads process state.
        unsafe { GetLogicalDrives() }
    }

    fn letter(wanted: Option<char>) -> Result<char> {
        pick_letter(logical_drives(), wanted).ok_or_else(|| match wanted {
            Some(c) => Error::Other(format!("drive {c}: is already in use")),
            None => Error::Other("no free drive letter".into()),
        })
    }

    fn wnet_error(code: u32, remote: &str) -> Error {
        match code {
            5 => Error::Denied(remote.into()),
            86 | 1326 | 1327 | 1331 | 1907 => Error::Auth,
            53 | 67 | 1203 => Error::NotFound(remote.into()),
            85 => Error::Other("the drive letter is already in use".into()),
            1219 => Error::Other(
                "Windows allows only one user per server: disconnect the other mappings to this server first".into(),
            ),
            _ => Error::Other(format!("could not map {remote} (error {code})")),
        }
    }

    fn add_connection(
        remote: &str,
        letter: char,
        user: &str,
        password: &str,
        persistent: bool,
    ) -> Result<Mapped> {
        let local = format!("{letter}:");
        let mut w_local = wide(&local);
        let mut w_remote = wide(remote);
        let w_user = wide(user);
        let w_pass = wide(password);
        // SAFETY: NETRESOURCEW is a plain C struct; all-zero is a valid value.
        let mut nr: NETRESOURCEW = unsafe { std::mem::zeroed() };
        nr.dwType = RESOURCETYPE_DISK;
        nr.lpLocalName = w_local.as_mut_ptr();
        nr.lpRemoteName = w_remote.as_mut_ptr();
        let flags = if persistent {
            CONNECT_UPDATE_PROFILE
        } else {
            0
        };
        // SAFETY: every pointer is a NUL-terminated UTF-16 buffer that outlives
        // the call; an empty user means "current user" so we pass null then.
        let rc = unsafe {
            WNetAddConnection2W(
                &nr,
                w_pass.as_ptr(),
                if user.is_empty() {
                    std::ptr::null()
                } else {
                    w_user.as_ptr()
                },
                flags,
            )
        };
        if rc != 0 {
            return Err(wnet_error(rc, remote));
        }
        Ok(Mapped {
            local: PathBuf::from(format!("{letter}:\\")),
            remote: remote.into(),
            kind: Kind::WNet(local),
        })
    }

    pub fn cancel(name: &str) -> Result<()> {
        let w = wide(name);
        // SAFETY: `w` is NUL-terminated and lives across the call.
        let rc = unsafe { WNetCancelConnection2W(w.as_ptr(), CONNECT_UPDATE_PROFILE, 1) };
        if rc != 0 {
            return Err(wnet_error(rc, name));
        }
        Ok(())
    }

    fn remote_of(local: &str) -> Option<String> {
        let w = wide(local);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `w` is NUL-terminated; `buf` holds `len` u16s.
        let rc = unsafe { WNetGetConnectionW(w.as_ptr(), buf.as_mut_ptr(), &mut len) };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    pub fn mapped() -> Vec<Mapped> {
        let mask = logical_drives();
        let mut out: Vec<Mapped> = (0u8..26)
            .filter(|i| mask & (1 << i) != 0)
            .filter_map(|i| {
                let l = (b'A' + i) as char;
                let local = format!("{l}:");
                remote_of(&local).map(|remote| Mapped {
                    local: PathBuf::from(format!("{l}:\\")),
                    remote,
                    kind: Kind::WNet(local),
                })
            })
            .collect();
        let mut rc = RCLONE.lock().unwrap_or_else(|e| e.into_inner());
        rc.retain(|m| m.local.exists());
        out.extend(rc.iter().cloned());
        out
    }

    fn sshfs_win_installed() -> bool {
        ["ProgramFiles", "ProgramFiles(x86)"].iter().any(|v| {
            std::env::var_os(v).is_some_and(|p| {
                Path::new(&p)
                    .join("SSHFS-Win")
                    .join("bin")
                    .join("sshfs.exe")
                    .exists()
            })
        })
    }

    fn rclone_installed() -> bool {
        Command::new("rclone")
            .arg("version")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Runs `rclone obscure -`, feeding the password on stdin.
    fn rclone_obscure(password: &str) -> Result<String> {
        use std::io::Write;
        let mut child = Command::new("rclone")
            .args(["obscure", "-"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(password.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(Error::Other("rclone obscure failed".into()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn rclone_mount(t: &Target, letter: char) -> Result<Mapped> {
        const P: &str = "RCLONE_CONFIG_OPENVNC_";
        let mut cmd = Command::new("rclone");
        let ty = match t.proto {
            Proto::Sftp | Proto::Scp => "sftp",
            Proto::Ftp | Proto::Ftps => "ftp",
            Proto::Smb => "smb",
        };
        cmd.env(format!("{P}TYPE"), ty)
            .env(format!("{P}HOST"), &t.host)
            .env(format!("{P}USER"), &t.user)
            .env(
                format!("{P}PORT"),
                if t.port == 0 {
                    t.proto.default_port()
                } else {
                    t.port
                }
                .to_string(),
            );
        if !t.password.is_empty() {
            cmd.env(format!("{P}PASS"), rclone_obscure(&t.password)?);
        }
        if t.proto == Proto::Ftps {
            cmd.env(format!("{P}EXPLICIT_TLS"), "true");
        }
        let remote = format!("openvnc:{}", t.share.trim_start_matches('/'));
        let local = format!("{letter}:");
        let mut child = cmd
            .args([
                "mount",
                &remote,
                &local,
                "--vfs-cache-mode",
                "writes",
                "--network-mode",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let root = PathBuf::from(format!("{letter}:\\"));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            if let Some(_status) = child.try_wait()? {
                let mut err = Vec::new();
                if let Some(mut e) = child.stderr.take() {
                    use std::io::Read;
                    let _ = e.read_to_end(&mut err);
                }
                return Err(super::stderr_error("rclone mount", &err));
            }
            if root.exists() {
                let m = Mapped {
                    local: root,
                    remote: format!(
                        "{}://{}@{}/{}",
                        super::scheme(t.proto),
                        t.user,
                        t.host,
                        t.share.trim_matches('/')
                    ),
                    kind: Kind::Rclone(child.id()),
                };
                RCLONE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(m.clone());
                return Ok(m);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = child.kill();
        Err(Error::Connect("rclone mount timed out".into()))
    }

    pub fn kill_rclone(pid: u32, m: &Mapped) -> Result<()> {
        let st = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        RCLONE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x.local != m.local);
        if st.success() {
            Ok(())
        } else {
            Err(Error::Other(format!("could not stop rclone (pid {pid})")))
        }
    }

    pub fn map(t: &Target, wanted: Option<char>, persistent: bool) -> Result<Mapped> {
        let l = letter(wanted)?;
        match t.proto {
            Proto::Smb => add_connection(&unc(t), l, &t.user, &t.password, persistent),
            Proto::Sftp | Proto::Scp if sshfs_win_installed() => {
                add_connection(&sshfs_unc(t), l, &t.user, &t.password, persistent)
            }
            _ if rclone_installed() => rclone_mount(t, l),
            Proto::Sftp | Proto::Scp => Err(Error::Other(
                "to map an SFTP drive install SSHFS-Win and WinFsp (https://github.com/winfsp/sshfs-win) \
                 or rclone and WinFsp (https://rclone.org)"
                    .into(),
            )),
            _ => Err(Error::Other(
                "to map an FTP drive install rclone (https://rclone.org) and WinFsp (https://winfsp.dev)".into(),
            )),
        }
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use super::{split_domain, url, Kind, Mapped};
    use crate::{Error, Proto, Result, Target};

    fn gvfs_dir() -> Option<PathBuf> {
        std::env::var_os("XDG_RUNTIME_DIR").map(|d| PathBuf::from(d).join("gvfs"))
    }

    /// Finds the gvfs folder for `t` (e.g. `smb-share:server=h,share=s,user=u`).
    pub fn find_mount(t: &Target) -> Option<PathBuf> {
        let dir = gvfs_dir()?;
        let host = t.host.to_lowercase();
        let share = t.share.trim_matches('/').to_lowercase();
        let prefix = match t.proto {
            Proto::Smb => "smb-share:",
            Proto::Sftp | Proto::Scp => "sftp:",
            Proto::Ftp | Proto::Ftps => "ftp",
        };
        std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                let n = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                n.starts_with(prefix)
                    && (n.contains(&format!("host={host}"))
                        || n.contains(&format!("server={host}")))
                    && (t.proto != Proto::Smb || n.contains(&format!("share={share}")))
            })
    }

    pub fn map(t: &Target) -> Result<Mapped> {
        let u = url(t);
        let mut child = Command::new("gio")
            .args(["mount", &u])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::Other(format!("gio not available (install gvfs): {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            // gio prompts in order: SMB asks the domain before the password.
            let mut answers = String::new();
            if t.proto == Proto::Smb {
                answers.push_str(split_domain(&t.user).0.unwrap_or(""));
                answers.push('\n');
            }
            answers.push_str(&t.password);
            answers.push('\n');
            let _ = stdin.write_all(answers.as_bytes());
        }
        let out = child.wait_with_output()?;
        // "already mounted" is fine: we still look for the folder.
        if !out.status.success()
            && !String::from_utf8_lossy(&out.stderr)
                .to_lowercase()
                .contains("already mounted")
        {
            return Err(super::stderr_error("gio mount", &out.stderr));
        }
        let local = find_mount(t).ok_or_else(|| {
            Error::Other(
                "mounted, but the gvfs folder was not found (is gvfs-fuse running?)".into(),
            )
        })?;
        let mut remote = u;
        if let Some(at) = remote.find('@') {
            // Show without the user part.
            let start = remote.find("://").map(|i| i + 3).unwrap_or(0);
            remote.replace_range(start..=at, "");
        }
        Ok(Mapped {
            local,
            remote,
            kind: Kind::Gio,
        })
    }

    pub fn mapped() -> Vec<Mapped> {
        let Some(dir) = gvfs_dir() else {
            return Vec::new();
        };
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.path())
            .filter_map(|p| {
                let n = p.file_name()?.to_string_lossy().to_string();
                ["smb-share:", "sftp:", "ftp:", "ftps:"]
                    .iter()
                    .any(|s| n.starts_with(s))
                    .then_some(Mapped {
                        remote: n,
                        local: p,
                        kind: Kind::Gio,
                    })
            })
            .collect()
    }
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod mac {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::{mount_name, url, Kind, Mapped};
    use crate::{Error, Proto, Result, Target};

    fn mount_path(t: &Target) -> Result<PathBuf> {
        let home =
            std::env::var_os("HOME").ok_or_else(|| Error::Other("HOME is not set".into()))?;
        Ok(PathBuf::from(home).join("OpenVNC").join(mount_name(t)))
    }

    fn mount_dir(t: &Target) -> Result<PathBuf> {
        let dir = mount_path(t)?;
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Finder volume for an SMB share (`/Volumes/<share>`).
    fn volume(t: &Target) -> PathBuf {
        PathBuf::from("/Volumes").join(t.share.trim_matches('/').split('/').next().unwrap_or(""))
    }

    pub fn existing(t: &Target) -> Option<PathBuf> {
        let mut found = mount_path(t).ok().filter(|p| super::is_mount_point(p));
        if found.is_none() && t.proto == Proto::Smb {
            found = Some(volume(t)).filter(|p| super::is_mount_point(p));
        }
        found
    }

    fn find_sshfs() -> Option<&'static str> {
        [
            "/usr/local/bin/sshfs",
            "/opt/homebrew/bin/sshfs",
            "/usr/bin/sshfs",
        ]
        .into_iter()
        .find(|p| Path::new(p).exists())
    }

    pub fn map(t: &Target) -> Result<Mapped> {
        match t.proto {
            Proto::Smb => smb(t),
            Proto::Sftp | Proto::Scp => sshfs(t),
            Proto::Ftp | Proto::Ftps => Err(Error::Other(
                "mapping FTP drives is not supported on macOS".into(),
            )),
        }
    }

    fn smb(t: &Target) -> Result<Mapped> {
        let u = url(t);
        let dir = mount_dir(t)?;
        // `//user@host/share`, password from the keychain (-N: never prompt).
        let spec = u.trim_start_matches("smb:");
        let ok = Command::new("mount_smbfs")
            .arg("-N")
            .arg(spec)
            .arg(&dir)
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Ok(Mapped {
                local: dir,
                remote: u,
                kind: Kind::Umount,
            });
        }
        let _ = std::fs::remove_dir(&dir);
        // Finder asks for the password and mounts under /Volumes.
        let st = Command::new("open").arg(&u).status()?;
        if !st.success() {
            return Err(Error::Other(
                "could not open the SMB share in Finder".into(),
            ));
        }
        // `open` returns at once; wait for the user to answer Finder's prompt.
        let vol = volume(t);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !super::is_mount_point(&vol) {
            if std::time::Instant::now() >= deadline {
                return Err(Error::Other(
                    "the SMB share was not mounted (Finder login cancelled?)".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        Ok(Mapped {
            local: vol,
            remote: u,
            kind: Kind::Umount,
        })
    }

    fn sshfs(t: &Target) -> Result<Mapped> {
        let Some(bin) = find_sshfs() else {
            return Err(Error::Other(
                "to map an SFTP drive install macFUSE and sshfs (https://macfuse.github.io)".into(),
            ));
        };
        let dir = mount_dir(t)?;
        let src = format!("{}@{}:{}", t.user, t.host, t.share);
        let mut child = Command::new(bin)
            .arg(&src)
            .arg(&dir)
            .args([
                "-p",
                &t.port.to_string(),
                "-o",
                "password_stdin",
                "-o",
                &format!("volname={}", mount_name(t)),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(format!("{}\n", t.password).as_bytes());
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let _ = std::fs::remove_dir(&dir);
            return Err(super::stderr_error("sshfs", &out.stderr));
        }
        Ok(Mapped {
            local: dir,
            remote: format!("sftp://{}/{}", t.host, t.share.trim_matches('/')),
            kind: Kind::Umount,
        })
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn target(proto: Proto, user: &str, share: &str, port: u16) -> Target {
        Target {
            proto,
            host: "srv.local".into(),
            port,
            user: user.into(),
            password: "secret".into(),
            share: share.into(),
        }
    }

    #[test]
    fn free_letters_skip_used_and_a_to_c() {
        // A, C, D and Z used.
        let mask = 1 | (1 << 2) | (1 << 3) | (1 << 25);
        let free = free_from_mask(mask);
        assert_eq!(free.first(), Some(&'E'));
        assert_eq!(free.last(), Some(&'Y'));
        assert!(!free.contains(&'B'));
        assert_eq!(free.len(), 21);
    }

    #[test]
    fn pick_letter_last_free_or_wanted() {
        assert_eq!(pick_letter(0, None), Some('Z'));
        assert_eq!(pick_letter(1 << 25, None), Some('Y'));
        assert_eq!(pick_letter(0, Some('m')), Some('M'));
        assert_eq!(pick_letter(1 << 12, Some('M')), None);
        assert_eq!(pick_letter(u32::MAX, None), None);
    }

    #[test]
    fn pct_escapes() {
        assert_eq!(pct("a b@c", false), "a%20b%40c");
        assert_eq!(pct("x/y z", true), "x/y%20z");
        assert_eq!(pct("x/y", false), "x%2Fy");
        assert_eq!(pct("ç", false), "%C3%A7");
    }

    #[test]
    fn url_building() {
        assert_eq!(
            url(&target(Proto::Smb, "CORP\\bob", "Public Docs", 445)),
            "smb://CORP;bob@srv.local/Public%20Docs"
        );
        assert_eq!(
            url(&target(Proto::Sftp, "a@b", "/home/a", 2222)),
            "sftp://a%40b@srv.local:2222/home/a"
        );
        assert_eq!(url(&target(Proto::Ftps, "", "", 21)), "ftps://srv.local/");
        let mut t = target(Proto::Ftp, "u", "pub", 21);
        t.host = "fe80::1".into();
        assert_eq!(url(&t), "ftp://u@[fe80::1]/pub");
        assert!(!url(&t).contains("secret"));
    }

    #[test]
    fn unc_paths() {
        assert_eq!(
            unc(&target(Proto::Smb, "u", "/share/sub/", 445)),
            "\\\\srv.local\\share\\sub"
        );
        assert_eq!(
            sshfs_unc(&target(Proto::Sftp, "u", "/home/u", 22)),
            "\\\\sshfs.r\\u@srv.local\\home\\u"
        );
        assert_eq!(
            sshfs_unc(&target(Proto::Sftp, "u", "", 2222)),
            "\\\\sshfs.r\\u@srv.local!2222"
        );
    }

    #[test]
    fn mount_names_are_safe() {
        assert_eq!(
            mount_name(&target(Proto::Smb, "u", "a b/c", 445)),
            "srv.local-a_b_c"
        );
    }
}

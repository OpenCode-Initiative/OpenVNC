//! SMB 3 backend.
//!
//! The share is reached through the OS SMB client and then read as a local
//! folder with `std::fs`:
//! - Windows: authenticated with `WNetAddConnection2W` (no drive letter) and
//!   reached through its UNC path.
//! - Linux and macOS: mounted with [`crate::mount::map`] (`gio mount`,
//!   `mount_smbfs` or Finder) unless it is already mounted, and unmounted
//!   again when the connection is dropped if we mounted it.

// The helpers are unused where SMB is not supported (except by the tests).
#![cfg_attr(
    not(any(windows, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]

use std::fs;
use std::path::{Path, PathBuf};

use crate::{Entry, Error, RemoteFs, Result, Target};

/// Rejects host or share values that could escape the `\\host\share` form.
fn check_component(what: &str, s: &str) -> Result<()> {
    if s.is_empty() {
        return Err(Error::Other(format!("SMB {what} is empty")));
    }
    if s.chars()
        .any(|c| matches!(c, '\\' | '/' | '\0') || c.is_control())
    {
        return Err(Error::Other(format!("invalid SMB {what}")));
    }
    Ok(())
}

/// Builds `\\host\share`. IPv6 literals use the `ipv6-literal.net` form,
/// because `:` is not valid in a UNC host name.
fn unc_root(host: &str, share: &str) -> Result<String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let share = share.trim().trim_matches(|c| c == '/' || c == '\\');
    check_component("host", host)?;
    check_component("share", share)?;
    let host = if host.contains(':') {
        format!(
            "{}.ipv6-literal.net",
            host.replace(':', "-").replace('%', "s")
        )
    } else {
        host.to_string()
    };
    Ok(format!(r"\\{host}\{share}"))
}

/// Maps a `/`-separated share-relative path onto the share root. Rejects
/// `..` and anything that could leave the share.
fn sub_path(root: &Path, path: &str) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return Err(Error::Denied(path.to_string())),
            // `:` names an alternate data stream (or a drive) on Windows.
            p if (cfg!(windows) && p.contains(':'))
                || p.chars().any(|c| c == '\0' || c.is_control()) =>
            {
                return Err(Error::Other(format!("invalid path: {path}")));
            }
            p => out.push(p),
        }
    }
    Ok(out)
}

/// Maps an I/O error, keeping the share-relative path for the message.
fn map_io(e: std::io::Error, path: &str) -> Error {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => Error::NotFound(path.to_string()),
        ErrorKind::PermissionDenied => Error::Denied(path.to_string()),
        _ => Error::Io(e),
    }
}

fn mtime_secs(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn entry_from(name: String, m: &std::fs::Metadata) -> Entry {
    Entry {
        name,
        dir: m.is_dir(),
        size: if m.is_dir() { 0 } else { m.len() },
        mtime: mtime_secs(m),
    }
}

/// Copies with progress reports; returns the bytes copied.
fn copy_progress(
    src: &mut dyn std::io::Read,
    dst: &mut dyn std::io::Write,
    progress: &mut dyn FnMut(u64),
) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        dst.write_all(&buf[..n])?;
        done += n as u64;
        progress(done);
    }
    Ok(done)
}

/// What to release when the connection is dropped.
enum Guard {
    /// Nothing: the share was already reachable (or mounted by someone else).
    None,
    /// A Windows network connection we created, named by its UNC root.
    #[cfg(windows)]
    WNet(String),
    /// A mount we created.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Mount(crate::mount::Mapped),
}

/// A share reachable as a local folder (UNC path or mount point).
struct LocalShare {
    root: PathBuf,
    guard: Guard,
}

impl Drop for LocalShare {
    fn drop(&mut self) {
        match &self.guard {
            Guard::None => {}
            #[cfg(windows)]
            Guard::WNet(name) => win::cancel(name),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Guard::Mount(m) => {
                if let Err(e) = crate::mount::unmap(m) {
                    tracing::debug!(error = %e, "SMB unmount failed");
                }
            }
        }
    }
}

impl LocalShare {
    fn p(&self, path: &str) -> Result<PathBuf> {
        sub_path(&self.root, path)
    }
}

impl RemoteFs for LocalShare {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        let dir = self.p(path)?;
        let mut out = Vec::new();
        for e in fs::read_dir(&dir).map_err(|e| map_io(e, path))? {
            let e = e.map_err(|e| map_io(e, path))?;
            let Ok(m) = e.metadata() else { continue };
            out.push(entry_from(e.file_name().to_string_lossy().into_owned(), &m));
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<Entry> {
        let m = fs::metadata(self.p(path)?).map_err(|e| map_io(e, path))?;
        let name = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        Ok(entry_from(name, &m))
    }

    fn download(
        &mut self,
        path: &str,
        out: &mut dyn std::io::Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        let mut f = fs::File::open(self.p(path)?).map_err(|e| map_io(e, path))?;
        copy_progress(&mut f, out, progress)?;
        Ok(())
    }

    fn upload(
        &mut self,
        path: &str,
        src: &mut dyn std::io::Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        let mut f = fs::File::create(self.p(path)?).map_err(|e| map_io(e, path))?;
        let done = copy_progress(&mut std::io::Read::take(&mut *src, size), &mut f, progress)?;
        if done != size {
            return Err(Error::Other(format!(
                "short upload: {done} of {size} bytes"
            )));
        }
        f.sync_all().map_err(|e| map_io(e, path))?;
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> Result<()> {
        fs::create_dir(self.p(path)?).map_err(|e| map_io(e, path))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        fs::rename(self.p(from)?, self.p(to)?).map_err(|e| map_io(e, from))
    }

    fn remove(&mut self, path: &str, dir: bool) -> Result<()> {
        let p = self.p(path)?;
        if dir {
            fs::remove_dir(p)
        } else {
            fs::remove_file(p)
        }
        .map_err(|e| map_io(e, path))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 WNet calls, each with a SAFETY comment
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ACCOUNT_DISABLED, ERROR_ACCOUNT_EXPIRED,
        ERROR_ACCOUNT_RESTRICTION, ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_INVALID_PASSWORD,
        ERROR_LOGON_FAILURE, ERROR_PASSWORD_EXPIRED, ERROR_SESSION_CREDENTIAL_CONFLICT,
        ERROR_SUCCESS, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, WNetCancelConnection2W, CONNECT_TEMPORARY, NETRESOURCEW,
        RESOURCETYPE_DISK,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn cancel(root: &str) {
        let name = wide(root);
        // SAFETY: `name` is a valid NUL-terminated UTF-16 string that
        // outlives the call.
        let rc = unsafe { WNetCancelConnection2W(name.as_ptr(), 0, 0) };
        if rc != NO_ERROR {
            tracing::debug!(code = rc, "SMB disconnect failed");
        }
    }

    pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
        if t.port != 0 && t.port != crate::Proto::Smb.default_port() {
            return Err(Error::Other(
                "SMB on a port other than 445 is not supported".into(),
            ));
        }
        let root = unc_root(&t.host, &t.share)?;
        let mut remote = wide(&root);
        let user = wide(&t.user);
        let mut pass = wide(&t.password);
        // SAFETY: NETRESOURCEW is plain data; all-zero is a valid "empty" value.
        let mut nr: NETRESOURCEW = unsafe { std::mem::zeroed() };
        nr.dwType = RESOURCETYPE_DISK;
        nr.lpRemoteName = remote.as_mut_ptr();
        let (user_ptr, pass_ptr) = if t.user.is_empty() {
            (std::ptr::null(), std::ptr::null())
        } else {
            (user.as_ptr(), pass.as_ptr())
        };
        // SAFETY: `nr` points to `remote`, and `user`/`pass` are valid
        // NUL-terminated buffers; all outlive the call.
        let rc = unsafe { WNetAddConnection2W(&nr, pass_ptr, user_ptr, CONNECT_TEMPORARY) };
        // Do not keep the password in memory longer than needed.
        pass.iter_mut().for_each(|c| *c = 0);
        let guard = match rc {
            ERROR_SUCCESS => Guard::WNet(root.clone()),
            // A session to this server already exists (possibly with other
            // credentials): reuse it and leave it alone on drop.
            ERROR_SESSION_CREDENTIAL_CONFLICT => Guard::None,
            ERROR_LOGON_FAILURE
            | ERROR_INVALID_PASSWORD
            | ERROR_PASSWORD_EXPIRED
            | ERROR_ACCOUNT_DISABLED
            | ERROR_ACCOUNT_EXPIRED
            | ERROR_ACCOUNT_RESTRICTION => return Err(Error::Auth),
            ERROR_ACCESS_DENIED => return Err(Error::Denied(t.share.clone())),
            ERROR_BAD_NET_NAME => return Err(Error::NotFound(t.share.clone())),
            ERROR_BAD_NETPATH => {
                return Err(Error::Connect(format!("host unreachable: {}", t.host)))
            }
            code => {
                let e = std::io::Error::from_raw_os_error(code as i32);
                return Err(Error::Connect(e.to_string()));
            }
        };
        tracing::debug!(host = %t.host, share = %t.share, "SMB connected");
        let fs = LocalShare {
            root: PathBuf::from(root),
            guard,
        };
        // Fail early if the share is not reachable after all.
        fs::metadata(&fs.root).map_err(|e| map_io(e, "/"))?;
        Ok(Box::new(fs))
    }
}

/// Connects to `\\host\share` with the target's credentials.
#[cfg(windows)]
pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
    win::connect(t)
}

/// Mounts `//host/share` (or reuses an existing mount) and serves it as a
/// local folder. Linux needs gvfs (`gio`); macOS uses `mount_smbfs` with the
/// keychain, or Finder, which asks for the password.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
    // Same validation as on Windows: no separators in host or share.
    unc_root(&t.host, &t.share)?;
    let (root, guard) = match crate::mount::existing(t) {
        Some(p) => (p, Guard::None),
        None => {
            let m = crate::mount::map(t, None, false)?;
            (m.local.clone(), Guard::Mount(m))
        }
    };
    tracing::debug!(host = %t.host, share = %t.share, "SMB connected");
    let fs = LocalShare { root, guard };
    fs::metadata(&fs.root).map_err(|e| map_io(e, "/"))?;
    Ok(Box::new(fs))
}

/// No SMB client is wired in on this platform.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn connect(_t: &Target) -> Result<Box<dyn RemoteFs>> {
    Err(Error::Other(
        "SMB is not supported on this platform yet".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_plain() {
        assert_eq!(unc_root("srv", "data").unwrap(), r"\\srv\data");
        assert_eq!(unc_root(" srv ", "/data/").unwrap(), r"\\srv\data");
    }

    #[test]
    fn root_ipv6() {
        assert_eq!(
            unc_root("[fe80::1]", "c$").unwrap(),
            r"\\fe80--1.ipv6-literal.net\c$"
        );
        assert_eq!(
            unc_root("fe80::1%4", "x").unwrap(),
            r"\\fe80--1s4.ipv6-literal.net\x"
        );
    }

    #[test]
    fn root_rejects_bad() {
        assert!(unc_root("", "a").is_err());
        assert!(unc_root("srv", "").is_err());
        assert!(unc_root(r"srv\evil", "a").is_err());
        assert!(unc_root("srv", "a/b").is_err());
    }

    #[test]
    fn path_join() {
        let r = Path::new("share-root");
        assert_eq!(sub_path(r, "/").unwrap(), r);
        assert_eq!(sub_path(r, "").unwrap(), r);
        assert_eq!(sub_path(r, "/a/b.txt").unwrap(), r.join("a").join("b.txt"));
        assert_eq!(sub_path(r, "a//./b/").unwrap(), r.join("a").join("b"));
    }

    #[test]
    fn path_rejects_escape() {
        let r = Path::new("share-root");
        assert!(matches!(sub_path(r, "/a/../../x"), Err(Error::Denied(_))));
        assert!(sub_path(r, "/a\0b").is_err());
        if cfg!(windows) {
            assert!(sub_path(r, "/a:stream").is_err());
        }
    }

    #[test]
    fn copy_reports_progress() {
        let data = vec![7u8; 600 * 1024];
        let mut out = Vec::new();
        let mut last = 0;
        let n = copy_progress(&mut &data[..], &mut out, &mut |d| last = d).unwrap();
        assert_eq!(n, data.len() as u64);
        assert_eq!(last, n);
        assert_eq!(out, data);
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("openvnc-netfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Security: every operation stays inside the share root.
    #[test]
    fn share_ops_stay_inside_root() {
        let base = scratch("jail");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("secret.txt"), b"x").unwrap();
        let mut s = LocalShare {
            root: root.clone(),
            guard: Guard::None,
        };
        let mut sink = Vec::new();
        assert!(s
            .download("/../secret.txt", &mut sink, &mut |_| {})
            .is_err());
        assert!(s
            .upload("/../evil.txt", &mut &b"x"[..], 1, &mut |_| {})
            .is_err());
        assert!(s.mkdir("/a/../../b").is_err());
        assert!(s.rename("/x", "/../x").is_err());
        assert!(s.remove("/../secret.txt", false).is_err());
        assert!(s.list("/..").is_err());
        assert!(base.join("secret.txt").exists());
        assert!(!base.join("evil.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Performance: 64 MiB up and down through the share code; prints
    /// MB/s and fails only on a pathological slowdown.
    #[test]
    fn share_throughput() {
        let root = scratch("perf");
        let mut s = LocalShare {
            root: root.clone(),
            guard: Guard::None,
        };
        let data = vec![0x5au8; 64 << 20];
        let t = std::time::Instant::now();
        s.upload("/big.bin", &mut &data[..], data.len() as u64, &mut |_| {})
            .unwrap();
        let up = t.elapsed();
        let mut back = Vec::with_capacity(data.len());
        let t = std::time::Instant::now();
        s.download("/big.bin", &mut back, &mut |_| {}).unwrap();
        let down = t.elapsed();
        assert!(back == data);
        let mbps = |d: std::time::Duration| 64.0 / d.as_secs_f64().max(1e-9);
        println!(
            "smb local share: up {:.0} MB/s, down {:.0} MB/s",
            mbps(up),
            mbps(down)
        );
        assert!(up.as_secs() < 30 && down.as_secs() < 30);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn io_mapping() {
        let e = map_io(std::io::Error::from(std::io::ErrorKind::NotFound), "/x");
        assert!(matches!(e, Error::NotFound(p) if p == "/x"));
        let e = map_io(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            "/y",
        );
        assert!(matches!(e, Error::Denied(_)));
    }
}

//! Remote file explorer (FS_REQUEST/FS_RESPONSE).
//!
//! Each request carries an absolute path chosen by the client, so every
//! path is treated as hostile:
//!
//! - it must be absolute, with no `..`, no NUL and no network path (UNC);
//! - it is canonicalized (resolving symlinks and junctions) before use;
//! - with `files_access = "folders"` (or `files_root`/`files_roots` set),
//!   the canonical path must stay inside one of the canonical roots (a link
//!   pointing outside is refused); none valid = explorer off;
//! - with `files_access = "all"`, every drive is visible, with the
//!   permissions of the user;
//! - creations (mkdir, upload, rename target) canonicalize the **parent**
//!   and validate the final name; targets that are already links are not
//!   followed;
//! - delete never follows links: it removes the link itself.
//! - with `files_access = "home"` (the default), the root is the user's folder
//!   (USERPROFILE/HOME), never the whole disk; in the service's SYSTEM
//!   helper, it is the profile of the user logged on to the console and
//!   each operation runs impersonating that user (see [`crate::userctx`]);
//! - write/delete is always denied in system folders (ProgramData\OpenVNC,
//!   Program Files, Windows, install folder), even if the root includes them.
//!
//! Permissions: list and download require `files_send`; upload, create
//! folder, rename and delete require `files_receive`. Both apply only if
//! the session has the `files` permission.

use openvnc_protocol::{FsEntry, FsOp, FsReply, MAX_FILE_CHUNK, MAX_FS_ENTRIES};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// What the explorer may see, before canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The given profile, else the process user's folder.
    Home(Option<PathBuf>),
    /// Only these folders (each one a root).
    Folders(Vec<PathBuf>),
    /// Every drive.
    All,
}

/// Explorer state in a session.
pub struct Explorer {
    /// Canonical roots (None = whole disk).
    roots: Option<Vec<PathBuf>>,
    /// Canonical folders where write/delete are always denied.
    protected: Vec<PathBuf>,
    read_ok: bool,
    write_ok: bool,
    /// Maximum size of a file uploaded by the client.
    max_file: u64,
}

type Res<T> = Result<T, String>;

impl Explorer {
    /// Creates from the configuration. `allowed` = negotiated capability and
    /// the session's `files` permission. `profile` = profile of the
    /// impersonated user (service helper), the root when there is no
    /// `files_root`.
    pub fn new(cfg: &crate::Config, allowed: bool, profile: Option<&Path>) -> Self {
        let scope = crate::userctx::explorer_scope(
            cfg.files_access,
            cfg.files_root.as_deref(),
            &cfg.files_roots,
            profile,
        );
        Explorer::with_scope(
            scope,
            allowed && cfg.files_send,
            allowed && cfg.files_receive,
            cfg.files_max_mb.saturating_mul(1024 * 1024),
            protected_dirs(),
        )
    }

    /// Explicit constructor (tests): one root, or the user's folder.
    #[cfg(test)]
    pub fn with(root: Option<&Path>, read_ok: bool, write_ok: bool, max_file: u64) -> Self {
        Explorer::with_protected(root, read_ok, write_ok, max_file, protected_dirs())
    }

    /// Constructor with an explicit list of protected folders (tests).
    #[cfg(test)]
    pub fn with_protected(
        root: Option<&Path>,
        read_ok: bool,
        write_ok: bool,
        max_file: u64,
        protected: Vec<PathBuf>,
    ) -> Self {
        let scope = match root {
            Some(r) => Scope::Folders(vec![r.to_path_buf()]),
            None => Scope::Home(None),
        };
        Explorer::with_scope(scope, read_ok, write_ok, max_file, protected)
    }

    /// Constructor from a scope.
    pub fn with_scope(
        scope: Scope,
        read_ok: bool,
        write_ok: bool,
        max_file: u64,
        protected: Vec<PathBuf>,
    ) -> Self {
        let wanted = match scope {
            Scope::All => None,
            Scope::Folders(v) => Some(v),
            // no user folder: the whole disk, as before
            Scope::Home(p) => p.map(|p| vec![p]).or_else(|| home_dir().map(|h| vec![h])),
        };
        // invalid (nonexistent) roots are dropped; none left disables the
        // explorer: never falls back to the whole disk by mistake
        let (roots, ok) = match wanted {
            Some(list) => {
                let mut c: Vec<PathBuf> = Vec::new();
                for r in list {
                    if let Ok(p) = fs::canonicalize(&r) {
                        if p.is_dir() && !c.contains(&p) {
                            c.push(p);
                        }
                    }
                }
                let ok = !c.is_empty();
                (Some(c), ok)
            }
            None => (None, true),
        };
        let protected = protected
            .into_iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect();
        Explorer {
            roots,
            protected,
            read_ok: read_ok && ok,
            write_ok: write_ok && ok,
            max_file,
        }
    }

    /// Some access enabled.
    #[cfg(test)]
    pub fn enabled(&self) -> bool {
        self.read_ok || self.write_ok
    }

    /// Runs an operation.
    pub fn handle(&self, op: &FsOp) -> FsReply {
        let r = match op {
            FsOp::Roots => self.need_read().map(|_| FsReply::Roots {
                roots: self.roots(),
            }),
            FsOp::List { path } => self.need_read().and_then(|_| self.list(path)),
            FsOp::Read { path, offset, len } => self
                .need_read()
                .and_then(|_| self.read(path, *offset, *len)),
            FsOp::Mkdir { path } => self.need_write().and_then(|_| self.mkdir(path)),
            FsOp::Rename { from, to } => self.need_write().and_then(|_| self.rename(from, to)),
            FsOp::Delete { path } => self.need_write().and_then(|_| self.delete(path)),
            FsOp::Write {
                path,
                offset,
                overwrite,
                data,
            } => self
                .need_write()
                .and_then(|_| self.write(path, *offset, *overwrite, data)),
        };
        r.unwrap_or_else(|message| FsReply::Error { message })
    }

    fn need_read(&self) -> Res<()> {
        if self.read_ok {
            Ok(())
        } else {
            Err("the server does not allow listing or downloading files".into())
        }
    }

    fn need_write(&self) -> Res<()> {
        if self.write_ok {
            Ok(())
        } else {
            Err("the server does not allow uploading or changing files".into())
        }
    }

    fn roots(&self) -> Vec<String> {
        if let Some(r) = &self.roots {
            return r.iter().map(|p| display(p)).collect();
        }
        let mut out = Vec::new();
        if let Some(h) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            if let Ok(c) = fs::canonicalize(h) {
                out.push(display(&c));
            }
        }
        #[cfg(windows)]
        for l in b'C'..=b'Z' {
            let d = format!("{}:\\", l as char);
            if Path::new(&d).is_dir() {
                out.push(d);
            }
        }
        #[cfg(not(windows))]
        out.push("/".into());
        out
    }

    /// Existing path, canonical and inside the root.
    pub fn resolve_existing(&self, raw: &str) -> Res<PathBuf> {
        let p = check_syntax(raw)?;
        let c = fs::canonicalize(&p).map_err(|e| format!("{raw}: {e}"))?;
        self.confine(&c)?;
        Ok(c)
    }

    /// Path to create: canonical parent inside the root + valid name. The
    /// target may or may not exist; if it exists and is a link, it is
    /// returned without following it.
    pub fn resolve_new(&self, raw: &str) -> Res<PathBuf> {
        let p = check_syntax(raw)?;
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{raw}: no file name"))?;
        openvnc_protocol::sanitize_file_name(name).map_err(|_| format!("invalid name: {name}"))?;
        let parent = p.parent().ok_or_else(|| format!("{raw}: no folder"))?;
        let cp = fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        self.confine(&cp)?;
        if !cp.is_dir() {
            return Err(format!("{}: not a folder", parent.display()));
        }
        Ok(cp.join(name))
    }

    fn confine(&self, canonical: &Path) -> Res<()> {
        match &self.roots {
            Some(r) if !r.iter().any(|b| canonical.starts_with(b)) => {
                Err("path outside the folders allowed by the server".into())
            }
            _ => Ok(()),
        }
    }

    /// Denies write/delete in system folders, whatever the root.
    fn writable(&self, canonical: &Path) -> Res<()> {
        if self.protected.iter().any(|b| path_under(canonical, b)) {
            return Err("folder protected by the server: write denied".into());
        }
        Ok(())
    }

    fn is_root(&self, p: &Path) -> bool {
        self.roots
            .as_ref()
            .is_some_and(|r| r.iter().any(|b| b == p))
            || p.parent().is_none()
    }

    fn list(&self, raw: &str) -> Res<FsReply> {
        let dir = self.resolve_existing(raw)?;
        if !dir.is_dir() {
            return Err(format!("{raw}: not a folder"));
        }
        let mut entries = Vec::new();
        for e in fs::read_dir(&dir).map_err(|e| format!("{raw}: {e}"))? {
            let Ok(e) = e else { continue };
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                continue; // non-UTF-8 name: not representable in the protocol
            };
            if name.len() > 1024 || name.chars().any(char::is_control) {
                continue;
            }
            // follows links to learn the type; a broken link shows as a file
            let md = fs::metadata(e.path()).or_else(|_| e.metadata());
            let (is_dir, size, modified) = match md {
                Ok(m) => (m.is_dir(), if m.is_dir() { 0 } else { m.len() }, mtime(&m)),
                Err(_) => (false, 0, 0),
            };
            entries.push(FsEntry {
                name,
                is_dir,
                size,
                modified,
            });
            if entries.len() >= MAX_FS_ENTRIES {
                break;
            }
        }
        Ok(FsReply::Entries {
            path: display(&dir),
            entries,
        })
    }

    fn read(&self, raw: &str, offset: u64, len: u32) -> Res<FsReply> {
        let p = self.resolve_existing(raw)?;
        let mut f = fs::File::open(&p).map_err(|e| format!("{raw}: {e}"))?;
        let md = f.metadata().map_err(|e| e.to_string())?;
        if !md.is_file() {
            return Err(format!("{raw}: not a file"));
        }
        let n = (len as usize).min(MAX_FILE_CHUNK);
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut data = vec![0u8; n];
        let mut got = 0;
        while got < n {
            match f.read(&mut data[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) => return Err(e.to_string()),
            }
        }
        data.truncate(got);
        let eof = offset.saturating_add(got as u64) >= md.len();
        Ok(FsReply::Data { data, eof })
    }

    fn mkdir(&self, raw: &str) -> Res<FsReply> {
        let p = self.resolve_new(raw)?;
        self.writable(&p)?;
        fs::create_dir(&p).map_err(|e| format!("{raw}: {e}"))?;
        Ok(FsReply::Ok)
    }

    fn rename(&self, from: &str, to: &str) -> Res<FsReply> {
        // the source is not followed: renaming a link renames the link
        let src = self.resolve_new(from)?;
        self.writable(&src)?;
        if fs::symlink_metadata(&src).is_err() {
            return Err(format!("{from}: does not exist"));
        }
        if self.is_root(&src) {
            return Err("renaming the root is not allowed".into());
        }
        let dst = self.resolve_new(to)?;
        self.writable(&dst)?;
        if fs::symlink_metadata(&dst).is_ok() {
            return Err(format!("{to}: already exists"));
        }
        // moving a folder into itself
        if dst.starts_with(&src) {
            return Err("target inside the source".into());
        }
        fs::rename(&src, &dst).map_err(|e| format!("{from}: {e}"))?;
        Ok(FsReply::Ok)
    }

    fn delete(&self, raw: &str) -> Res<FsReply> {
        let p = self.resolve_new(raw)?;
        self.writable(&p)?;
        if self.is_root(&p) {
            return Err("deleting the root is not allowed".into());
        }
        let md = fs::symlink_metadata(&p).map_err(|e| format!("{raw}: {e}"))?;
        let r = if md.file_type().is_symlink() {
            // removes only the link; on Windows a folder link goes with remove_dir
            fs::remove_file(&p).or_else(|_| fs::remove_dir(&p))
        } else if md.is_dir() {
            // remove_dir_all does not follow links inside the tree
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        r.map_err(|e| format!("{raw}: {e}"))?;
        Ok(FsReply::Ok)
    }

    fn write(&self, raw: &str, offset: u64, overwrite: bool, data: &[u8]) -> Res<FsReply> {
        let end = offset.saturating_add(data.len() as u64);
        if end > self.max_file {
            return Err(format!(
                "file larger than the server limit ({} MiB)",
                self.max_file / (1024 * 1024)
            ));
        }
        let p = self.resolve_new(raw)?;
        self.writable(&p)?;
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                return Err(format!("{raw}: is a link; it will not be followed"));
            }
            if m.is_dir() {
                return Err(format!("{raw}: is a folder"));
            }
        }
        let mut f = if offset == 0 {
            let mut o = fs::OpenOptions::new();
            o.write(true);
            if overwrite {
                o.create(true).truncate(true);
            } else {
                o.create_new(true);
            }
            o.open(&p).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => format!("{raw}: already exists"),
                _ => format!("{raw}: {e}"),
            })?
        } else {
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .map_err(|e| format!("{raw}: {e}"))?;
            let len = f.metadata().map_err(|e| e.to_string())?.len();
            if len != offset {
                return Err(format!("{raw}: chunk out of order"));
            }
            f
        };
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| format!("{raw}: {e}"))?;
        Ok(FsReply::Ok)
    }
}

/// Canonical user folder (USERPROFILE on Windows, HOME elsewhere).
fn home_dir() -> Option<PathBuf> {
    let h = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    fs::canonicalize(h).ok().filter(|c| c.is_dir())
}

/// System folders where the explorer never writes.
fn protected_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(pd) = std::env::var_os("ProgramData") {
        v.push(PathBuf::from(pd).join("OpenVNC"));
    }
    for k in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "WINDIR",
        "SystemRoot",
    ] {
        if let Some(d) = std::env::var_os(k) {
            v.push(PathBuf::from(d));
        }
    }
    // install folder (where the executable is)
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        v.push(dir);
    }
    v
}

/// `p` is inside `base` (both canonical). On Windows the comparison
/// ignores case.
fn path_under(p: &Path, base: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut pc = p.components();
        for b in base.components() {
            match pc.next() {
                Some(c)
                    if c.as_os_str().to_string_lossy().to_lowercase()
                        == b.as_os_str().to_string_lossy().to_lowercase() => {}
                _ => return false,
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        p.starts_with(base)
    }
}

/// Syntactic validation: absolute, no `..`, no NUL, no UNC.
pub fn check_syntax(raw: &str) -> Res<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("invalid path".into());
    }
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        return Err(format!("{raw}: path must be absolute"));
    }
    for c in p.components() {
        match c {
            Component::ParentDir => return Err(format!("{raw}: '..' is not allowed")),
            Component::Prefix(px) => {
                use std::path::Prefix::*;
                match px.kind() {
                    Disk(_) | VerbatimDisk(_) => {}
                    _ => return Err(format!("{raw}: network or device path")),
                }
            }
            _ => {}
        }
    }
    Ok(p)
}

/// Path for display (without the Windows `\\?\` prefix).
pub fn display(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => rest.to_string(),
        _ => s,
    }
}

fn mtime(m: &fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Records in the audit log. Reads and writes only on the first chunk
/// (start of each download/upload); failures always.
pub fn audit(
    audit: &openvnc_security::audit::AuditLog,
    peer: &str,
    user: &str,
    op: &FsOp,
    reply: &FsReply,
) {
    let (event, path, extra): (&str, &str, String) = match op {
        FsOp::Roots => return,
        FsOp::List { path } => ("fs_list", path, String::new()),
        FsOp::Read { path, offset, .. } => {
            if *offset != 0 && !matches!(reply, FsReply::Error { .. }) {
                return;
            }
            ("fs_download", path, String::new())
        }
        FsOp::Write {
            path,
            offset,
            overwrite,
            ..
        } => {
            if *offset != 0 && !matches!(reply, FsReply::Error { .. }) {
                return;
            }
            ("fs_upload", path, format!("overwrite={overwrite}"))
        }
        FsOp::Mkdir { path } => ("fs_mkdir", path, String::new()),
        FsOp::Rename { from, to } => ("fs_rename", from, format!("to={to}")),
        FsOp::Delete { path } => ("fs_delete", path, String::new()),
    };
    let result = match reply {
        FsReply::Error { message } => message.as_str(),
        _ => "ok",
    };
    audit.record(
        event,
        &[
            ("peer", peer),
            ("user", user),
            ("path", path),
            ("extra", &extra),
            ("result", result),
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &Path) -> String {
        p.display().to_string()
    }

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        let out = t.path().join("outside");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(root.join("a.txt"), b"content").unwrap();
        fs::write(out.join("secret.txt"), b"x").unwrap();
        (t, root, out)
    }

    fn err(r: FsReply) -> String {
        match r {
            FsReply::Error { message } => message,
            o => panic!("expected an error, got {o:?}"),
        }
    }

    #[test]
    fn syntax() {
        assert!(check_syntax("").is_err());
        assert!(check_syntax("relative/x").is_err());
        assert!(check_syntax("a\0b").is_err());
        #[cfg(windows)]
        {
            assert!(check_syntax(r"C:\a\..\b").is_err());
            assert!(check_syntax(r"\\server\share\x").is_err());
            assert!(check_syntax(r"\\.\PhysicalDrive0").is_err());
            assert!(check_syntax(r"C:relative").is_err());
            assert!(check_syntax(r"C:\ok\x").is_ok());
        }
        #[cfg(not(windows))]
        {
            assert!(check_syntax("/a/../b").is_err());
            assert!(check_syntax("/ok/x").is_ok());
        }
    }

    #[test]
    fn confined_to_root() {
        let (_t, root, out) = setup();
        let x = Explorer::with(Some(&root), true, true, 1 << 20);
        // inside
        assert!(matches!(
            x.handle(&FsOp::List { path: s(&root) }),
            FsReply::Entries { .. }
        ));
        // outside (absolute)
        err(x.handle(&FsOp::List { path: s(&out) }));
        err(x.handle(&FsOp::Read {
            path: s(&out.join("secret.txt")),
            offset: 0,
            len: 10,
        }));
        // traversal
        let trav = format!(
            "{}{}..{}outside",
            s(&root),
            std::path::MAIN_SEPARATOR,
            std::path::MAIN_SEPARATOR
        );
        err(x.handle(&FsOp::List { path: trav }));
        // create outside
        err(x.handle(&FsOp::Mkdir {
            path: s(&out.join("new")),
        }));
        err(x.handle(&FsOp::Write {
            path: s(&out.join("w.txt")),
            offset: 0,
            overwrite: true,
            data: b"x".to_vec(),
        }));
        // move outside
        err(x.handle(&FsOp::Rename {
            from: s(&root.join("a.txt")),
            to: s(&out.join("a.txt")),
        }));
        // delete the root
        err(x.handle(&FsOp::Delete { path: s(&root) }));
        assert!(root.exists() && out.join("secret.txt").exists());
        // roots = only the configured root
        match x.handle(&FsOp::Roots) {
            FsReply::Roots { roots } => {
                assert_eq!(roots, vec![display(&fs::canonicalize(&root).unwrap())])
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn missing_root_disables() {
        let x = Explorer::with(Some(Path::new("/does/not/exist/openvnc")), true, true, 1);
        assert!(!x.enabled());
    }

    #[test]
    fn basic_operations() {
        let (_t, root, _out) = setup();
        let x = Explorer::with(Some(&root), true, true, 1 << 20);
        let f = root.join("sub").join("new.bin");
        assert_eq!(
            x.handle(&FsOp::Write {
                path: s(&f),
                offset: 0,
                overwrite: false,
                data: b"abc".to_vec()
            }),
            FsReply::Ok
        );
        assert_eq!(
            x.handle(&FsOp::Write {
                path: s(&f),
                offset: 3,
                overwrite: false,
                data: b"def".to_vec()
            }),
            FsReply::Ok
        );
        // out of order and without overwriting
        err(x.handle(&FsOp::Write {
            path: s(&f),
            offset: 99,
            overwrite: false,
            data: b"z".to_vec(),
        }));
        assert!(err(x.handle(&FsOp::Write {
            path: s(&f),
            offset: 0,
            overwrite: false,
            data: b"z".to_vec(),
        }))
        .contains("already exists"));
        assert_eq!(fs::read(&f).unwrap(), b"abcdef");
        match x.handle(&FsOp::Read {
            path: s(&f),
            offset: 2,
            len: 100,
        }) {
            FsReply::Data { data, eof } => {
                assert_eq!(data, b"cdef");
                assert!(eof);
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(
            x.handle(&FsOp::Mkdir {
                path: s(&root.join("p"))
            }),
            FsReply::Ok
        );
        assert_eq!(
            x.handle(&FsOp::Rename {
                from: s(&f),
                to: s(&root.join("p").join("r.bin"))
            }),
            FsReply::Ok
        );
        // folder into itself
        err(x.handle(&FsOp::Rename {
            from: s(&root.join("p")),
            to: s(&root.join("p").join("q")),
        }));
        match x.handle(&FsOp::List {
            path: s(&root.join("p")),
        }) {
            FsReply::Entries { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].name, "r.bin");
                assert_eq!(entries[0].size, 6);
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(
            x.handle(&FsOp::Delete {
                path: s(&root.join("p"))
            }),
            FsReply::Ok
        );
        assert!(!root.join("p").exists());
        // size limit
        let small = Explorer::with(Some(&root), true, true, 4);
        err(small.handle(&FsOp::Write {
            path: s(&root.join("g.bin")),
            offset: 0,
            overwrite: true,
            data: vec![0; 5],
        }));
    }

    #[test]
    fn permissions() {
        let (_t, root, _out) = setup();
        let ro = Explorer::with(Some(&root), true, false, 1 << 20);
        assert!(matches!(
            ro.handle(&FsOp::List { path: s(&root) }),
            FsReply::Entries { .. }
        ));
        err(ro.handle(&FsOp::Delete {
            path: s(&root.join("a.txt")),
        }));
        err(ro.handle(&FsOp::Mkdir {
            path: s(&root.join("m")),
        }));
        let wo = Explorer::with(Some(&root), false, true, 1 << 20);
        err(wo.handle(&FsOp::List { path: s(&root) }));
        err(wo.handle(&FsOp::Read {
            path: s(&root.join("a.txt")),
            offset: 0,
            len: 1,
        }));
        let none = Explorer::with(None, false, false, 1);
        assert!(!none.enabled());
        err(none.handle(&FsOp::Roots));
        assert!(root.join("a.txt").exists());
    }

    /// Symlinks (on Windows they require a privilege or developer mode;
    /// without them the test only checks what it can).
    #[test]
    fn link_to_outside_is_refused() {
        let (_t, root, out) = setup();
        let link = root.join("shortcut");
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&out, &link).is_ok();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&out, &link).is_ok();
        if !made {
            eprintln!("no permission to create links; partial test");
            return;
        }
        let x = Explorer::with(Some(&root), true, true, 1 << 20);
        err(x.handle(&FsOp::List { path: s(&link) }));
        err(x.handle(&FsOp::Read {
            path: s(&link.join("secret.txt")),
            offset: 0,
            len: 1,
        }));
        err(x.handle(&FsOp::Write {
            path: s(&link.join("w.txt")),
            offset: 0,
            overwrite: true,
            data: b"x".to_vec(),
        }));
        err(x.handle(&FsOp::Write {
            path: s(&link),
            offset: 0,
            overwrite: true,
            data: b"x".to_vec(),
        }));
        // deleting the link removes only the link
        assert_eq!(x.handle(&FsOp::Delete { path: s(&link) }), FsReply::Ok);
        assert!(out.join("secret.txt").exists());
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn protected_folder_denies_write() {
        let (_t, root, _out) = setup();
        let prot = root.join("sub");
        let x = Explorer::with_protected(Some(&root), true, true, 1 << 20, vec![prot.clone()]);
        // reading is still allowed
        assert!(matches!(
            x.handle(&FsOp::List { path: s(&prot) }),
            FsReply::Entries { .. }
        ));
        err(x.handle(&FsOp::Write {
            path: s(&prot.join("x.bin")),
            offset: 0,
            overwrite: true,
            data: b"x".to_vec(),
        }));
        err(x.handle(&FsOp::Mkdir {
            path: s(&prot.join("d")),
        }));
        err(x.handle(&FsOp::Delete { path: s(&prot) }));
        err(x.handle(&FsOp::Rename {
            from: s(&root.join("a.txt")),
            to: s(&prot.join("a.txt")),
        }));
        assert!(root.join("a.txt").exists());
        assert!(!prot.join("x.bin").exists());
        // outside the protected folder works as usual
        assert_eq!(
            x.handle(&FsOp::Mkdir {
                path: s(&root.join("free"))
            }),
            FsReply::Ok
        );
    }

    #[cfg(windows)]
    #[test]
    fn protected_folder_ignores_case() {
        let (_t, root, _out) = setup();
        let up = PathBuf::from(s(&root.join("sub")).to_uppercase());
        let x = Explorer::with_protected(Some(&root), true, true, 1 << 20, vec![up]);
        err(x.handle(&FsOp::Mkdir {
            path: s(&root.join("sub").join("d")),
        }));
        assert!(path_under(
            Path::new(r"C:\Windows\System32"),
            Path::new(r"c:\windows")
        ));
        assert!(!path_under(
            Path::new(r"C:\Windows2"),
            Path::new(r"C:\Windows")
        ));
    }

    #[test]
    fn no_root_uses_user_folder() {
        let x = Explorer::with(None, true, false, 1);
        if let Some(h) = home_dir() {
            assert_eq!(x.roots, Some(vec![h.clone()]));
            assert_eq!(x.roots(), vec![display(&h)]);
        }
    }

    #[test]
    fn several_folders() {
        let (_t, root, out) = setup();
        let a = root.join("sub");
        let missing = root.join("does-not-exist");
        let x = Explorer::with_scope(
            Scope::Folders(vec![a.clone(), out.clone(), missing, a.clone()]),
            true,
            true,
            1 << 20,
            vec![],
        );
        let ca = fs::canonicalize(&a).unwrap();
        let co = fs::canonicalize(&out).unwrap();
        // each valid folder is a root, once; the missing one is dropped
        match x.handle(&FsOp::Roots) {
            FsReply::Roots { roots } => assert_eq!(roots, vec![display(&ca), display(&co)]),
            o => panic!("{o:?}"),
        }
        // both are reachable
        assert!(matches!(
            x.handle(&FsOp::List { path: s(&a) }),
            FsReply::Entries { .. }
        ));
        assert!(matches!(
            x.handle(&FsOp::Read {
                path: s(&out.join("secret.txt")),
                offset: 0,
                len: 10
            }),
            FsReply::Data { .. }
        ));
        // the parent of both is not
        err(x.handle(&FsOp::List { path: s(&root) }));
        err(x.handle(&FsOp::Read {
            path: s(&root.join("a.txt")),
            offset: 0,
            len: 10,
        }));
        // moving between two allowed folders works
        assert_eq!(
            x.handle(&FsOp::Rename {
                from: s(&out.join("secret.txt")),
                to: s(&a.join("moved.txt")),
            }),
            FsReply::Ok
        );
        // no root can be renamed or deleted
        err(x.handle(&FsOp::Delete { path: s(&out) }));
        err(x.handle(&FsOp::Rename {
            from: s(&a),
            to: s(&out.join("x")),
        }));
        assert!(a.exists() && out.exists());
    }

    #[test]
    fn folders_none_valid_disables() {
        let x = Explorer::with_scope(Scope::Folders(vec![]), true, true, 1, vec![]);
        assert!(!x.enabled());
        let x = Explorer::with_scope(
            Scope::Folders(vec![PathBuf::from("/does/not/exist/openvnc")]),
            true,
            true,
            1,
            vec![],
        );
        assert!(!x.enabled());
        err(x.handle(&FsOp::Roots));
    }

    #[test]
    fn all_sees_every_drive_but_keeps_protection() {
        let (_t, root, out) = setup();
        let prot = out.clone();
        let x = Explorer::with_scope(Scope::All, true, true, 1 << 20, vec![prot]);
        assert!(x.enabled());
        // anywhere is visible
        assert!(matches!(
            x.handle(&FsOp::List { path: s(&root) }),
            FsReply::Entries { .. }
        ));
        match x.handle(&FsOp::Roots) {
            FsReply::Roots { roots } => {
                #[cfg(not(windows))]
                assert!(roots.contains(&"/".to_string()));
                #[cfg(windows)]
                assert!(roots.iter().any(|r| r.ends_with(":\\")));
            }
            o => panic!("{o:?}"),
        }
        // protected folders stay read-only
        assert!(matches!(
            x.handle(&FsOp::Read {
                path: s(&out.join("secret.txt")),
                offset: 0,
                len: 10
            }),
            FsReply::Data { .. }
        ));
        err(x.handle(&FsOp::Mkdir {
            path: s(&out.join("new")),
        }));
        err(x.handle(&FsOp::Delete {
            path: s(&out.join("secret.txt")),
        }));
    }
}

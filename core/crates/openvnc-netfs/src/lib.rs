//! File transfer over protocols other than OpenVNC's own: FTP/FTPS,
//! SCP/SFTP and SMB3, behind one [`RemoteFs`] trait, plus mapping a network
//! share as a local drive ([`mount`]).
//!
//! The API is blocking; callers run it on a blocking thread.

use std::io::{Read, Write};

pub mod ftp;
pub mod mount;
pub mod smb;
pub mod ssh;

/// Which protocol a [`Target`] uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    /// Plain FTP (unencrypted, warn the user).
    Ftp,
    /// FTP over explicit TLS.
    Ftps,
    /// SFTP over SSH (used for "SCP" too: same credentials, safer).
    Sftp,
    /// Classic SCP over SSH.
    Scp,
    /// SMB 3 (encryption required when the server supports it).
    Smb,
}

impl Proto {
    /// Default TCP port.
    pub fn default_port(self) -> u16 {
        match self {
            Proto::Ftp | Proto::Ftps => 21,
            Proto::Sftp | Proto::Scp => 22,
            Proto::Smb => 445,
        }
    }

    /// Whether the data travels encrypted.
    pub fn encrypted(self) -> bool {
        !matches!(self, Proto::Ftp)
    }
}

/// Where to connect. `password` is never logged.
#[derive(Clone)]
pub struct Target {
    /// Protocol to use.
    pub proto: Proto,
    /// Server name or address.
    pub host: String,
    /// TCP port (0 means the protocol default).
    pub port: u16,
    /// User name (empty for anonymous or the current session).
    pub user: String,
    /// Password, never logged.
    pub password: String,
    /// SMB share name, or the start folder for the others.
    pub share: String,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("proto", &self.proto)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("share", &self.share)
            .finish_non_exhaustive()
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// File or folder name, without the path.
    pub name: String,
    /// Whether it is a folder.
    pub dir: bool,
    /// Size in bytes (0 for folders).
    pub size: u64,
    /// Modification time, seconds since the Unix epoch (0 if unknown).
    pub mtime: u64,
}

/// What can go wrong with a remote file system.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("connection failed: {0}")]
    /// The server could not be reached or the session broke.
    Connect(String),
    #[error("authentication failed")]
    /// Wrong user or password.
    Auth,
    #[error("not found: {0}")]
    /// The path does not exist.
    NotFound(String),
    #[error("permission denied: {0}")]
    /// The server refused the operation.
    Denied(String),
    #[error("{0}")]
    /// Any other failure, with a message for the user.
    Other(String),
    #[error(transparent)]
    /// A local I/O error.
    Io(#[from] std::io::Error),
}

/// Result of the remote file system calls.
pub type Result<T> = std::result::Result<T, Error>;

/// A connected remote file system. Paths are absolute, `/`-separated
/// (relative to the share for SMB).
pub trait RemoteFs: Send {
    /// Lists a folder.
    fn list(&mut self, path: &str) -> Result<Vec<Entry>>;
    /// Describes one file or folder.
    fn stat(&mut self, path: &str) -> Result<Entry>;
    /// Streams the file into `out`; `progress` gets the bytes done so far.
    fn download(
        &mut self,
        path: &str,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()>;
    /// Writes `size` bytes from `src`, replacing the file.
    fn upload(
        &mut self,
        path: &str,
        src: &mut dyn Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()>;
    /// Creates a folder.
    fn mkdir(&mut self, path: &str) -> Result<()>;
    /// Renames or moves a file or folder.
    fn rename(&mut self, from: &str, to: &str) -> Result<()>;
    /// Removes a file or an empty folder.
    fn remove(&mut self, path: &str, dir: bool) -> Result<()>;
}

/// Connects with the backend for `t.proto`.
///
/// Every backend is wrapped so that hostile input is refused in one place:
/// the host must be a plain name or address, paths may not carry control
/// characters, and listings drop entries whose names could escape a local
/// folder (`..`, `/`, `\`, control characters).
pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
    check_host(&t.host)?;
    let inner = match t.proto {
        Proto::Ftp | Proto::Ftps => ftp::connect(t)?,
        Proto::Sftp | Proto::Scp => ssh::connect(t)?,
        Proto::Smb => smb::connect(t)?,
    };
    Ok(Box::new(Checked(inner)))
}

/// Refuses a host that is empty, too long or has whitespace, control
/// characters or URL/path syntax (it is written into known_hosts lines,
/// UNC paths and mount options).
fn check_host(h: &str) -> Result<()> {
    let ok = !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '%')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::Other("invalid server name".into()))
    }
}

/// Refuses paths with control characters (protocol command injection).
fn check_path(p: &str) -> Result<()> {
    if p.chars().any(char::is_control) {
        return Err(Error::Other("invalid path: control characters".into()));
    }
    Ok(())
}

/// Whether a name received from a server is safe to use as one local
/// path component.
pub fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && n.len() <= 1024
        && !n.contains(['/', '\\'])
        && !n.chars().any(char::is_control)
}

struct Checked(Box<dyn RemoteFs>);

impl RemoteFs for Checked {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        check_path(path)?;
        let mut v = self.0.list(path)?;
        v.retain(|e| safe_name(&e.name));
        Ok(v)
    }
    fn stat(&mut self, path: &str) -> Result<Entry> {
        check_path(path)?;
        self.0.stat(path)
    }
    fn download(
        &mut self,
        path: &str,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check_path(path)?;
        self.0.download(path, out, progress)
    }
    fn upload(
        &mut self,
        path: &str,
        src: &mut dyn Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check_path(path)?;
        self.0.upload(path, src, size, progress)
    }
    fn mkdir(&mut self, path: &str) -> Result<()> {
        check_path(path)?;
        self.0.mkdir(path)
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        check_path(from)?;
        check_path(to)?;
        self.0.rename(from, to)
    }
    fn remove(&mut self, path: &str, dir: bool) -> Result<()> {
        check_path(path)?;
        self.0.remove(path, dir)
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn hosts() {
        for ok in ["example.com", "10.0.0.1", "[::1]", "fe80::1%eth0", "srv_1"] {
            assert!(check_host(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "a\nb", "-oProxy=x", "a/b", "a\\b", "a;b", "a@b"] {
            assert!(check_host(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn names() {
        for bad in ["", ".", "..", "a/b", "..\\x", "a\nb", "a\0b"] {
            assert!(!safe_name(bad), "{bad:?}");
        }
        assert!(safe_name("report v2.pdf"));
        assert!(safe_name("..hidden"));
    }

    struct Hostile;
    impl RemoteFs for Hostile {
        fn list(&mut self, _: &str) -> Result<Vec<Entry>> {
            let e = |n: &str| Entry {
                name: n.into(),
                dir: false,
                size: 1,
                mtime: 0,
            };
            Ok(vec![
                e("../../evil"),
                e(".."),
                e("ok.txt"),
                e("a\\b"),
                e("x\r\ny"),
            ])
        }
        fn stat(&mut self, _: &str) -> Result<Entry> {
            unreachable!()
        }
        fn download(&mut self, _: &str, _: &mut dyn Write, _: &mut dyn FnMut(u64)) -> Result<()> {
            unreachable!()
        }
        fn upload(
            &mut self,
            _: &str,
            _: &mut dyn Read,
            _: u64,
            _: &mut dyn FnMut(u64),
        ) -> Result<()> {
            unreachable!()
        }
        fn mkdir(&mut self, _: &str) -> Result<()> {
            unreachable!()
        }
        fn rename(&mut self, _: &str, _: &str) -> Result<()> {
            unreachable!()
        }
        fn remove(&mut self, _: &str, _: bool) -> Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn hostile_listing_is_filtered() {
        let mut c = Checked(Box::new(Hostile));
        let names: Vec<_> = c.list("/").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["ok.txt"]);
        assert!(c.mkdir("/a\r\nDELE /b").is_err());
        assert!(c.rename("/a", "/b\0").is_err());
    }
}

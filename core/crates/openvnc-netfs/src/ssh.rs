//! SFTP and SCP over SSH (pure Rust: `russh` + `russh-sftp`), password auth.
//!
//! The async stack runs on a small current-thread tokio runtime owned by each
//! connection. Host keys use trust-on-first-use: the first key seen for a
//! `host:port` is stored, a different one later is rejected.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::ssh_key::HashAlg;
use russh::keys::PublicKey;
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Entry, Error, Proto, RemoteFs, Result, Target};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CHUNK: usize = 64 * 1024;

static KNOWN_HOSTS: Mutex<Option<PathBuf>> = Mutex::new(None);
/// Keys trusted in this process when no file can be used.
static MEMORY_HOSTS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

/// Sets the file where trusted host keys are stored (one `host:port
/// fingerprint` line each). Without it, a default under the user's config
/// folder is used, or memory only if none exists.
pub fn set_known_hosts(path: impl Into<PathBuf>) {
    *KNOWN_HOSTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.into());
}

fn known_hosts_path() -> Option<PathBuf> {
    if let Some(p) = KNOWN_HOSTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return Some(p);
    }
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("openvnc").join("ssh_known_hosts"))
}

fn read_known(path: &PathBuf) -> HashMap<String, String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.to_string()))
        })
        .collect()
}

/// Outcome of checking a host key against the trusted store.
#[derive(Debug, PartialEq, Eq)]
enum HostCheck {
    Trusted,
    New,
    Changed,
}

fn check_host(id: &str, fp: &str) -> HostCheck {
    let known = match known_hosts_path() {
        Some(p) => read_known(&p),
        None => MEMORY_HOSTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default(),
    };
    match known.get(id) {
        Some(k) if k == fp => HostCheck::Trusted,
        Some(_) => HostCheck::Changed,
        None => HostCheck::New,
    }
}

fn remember_host(id: &str, fp: &str) {
    if let Some(p) = known_hosts_path() {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let res = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .and_then(|mut f| writeln!(f, "{id} {fp}"));
        if res.is_ok() {
            return;
        }
        tracing::warn!("could not store host key for {id}, keeping it in memory");
    }
    MEMORY_HOSTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(id.to_string(), fp.to_string());
}

struct Handler {
    host_id: String,
    /// Set when the key was rejected because it changed.
    changed: Arc<Mutex<bool>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        match check_host(&self.host_id, &fp) {
            HostCheck::Trusted => Ok(true),
            HostCheck::New => {
                tracing::info!("trusting new host key for {}: {fp}", self.host_id);
                remember_host(&self.host_id, &fp);
                Ok(true)
            }
            HostCheck::Changed => {
                tracing::warn!("host key changed for {}, refusing", self.host_id);
                *self.changed.lock().unwrap_or_else(|e| e.into_inner()) = true;
                Ok(false)
            }
        }
    }
}

struct SshFs {
    // Field order: drop the session before the runtime.
    sftp: Option<SftpSession>,
    handle: client::Handle<Handler>,
    scp: bool,
    rt: tokio::runtime::Runtime,
}

/// Connects with SFTP, or SCP for transfers when `t.proto` is [`Proto::Scp`].
pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Error::Io)?;
    let port = if t.port == 0 {
        t.proto.default_port()
    } else {
        t.port
    };
    let host_id = format!("[{}]:{port}", t.host);
    let changed = Arc::new(Mutex::new(false));
    let handler = Handler {
        host_id,
        changed: changed.clone(),
    };
    let scp = t.proto == Proto::Scp;

    let (handle, sftp) = rt.block_on(async {
        let cfg = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(300)),
            ..Default::default()
        });
        let conn = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client::connect(cfg, (t.host.as_str(), port), handler),
        )
        .await
        .map_err(|_| Error::Connect("timed out".into()))?;
        let mut handle = match conn {
            Ok(h) => h,
            Err(e) => {
                if *changed.lock().unwrap_or_else(|e| e.into_inner()) {
                    return Err(Error::Other("host key changed".into()));
                }
                return Err(Error::Connect(e.to_string()));
            }
        };
        let auth = handle
            .authenticate_password(t.user.clone(), t.password.clone())
            .await
            .map_err(|e| Error::Connect(e.to_string()))?;
        if !auth.success() {
            return Err(Error::Auth);
        }
        let sftp = match open_sftp(&handle).await {
            Ok(s) => Some(s),
            Err(e) if scp => {
                tracing::warn!("SFTP subsystem unavailable, SCP transfers only: {e}");
                None
            }
            Err(e) => return Err(e),
        };
        Ok((handle, sftp))
    })?;
    Ok(Box::new(SshFs {
        sftp,
        handle,
        scp,
        rt,
    }))
}

async fn open_sftp(handle: &client::Handle<Handler>) -> Result<SftpSession> {
    let ch = handle.channel_open_session().await.map_err(other)?;
    ch.request_subsystem(true, "sftp").await.map_err(other)?;
    SftpSession::new(ch.into_stream())
        .await
        .map_err(|e| Error::Other(format!("SFTP not available: {e}")))
}

fn other(e: impl std::fmt::Display) -> Error {
    Error::Other(e.to_string())
}

fn sftp_err(path: &str, e: russh_sftp::client::error::Error) -> Error {
    use russh_sftp::client::error::Error as E;
    use russh_sftp::protocol::StatusCode;
    match &e {
        E::Status(s) if s.status_code == StatusCode::NoSuchFile => Error::NotFound(path.into()),
        E::Status(s) if s.status_code == StatusCode::PermissionDenied => Error::Denied(path.into()),
        _ => Error::Other(e.to_string()),
    }
}

fn entry(name: String, a: &russh_sftp::protocol::FileAttributes) -> Entry {
    Entry {
        name,
        dir: a.is_dir(),
        size: a.size.unwrap_or(0),
        mtime: a.mtime.map(u64::from).unwrap_or(0),
    }
}

fn base_name(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

impl SshFs {
    fn sftp(&mut self) -> Result<&mut SftpSession> {
        self.sftp.as_mut().ok_or_else(|| {
            Error::Other("the server has no SFTP subsystem; only SCP transfers work".into())
        })
    }

    fn scp_channel(&self, cmd: String) -> Result<russh::ChannelStream<client::Msg>> {
        let handle = &self.handle;
        self.rt.block_on(async {
            let ch = handle.channel_open_session().await.map_err(other)?;
            ch.exec(true, cmd).await.map_err(other)?;
            Ok(ch.into_stream())
        })
    }
}

impl RemoteFs for SshFs {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        let rt = &self.rt;
        let sftp = self
            .sftp
            .as_mut()
            .ok_or_else(|| Error::Other("the server has no SFTP subsystem".into()))?;
        let dir = rt
            .block_on(sftp.read_dir(path))
            .map_err(|e| sftp_err(path, e))?;
        Ok(dir
            .filter(|d| d.file_name() != "." && d.file_name() != "..")
            .map(|d| entry(d.file_name(), &d.metadata()))
            .collect())
    }

    fn stat(&mut self, path: &str) -> Result<Entry> {
        let rt = &self.rt;
        let sftp = self
            .sftp
            .as_mut()
            .ok_or_else(|| Error::Other("the server has no SFTP subsystem".into()))?;
        let a = rt
            .block_on(sftp.metadata(path))
            .map_err(|e| sftp_err(path, e))?;
        Ok(entry(base_name(path), &a))
    }

    fn download(
        &mut self,
        path: &str,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        if self.scp {
            // The channel stream must be dropped inside the runtime.
            let _ctx = self.rt.enter();
            let mut s = self.scp_channel(format!("scp -f -- {}", shell_quote(path)))?;
            return self.rt.block_on(scp_recv(&mut s, path, out, progress));
        }
        self.sftp()?;
        let rt = &self.rt;
        let sftp = self.sftp.as_mut().expect("checked");
        rt.block_on(sftp_download(sftp, path, out, progress))
    }

    fn upload(
        &mut self,
        path: &str,
        src: &mut dyn Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        if self.scp {
            // The channel stream must be dropped inside the runtime.
            let _ctx = self.rt.enter();
            let mut s = self.scp_channel(format!("scp -t -- {}", shell_quote(path)))?;
            return self
                .rt
                .block_on(scp_send(&mut s, path, src, size, progress));
        }
        self.sftp()?;
        let rt = &self.rt;
        let sftp = self.sftp.as_mut().expect("checked");
        rt.block_on(async {
            let mut f = sftp.create(path).await.map_err(|e| sftp_err(path, e))?;
            copy_in(src, &mut f, size, progress).await?;
            f.shutdown().await?;
            Ok(())
        })
    }

    fn mkdir(&mut self, path: &str) -> Result<()> {
        self.sftp()?;
        let sftp = self.sftp.as_mut().expect("checked");
        self.rt
            .block_on(sftp.create_dir(path))
            .map_err(|e| sftp_err(path, e))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.sftp()?;
        let sftp = self.sftp.as_mut().expect("checked");
        self.rt
            .block_on(sftp.rename(from, to))
            .map_err(|e| sftp_err(from, e))
    }

    fn remove(&mut self, path: &str, dir: bool) -> Result<()> {
        self.sftp()?;
        let sftp = self.sftp.as_mut().expect("checked");
        let r = if dir {
            self.rt.block_on(sftp.remove_dir(path))
        } else {
            self.rt.block_on(sftp.remove_file(path))
        };
        r.map_err(|e| sftp_err(path, e))
    }
}

/// Reads in flight at once during an SFTP download.
const PARALLEL: usize = 8;
/// Bytes each of them asks for.
const PIECE: usize = 256 * 1024;

/// Downloads with several reads in flight (one file handle each), written
/// out in order: one read at a time waits a full round trip per chunk and
/// was ten times slower than other clients on the same server.
async fn sftp_download(
    sftp: &SftpSession,
    path: &str,
    out: &mut dyn Write,
    progress: &mut dyn FnMut(u64),
) -> Result<()> {
    use tokio::io::AsyncSeekExt;
    let mut files = vec![sftp.open(path).await.map_err(|e| sftp_err(path, e))?];
    // Some servers cap open handles: use as many as they give.
    while files.len() < PARALLEL {
        match sftp.open(path).await {
            Ok(f) => files.push(f),
            Err(_) => break,
        }
    }
    let mut offset = 0u64;
    let mut done = 0u64;
    loop {
        let mut tasks = Vec::with_capacity(files.len());
        for mut f in files.drain(..) {
            let at = offset;
            offset += PIECE as u64;
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; PIECE];
                let mut n = 0;
                let r = async {
                    f.seek(std::io::SeekFrom::Start(at)).await?;
                    while n < PIECE {
                        let k = f.read(&mut buf[n..]).await?;
                        if k == 0 {
                            break;
                        }
                        n += k;
                    }
                    std::io::Result::Ok(())
                }
                .await;
                buf.truncate(n);
                (f, r.map(|()| buf))
            }));
        }
        let mut eof = false;
        for t in tasks {
            let (f, r) = t.await.map_err(other)?;
            files.push(f);
            let buf = r?;
            if eof {
                continue;
            }
            out.write_all(&buf)?;
            done += buf.len() as u64;
            progress(done);
            eof = buf.len() < PIECE;
        }
        if eof {
            return Ok(());
        }
    }
}

/// Copies up to `limit` bytes (or to EOF) from `src` into `out`.
async fn copy_out<R: AsyncRead + Unpin>(
    src: &mut R,
    out: &mut dyn Write,
    limit: u64,
    progress: &mut dyn FnMut(u64),
) -> Result<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < limit {
        let want = (limit - done).min(CHUNK as u64) as usize;
        let n = src.read(&mut buf[..want]).await?;
        if n == 0 {
            if limit != u64::MAX {
                return Err(Error::Other("connection closed during transfer".into()));
            }
            break;
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
        progress(done);
    }
    Ok(done)
}

/// Copies exactly `size` bytes from `src` into `dst`.
async fn copy_in<W: AsyncWrite + Unpin>(
    src: &mut dyn Read,
    dst: &mut W,
    size: u64,
    progress: &mut dyn FnMut(u64),
) -> Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < size {
        let want = (size - done).min(CHUNK as u64) as usize;
        let n = src.read(&mut buf[..want])?;
        if n == 0 {
            return Err(Error::Other("source ended before the expected size".into()));
        }
        dst.write_all(&buf[..n]).await?;
        done += n as u64;
        progress(done);
    }
    dst.flush().await?;
    Ok(())
}

// --- SCP protocol ---

/// Reads one SCP status byte; maps warnings/errors to [`Error`].
async fn scp_ack<S: AsyncRead + Unpin>(s: &mut S, path: &str) -> Result<()> {
    let b = s.read_u8().await?;
    if b == 0 {
        return Ok(());
    }
    let msg = read_line(s).await?;
    Err(scp_error(path, &msg))
}

fn scp_error(path: &str, msg: &str) -> Error {
    let low = msg.to_ascii_lowercase();
    if low.contains("no such file") {
        Error::NotFound(path.into())
    } else if low.contains("permission denied") {
        Error::Denied(path.into())
    } else {
        Error::Other(format!("scp: {}", msg.trim()))
    }
}

async fn read_line<S: AsyncRead + Unpin>(s: &mut S) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let b = s.read_u8().await?;
        if b == b'\n' {
            break;
        }
        line.push(b);
        if line.len() > 4096 {
            return Err(Error::Other("scp: header too long".into()));
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

async fn scp_recv<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    path: &str,
    out: &mut dyn Write,
    progress: &mut dyn FnMut(u64),
) -> Result<()> {
    s.write_all(&[0]).await?;
    s.flush().await?;
    let header = loop {
        let first = s.read_u8().await?;
        let rest = read_line(s).await?;
        match first {
            b'C' => break rest,
            // Timestamp line (only with -p): acknowledge and go on.
            b'T' => {
                s.write_all(&[0]).await?;
                s.flush().await?;
            }
            b'D' => return Err(Error::Other("scp: path is a folder".into())),
            1 | 2 => return Err(scp_error(path, &rest)),
            _ => return Err(Error::Other("scp: unexpected reply".into())),
        }
    };
    let h = parse_header(&format!("C{header}"))
        .ok_or_else(|| Error::Other("scp: bad header".into()))?;
    s.write_all(&[0]).await?;
    s.flush().await?;
    copy_out(s, out, h.size, progress).await?;
    scp_ack(s, path).await?;
    s.write_all(&[0]).await?;
    s.shutdown().await?;
    Ok(())
}

async fn scp_send<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    path: &str,
    src: &mut dyn Read,
    size: u64,
    progress: &mut dyn FnMut(u64),
) -> Result<()> {
    scp_ack(s, path).await?;
    let name = base_name(path);
    s.write_all(format_header(0o644, size, &name).as_bytes())
        .await?;
    s.flush().await?;
    scp_ack(s, path).await?;
    // Keep reading while writing: russh queues window adjustments with the
    // incoming data, and a channel nobody reads stalls once that queue is
    // full (around 28 MB into an upload). A byte that arrives early is the
    // server's error.
    let (mut rd, mut wr) = tokio::io::split(&mut *s);
    {
        let write = async {
            copy_in(src, &mut wr, size, progress).await?;
            wr.write_all(&[0]).await?;
            wr.flush().await?;
            Result::Ok(())
        };
        tokio::pin!(write);
        let mut b = [0u8; 1];
        // Read while writing: an unread channel fills russh's message queue
        // with window adjustments and the upload stalls. Any byte from the
        // server before the data is done is an error report.
        tokio::select! {
            r = &mut write => r?,
            r = rd.read(&mut b) => {
                if r? == 0 {
                    return Err(Error::Other("scp: connection closed".into()));
                }
                if b[0] == 0 {
                    return Err(Error::Other("scp: unexpected reply".into()));
                }
                let msg = read_line(&mut rd).await.unwrap_or_default();
                return Err(scp_error(path, &msg));
            }
        }
    }
    scp_ack(&mut rd, path).await?;
    wr.shutdown().await?;
    Ok(())
}

/// A parsed SCP `C` header.
#[derive(Debug, PartialEq, Eq)]
struct ScpHeader {
    mode: u32,
    size: u64,
    name: String,
}

/// Parses `C<mode> <size> <name>` (trailing newline optional).
fn parse_header(line: &str) -> Option<ScpHeader> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let rest = line.strip_prefix('C')?;
    let mut it = rest.splitn(3, ' ');
    let mode = u32::from_str_radix(it.next()?, 8).ok()?;
    let size = it.next()?.parse().ok()?;
    let name = it.next()?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    Some(ScpHeader {
        mode,
        size,
        name: name.to_string(),
    })
}

/// Formats a `C` header line, newline included.
fn format_header(mode: u32, size: u64, name: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| if c == '\n' || c == '/' { '_' } else { c })
        .collect();
    format!("C{:04o} {size} {name}\n", mode & 0o7777)
}

/// Quotes for a POSIX shell.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let line = format_header(0o644, 1234, "a b.txt");
        assert_eq!(line, "C0644 1234 a b.txt\n");
        assert_eq!(
            parse_header(&line),
            Some(ScpHeader {
                mode: 0o644,
                size: 1234,
                name: "a b.txt".into()
            })
        );
    }

    #[test]
    fn header_rejects_bad_input() {
        assert_eq!(parse_header("D0755 0 dir"), None);
        assert_eq!(parse_header("C0644 x name"), None);
        assert_eq!(parse_header("C0644 1"), None);
        assert_eq!(parse_header("C0644 1 ../x"), None);
    }

    #[test]
    fn header_sanitizes_name() {
        assert_eq!(format_header(0o100644, 0, "a/b\nc"), "C0644 0 a_b_c\n");
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("/tmp/it's"), r"'/tmp/it'\''s'");
    }

    #[test]
    fn scp_error_mapping() {
        assert!(matches!(
            scp_error("/x", "scp: /x: No such file or directory"),
            Error::NotFound(_)
        ));
        assert!(matches!(
            scp_error("/x", "scp: /x: Permission denied"),
            Error::Denied(_)
        ));
    }

    #[test]
    fn base_names() {
        assert_eq!(base_name("/a/b.txt"), "b.txt");
        assert_eq!(base_name("/a/dir/"), "dir");
    }
}

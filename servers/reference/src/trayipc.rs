//! Windows service mode tray: named pipe protocol between the helper
//! (SYSTEM, no UI) and the tray agent (logged-on user).
//!
//! The helper creates `\\.\pipe\OpenVNC.Tray.<session>` (local only, one
//! instance, DACL with SYSTEM and the session user) and checks the client:
//! same session, same user, same service executable and the same parent
//! process as the helper (the service itself). Another process of the user
//! cannot impersonate the tray: it has no way to have the service as its
//! parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` requires access to the
//! service process, which only SYSTEM and administrators have) and the tray
//! process is created with a DACL that denies the user opening, reading or
//! writing its memory. The pipe is recreated (with the new DACL) whenever
//! the session user changes, even if the session number repeats. The agent
//! makes all requests; the helper only replies, one request at a time:
//!
//! - `Poll`: returns the state (name, port, clients, sending, admin
//!   password) and the open approval prompts;
//! - `Answer`: the user's answer to a prompt;
//! - `SendFile`: name and contents of a file the agent read with the user's
//!   token (the helper never opens a path chosen by the user).
//!
//! Frame: `tag u8`, `length u32 LE`, payload. The length is checked against
//! the tag limit before allocating; texts are `u16 LE` + strict UTF-8.
//! Nothing coming from the pipe is trusted: everything is validated and
//! bounded.
//!
//! Approval fails closed: with no agent connected (no recent `Poll`), no
//! answer or the agent dropping midway, the connection is denied.
#![cfg_attr(not(windows), allow(dead_code))]

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Limit of a control frame (everything except `SendFile`).
pub const MAX_MSG: usize = 64 * 1024;
/// Largest file accepted through the pipe.
pub const MAX_FILE: usize = 64 * 1024 * 1024;
/// Longest file name (UTF-8 bytes).
const MAX_NAME: usize = 255;
/// Longest prompt text or server name (UTF-8 bytes).
const MAX_LABEL: usize = 512;
/// Open prompts listed in a `Poll`.
const MAX_ASKS: usize = 16;
/// With no `Poll` for longer than this, the tray is considered absent.
const AGENT_STALE: Duration = Duration::from_secs(3);

const T_POLL: u8 = 1;
const T_ANSWER: u8 = 2;
const T_SEND: u8 = 3;
const T_STATUS: u8 = 0x81;
const T_OK: u8 = 0x82;
const T_SENT: u8 = 0x83;

/// Pipe name of session `session`.
pub fn pipe_name(session: u32) -> String {
    format!(r"\\.\pipe\OpenVNC.Tray.{session}")
}

/// Tray agent command line.
pub fn agent_cmdline(exe: &Path) -> String {
    format!("\"{}\" --tray-agent", exe.display())
}

/// State shown in the tray.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Server name.
    pub name: String,
    /// RFB port.
    pub port: u16,
    /// Connected clients.
    pub clients: u32,
    /// File sending enabled.
    pub send: bool,
    /// There is an admin password.
    pub admin: bool,
    /// Open prompts: (id, text).
    pub asks: Vec<(u64, String)>,
    /// Number of the last notice (0 = none); grows with each new notice.
    pub notice_id: u64,
    /// Text of the last notice (e.g. Ctrl+Alt+Del refused).
    pub notice: String,
}

/// Agent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Req {
    /// State and open prompts.
    Poll,
    /// Answer to a prompt.
    Answer {
        /// Prompt id.
        id: u64,
        /// Allow?
        yes: bool,
    },
    /// File to offer to the clients.
    SendFile {
        /// Name (sanitized again in the helper).
        name: String,
        /// Contents.
        data: Vec<u8>,
    },
}

/// Helper reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resp {
    /// Reply to `Poll`.
    Status(Status),
    /// Reply to `Answer`.
    Ok,
    /// Reply to `SendFile`: how many sessions received the offer.
    Sent(u32),
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tray pipe: {what}"))
}

/// Cuts `s` to at most `max` bytes without splitting a character.
fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

fn put_str(out: &mut Vec<u8>, s: &str, max: usize) {
    let s = clip(s, max.min(u16::MAX as usize));
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Bounded payload reader.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("short payload"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad("invalid boolean")),
        }
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().unwrap_or_default(),
        ))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().unwrap_or_default(),
        ))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().unwrap_or_default(),
        ))
    }
    fn str(&mut self, max: usize) -> io::Result<String> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(bad("text too long"));
        }
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| bad("text is not UTF-8"))
    }
    fn end(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(bad("trailing bytes"))
        }
    }
}

/// Writes a frame.
pub fn write_frame<W: Write>(w: &mut W, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| bad("frame too large"))?;
    let mut head = [0u8; 5];
    head[0] = tag;
    head[1..].copy_from_slice(&len.to_le_bytes());
    w.write_all(&head)?;
    w.write_all(payload)?;
    w.flush()
}

/// Reads a frame; `limit` gives the maximum size of each accepted tag (None =
/// tag refused). The size is checked before allocating.
pub fn read_frame<R: Read>(
    r: &mut R,
    limit: impl Fn(u8) -> Option<usize>,
) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head)?;
    let tag = head[0];
    let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let max = limit(tag).ok_or_else(|| bad("unknown tag"))?;
    if len > max {
        return Err(bad("frame over the limit"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok((tag, buf))
}

impl Req {
    fn limit(tag: u8) -> Option<usize> {
        match tag {
            T_POLL | T_ANSWER => Some(MAX_MSG),
            T_SEND => Some(MAX_FILE + MAX_NAME + 16),
            _ => None,
        }
    }

    /// Encodes (tag, payload).
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut p = Vec::new();
        let tag = match self {
            Req::Poll => T_POLL,
            Req::Answer { id, yes } => {
                p.extend_from_slice(&id.to_le_bytes());
                p.push(u8::from(*yes));
                T_ANSWER
            }
            Req::SendFile { name, data } => {
                put_str(&mut p, name, MAX_NAME);
                p.extend_from_slice(&(data.len() as u64).to_le_bytes());
                p.extend_from_slice(data);
                T_SEND
            }
        };
        (tag, p)
    }

    /// Decodes a payload already bounded by `read_frame`.
    pub fn decode(tag: u8, b: &[u8]) -> io::Result<Req> {
        let mut c = Cur(b);
        let r = match tag {
            T_POLL => Req::Poll,
            T_ANSWER => Req::Answer {
                id: c.u64()?,
                yes: c.bool()?,
            },
            T_SEND => {
                let name = c.str(MAX_NAME)?;
                let n = c.u64()?;
                if n > MAX_FILE as u64 {
                    return Err(bad("file over the limit"));
                }
                Req::SendFile {
                    name,
                    data: c.take(n as usize)?.to_vec(),
                }
            }
            _ => return Err(bad("unknown tag")),
        };
        c.end()?;
        Ok(r)
    }

    /// Writes the request.
    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (t, p) = self.encode();
        write_frame(w, t, &p)
    }

    /// Reads a request.
    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Req> {
        let (t, p) = read_frame(r, Req::limit)?;
        Req::decode(t, &p)
    }
}

impl Resp {
    fn limit(tag: u8) -> Option<usize> {
        matches!(tag, T_STATUS | T_OK | T_SENT).then_some(MAX_MSG)
    }

    /// Encodes (tag, payload).
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut p = Vec::new();
        let tag = match self {
            Resp::Status(s) => {
                put_str(&mut p, &s.name, MAX_LABEL);
                p.extend_from_slice(&s.port.to_le_bytes());
                p.extend_from_slice(&s.clients.to_le_bytes());
                p.push(u8::from(s.send));
                p.push(u8::from(s.admin));
                let asks = &s.asks[..s.asks.len().min(MAX_ASKS)];
                p.push(asks.len() as u8);
                for (id, label) in asks {
                    p.extend_from_slice(&id.to_le_bytes());
                    put_str(&mut p, label, MAX_LABEL);
                }
                p.extend_from_slice(&s.notice_id.to_le_bytes());
                put_str(&mut p, &s.notice, MAX_LABEL);
                T_STATUS
            }
            Resp::Ok => T_OK,
            Resp::Sent(n) => {
                p.extend_from_slice(&n.to_le_bytes());
                T_SENT
            }
        };
        (tag, p)
    }

    /// Decodes a payload already bounded by `read_frame`.
    pub fn decode(tag: u8, b: &[u8]) -> io::Result<Resp> {
        let mut c = Cur(b);
        let r = match tag {
            T_STATUS => {
                let name = c.str(MAX_LABEL)?;
                let port = c.u16()?;
                let clients = c.u32()?;
                let send = c.bool()?;
                let admin = c.bool()?;
                let n = c.u8()? as usize;
                if n > MAX_ASKS {
                    return Err(bad("too many prompts"));
                }
                let mut asks = Vec::with_capacity(n);
                for _ in 0..n {
                    asks.push((c.u64()?, c.str(MAX_LABEL)?));
                }
                let notice_id = c.u64()?;
                let notice = c.str(MAX_LABEL)?;
                Resp::Status(Status {
                    name,
                    port,
                    clients,
                    send,
                    admin,
                    asks,
                    notice_id,
                    notice,
                })
            }
            T_OK => Resp::Ok,
            T_SENT => Resp::Sent(c.u32()?),
            _ => return Err(bad("unknown tag")),
        };
        c.end()?;
        Ok(r)
    }

    /// Writes the reply.
    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (t, p) = self.encode();
        write_frame(w, t, &p)
    }

    /// Reads a reply.
    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Resp> {
        let (t, p) = read_frame(r, Resp::limit)?;
        Resp::decode(t, &p)
    }
}

/// File name coming from the pipe: only the last component, no control
/// chars, bounded and approved by `sanitize_file_name` (no `..`, `:`,
/// Windows reserved names).
pub fn sanitize_send_name(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let base: String = base.chars().filter(|c| !c.is_control()).collect();
    let base = clip(base.trim(), 200);
    openvnc_protocol::sanitize_file_name(base).ok()
}

/// Text that came from the pipe to show to the user: no control chars
/// except line breaks, bounded.
pub fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(256)
        .collect()
}

/// A prompt open in the helper.
struct AskItem {
    id: u64,
    label: String,
    answer: Option<bool>,
}

/// Open prompts and tray liveness (helper side).
#[derive(Default)]
pub struct Asks {
    next: u64,
    items: Vec<AskItem>,
    seen: Option<Instant>,
}

impl Asks {
    /// Did the tray `Poll` recently?
    pub fn alive(&self) -> bool {
        self.seen.is_some_and(|t| t.elapsed() < AGENT_STALE)
    }
    /// Records a `Poll`.
    pub fn touch(&mut self) {
        self.seen = Some(Instant::now());
    }
    /// The tray disconnected.
    pub fn gone(&mut self) {
        self.seen = None;
    }
    fn open(&mut self, label: &str) -> Option<u64> {
        if self.items.len() >= MAX_ASKS {
            return None;
        }
        self.next += 1;
        self.items.push(AskItem {
            id: self.next,
            label: clip(label, MAX_LABEL).to_string(),
            answer: None,
        });
        Some(self.next)
    }
    /// Unanswered prompts (they go in the `Status`).
    pub fn pending(&self) -> Vec<(u64, String)> {
        self.items
            .iter()
            .filter(|i| i.answer.is_none())
            .map(|i| (i.id, i.label.clone()))
            .collect()
    }
    /// Tray answer; unknown or already answered ids are
    /// ignored.
    pub fn answer(&mut self, id: u64, yes: bool) {
        if let Some(i) = self
            .items
            .iter_mut()
            .find(|i| i.id == id && i.answer.is_none())
        {
            i.answer = Some(yes);
        }
    }
    fn take(&mut self, id: u64) -> Option<bool> {
        let i = self.items.iter().position(|i| i.id == id)?;
        let a = self.items[i].answer?;
        self.items.remove(i);
        Some(a)
    }
    fn drop_id(&mut self, id: u64) {
        self.items.retain(|i| i.id != id);
    }
}

/// Prompts of this process's helper.
pub static ASKS: Mutex<Asks> = Mutex::new(Asks {
    next: 0,
    items: Vec::new(),
    seen: None,
});

fn lock(a: &Mutex<Asks>) -> std::sync::MutexGuard<'_, Asks> {
    a.lock().unwrap_or_else(|e| e.into_inner())
}

/// Asks the user's tray. Denies with no tray connected, no answer
/// within `timeout` (plus slack) or if the tray drops.
pub async fn ask_with(asks: &Mutex<Asks>, label: &str, timeout: Duration) -> bool {
    let id = {
        let mut g = lock(asks);
        if !g.alive() {
            drop(g);
            tracing::warn!("local approval: no tray connected; connection denied");
            return false;
        }
        match g.open(label) {
            Some(id) => id,
            None => {
                tracing::warn!("local approval: too many prompts; connection denied");
                return false;
            }
        }
    };
    let deadline = Instant::now() + timeout + Duration::from_secs(5);
    loop {
        {
            let mut g = lock(asks);
            if let Some(a) = g.take(id) {
                return a;
            }
            if !g.alive() || Instant::now() >= deadline {
                g.drop_id(id);
                drop(g);
                tracing::warn!("local approval: no answer from the tray; connection denied");
                return false;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Writes the received file to `outbox/<n>/<name>` (state directory,
/// SYSTEM and administrators only) and returns the path. Keeps only the
/// latest entries.
pub fn stage_file(outbox: &Path, seq: u64, name: &str, data: &[u8]) -> io::Result<PathBuf> {
    const KEEP: u64 = 4;
    let name = sanitize_send_name(name).ok_or_else(|| bad("invalid file name"))?;
    if data.len() > MAX_FILE {
        return Err(bad("file over the limit"));
    }
    std::fs::create_dir_all(outbox)?;
    if seq >= KEEP {
        let _ = std::fs::remove_dir_all(outbox.join((seq - KEEP).to_string()));
    }
    let dir = outbox.join(seq.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir)?;
    // extra defense: the folder is already protected by the installer, but
    // the helper runs as SYSTEM and must not follow a junction or symlink
    for p in [outbox, dir.as_path()] {
        if std::fs::symlink_metadata(p)?.file_type().is_symlink() {
            return Err(bad("output folder is a link"));
        }
    }
    let path = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    f.write_all(data)?;
    Ok(path)
}

/// Fixed helper data for the `Status`.
pub struct HelperInfo {
    /// Server name.
    pub name: String,
    /// RFB port.
    pub port: u16,
    /// There is an admin password.
    pub admin: bool,
    /// Where to store files received from the tray.
    pub outbox: PathBuf,
}

/// Serves a request in the helper.
pub fn handle(req: Req, info: &HelperInfo, seq: &mut u64) -> Resp {
    match req {
        Req::Poll => {
            let (notice_id, notice) = crate::notice::last();
            let mut g = lock(&ASKS);
            g.touch();
            Resp::Status(Status {
                name: info.name.clone(),
                port: info.port,
                clients: crate::tray::CLIENTS.load(std::sync::atomic::Ordering::Relaxed) as u32,
                send: crate::files::sending_enabled(),
                admin: info.admin,
                asks: g.pending(),
                notice_id,
                notice,
            })
        }
        Req::Answer { id, yes } => {
            lock(&ASKS).answer(id, yes);
            Resp::Ok
        }
        Req::SendFile { name, data } => {
            if !crate::files::sending_enabled() {
                return Resp::Sent(0);
            }
            let s = *seq;
            *seq += 1;
            match stage_file(&info.outbox, s, &name, &data) {
                Ok(p) => {
                    tracing::info!(file = %p.display(), "file received from the tray");
                    Resp::Sent(crate::files::offer_file(p) as u32)
                }
                Err(e) => {
                    tracing::warn!("file from the tray refused: {e}");
                    Resp::Sent(0)
                }
            }
        }
    }
}

/// Same file? Compares already canonical paths case-insensitively (NTFS is
/// case-insensitive) and without the `\\?\` prefix.
pub fn same_exe(a: &Path, b: &Path) -> bool {
    fn norm(p: &Path) -> String {
        let s = p.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
        s.replace('/', "\\").to_lowercase()
    }
    norm(a) == norm(b)
}

/// Checks the pipe client's origin: same executable as the helper and
/// same parent process (the service). `client_parent` None = process not
/// found in the list.
pub fn check_origin(
    client_exe: &Path,
    client_parent: Option<u32>,
    our_exe: &Path,
    our_parent: u32,
) -> Result<(), String> {
    if !same_exe(client_exe, our_exe) {
        return Err(format!(
            "client executable ({}) is not the service's",
            client_exe.display()
        ));
    }
    match client_parent {
        Some(p) if p == our_parent => Ok(()),
        Some(p) => Err(format!(
            "client parent process ({p}) is not the service ({our_parent})"
        )),
        None => Err("client parent process unknown".into()),
    }
}

/// Decides whether the `Status` notice is new for the tray. The first state
/// (or the first after reconnecting to a restarted helper, whose number
/// went back) only sets the baseline, without showing it.
pub fn new_notice(last: &mut Option<u64>, id: u64, text: &str) -> Option<String> {
    let prev = last.replace(id);
    match prev {
        Some(p) if id > p => Some(sanitize_label(text)).filter(|t| !t.is_empty()),
        _ => None,
    }
}

#[cfg(windows)]
pub use win::{run_agent, serve_helper};

/// Win32 bridge: named pipe (helper and agent).
#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use super::{handle, sanitize_label, HelperInfo, Req, Resp, Status, ASKS};
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ,
        FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeClientSessionId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Handle closed on drop.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle opened by us and not yet closed.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    // SAFETY: a pipe HANDLE can be used from any thread; access is
    // serialized by the Mutex of whoever holds it.
    unsafe impl Send for Owned {}

    /// Synchronous reads and writes on the pipe handle.
    struct PipeIo<'a>(&'a Owned);

    impl io::Read for PipeIo<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: valid handle; buffer with the given size; no
            // OVERLAPPED (synchronous handle).
            let ok = unsafe { ReadFile(self.0 .0, buf.as_mut_ptr(), len, &mut n, null_mut()) };
            if ok == 0 {
                // SAFETY: no preconditions.
                let e = unsafe { GetLastError() };
                if e == ERROR_BROKEN_PIPE {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            Ok(n as usize)
        }
    }

    impl io::Write for PipeIo<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(1 << 20) as u32;
            // SAFETY: valid handle; buffer with the given size.
            let ok = unsafe { WriteFile(self.0 .0, buf.as_ptr(), len, &mut n, null_mut()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn current_session() -> u32 {
        let mut s = u32::MAX;
        // SAFETY: valid output pointer.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut s) };
        s
    }

    /// SID (text `S-1-5-...`) of the token user.
    pub(crate) fn token_sid(tok: HANDLE) -> Option<String> {
        let mut need = 0u32;
        // SAFETY: size query with a null buffer.
        unsafe { GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut need) };
        if need == 0 || need > 4096 {
            return None;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        // SAFETY: aligned buffer with at least `need` bytes.
        if unsafe { GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) }
            == 0
        {
            return None;
        }
        // SAFETY: the API filled a TOKEN_USER at the start of the buffer.
        let sid: PSID = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        sid_string(sid)
    }

    fn sid_string(sid: PSID) -> Option<String> {
        let mut s: windows_sys::core::PWSTR = null_mut();
        // SAFETY: valid SID (from the caller's live buffer); valid output.
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 || s.is_null() {
            return None;
        }
        let mut n = 0usize;
        // SAFETY: zero-terminated text allocated by the API.
        let out = unsafe {
            while *s.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
        };
        // SAFETY: memory allocated by the API with LocalAlloc.
        unsafe { LocalFree(s.cast()) };
        Some(out)
    }

    /// SID of the user logged on to the session (None = login screen).
    pub(crate) fn session_user_sid(session: u32) -> Option<String> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: valid output; requires SeTcbPrivilege (the helper is SYSTEM).
        if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 {
            return None;
        }
        let tok = Owned(tok);
        token_sid(tok.0)
    }

    /// Only characters of a textual SID (it goes inside the SDDL).
    fn valid_sid_text(s: &str) -> bool {
        s.starts_with("S-1-")
            && s.chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == 'S')
    }

    /// Creates the single pipe instance with a DACL: SYSTEM everything; the
    /// user only reads and writes data (no FILE_APPEND_DATA, which would
    /// create instances).
    fn create_pipe(name: &[u16], user: &str) -> io::Result<Owned> {
        if !valid_sid_text(user) {
            return Err(io::Error::other("invalid SID"));
        }
        // explicit owner: a SYSTEM token's default owner is Administrators,
        // and the tray refuses any pipe not owned by SYSTEM
        let sddl = wide(&format!("O:SYD:P(A;;GA;;;SY)(A;;0x12008b;;;{user})"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: zero-terminated SDDL; valid output; freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // SAFETY: zero-terminated name; `sa` and `sd` alive until the return.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: descriptor allocated by the API with LocalAlloc.
        unsafe { LocalFree(sd) };
        if h == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        Ok(Owned(h))
    }

    /// Parent process of `pid` (Toolhelp list).
    fn parent_pid(pid: u32) -> Option<u32> {
        // SAFETY: no preconditions; handle closed by Owned.
        let snap = Owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
        if snap.0.is_null() || snap.0 == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: POD struct; dwSize filled in below.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: valid snapshot; `e` with the correct dwSize.
        let mut ok = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        while ok {
            if e.th32ProcessID == pid {
                return Some(e.th32ParentProcessID);
            }
            // SAFETY: same as above.
            ok = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        None
    }

    /// Path of the process executable (opened with QUERY_LIMITED).
    fn image_path(proc: HANDLE) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32 * 1024];
        let mut n = buf.len() as u32;
        // SAFETY: valid handle; buffer with `n` slots.
        if unsafe { QueryFullProcessImageNameW(proc, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) }
            == 0
        {
            return None;
        }
        let p = PathBuf::from(OsString::from_wide(&buf[..n as usize]));
        Some(std::fs::canonicalize(&p).unwrap_or(p))
    }

    /// Who can be the tray: the same executable as this helper, a child of
    /// the same parent (the service). Keeps a handle to the parent: while it
    /// is open the service PID cannot be reused by another process.
    struct Origin {
        exe: PathBuf,
        parent: u32,
        _parent_handle: Owned,
    }

    impl Origin {
        fn load() -> Result<Origin, String> {
            let exe = std::env::current_exe().map_err(|e| format!("executable: {e}"))?;
            let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
            // SAFETY: no preconditions.
            let me = unsafe { GetCurrentProcessId() };
            let parent = parent_pid(me).ok_or("helper parent process not found")?;
            // SAFETY: only queries and waits; handle closed by Owned.
            let h = Owned(unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    parent,
                )
            });
            if h.0.is_null() {
                return Err(format!("OpenProcess of the parent ({parent}) failed"));
            }
            // the parent must be the service (same executable), otherwise the
            // recorded PID may belong to anyone
            let pexe = image_path(h.0).ok_or("parent process path")?;
            if !super::same_exe(&pexe, &exe) {
                return Err(format!(
                    "the helper was not started by the service (parent: {})",
                    pexe.display()
                ));
            }
            Ok(Origin {
                exe,
                parent,
                _parent_handle: h,
            })
        }
    }

    /// Checks the client: same session, same session user, same
    /// executable and same parent (the service).
    fn verify_client(
        pipe: &Owned,
        session: u32,
        user: &str,
        origin: &Origin,
    ) -> Result<(), String> {
        let mut s = u32::MAX;
        // SAFETY: connected pipe handle; valid output.
        if unsafe { GetNamedPipeClientSessionId(pipe.0, &mut s) } == 0 || s != session {
            return Err(format!("client from another session ({s})"));
        }
        let mut pid = 0u32;
        // SAFETY: same as above.
        if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } == 0 {
            return Err("no client pid".into());
        }
        // SAFETY: query only; handle closed by Owned.
        let proc = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if proc.0.is_null() {
            return Err(format!("OpenProcess({pid}) failed"));
        }
        let mut tok: HANDLE = null_mut();
        // SAFETY: valid process; valid output.
        if unsafe { OpenProcessToken(proc.0, TOKEN_QUERY, &mut tok) } == 0 {
            return Err("client OpenProcessToken failed".into());
        }
        let tok = Owned(tok);
        match token_sid(tok.0) {
            Some(sid) if sid == user => {}
            _ => return Err(format!("client (pid {pid}) is not the session user")),
        }
        // `proc` stays open: the client PID does not change owner during
        // the checks below
        let exe = image_path(proc.0).ok_or_else(|| format!("client path (pid {pid})"))?;
        super::check_origin(&exe, parent_pid(pid), &origin.exe, origin.parent)
            .map_err(|e| format!("client (pid {pid}): {e}"))
    }

    /// SID the current pipe was created for (None = no pipe).
    static PIPE_SID: Mutex<Option<String>> = Mutex::new(None);
    /// The session user changed since the pipe was created.
    static STALE: AtomicBool = AtomicBool::new(false);

    /// Watcher: every 2 s checks whether the session user is still the
    /// pipe's. If it changed (logoff and logon, even with the session number
    /// repeated), marks the pipe as stale and "pokes" it by opening it as a
    /// client (SYSTEM has access), to release the blocked `ConnectNamedPipe`.
    fn watch_user(session: u32, name: Vec<u16>) {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let pipe_sid = PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(pipe_sid) = pipe_sid else { continue };
            if session_user_sid(session).as_deref() == Some(pipe_sid.as_str()) {
                continue;
            }
            if !STALE.swap(true, Ordering::SeqCst) {
                tracing::info!("session user changed; recreating the tray pipe");
            }
            // SAFETY: zero-terminated name; handle closed right after.
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    FILE_GENERIC_READ | FILE_WRITE_DATA,
                    0,
                    null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            drop(Owned(h));
        }
    }

    /// Starts the pipe server thread in the helper.
    pub fn serve_helper(info: HelperInfo) {
        std::thread::Builder::new()
            .name("tray-pipe".into())
            .spawn(move || server_loop(info))
            .ok();
    }

    fn server_loop(info: HelperInfo) {
        let session = current_session();
        let name = wide(&super::pipe_name(session));
        let _ = std::fs::remove_dir_all(&info.outbox);
        // fail closed: without knowing who the service is, no tray gets in
        let origin = match Origin::load() {
            Ok(o) => o,
            Err(e) => {
                tracing::error!("tray pipe disabled: {e}");
                return;
            }
        };
        {
            let name = name.clone();
            std::thread::Builder::new()
                .name("tray-pipe-watch".into())
                .spawn(move || watch_user(session, name))
                .ok();
        }
        let mut seq = 0u64;
        let mut warned = false;
        loop {
            let Some(user) = session_user_sid(session) else {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            };
            *PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()) = Some(user.clone());
            STALE.store(false, Ordering::SeqCst);
            let pipe = match create_pipe(&name, &user) {
                Ok(p) => p,
                Err(e) => {
                    if !warned {
                        tracing::warn!("tray pipe not created: {e}");
                        warned = true;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            warned = false;
            // SAFETY: valid synchronous pipe; blocks until a client.
            let ok = unsafe { ConnectNamedPipe(pipe.0, null_mut()) } != 0
                // SAFETY: no preconditions.
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            // the user changed while waiting: the pipe (and the DACL) belong
            // to the old user; recreate without serving anyone
            let stale = STALE.load(Ordering::SeqCst)
                || session_user_sid(session).as_deref() != Some(user.as_str());
            if ok && stale {
                // SAFETY: valid pipe.
                unsafe { DisconnectNamedPipe(pipe.0) };
            } else if ok {
                match verify_client(&pipe, session, &user, &origin) {
                    Ok(()) => {
                        tracing::info!("tray connected to the pipe");
                        let mut io = PipeIo(&pipe);
                        loop {
                            let req = match Req::read_from(&mut io) {
                                Ok(r) => r,
                                Err(e) => {
                                    tracing::info!("tray disconnected: {e}");
                                    break;
                                }
                            };
                            if STALE.load(Ordering::SeqCst) {
                                tracing::info!("session user changed; old tray disconnected");
                                break;
                            }
                            let resp = handle(req, &info, &mut seq);
                            if resp.write_to(&mut io).is_err() {
                                break;
                            }
                        }
                    }
                    Err(e) => tracing::warn!("pipe client refused: {e}"),
                }
                // SAFETY: valid pipe.
                unsafe { DisconnectNamedPipe(pipe.0) };
            } else {
                std::thread::sleep(Duration::from_secs(1));
            }
            ASKS.lock().unwrap_or_else(|e| e.into_inner()).gone();
            *PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()) = None;
            drop(pipe);
        }
    }

    /// Is the pipe owner LocalSystem? (avoids talking to a fake pipe created
    /// by another user process before the helper).
    fn owned_by_system(h: &Owned) -> bool {
        let mut owner: PSID = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: valid handle opened with READ_CONTROL (FILE_GENERIC_READ);
        // `owner` points inside `sd`, freed below.
        let e = unsafe {
            GetSecurityInfo(
                h.0,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if e != 0 {
            return false;
        }
        // SAFETY: `owner` valid while `sd` lives.
        let sys = !owner.is_null() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0;
        // SAFETY: allocated by the API with LocalAlloc.
        unsafe { LocalFree(sd) };
        sys
    }

    fn connect(name: &[u16]) -> io::Result<Owned> {
        // SAFETY: zero-terminated name; identification SQOS prevents the
        // server from impersonating the user.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_WRITE_DATA,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let h = Owned(h);
        if !owned_by_system(&h) {
            return Err(io::Error::other("pipe is not owned by SYSTEM"));
        }
        Ok(h)
    }

    /// Agent connection to the helper.
    static CONN: Mutex<Option<Owned>> = Mutex::new(None);
    /// Last state received (None = no connection).
    static REMOTE: Mutex<Option<Status>> = Mutex::new(None);

    /// Last state received by the agent.
    pub fn remote_status() -> Option<Status> {
        REMOTE.lock().ok().and_then(|g| g.clone())
    }

    fn request(req: &Req) -> Option<Resp> {
        let mut g = CONN.lock().unwrap_or_else(|e| e.into_inner());
        let h = g.as_ref()?;
        let mut io = PipeIo(h);
        let r = req.write_to(&mut io).and_then(|_| Resp::read_from(&mut io));
        match r {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::info!("tray pipe dropped: {e}");
                *g = None;
                None
            }
        }
    }

    /// Reads the file with the user's token (this process) and sends it to
    /// the helper. Returns how many clients received the offer.
    pub fn send_file(path: &std::path::Path) -> Result<usize, String> {
        use std::io::Read as _;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .and_then(|n| super::sanitize_send_name(&n))
            .ok_or("invalid file name")?;
        let f = std::fs::File::open(path).map_err(|e| format!("opening the file: {e}"))?;
        let mut data = Vec::new();
        f.take(super::MAX_FILE as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("reading the file: {e}"))?;
        if data.len() > super::MAX_FILE {
            return Err(format!("file over the {} MiB limit", super::MAX_FILE >> 20));
        }
        match request(&Req::SendFile { name, data }) {
            Some(Resp::Sent(n)) => Ok(n as usize),
            Some(_) => Err("unexpected reply from the server".into()),
            None => Err("OpenVNC server unavailable".into()),
        }
    }

    /// Tray agent (`--tray-agent`): runs as the logged-on user.
    pub fn run_agent() -> anyhow::Result<()> {
        if !agent_single_instance() {
            return Ok(());
        }
        std::thread::Builder::new()
            .name("tray-ipc".into())
            .spawn(ipc_loop)?;
        crate::tray::run_agent_ui().map_err(anyhow::Error::msg)
    }

    fn agent_single_instance() -> bool {
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name = wide("Local\\OpenVNC.Server.TrayAgent");
        // SAFETY: zero-terminated name; the handle stays open until exit.
        let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: no preconditions.
        !h.is_null() && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
    }

    fn ipc_loop() {
        let name = wide(&super::pipe_name(current_session()));
        let mut shown: Vec<u64> = Vec::new();
        // last notice already seen; the first state only sets the baseline
        // (old notices, from before this tray, do not show up)
        let mut last_notice: Option<u64> = None;
        // last connection error, logged once
        let mut last_err: Option<String> = None;
        loop {
            let connected = CONN.lock().map(|g| g.is_some()).unwrap_or(false);
            if !connected {
                if let Ok(mut r) = REMOTE.lock() {
                    *r = None;
                }
                match connect(&name) {
                    Ok(h) => {
                        last_err = None;
                        *CONN.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                    }
                    Err(e) => {
                        let e = e.to_string();
                        if last_err.as_deref() != Some(e.as_str()) {
                            tracing::warn!("tray pipe: {e}");
                            last_err = Some(e);
                        }
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                }
            }
            if let Some(Resp::Status(s)) = request(&Req::Poll) {
                for (id, label) in &s.asks {
                    if shown.contains(id) {
                        continue;
                    }
                    shown.push(*id);
                    let (id, label) = (*id, sanitize_label(label));
                    std::thread::spawn(move || {
                        let yes = crate::tray::ask_dialog(&label);
                        let _ = request(&Req::Answer { id, yes });
                    });
                }
                if let Some(text) = super::new_notice(&mut last_notice, s.notice_id, &s.notice) {
                    std::thread::spawn(move || crate::tray::notice_dialog(&text));
                }
                // forgets ids the helper already closed (ids never repeat)
                shown.retain(|id| s.asks.iter().any(|(a, _)| a == id));
                if let Ok(mut r) = REMOTE.lock() {
                    *r = Some(s);
                }
            }
            std::thread::sleep(Duration::from_millis(700));
        }
    }
}

#[cfg(windows)]
pub(crate) use win::{current_session, session_user_sid, token_sid};
#[cfg(windows)]
pub use win::{remote_status, send_file};

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_req(r: Req) -> Req {
        let mut buf = Vec::new();
        r.write_to(&mut buf).unwrap();
        Req::read_from(&mut buf.as_slice()).unwrap()
    }

    #[test]
    fn requests_roundtrip() {
        for r in [
            Req::Poll,
            Req::Answer { id: 7, yes: true },
            Req::SendFile {
                name: "a.txt".into(),
                data: vec![1, 2, 3],
            },
        ] {
            assert_eq!(roundtrip_req(r.clone()), r);
        }
    }

    #[test]
    fn state_roundtrip() {
        let s = Resp::Status(Status {
            name: "pc".into(),
            port: 5900,
            clients: 2,
            send: true,
            admin: false,
            asks: vec![(1, "ana from 1.2.3.4:5".into())],
            notice_id: 4,
            notice: "Ctrl+Alt+Del not sent: test".into(),
        });
        let mut buf = Vec::new();
        s.write_to(&mut buf).unwrap();
        assert_eq!(Resp::read_from(&mut buf.as_slice()).unwrap(), s);
        for r in [Resp::Ok, Resp::Sent(3)] {
            let mut buf = Vec::new();
            r.write_to(&mut buf).unwrap();
            assert_eq!(Resp::read_from(&mut buf.as_slice()).unwrap(), r);
        }
    }

    #[test]
    fn frame_limits() {
        // size over the limit is refused before allocating
        let mut head = vec![T_POLL];
        head.extend_from_slice(&((MAX_MSG + 1) as u32).to_le_bytes());
        assert!(Req::read_from(&mut head.as_slice()).is_err());
        let mut head = vec![T_SEND];
        head.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Req::read_from(&mut head.as_slice()).is_err());
        // unknown tag, reply tag on the request side
        assert!(Req::read_from(&mut [9u8, 0, 0, 0, 0].as_slice()).is_err());
        assert!(Req::read_from(&mut [T_OK, 0, 0, 0, 0].as_slice()).is_err());
        assert!(Resp::read_from(&mut [T_POLL, 0, 0, 0, 0].as_slice()).is_err());
        // truncated frame
        assert!(Req::read_from(&mut [T_ANSWER, 9, 0, 0, 0, 1].as_slice()).is_err());
    }

    #[test]
    fn invalid_payload_is_refused() {
        // trailing bytes
        assert!(Req::decode(T_POLL, &[0]).is_err());
        // boolean outside 0/1
        let mut p = 1u64.to_le_bytes().to_vec();
        p.push(2);
        assert!(Req::decode(T_ANSWER, &p).is_err());
        // text that is not UTF-8
        let p = [2u8, 0, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(Req::decode(T_SEND, &p).is_err());
        // declared file size larger than the payload
        let mut p = Vec::new();
        put_str(&mut p, "a", MAX_NAME);
        p.extend_from_slice(&10u64.to_le_bytes());
        p.extend_from_slice(&[0; 3]);
        assert!(Req::decode(T_SEND, &p).is_err());
        // declared size over the limit
        let mut p = Vec::new();
        put_str(&mut p, "a", MAX_NAME);
        p.extend_from_slice(&(MAX_FILE as u64 + 1).to_le_bytes());
        assert!(Req::decode(T_SEND, &p).is_err());
        // too many prompts in the state
        let mut p = Vec::new();
        put_str(&mut p, "x", MAX_LABEL);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        p.push(MAX_ASKS as u8 + 1);
        assert!(Resp::decode(T_STATUS, &p).is_err());
    }

    #[test]
    fn long_texts_are_cut_when_encoding() {
        let s = Status {
            name: "é".repeat(1000),
            ..Default::default()
        };
        let (t, p) = Resp::Status(s).encode();
        let Resp::Status(back) = Resp::decode(t, &p).unwrap() else {
            panic!()
        };
        assert!(back.name.len() <= MAX_LABEL);
        assert!(back.name.chars().all(|c| c == 'é'));
    }

    #[test]
    fn file_name_sanitized() {
        assert_eq!(
            sanitize_send_name("report.pdf").as_deref(),
            Some("report.pdf")
        );
        assert_eq!(
            sanitize_send_name(r"C:\Windows\System32\config\SAM").as_deref(),
            Some("SAM")
        );
        assert_eq!(sanitize_send_name("../../x.txt").as_deref(), Some("x.txt"));
        assert_eq!(
            sanitize_send_name("a\u{0}b\nc.txt").as_deref(),
            Some("abc.txt")
        );
        assert!(sanitize_send_name("..").is_none());
        assert!(sanitize_send_name("").is_none());
        assert!(sanitize_send_name("dir/").is_none());
        assert!(sanitize_send_name("CON.txt").is_none());
        assert!(sanitize_send_name("a:b").is_none());
        assert!(sanitize_send_name(&"x".repeat(1000)).unwrap().len() <= 200);
    }

    #[test]
    fn label_without_control_chars() {
        assert_eq!(sanitize_label("a\u{1b}[2Jb\nc"), "a[2Jb\nc");
        assert_eq!(sanitize_label(&"x".repeat(999)).len(), 256);
    }

    #[test]
    fn agent_line_and_pipe() {
        let exe = Path::new(r"C:\Program Files\OpenVNC\openvnc-host.exe");
        assert_eq!(
            agent_cmdline(exe),
            "\"C:\\Program Files\\OpenVNC\\openvnc-host.exe\" --tray-agent"
        );
        assert!(!agent_cmdline(exe).contains("--tray "));
        assert!(!agent_cmdline(exe).contains("--session-helper"));
        assert_eq!(pipe_name(3), r"\\.\pipe\OpenVNC.Tray.3");
    }

    #[tokio::test]
    async fn no_tray_denies() {
        let a = Mutex::new(Asks::default());
        assert!(!ask_with(&a, "x", Duration::from_secs(30)).await);
        assert!(a.lock().unwrap().pending().is_empty());
    }

    #[tokio::test]
    async fn dropping_tray_denies() {
        let a = std::sync::Arc::new(Mutex::new(Asks::default()));
        a.lock().unwrap().touch();
        let b = a.clone();
        let t = tokio::spawn(async move { ask_with(&b, "x", Duration::from_secs(30)).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(a.lock().unwrap().pending().len(), 1);
        a.lock().unwrap().gone();
        assert!(!t.await.unwrap());
        assert!(a.lock().unwrap().pending().is_empty());
    }

    #[tokio::test]
    async fn tray_answer_counts() {
        for yes in [true, false] {
            let a = std::sync::Arc::new(Mutex::new(Asks::default()));
            a.lock().unwrap().touch();
            let b = a.clone();
            let t = tokio::spawn(async move { ask_with(&b, "x", Duration::from_secs(30)).await });
            tokio::time::sleep(Duration::from_millis(300)).await;
            let id = a.lock().unwrap().pending()[0].0;
            // unknown id is ignored
            a.lock().unwrap().answer(id + 100, !yes);
            a.lock().unwrap().answer(id, yes);
            // second answer does not change the first
            a.lock().unwrap().answer(id, !yes);
            assert_eq!(t.await.unwrap(), yes);
        }
    }

    #[tokio::test]
    async fn no_answer_in_time_denies() {
        let a = std::sync::Arc::new(Mutex::new(Asks::default()));
        a.lock().unwrap().touch();
        let b = a.clone();
        // keeps the tray "alive" without answering
        let keep = tokio::spawn(async move {
            loop {
                b.lock().unwrap().touch();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let t0 = Instant::now();
        // deadline 0 + 5 s of slack
        assert!(!ask_with(&a, "x", Duration::ZERO).await);
        assert!(t0.elapsed() >= Duration::from_secs(5));
        keep.abort();
    }

    #[test]
    fn client_origin_checked() {
        let ours = Path::new(r"C:\Program Files\OpenVNC\openvnc-host.exe");
        // same executable (different case and prefix) and same parent
        let same = Path::new(r"\\?\c:\program files\openvnc\OPENVNC-HOST.EXE");
        assert!(check_origin(same, Some(100), ours, 100).is_ok());
        // another user executable
        let other = Path::new(r"C:\Users\ana\AppData\Local\Temp\fake.exe");
        assert!(check_origin(other, Some(100), ours, 100).is_err());
        // copy of the executable in another folder
        let copy = Path::new(r"C:\Users\ana\openvnc-host.exe");
        assert!(check_origin(copy, Some(100), ours, 100).is_err());
        // the right executable launched by the user themselves (parent = explorer)
        assert!(check_origin(same, Some(4242), ours, 100).is_err());
        assert!(check_origin(same, None, ours, 100).is_err());
    }

    #[test]
    fn notice_shown_once_and_not_on_baseline() {
        let mut last = None;
        // first state: baseline, even with an old notice
        assert_eq!(new_notice(&mut last, 3, "old"), None);
        assert_eq!(new_notice(&mut last, 3, "old"), None);
        assert_eq!(
            new_notice(&mut last, 4, "Ctrl+Alt+Del\u{1b} not sent").as_deref(),
            Some("Ctrl+Alt+Del not sent")
        );
        assert_eq!(new_notice(&mut last, 4, "x"), None);
        // restarted helper: number goes back, becomes the new baseline
        assert_eq!(new_notice(&mut last, 1, "x"), None);
        assert_eq!(new_notice(&mut last, 2, "y").as_deref(), Some("y"));
    }

    #[test]
    fn prompt_limit() {
        let mut a = Asks::default();
        for _ in 0..MAX_ASKS {
            assert!(a.open("x").is_some());
        }
        assert!(a.open("x").is_none());
    }

    #[test]
    fn file_written_to_outbox() {
        let d = tempfile::tempdir().unwrap();
        let ob = d.path().join("outbox");
        let p = stage_file(&ob, 0, r"..\..\secret.txt", b"hi").unwrap();
        assert_eq!(p, ob.join("0").join("secret.txt"));
        assert_eq!(std::fs::read(&p).unwrap(), b"hi");
        assert!(stage_file(&ob, 1, "..", b"x").is_err());
        for s in 2..8 {
            stage_file(&ob, s, "a", b"x").unwrap();
        }
        // only the latest entries remain
        assert!(!ob.join("0").exists());
        assert!(ob.join("7").exists());
    }
}

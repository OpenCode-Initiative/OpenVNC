//! FTP and FTPS (explicit TLS via AUTH TLS) backend on `suppaftp`.
//!
//! Passive mode, binary type. Paths are rooted at `Target::share` (the start
//! folder; empty means the server root). Listing uses MLSD when the server
//! supports it and falls back to LIST.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use suppaftp::types::{FileType, Mode};
use suppaftp::{FtpError, RustlsConnector, RustlsFtpStream};

use crate::{Entry, Error, Proto, RemoteFs, Result, Target};

const BUF: usize = 64 * 1024;
/// Limit for opening a control or data connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A server that stops answering fails the call instead of hanging it.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Opens a TCP connection to the first reachable address, with timeouts.
fn dial(addrs: impl IntoIterator<Item = SocketAddr>) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(IO_TIMEOUT))?;
                s.set_write_timeout(Some(IO_TIMEOUT))?;
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Rejects text that would break the line-based FTP control channel
/// (`\r`, `\n`) or a C string (`\0`): a name like `a\r\nDELE b` would
/// otherwise send a second command.
fn check_line(what: &str, s: &str) -> Result<()> {
    if s.contains(['\r', '\n', '\0']) {
        return Err(Error::Other(format!("invalid {what}: control characters")));
    }
    Ok(())
}

/// Connects to an FTP or FTPS server and logs in.
pub fn connect(t: &Target) -> Result<Box<dyn RemoteFs>> {
    let port = if t.port == 0 {
        t.proto.default_port()
    } else {
        t.port
    };
    check_line("user", &t.user)?;
    check_line("password", &t.password)?;
    check_line("folder", &t.share)?;
    let addrs: Vec<SocketAddr> = (t.host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| Error::Connect(format!("{}: {e}", t.host)))?
        .collect();
    let control = dial(addrs).map_err(|e| Error::Connect(format!("{}: {e}", t.host)))?;
    let mut s = RustlsFtpStream::connect_with_stream(control)
        .map_err(|e| map_err(e, &t.host))?
        // Data connections get the same timeouts.
        .passive_stream_builder(|a| dial([a]).map_err(FtpError::ConnectionError));
    // Ignore the address in the PASV reply and reuse the control
    // connection's peer: a hostile server cannot point us at another host
    // (FTP bounce / SSRF into the local network).
    s.set_passive_nat_workaround(true);
    if t.proto == Proto::Ftps {
        s = s
            .into_secure(tls_connector(), &t.host)
            .map_err(|e| map_err(e, &t.host))?;
    }
    let user = if t.user.is_empty() {
        "anonymous"
    } else {
        t.user.as_str()
    };
    s.login(user, t.password.as_str()).map_err(|e| match e {
        FtpError::UnexpectedResponse(_) => Error::Auth,
        e => map_err(e, ""),
    })?;
    s.transfer_type(FileType::Binary)
        .map_err(|e| map_err(e, ""))?;
    s.set_mode(Mode::Passive);
    tracing::debug!(host = %t.host, port, tls = t.proto == Proto::Ftps, "ftp connected");
    Ok(Box::new(Ftp {
        s,
        root: normalize(&t.share),
        mlsd: true,
    }))
}

static EXTRA_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// Trusts one more certificate authority (DER) for FTPS, on top of the
/// public web roots: for servers signed by a company's internal CA.
/// Certificates are always verified; there is no way to turn that off.
pub fn trust_ftps_root(der: Vec<u8>) {
    EXTRA_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(der);
}

fn tls_connector() -> RustlsConnector {
    let mut roots = suppaftp::rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for der in EXTRA_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        let cert = suppaftp::rustls::pki_types::CertificateDer::from(der.clone());
        if roots.add(cert).is_err() {
            tracing::warn!("ignoring an invalid extra FTPS root certificate");
        }
    }
    let cfg = suppaftp::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    RustlsConnector::from(Arc::new(cfg))
}

struct Ftp {
    s: RustlsFtpStream,
    root: String,
    /// Cleared after the server rejects MLSD once.
    mlsd: bool,
}

impl Ftp {
    fn full(&self, path: &str) -> Result<String> {
        check_line("path", path)?;
        Ok(join(&self.root, path))
    }
}

impl RemoteFs for Ftp {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        let p = self.full(path)?;
        if self.mlsd {
            match self.s.mlsd(Some(&p)) {
                Ok(lines) => return Ok(lines.iter().filter_map(|l| parse_mlsd(l)).collect()),
                // 500/501/502/504: command not understood or not implemented.
                Err(FtpError::UnexpectedResponse(r))
                    if matches!(r.status.code(), 500 | 501 | 502 | 504) =>
                {
                    self.mlsd = false;
                }
                Err(e) => return Err(map_err(e, &p)),
            }
        }
        let lines = self.s.list(Some(&p)).map_err(|e| map_err(e, &p))?;
        Ok(lines.iter().filter_map(|l| parse_list(l)).collect())
    }

    fn stat(&mut self, path: &str) -> Result<Entry> {
        check_line("path", path)?;
        let p = normalize(path);
        if p == "/" {
            return Ok(Entry {
                name: String::new(),
                dir: true,
                size: 0,
                mtime: 0,
            });
        }
        let (parent, name) = split_parent(&p);
        self.list(parent)?
            .into_iter()
            .find(|e| e.name == name)
            .ok_or_else(|| Error::NotFound(join(&self.root, &p)))
    }

    fn download(
        &mut self,
        path: &str,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        let p = self.full(path)?;
        let mut stream = self.s.retr_as_stream(&p).map_err(|e| map_err(e, &p))?;
        let copied = copy(&mut stream, out, progress);
        // Always close the data connection so the session stays usable.
        let done = stream.finish().map_err(|e| map_err(e, &p));
        copied?;
        done
    }

    fn upload(
        &mut self,
        path: &str,
        src: &mut dyn Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        let p = self.full(path)?;
        let mut stream = self.s.put_with_stream(&p).map_err(|e| map_err(e, &p))?;
        let copied = copy(&mut (&mut *src).take(size), &mut stream, progress);
        let done = stream.finish().map_err(|e| map_err(e, &p));
        let n = copied?;
        done?;
        if n != size {
            return Err(Error::Other(format!(
                "upload of {p} ended early: {n} of {size} bytes"
            )));
        }
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> Result<()> {
        let p = self.full(path)?;
        self.s.mkdir(&p).map_err(|e| map_err(e, &p))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (f, t) = (self.full(from)?, self.full(to)?);
        self.s.rename(&f, &t).map_err(|e| map_err(e, &f))
    }

    fn remove(&mut self, path: &str, dir: bool) -> Result<()> {
        let p = self.full(path)?;
        let r = if dir { self.s.rmdir(&p) } else { self.s.rm(&p) };
        r.map_err(|e| map_err(e, &p))
    }
}

impl Drop for Ftp {
    fn drop(&mut self) {
        let _ = self.s.quit();
    }
}

/// Copies everything, reporting the running total after each chunk.
fn copy(src: &mut dyn Read, dst: &mut dyn Write, progress: &mut dyn FnMut(u64)) -> Result<u64> {
    let mut buf = vec![0u8; BUF];
    let mut done = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        dst.write_all(&buf[..n])?;
        done += n as u64;
        progress(done);
    }
    dst.flush()?;
    Ok(done)
}

fn map_err(e: FtpError, path: &str) -> Error {
    match e {
        FtpError::ConnectionError(io) => Error::Io(io),
        FtpError::SecureError(m) => Error::Connect(format!("TLS: {m}")),
        FtpError::InvalidAddress(a) => Error::Connect(a.to_string()),
        FtpError::UnexpectedResponse(r) => {
            map_code(r.status.code(), path, &String::from_utf8_lossy(&r.body))
        }
        e => Error::Other(e.to_string()),
    }
}

/// Maps an FTP reply code to an error.
fn map_code(code: u32, path: &str, body: &str) -> Error {
    match code {
        530 | 430 | 332 => Error::Auth,
        550 | 450 => {
            let b = body.to_ascii_lowercase();
            if b.contains("denied") || b.contains("permission") || b.contains("not allowed") {
                Error::Denied(path.to_string())
            } else {
                Error::NotFound(path.to_string())
            }
        }
        532 | 553 => Error::Denied(path.to_string()),
        421 | 425 | 426 => Error::Connect(format!("{code} {}", body.trim())),
        _ => Error::Other(format!("{code} {}", body.trim())),
    }
}

/// Collapses a path to `/a/b` form (no trailing slash, `.`/`..` resolved).
fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split(['/', '\\']) {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Puts `path` under `root`; `..` cannot climb above the root.
fn join(root: &str, path: &str) -> String {
    let p = normalize(path);
    if root == "/" {
        p
    } else if p == "/" {
        root.to_string()
    } else {
        format!("{root}{p}")
    }
}

/// Splits a normalized path into parent and last component.
fn split_parent(p: &str) -> (&str, &str) {
    match p.rfind('/') {
        Some(0) => ("/", &p[1..]),
        Some(i) => (&p[..i], &p[i + 1..]),
        None => ("/", p),
    }
}

/// Parses one MLSD line: `fact=value;fact=value; name`.
fn parse_mlsd(line: &str) -> Option<Entry> {
    let (facts, name) = line.split_once(' ')?;
    let name = name.trim_end_matches(['\r', '\n']);
    let mut e = Entry {
        name: name.to_string(),
        dir: false,
        size: 0,
        mtime: 0,
    };
    for f in facts.split(';') {
        let Some((k, v)) = f.split_once('=') else {
            continue;
        };
        match k.to_ascii_lowercase().as_str() {
            "type" => match v.to_ascii_lowercase().as_str() {
                "dir" => e.dir = true,
                "cdir" | "pdir" => return None,
                _ => {}
            },
            "size" | "sizd" => e.size = v.parse().unwrap_or(0),
            "modify" => e.mtime = parse_mlsd_time(v),
            _ => {}
        }
    }
    (!e.name.is_empty() && e.name != "." && e.name != "..").then_some(e)
}

/// `YYYYMMDDHHMMSS[.sss]` in UTC to Unix seconds (0 if malformed).
fn parse_mlsd_time(v: &str) -> u64 {
    let v = v.split('.').next().unwrap_or("");
    if v.len() != 14 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let n = |a: usize, b: usize| v[a..b].parse::<u32>().unwrap_or(0);
    unix_time(
        n(0, 4) as i64,
        n(4, 6),
        n(6, 8),
        n(8, 10),
        n(10, 12),
        n(12, 14),
    )
}

/// Parses one LIST line, Unix (`ls -l`) or DOS/IIS style.
fn parse_list(line: &str) -> Option<Entry> {
    let line = line.trim_end_matches(['\r', '\n']);
    let first = line.chars().next()?;
    if matches!(first, 'd' | '-' | 'l') {
        parse_unix(line)
    } else if first.is_ascii_digit() {
        parse_dos(line)
    } else {
        None
    }
}

/// Splits off `n` whitespace-separated fields; returns them and the rest.
fn fields(line: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut out = Vec::with_capacity(n);
    let mut rest = line.trim_start();
    for _ in 0..n {
        let end = rest.find(char::is_whitespace)?;
        out.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    Some((out, rest))
}

fn parse_unix(line: &str) -> Option<Entry> {
    // perms links owner group size month day time|year name
    let (f, name) = fields(line, 8)?;
    let kind = f[0].chars().next()?;
    let mut name = name;
    if kind == 'l' {
        if let Some((n, _)) = name.split_once(" -> ") {
            name = n;
        }
    }
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let month = month_num(f[5])?;
    let day: u32 = f[6].parse().ok()?;
    let mtime = match f[7].split_once(':') {
        // Year omitted (recent file); left unknown rather than guessed.
        Some(_) => 0,
        None => f[7]
            .parse::<i64>()
            .map(|y| unix_time(y, month, day, 0, 0, 0))
            .unwrap_or(0),
    };
    Some(Entry {
        name: name.to_string(),
        dir: kind == 'd',
        size: f[4].parse().unwrap_or(0),
        mtime,
    })
}

fn parse_dos(line: &str) -> Option<Entry> {
    // MM-DD-YY  HH:MMAM  <DIR>|size  name
    let (f, name) = fields(line, 3)?;
    if name.is_empty() {
        return None;
    }
    let dir = f[2].eq_ignore_ascii_case("<DIR>");
    let size = if dir { 0 } else { f[2].parse().ok()? };
    let d: Vec<&str> = f[0].split(['-', '/']).collect();
    let mtime = if d.len() == 3 {
        let (m, dd, y) = (
            d[0].parse().unwrap_or(0),
            d[1].parse().unwrap_or(0),
            d[2].parse::<i64>().unwrap_or(-1),
        );
        let y = match y {
            0..=69 => 2000 + y,
            70..=99 => 1900 + y,
            y => y,
        };
        let t = f[1].to_ascii_uppercase();
        let pm = t.ends_with("PM");
        let (h, mi) = t
            .trim_end_matches(['A', 'P', 'M'])
            .split_once(':')
            .unwrap_or(("0", "0"));
        let mut h: u32 = h.parse().unwrap_or(0);
        if pm && h < 12 {
            h += 12;
        } else if !pm && t.ends_with("AM") && h == 12 {
            h = 0;
        }
        unix_time(y, m, dd, h, mi.parse().unwrap_or(0), 0)
    } else {
        0
    };
    Some(Entry {
        name: name.to_string(),
        dir,
        size,
        mtime,
    })
}

fn month_num(m: &str) -> Option<u32> {
    const M: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let m = m.to_ascii_lowercase();
    M.iter().position(|x| *x == m).map(|i| i as u32 + 1)
}

/// Civil UTC time to Unix seconds; 0 for dates before 1970 or out of range.
fn unix_time(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> u64 {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return 0;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = days * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64;
    u64::try_from(t).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("a//b/./c/../"), "/a/b");
        assert_eq!(normalize("/../x"), "/x");
        assert_eq!(join("/", "/a"), "/a");
        assert_eq!(join("/home/u", "/"), "/home/u");
        assert_eq!(join("/home/u", "../../etc"), "/home/u/etc");
        assert_eq!(split_parent("/a"), ("/", "a"));
        assert_eq!(split_parent("/a/b"), ("/a", "b"));
    }

    #[test]
    fn mlsd_lines() {
        let e = parse_mlsd("type=file;size=1234;modify=20240102030405; my file.txt").unwrap();
        assert_eq!(
            e,
            Entry {
                name: "my file.txt".into(),
                dir: false,
                size: 1234,
                mtime: 1_704_164_645
            }
        );
        let d = parse_mlsd("Type=dir;Modify=19700101000000.000; docs").unwrap();
        assert!(d.dir);
        assert_eq!(d.mtime, 0);
        assert!(parse_mlsd("type=cdir; .").is_none());
        assert!(parse_mlsd("type=pdir; ..").is_none());
    }

    #[test]
    fn unix_lines() {
        let e = parse_list("-rw-r--r--   1 user  group   4096 Jan 02  2024 a b.txt").unwrap();
        assert_eq!(
            e,
            Entry {
                name: "a b.txt".into(),
                dir: false,
                size: 4096,
                mtime: 1_704_153_600
            }
        );
        let d = parse_list("drwxr-xr-x 2 u g 0 Mar 5 12:30 dir").unwrap();
        assert!(d.dir);
        assert_eq!(d.mtime, 0);
        let l = parse_list("lrwxrwxrwx 1 u g 7 Mar 5 12:30 link -> target").unwrap();
        assert_eq!(l.name, "link");
        assert!(parse_list("total 12").is_none());
        assert!(parse_list("drwxr-xr-x 2 u g 0 Mar 5 12:30 .").is_none());
    }

    #[test]
    fn dos_lines() {
        let d = parse_list("01-02-24  03:04PM       <DIR>          Folder Name").unwrap();
        assert_eq!(
            d,
            Entry {
                name: "Folder Name".into(),
                dir: true,
                size: 0,
                mtime: 1_704_207_840
            }
        );
        let f = parse_list("12-31-99  12:00AM              42 old.bin").unwrap();
        assert_eq!(f.size, 42);
        assert_eq!(f.mtime, 946_598_400);
    }

    #[test]
    fn codes() {
        assert!(matches!(
            map_code(530, "/x", "Login incorrect."),
            Error::Auth
        ));
        assert!(matches!(
            map_code(550, "/x", "No such file or directory"),
            Error::NotFound(_)
        ));
        assert!(matches!(
            map_code(550, "/x", "Permission denied"),
            Error::Denied(_)
        ));
        assert!(matches!(map_code(553, "/x", ""), Error::Denied(_)));
        assert!(matches!(map_code(502, "/x", ""), Error::Other(_)));
    }

    #[test]
    fn rejects_command_injection() {
        assert!(check_line("path", "/a\r\nDELE /b").is_err());
        assert!(check_line("path", "/a\nb").is_err());
        assert!(check_line("path", "/a\0b").is_err());
        assert!(check_line("path", "/normal name.txt").is_ok());
    }

    #[test]
    fn epoch() {
        assert_eq!(unix_time(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(unix_time(2000, 2, 29, 0, 0, 0), 951_782_400);
        assert_eq!(unix_time(2024, 13, 1, 0, 0, 0), 0);
    }
}

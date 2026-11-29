//! Audit log in JSON lines (one object per line, append only).
//!
//! Fixed fields: `ts` (UNIX seconds) and `event`; the rest are text
//! pairs. Secrets (passwords, tokens) must never be passed here.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use openvnc_core::Result;

/// Log destination.
#[derive(Debug)]
pub struct AuditLog {
    /// File behind `out`.
    path: PathBuf,
    out: Mutex<Option<File>>,
    /// Copy of each line to send to the central server (non-blocking).
    forward: Mutex<Option<std::sync::mpsc::SyncSender<String>>>,
}

/// Escapes `s` as a JSON string (without the quotes).
pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// Builds a line (without `\n`).
pub fn format_line(ts: u64, event: &str, fields: &[(&str, &str)]) -> String {
    let mut s = format!("{{\"ts\":{ts},\"event\":\"{}\"", json_escape(event));
    for (k, v) in fields {
        s.push_str(&format!(",\"{}\":\"{}\"", json_escape(k), json_escape(v)));
    }
    s.push('}');
    s
}

impl AuditLog {
    /// Disabled log (discards everything).
    pub fn disabled() -> Self {
        AuditLog {
            out: Mutex::new(None),
            path: PathBuf::new(),
            forward: Mutex::new(None),
        }
    }

    /// Opens `path` for appending (creates it if needed).
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        let mut o = OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        Ok(AuditLog {
            out: Mutex::new(Some(o.open(path)?)),
            path: path.to_owned(),
            forward: Mutex::new(None),
        })
    }

    /// Permanently deletes the entries older than `seconds` (and unreadable
    /// lines). Writes of this process wait while the file is rewritten.
    pub fn keep_last(&self, seconds: u64) -> std::io::Result<()> {
        let Ok(g) = self.out.lock() else {
            return Ok(());
        };
        if g.is_none() {
            return Ok(());
        }
        let since = now().saturating_sub(seconds);
        let old = std::fs::read(&self.path)?;
        let kept: String = String::from_utf8_lossy(&old)
            .lines()
            .filter(|l| parse_line(l).is_some_and(|e| e.ts >= since))
            .map(|l| format!("{l}\n"))
            .collect();
        if kept.as_bytes() != old {
            // the open handle only appends, so it keeps working
            std::fs::write(&self.path, kept)?;
        }
        Ok(())
    }

    /// Starts copying each line (without the trailing newline) to `tx`. If the queue is
    /// full the copy is dropped: the local log remains the source of truth.
    pub fn set_forward(&self, tx: std::sync::mpsc::SyncSender<String>) {
        if let Ok(mut g) = self.forward.lock() {
            *g = Some(tx);
        }
    }

    /// Records an event. A write failure goes to `tracing` but does not
    /// bring the server down.
    pub fn record(&self, event: &str, fields: &[(&str, &str)]) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut line = format_line(ts, event, fields);
        if let Ok(g) = self.forward.lock() {
            if let Some(tx) = g.as_ref() {
                let _ = tx.try_send(line.clone());
            }
        }
        line.push('\n');
        let Ok(mut g) = self.out.lock() else { return };
        if let Some(f) = g.as_mut() {
            if let Err(e) = f.write_all(line.as_bytes()).and_then(|_| f.flush()) {
                eprintln!("audit: write failed: {e}");
            }
        }
    }
}

/// A line read back from a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// UNIX seconds.
    pub ts: u64,
    /// Event name.
    pub event: String,
    /// Other fields.
    pub fields: Vec<(String, String)>,
}

/// Most that is read from the end of a log, and most entries returned.
const MAX_READ: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 5000;

fn parse_line(line: &str) -> Option<Entry> {
    let serde_json::Value::Object(o) = serde_json::from_str(line).ok()? else {
        return None;
    };
    Some(Entry {
        ts: o.get("ts")?.as_u64()?,
        event: o.get("event")?.as_str()?.to_owned(),
        fields: o
            .iter()
            .filter(|(k, _)| *k != "ts" && *k != "event")
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
            .collect(),
    })
}

/// End of the file as text (empty if it does not exist).
fn tail(path: &Path) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(MAX_READ)))?;
    let mut b = Vec::new();
    f.take(MAX_READ).read_to_end(&mut b)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// Entries from the last `seconds`, newest first. Invalid lines are skipped.
pub fn read_recent(path: &Path, seconds: u64) -> std::io::Result<Vec<Entry>> {
    let since = now().saturating_sub(seconds);
    Ok(tail(path)?
        .lines()
        .rev()
        .filter_map(parse_line)
        .filter(|e| e.ts >= since)
        .take(MAX_ENTRIES)
        .collect())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_appends() {
        assert_eq!(
            format_line(5, "login", &[("user", "a\"b\\c\n\u{1}")]),
            r#"{"ts":5,"event":"login","user":"a\"b\\c\n\u0001"}"#
        );
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        {
            let a = AuditLog::open(&p).unwrap();
            a.record("x", &[]);
        }
        AuditLog::open(&p).unwrap().record("y", &[("k", "v")]);
        let t = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<_> = t.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].ends_with(r#""event":"y","k":"v"}"#));
        AuditLog::disabled().record("z", &[]);
    }

    #[test]
    fn reads_and_deletes_by_age() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.log");
        assert!(read_recent(&p, 60).unwrap().is_empty());
        let old = format_line(1, "old", &[]);
        let new = format_line(now(), "new", &[("k", "v")]);
        std::fs::write(&p, format!("{old}\ngarbage\n{{\"ts\":\n{new}\n")).unwrap();
        let r = read_recent(&p, 3600).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].fields, vec![("k".to_string(), "v".to_string())]);
        let log = AuditLog::open(&p).unwrap();
        log.keep_last(3600).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("{new}\n"));
        log.record("after", &[]);
        assert_eq!(read_recent(&p, 3600).unwrap().len(), 2);
    }
}

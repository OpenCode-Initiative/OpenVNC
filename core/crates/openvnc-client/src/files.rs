//! Native protocol file transfer (FILE_OFFER, FILE_ACCEPT,
//! FILE_CHUNK, FILE_END), shared by server and client.
//!
//! Receiving ([`Inbound`]): each accepted offer becomes a `.part` in the
//! destination folder; chunks must arrive in order, the total cannot exceed
//! the announced size or the limit, and on FILE_END the SHA-256 is checked
//! before renaming. Any failure deletes the `.part`.
//!
//! Sending ([`stream`]): reads the file in [`CHUNK`]-sized chunks and ends
//! with FILE_END.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use openvnc_protocol::Message;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

/// Size of the chunks sent.
pub const CHUNK: usize = 64 * 1024;
/// Concurrent receives per session.
const MAX_ACTIVE: usize = 4;

/// Name safe to write on Windows and Unix (the protocol sanitization
/// already rejected separators and control characters).
pub fn safe_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | '"' | '|' | '?' | '*' | '/' | '\\' | ':' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s = "file".into();
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        s.insert(0, '_');
    }
    s.chars().take(200).collect()
}

/// Free path in `dir` for `name` (appends " (n)" if needed).
fn unique(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..10_000)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or_else(|| dir.join(format!("{stem}-{}{ext}", std::process::id())))
}

struct Incoming {
    file: std::fs::File,
    part: PathBuf,
    dest: PathBuf,
    size: u64,
    written: u64,
    hash: Sha256,
}

/// File received successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// Where it was saved.
    pub path: PathBuf,
    /// Size.
    pub size: u64,
}

/// Receive state of a session.
pub struct Inbound {
    dir: PathBuf,
    max: u64,
    active: HashMap<u32, Incoming>,
}

impl Inbound {
    /// `max_bytes` is the maximum size per file.
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Inbound {
            dir,
            max: max_bytes,
            active: HashMap::new(),
        }
    }

    /// Announced size of a receive in progress.
    pub fn size_of(&self, id: u32) -> Option<u64> {
        self.active.get(&id).map(|i| i.size)
    }

    /// Decides on the offer. `Err` carries the rejection reason.
    pub fn offer(&mut self, id: u32, name: &str, size: u64) -> Result<PathBuf, String> {
        if size > self.max {
            return Err(format!("file larger than the limit ({} bytes)", self.max));
        }
        if self.active.contains_key(&id) {
            return Err("duplicate transfer id".into());
        }
        if self.active.len() >= MAX_ACTIVE {
            return Err("too many concurrent transfers".into());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("folder: {e}"))?;
        let dest = unique(&self.dir, &safe_name(name));
        let part = dest.with_file_name(format!(
            "{}.{id}.part",
            dest.file_name().unwrap_or_default().to_string_lossy()
        ));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|e| format!("create {}: {e}", part.display()))?;
        self.active.insert(
            id,
            Incoming {
                file,
                part,
                dest: dest.clone(),
                size,
                written: 0,
                hash: Sha256::new(),
            },
        );
        Ok(dest)
    }

    /// Writes a chunk. On error the transfer is discarded.
    pub fn chunk(&mut self, id: u32, offset: u64, data: &[u8]) -> Result<(), String> {
        let r = {
            let Some(t) = self.active.get_mut(&id) else {
                return Err("chunk for unknown transfer".into());
            };
            if offset != t.written {
                Err("out-of-order chunk".to_string())
            } else if t.written + data.len() as u64 > t.size {
                Err("data beyond the announced size".to_string())
            } else {
                t.file
                    .write_all(data)
                    .map(|()| {
                        t.written += data.len() as u64;
                        t.hash.update(data);
                    })
                    .map_err(|e| format!("write: {e}"))
            }
        };
        if r.is_err() {
            self.abort(id);
        }
        r
    }

    /// Finishes: checks size and SHA-256 and renames.
    pub fn end(&mut self, id: u32, sha256: &[u8; 32]) -> Result<Received, String> {
        let Some(mut t) = self.active.remove(&id) else {
            return Err("end of unknown transfer".into());
        };
        let fail = |t: Incoming, e: String| {
            drop(t.file);
            let _ = std::fs::remove_file(&t.part);
            Err(e)
        };
        if t.written != t.size {
            return fail(t, "incomplete file".into());
        }
        let digest: [u8; 32] = t.hash.clone().finalize().into();
        if &digest != sha256 {
            return fail(t, "SHA-256 mismatch".into());
        }
        if let Err(e) = t.file.flush().and_then(|()| t.file.sync_all()) {
            return fail(t, format!("write: {e}"));
        }
        drop(t.file);
        // the destination may have been taken during the transfer
        let dest = if t.dest.exists() {
            unique(
                t.dest.parent().unwrap_or(&self.dir),
                &t.dest.file_name().unwrap_or_default().to_string_lossy(),
            )
        } else {
            t.dest
        };
        if let Err(e) = std::fs::rename(&t.part, &dest) {
            let _ = std::fs::remove_file(&t.part);
            return Err(format!("rename: {e}"));
        }
        Ok(Received {
            path: dest,
            size: t.size,
        })
    }

    /// Discards a transfer.
    pub fn abort(&mut self, id: u32) {
        if let Some(t) = self.active.remove(&id) {
            drop(t.file);
            let _ = std::fs::remove_file(&t.part);
        }
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        let ids: Vec<u32> = self.active.keys().copied().collect();
        for id in ids {
            self.abort(id);
        }
    }
}

/// Reads and sends the file in chunks, ending with FILE_END.
pub async fn stream(id: u32, path: &Path, tx: &mpsc::Sender<Message>) -> Result<u64, String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut offset = 0u64;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        tx.send(Message::FileChunk {
            id,
            offset,
            data: buf[..n].to_vec(),
        })
        .await
        .map_err(|_| "connection closed".to_string())?;
        offset += n as u64;
    }
    tx.send(Message::FileEnd {
        id,
        sha256: hash.finalize().into(),
    })
    .await
    .map_err(|_| "connection closed".to_string())?;
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("openvnc-files-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("a.txt"), "a.txt");
        assert_eq!(safe_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_name("com1"), "_com1");
        assert_eq!(safe_name("x?.txt. "), "x_.txt");
        assert_eq!(safe_name("..."), "file");
    }

    #[test]
    fn receives_verifies_and_renames() {
        let d = tmp("ok");
        let mut r = Inbound::new(d.clone(), 1024);
        r.offer(7, "a.txt", 6).unwrap();
        r.chunk(7, 0, b"abc").unwrap();
        r.chunk(7, 3, b"def").unwrap();
        let sha: [u8; 32] = Sha256::digest(b"abcdef").into();
        let got = r.end(7, &sha).unwrap();
        assert_eq!(std::fs::read(&got.path).unwrap(), b"abcdef");
        // a second file with the same name does not overwrite
        r.offer(8, "a.txt", 0).unwrap();
        let sha0: [u8; 32] = Sha256::digest(b"").into();
        let b = r.end(8, &sha0).unwrap();
        assert_ne!(b.path, got.path);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_and_cleans_up() {
        let d = tmp("bad");
        let mut r = Inbound::new(d.clone(), 4);
        assert!(r.offer(1, "big", 5).is_err());
        r.offer(2, "b", 4).unwrap();
        assert!(r.chunk(2, 1, b"x").is_err(), "out of order");
        assert!(r.chunk(2, 0, b"x").is_err(), "already discarded");
        r.offer(3, "c", 2).unwrap();
        assert!(r.chunk(3, 0, b"xyz").is_err(), "beyond the size");
        r.offer(4, "d", 1).unwrap();
        r.chunk(4, 0, b"x").unwrap();
        assert!(r.end(4, &[0; 32]).is_err(), "wrong sha");
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().collect();
        assert!(left.is_empty(), "leftover {left:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

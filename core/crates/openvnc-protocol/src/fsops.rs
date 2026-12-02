//! Remote file explorer and input lock (messages 0x005x and
//! 0x006x).
//!
//! The explorer is a request and response protocol: the client sends
//! [`super::Message::FsRequest`] with an id and an [`FsOp`]; the server
//! replies [`super::Message::FsResponse`] with the same id and an [`FsReply`].
//! Recursive transfers are driven by the client (lists, creates
//! folders, reads and writes chunks), so the server only needs to validate each
//! path on its own.

use super::{check_limit, Error, Result, MAX_FILE_CHUNK, R, W};

/// Maximum number of entries in a listing.
pub const MAX_FS_ENTRIES: usize = 10_000;

/// Maximum number of roots (drives) in a reply.
pub const MAX_FS_ROOTS: usize = 64;

/// Operation requested by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsOp {
    /// Lists the browsable roots (drives on Windows, `/` or the configured
    /// root).
    Roots,
    /// Lists a directory.
    List {
        /// Absolute path on the server.
        path: String,
    },
    /// Creates a directory (the parent must exist).
    Mkdir {
        /// Path of the new directory.
        path: String,
    },
    /// Renames or moves within the allowed area.
    Rename {
        /// Source.
        from: String,
        /// Destination (must not exist).
        to: String,
    },
    /// Deletes a file or directory (recursive).
    Delete {
        /// Path.
        path: String,
    },
    /// Reads a chunk of a file.
    Read {
        /// Path.
        path: String,
        /// Offset.
        offset: u64,
        /// Maximum size (capped at [`MAX_FILE_CHUNK`]).
        len: u32,
    },
    /// Writes a chunk. With `offset == 0` the file is created (or truncated
    /// if `overwrite`); after that, the chunks must come in order.
    Write {
        /// Path.
        path: String,
        /// Offset.
        offset: u64,
        /// May replace an existing file.
        overwrite: bool,
        /// Data.
        data: Vec<u8>,
    },
}

impl FsOp {
    /// Short name (audit and logs).
    pub fn name(&self) -> &'static str {
        match self {
            FsOp::Roots => "roots",
            FsOp::List { .. } => "list",
            FsOp::Mkdir { .. } => "mkdir",
            FsOp::Rename { .. } => "rename",
            FsOp::Delete { .. } => "delete",
            FsOp::Read { .. } => "read",
            FsOp::Write { .. } => "write",
        }
    }
}

/// Directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEntry {
    /// Name (without directory).
    pub name: String,
    /// Is a directory.
    pub is_dir: bool,
    /// Size in bytes (0 for directories).
    pub size: u64,
    /// Modification time in Unix seconds (0 = unknown).
    pub modified: u64,
}

/// Server reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsReply {
    /// Success without data.
    Ok,
    /// Failure (permission, path outside the area, nonexistent...).
    Error {
        /// Readable reason.
        message: String,
    },
    /// Browsable roots.
    Roots {
        /// Absolute paths.
        roots: Vec<String>,
    },
    /// Contents of a directory.
    Entries {
        /// Canonical path listed.
        path: String,
        /// Entries.
        entries: Vec<FsEntry>,
    },
    /// Chunk read.
    Data {
        /// Data.
        data: Vec<u8>,
        /// End of file.
        eof: bool,
    },
}

pub(super) fn encode_op(w: &mut W, op: &FsOp) -> Result<()> {
    match op {
        FsOp::Roots => w.u8(0),
        FsOp::List { path } => {
            w.u8(1);
            w.str(path)?;
        }
        FsOp::Mkdir { path } => {
            w.u8(2);
            w.str(path)?;
        }
        FsOp::Rename { from, to } => {
            w.u8(3);
            w.str(from)?;
            w.str(to)?;
        }
        FsOp::Delete { path } => {
            w.u8(4);
            w.str(path)?;
        }
        FsOp::Read { path, offset, len } => {
            w.u8(5);
            w.str(path)?;
            w.u64(*offset);
            w.u32(*len);
        }
        FsOp::Write {
            path,
            offset,
            overwrite,
            data,
        } => {
            check_limit("fs write", data.len() as u64, MAX_FILE_CHUNK as u64)?;
            w.u8(6);
            w.str(path)?;
            w.u64(*offset);
            w.u8(u8::from(*overwrite));
            w.bytes32(data);
        }
    }
    Ok(())
}

pub(super) fn decode_op(r: &mut R<'_>) -> Result<FsOp> {
    Ok(match r.u8()? {
        0 => FsOp::Roots,
        1 => FsOp::List { path: r.str()? },
        2 => FsOp::Mkdir { path: r.str()? },
        3 => FsOp::Rename {
            from: r.str()?,
            to: r.str()?,
        },
        4 => FsOp::Delete { path: r.str()? },
        5 => FsOp::Read {
            path: r.str()?,
            offset: r.u64()?,
            len: r.u32()?,
        },
        6 => FsOp::Write {
            path: r.str()?,
            offset: r.u64()?,
            overwrite: r.bool()?,
            data: r.bytes32(MAX_FILE_CHUNK)?,
        },
        k => return Err(Error::Protocol(format!("unknown fs operation: {k}"))),
    })
}

pub(super) fn encode_reply(w: &mut W, rep: &FsReply) -> Result<()> {
    match rep {
        FsReply::Ok => w.u8(0),
        FsReply::Error { message } => {
            w.u8(1);
            w.str(message)?;
        }
        FsReply::Roots { roots } => {
            check_limit("fs roots", roots.len() as u64, MAX_FS_ROOTS as u64)?;
            w.u8(2);
            w.u16(roots.len() as u16);
            for r in roots {
                w.str(r)?;
            }
        }
        FsReply::Entries { path, entries } => {
            check_limit("fs entries", entries.len() as u64, MAX_FS_ENTRIES as u64)?;
            w.u8(3);
            w.str(path)?;
            w.u32(entries.len() as u32);
            for e in entries {
                if !valid_entry_name(&e.name) {
                    return Err(Error::Protocol("invalid entry name".into()));
                }
                w.str(&e.name)?;
                w.u8(u8::from(e.is_dir));
                w.u64(e.size);
                w.u64(e.modified);
            }
        }
        FsReply::Data { data, eof } => {
            check_limit("fs data", data.len() as u64, MAX_FILE_CHUNK as u64)?;
            w.u8(4);
            w.u8(u8::from(*eof));
            w.bytes32(data);
        }
    }
    Ok(())
}

/// Name of a directory entry: one path component, no control characters.
fn valid_entry_name(name: &str) -> bool {
    !(name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control))
}

pub(super) fn decode_reply(r: &mut R<'_>) -> Result<FsReply> {
    Ok(match r.u8()? {
        0 => FsReply::Ok,
        1 => FsReply::Error { message: r.str()? },
        2 => {
            let n = usize::from(r.u16()?);
            check_limit("fs roots", n as u64, MAX_FS_ROOTS as u64)?;
            let mut roots = Vec::with_capacity(n);
            for _ in 0..n {
                roots.push(r.str()?);
            }
            FsReply::Roots { roots }
        }
        3 => {
            let path = r.str()?;
            let n = r.u32()? as usize;
            check_limit("fs entries", n as u64, MAX_FS_ENTRIES as u64)?;
            let mut entries = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let name = r.str()?;
                if !valid_entry_name(&name) {
                    return Err(Error::Protocol("invalid entry name".into()));
                }
                entries.push(FsEntry {
                    name,
                    is_dir: r.bool()?,
                    size: r.u64()?,
                    modified: r.u64()?,
                });
            }
            FsReply::Entries { path, entries }
        }
        4 => {
            let eof = r.bool()?;
            FsReply::Data {
                data: r.bytes32(MAX_FILE_CHUNK)?,
                eof,
            }
        }
        k => return Err(Error::Protocol(format!("unknown fs reply: {k}"))),
    })
}

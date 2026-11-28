//! Async I/O helpers over any `AsyncRead`/`AsyncWrite`
//! (TCP, TLS or a QUIC stream).

use openvnc_core::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{decode_payload, encode_with_limit, parse_header, Message, HEADER_LEN};

/// Reads exactly one message, validating the header before allocating.
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R, max_payload: u32) -> Result<Message> {
    let mut hb = [0u8; HEADER_LEN];
    r.read_exact(&mut hb).await?;
    let h = parse_header(&hb, max_payload)?;
    // Does not allocate the announced size at once: memory grows as the
    // bytes arrive (a peer cannot reserve `max_payload` with just the
    // header).
    let len = h.length as usize;
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    r.take(u64::from(h.length))
        .read_to_end(&mut payload)
        .await?;
    if payload.len() != len {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    }
    decode_payload(h.ty, &payload)
}

/// Writes a message and flushes.
pub async fn write_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    m: &Message,
    max_payload: u32,
) -> Result<()> {
    let b = encode_with_limit(m, max_payload)?;
    w.write_all(&b).await?;
    w.flush().await?;
    Ok(())
}

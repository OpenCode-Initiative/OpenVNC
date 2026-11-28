//! OpenVNC core types: PixelFormat, Rect, events and common errors.
//!
//! Project conventions defined here:
//! - Errors with [`thiserror`], exposed via [`Error`] and [`Result`].
//! - Logs with `tracing`; never log passwords or screen content.

pub mod input;
pub mod pixel;
pub mod rect;

pub use input::{KeyEvent, PointerEvent};
pub use pixel::PixelFormat;
pub use rect::Rect;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Common OpenVNC error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Malformed or invalid message received from the remote peer.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// A configured limit (size, count) was exceeded.
    #[error("limit exceeded: {what} ({got} > {max})")]
    LimitExceeded {
        /// What exceeded the limit.
        what: &'static str,
        /// Value received.
        got: u64,
        /// Maximum value allowed.
        max: u64,
    },
    /// Feature not supported yet.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// OpenVNC result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Checks `got <= max`, returning [`Error::LimitExceeded`] otherwise.
pub fn check_limit(what: &'static str, got: u64, max: u64) -> Result<()> {
    if got > max {
        tracing::warn!(what, got, max, "limit exceeded");
        return Err(Error::LimitExceeded { what, got, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_ok_and_exceeded() {
        assert!(check_limit("payload", 10, 10).is_ok());
        let e = check_limit("payload", 11, 10).unwrap_err();
        assert_eq!(e.to_string(), "limit exceeded: payload (11 > 10)");
    }
}

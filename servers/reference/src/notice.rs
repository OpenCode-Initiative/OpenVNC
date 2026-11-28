//! Server notices for the remote operator and for the tray (for
//! example: Ctrl+Alt+Del refused by Windows).
//!
//! [`publish`] logs it, sends it to the native sessions that announced
//! the `NOTICE` capability and keeps the last notice with an increasing
//! number, which the tray reads over the pipe and shows once.

use std::sync::{Mutex, OnceLock};

use tokio::sync::broadcast;

/// Maximum text size (the rest is cut off).
const MAX_TEXT: usize = 300;

struct Hub {
    tx: broadcast::Sender<String>,
    /// Last notice: (number, text). Number 0 = none.
    last: Mutex<(u64, String)>,
}

fn hub() -> &'static Hub {
    static H: OnceLock<Hub> = OnceLock::new();
    H.get_or_init(|| Hub {
        tx: broadcast::channel(16).0,
        last: Mutex::new((0, String::new())),
    })
}

/// Cuts to `MAX_TEXT` bytes without splitting a character.
fn clip(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Publishes a notice (never put passwords or tokens in the text).
pub fn publish(text: &str) {
    let text = clip(text);
    tracing::warn!("notice to the operator: {text}");
    let h = hub();
    {
        let mut l = h.last.lock().unwrap_or_else(|e| e.into_inner());
        l.0 += 1;
        l.1 = text.clone();
    }
    // no sessions listening: only log and tray
    let _ = h.tx.send(text);
}

/// Receives the notices published from now on.
pub fn subscribe() -> broadcast::Receiver<String> {
    hub().tx.subscribe()
}

/// Last notice (number, text); number 0 = none yet.
pub fn last() -> (u64, String) {
    hub().last.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_reaches_subscribers_and_stays_as_last() {
        let mut rx = subscribe();
        let (n0, _) = last();
        publish("Ctrl+Alt+Del not sent: test");
        assert_eq!(rx.try_recv().unwrap(), "Ctrl+Alt+Del not sent: test");
        let (n1, t) = last();
        assert!(n1 > n0);
        assert_eq!(t, "Ctrl+Alt+Del not sent: test");
    }

    #[test]
    fn long_text_is_cut_without_splitting_a_character() {
        let s = "\u{e7}".repeat(400);
        let c = clip(&s);
        assert!(c.len() <= MAX_TEXT);
        assert!(c.chars().all(|ch| ch == '\u{e7}'));
    }
}

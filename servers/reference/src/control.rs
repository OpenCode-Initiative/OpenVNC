//! Orders of the central server: disconnect everyone, renew (sign in again)
//! and blocked clients. The server asks for them every few seconds; if the
//! central server cannot be reached, the last answer stays in force.

use std::sync::OnceLock;
use std::time::Duration;

use openvnc_security::central::ControlState;
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone, Default)]
struct State {
    /// False until the central server answered once.
    known: bool,
    kick: u64,
    renew: u64,
    /// When the last renewal takes effect.
    deadline: Option<Instant>,
    blocked: Vec<String>,
}

fn hub() -> &'static watch::Sender<State> {
    static HUB: OnceLock<watch::Sender<State>> = OnceLock::new();
    HUB.get_or_init(|| watch::channel(State::default()).0)
}

/// Applies an answer of the central server.
pub fn apply(c: ControlState) {
    let mut notice = None;
    hub().send_if_modified(|s| {
        let renewed = s.known && c.renew != s.renew;
        let changed = !s.known || renewed || c.kick != s.kick || c.blocked != s.blocked;
        if renewed {
            s.deadline = Some(Instant::now() + Duration::from_secs(c.grace));
            notice = c.message.clone().filter(|_| c.grace > 0);
        }
        s.known = true;
        s.kick = c.kick;
        s.renew = c.renew;
        s.blocked = c.blocked.clone();
        changed
    });
    if let Some(text) = notice {
        crate::notice::publish(&text);
    }
}

/// Watches the orders on behalf of one session.
pub struct Gate {
    rx: watch::Receiver<State>,
    /// Counters when the session started.
    start: Option<(u64, u64)>,
    user: Option<String>,
}

impl Gate {
    /// `user`: who signed in through the central server, if known.
    pub fn new(user: Option<String>) -> Self {
        let rx = hub().subscribe();
        let start = {
            let s = rx.borrow();
            s.known.then_some((s.kick, s.renew))
        };
        Gate { rx, start, user }
    }

    /// Completes, with the reason, when the session must end. Cancel safe.
    pub async fn closed(&mut self) -> &'static str {
        loop {
            let s = self.rx.borrow_and_update().clone();
            let mut wake = None;
            if s.known {
                let (kick, renew) = *self.start.get_or_insert((s.kick, s.renew));
                if s.kick != kick {
                    return "disconnected by the administrator";
                }
                if self.user.as_ref().is_some_and(|u| s.blocked.contains(u)) {
                    return "access blocked by the administrator";
                }
                if s.renew != renew {
                    match s.deadline {
                        Some(d) if d > Instant::now() => wake = Some(d),
                        _ => return "access renewed: sign in again",
                    }
                }
            }
            let changed = self.rx.changed();
            match wake {
                Some(d) => {
                    tokio::select! {
                        _ = changed => {}
                        _ = tokio::time::sleep_until(d) => {}
                    }
                }
                // the sender is static: this never fails
                None => {
                    let _ = changed.await;
                }
            }
        }
    }
}

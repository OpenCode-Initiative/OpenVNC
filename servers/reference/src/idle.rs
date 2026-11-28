//! Idle timeout: with no client action (key, mouse, files) for
//! `idle_timeout_secs`, the session closes.
//!
//! The client opens two connections (RFB for the image and native for
//! files); the last action is shared per IP so one does not drop the other.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static LAST: Mutex<Option<HashMap<IpAddr, Instant>>> = Mutex::new(None);

/// Idle clock of a session.
pub struct Idle {
    ip: Option<IpAddr>,
    limit: Duration,
    own: Instant,
}

impl Idle {
    /// Starts counting now.
    pub fn new(peer: &str, secs: u64) -> Self {
        let mut i = Idle {
            ip: crate::lockout::peer_ip(peer),
            limit: Duration::from_secs(secs),
            own: Instant::now(),
        };
        i.touch();
        i
    }

    /// Records a client action.
    pub fn touch(&mut self) {
        self.own = Instant::now();
        if let (Some(ip), Ok(mut m)) = (self.ip, LAST.lock()) {
            m.get_or_insert_with(HashMap::new).insert(ip, self.own);
        }
    }

    /// When the session expires, if nothing else happens.
    pub fn deadline(&self) -> Instant {
        let shared = self
            .ip
            .and_then(|ip| LAST.lock().ok()?.as_ref()?.get(&ip).copied());
        shared.map_or(self.own, |s| s.max(self.own)) + self.limit
    }

    /// Already past the limit.
    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline()
    }
}

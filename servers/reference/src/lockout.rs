//! Brute force protection: after [`FREE_FAILS`] consecutive authentication
//! failures, the IP is blocked for a time that doubles with each new failure
//! (30 s, 60 s, 120 s... up to [`MAX_BLOCK`]). A successful login resets the
//! counter. Applies to RFB and to the native protocol.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failures tolerated before the first block.
pub const FREE_FAILS: u32 = 5;
/// First block.
const BASE_BLOCK: Duration = Duration::from_secs(30);
/// Maximum block.
pub const MAX_BLOCK: Duration = Duration::from_secs(15 * 60);
/// Entries with no failure for longer than this are forgotten.
const FORGET: Duration = Duration::from_secs(60 * 60);
/// Limit of remembered IPs (bounded memory even under a scan).
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct Entry {
    fails: u32,
    last: Instant,
    until: Option<Instant>,
}

/// Failure table per IP.
#[derive(Debug, Default)]
pub struct Lockout {
    map: Mutex<HashMap<IpAddr, Entry>>,
}

impl Lockout {
    /// Remaining block time for `ip` (`None` = free).
    pub fn blocked(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let m = self.map.lock().ok()?;
        let until = m.get(&norm(ip))?.until?;
        (until > now).then(|| until - now)
    }

    /// Records a failure; returns the block applied, if any.
    pub fn fail(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let mut m = self.map.lock().ok()?;
        if m.len() >= MAX_ENTRIES {
            m.retain(|_, e| now.duration_since(e.last) < FORGET);
            if m.len() >= MAX_ENTRIES {
                // under a massive scan: drops everything that is not blocked
                m.retain(|_, e| e.until.is_some_and(|u| u > now));
            }
        }
        let e = m.entry(norm(ip)).or_insert(Entry {
            fails: 0,
            last: now,
            until: None,
        });
        if now.duration_since(e.last) >= FORGET {
            e.fails = 0;
        }
        e.fails = e.fails.saturating_add(1);
        e.last = now;
        if e.fails < FREE_FAILS {
            return None;
        }
        let exp = (e.fails - FREE_FAILS).min(16);
        let d = BASE_BLOCK.saturating_mul(1 << exp).min(MAX_BLOCK);
        e.until = Some(now + d);
        Some(d)
    }

    /// Login accepted: forgets the failures.
    pub fn success(&self, ip: IpAddr) {
        if let Ok(mut m) = self.map.lock() {
            m.remove(&norm(ip));
        }
    }
}

/// IPv4 mapped into IPv6 counts as the IPv4.
fn norm(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(IpAddr::V6(v), IpAddr::V4),
        v => v,
    }
}

/// IP of a `peer` in the `ip:port` format (or `[ipv6]:port`).
pub fn peer_ip(peer: &str) -> Option<IpAddr> {
    peer.parse::<std::net::SocketAddr>()
        .map(|s| s.ip())
        .ok()
        .or_else(|| peer.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_five_and_doubles() {
        let l = Lockout::default();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        let t = Instant::now();
        for _ in 0..FREE_FAILS - 1 {
            assert_eq!(l.fail(ip, t), None);
        }
        assert!(l.blocked(ip, t).is_none());
        assert_eq!(l.fail(ip, t), Some(Duration::from_secs(30)));
        assert!(l.blocked(ip, t).is_some());
        assert_eq!(l.fail(ip, t), Some(Duration::from_secs(60)));
        // after the deadline, free again (but the next failure blocks longer)
        assert!(l.blocked(ip, t + Duration::from_secs(61)).is_none());
        for _ in 0..30 {
            l.fail(ip, t);
        }
        assert_eq!(l.fail(ip, t), Some(MAX_BLOCK));
    }

    #[test]
    fn success_resets_and_ips_are_independent() {
        let l = Lockout::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        let t = Instant::now();
        for _ in 0..FREE_FAILS {
            l.fail(a, t);
        }
        assert!(l.blocked(a, t).is_some());
        assert!(l.blocked(b, t).is_none());
        l.success(a);
        assert!(l.blocked(a, t).is_none());
        // mapped = same IP
        for _ in 0..FREE_FAILS {
            l.fail(b, t);
        }
        assert!(l.blocked("10.0.0.2".parse().unwrap(), t).is_some());
    }

    #[test]
    fn peer_with_port() {
        assert_eq!(peer_ip("1.2.3.4:5900"), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(peer_ip("[::1]:5900"), Some("::1".parse().unwrap()));
        assert_eq!(peer_ip("garbage"), None);
    }
}

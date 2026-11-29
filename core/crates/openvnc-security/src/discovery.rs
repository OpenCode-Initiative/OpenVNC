//! Finding computers on the local network by a 9-digit ID.
//!
//! A client broadcasts a question over UDP and each server answers it
//! directly. The answer only carries public data (ID, name, ports and the
//! certificate fingerprint). The ID is an address, not a credential: anyone on
//! the network can claim one, so the certificate is still verified and the
//! connection still has to authenticate.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use rand::Rng;
use serde_json::{json, Value};

/// UDP port the servers listen on.
pub const PORT: u16 = 5902;
/// Largest message in either direction.
const MAX_MESSAGE: usize = 512;
/// Most computers kept from one search.
const MAX_FOUND: usize = 256;
const MAX_NAME: usize = 64;

/// What a server says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// 9 digits.
    pub id: String,
    /// Computer name.
    pub name: String,
    /// RFB port.
    pub port: u16,
    /// Native protocol port.
    pub native_port: Option<u16>,
    /// SHA-256 fingerprint of the server certificate.
    pub fingerprint: Option<String>,
}

/// A computer that answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Where the answer came from.
    pub ip: IpAddr,
    /// What it said.
    pub announcement: Announcement,
}

/// The 9 digits of `text`, if it is an ID (spaces are allowed).
pub fn parse_id(text: &str) -> Option<String> {
    let digits: String = text.chars().filter(|c| *c != ' ').collect();
    (digits.len() == 9 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// `482915037` as `482 915 037`.
pub fn format_id(id: &str) -> String {
    match (id.get(..3), id.get(3..6), id.get(6..)) {
        (Some(a), Some(b), Some(c)) if id.len() == 9 => format!("{a} {b} {c}"),
        _ => id.to_owned(),
    }
}

fn query_message(id: Option<&str>) -> Vec<u8> {
    json!({ "openvnc": 1, "find": id.unwrap_or("*") })
        .to_string()
        .into_bytes()
}

/// The ID asked for (`*` = everyone).
fn parse_query(data: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(data).ok()?;
    (v.get("openvnc")?.as_u64()? == 1).then_some(())?;
    Some(v.get("find")?.as_str()?.to_owned())
}

fn reply_message(a: &Announcement) -> Vec<u8> {
    let name: String = a.name.chars().take(MAX_NAME).collect();
    json!({
        "openvnc": 1,
        "id": a.id,
        "name": name,
        "port": a.port,
        "native_port": a.native_port,
        "fingerprint": a.fingerprint,
    })
    .to_string()
    .into_bytes()
}

/// Text from the network: no control characters, limited length.
fn clean(v: &Value, max: usize) -> Option<String> {
    Some(
        v.as_str()?
            .chars()
            .filter(|c| !c.is_control())
            .take(max)
            .collect(),
    )
}

fn parse_reply(data: &[u8]) -> Option<Announcement> {
    let v: Value = serde_json::from_slice(data).ok()?;
    (v.get("openvnc")?.as_u64()? == 1).then_some(())?;
    let port = |k: &str| u16::try_from(v.get(k)?.as_u64()?).ok();
    Some(Announcement {
        id: parse_id(v.get("id")?.as_str()?)?,
        name: clean(v.get("name")?, MAX_NAME)?,
        port: port("port")?,
        native_port: port("native_port"),
        fingerprint: v.get("fingerprint").and_then(|f| clean(f, 95)),
    })
}

/// Only the local network is answered.
fn local_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

/// The limited broadcast plus the broadcast of every interface, since the
/// former only leaves through one of them.
fn broadcast_targets() -> Vec<Ipv4Addr> {
    let mut v = vec![Ipv4Addr::BROADCAST];
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = i.addr {
            if let Some(b) = a.broadcast {
                if !v.contains(&b) {
                    v.push(b);
                }
            }
        }
    }
    v
}

/// Asks the network for `id` (`None` = everyone). Blocks for up to `wait`;
/// with an `id`, returns at the first answer.
pub fn search(id: Option<&str>, wait: Duration) -> std::io::Result<Vec<Found>> {
    let targets: Vec<SocketAddr> = broadcast_targets()
        .into_iter()
        .map(|ip| SocketAddr::from((ip, PORT)))
        .collect();
    search_at(&targets, id, wait)
}

fn search_at(
    targets: &[SocketAddr],
    id: Option<&str>,
    wait: Duration,
) -> std::io::Result<Vec<Found>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_broadcast(true)?;
    let message = query_message(id);
    let mut sent = Err(std::io::Error::from(ErrorKind::NotConnected));
    for t in targets {
        match socket.send_to(&message, t) {
            Ok(_) => sent = Ok(()),
            Err(e) if sent.is_err() => sent = Err(e),
            Err(_) => {}
        }
    }
    sent?;
    let end = Instant::now() + wait;
    let mut found: Vec<Found> = Vec::new();
    let mut buf = [0u8; MAX_MESSAGE];
    while found.len() < MAX_FOUND {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left))?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            // e.g. an ICMP error from one of the targets
            Err(_) => continue,
        };
        let Some(announcement) = parse_reply(buf.get(..n).unwrap_or_default()) else {
            continue;
        };
        if id.is_some_and(|i| i != announcement.id) {
            continue;
        }
        // the same computer may answer through more than one interface
        let same = |f: &Found| f.announcement == announcement;
        if !found.iter().any(same) {
            found.push(Found {
                ip: from.ip(),
                announcement,
            });
        }
        if id.is_some() {
            break;
        }
    }
    Ok(found)
}

/// Answers questions on `socket` until it fails.
pub fn respond(socket: &UdpSocket, me: &Announcement) -> std::io::Result<()> {
    let reply = reply_message(me);
    let mut buf = [0u8; MAX_MESSAGE];
    loop {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(x) => x,
            // Windows reports an ICMP error of an earlier reply here
            Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        };
        if !local_source(from.ip()) {
            continue;
        }
        let Some(wanted) = parse_query(buf.get(..n).unwrap_or_default()) else {
            continue;
        };
        if wanted == "*" || wanted == me.id {
            let _ = socket.send_to(&reply, from);
        }
    }
}

/// The ID saved in `path`; a new one, not in use on the network, the first
/// time.
pub fn load_or_create_id(path: &Path) -> std::io::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            if let Some(id) = parse_id(s.trim()) {
                return Ok(id);
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut id = String::new();
    for _ in 0..5 {
        id = rand::thread_rng()
            .gen_range(100_000_000u32..1_000_000_000)
            .to_string();
        let taken = search(Some(&id), Duration::from_millis(500)).unwrap_or_default();
        if taken.is_empty() {
            break;
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, &id)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Announcement {
        Announcement {
            id: "482915037".into(),
            name: "pc".into(),
            port: 5900,
            native_port: Some(5901),
            fingerprint: None,
        }
    }

    #[test]
    fn ids() {
        assert_eq!(parse_id("482 915 037").as_deref(), Some("482915037"));
        assert_eq!(parse_id("192.168.1.10"), None);
        assert_eq!(parse_id("12345678"), None);
        assert_eq!(format_id("482915037"), "482 915 037");
    }

    #[test]
    fn answers_only_the_id_asked() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = [socket.local_addr().unwrap()];
        std::thread::spawn(move || respond(&socket, &me()));
        let wait = Duration::from_millis(500);
        let found = search_at(&at, Some("482915037"), wait).unwrap();
        assert_eq!(found[0].announcement, me());
        assert!(search_at(&at, Some("111111111"), wait).unwrap().is_empty());
        assert_eq!(search_at(&at, None, wait).unwrap().len(), 1);
    }
}

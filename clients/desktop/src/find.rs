//! Connecting by computer ID and the list of computers on the local network.

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use eframe::egui;
use openvnc_security::discovery::{self, Found};
use openvnc_transport::tls::KnownHosts;

use super::App;

/// Searches in progress and their results.
#[derive(Default)]
pub(crate) struct Find {
    /// ID being looked up and where the answer arrives.
    lookup: Option<(String, Receiver<Vec<Found>>)>,
    /// Last ID found and its `ip:port`.
    resolved: Option<(String, String)>,
    /// The lookup just finished: connect without asking again.
    ready: bool,
    scan: Option<Receiver<Vec<Found>>>,
    list: Option<Vec<Found>>,
    /// Computers found by ID lookups.
    seen: Vec<Found>,
}

impl Find {
    /// Address of `host`, if it is the ID that was found.
    pub fn address(&self, host: &str) -> Option<String> {
        let id = discovery::parse_id(host)?;
        let (found, address) = self.resolved.as_ref()?;
        (*found == id).then(|| address.clone())
    }

    /// What the computer at `host` (ID or IP) announced on the local
    /// network, if it was seen: (name, certificate fingerprint).
    pub fn announced(&self, host: &str) -> Option<(String, Option<String>)> {
        let id = discovery::parse_id(host);
        let ip: Option<std::net::IpAddr> = self
            .address(host)
            .as_deref()
            .unwrap_or(host)
            .parse::<std::net::SocketAddr>()
            .map(|a| a.ip())
            .ok()
            .or_else(|| host.trim().parse().ok());
        let seen = self.seen.iter().chain(self.list.iter().flatten());
        seen.filter(|f| id.as_deref() == Some(f.announcement.id.as_str()) || Some(f.ip) == ip)
            .map(|f| {
                (
                    f.announcement.name.clone(),
                    f.announcement.fingerprint.clone(),
                )
            })
            .next()
    }
}

fn known_hosts() -> Option<KnownHosts> {
    KnownHosts::default_path().map(KnownHosts::new)
}

/// Certificate memorized for a computer ID.
pub(crate) fn pinned(id: &str) -> Option<String> {
    known_hosts()?.get(&format!("id:{id}")).ok().flatten()
}

/// Memorizes for `id` the certificate just accepted at `address`, the first
/// time only.
pub(crate) fn pin(id: &str, address: &str) {
    let Some(store) = known_hosts() else {
        return;
    };
    if pinned(id).is_some() {
        return;
    }
    if let Ok(Some(fp)) = store.get(address) {
        if let Err(e) = store.add(&format!("id:{id}"), &fp) {
            tracing::warn!("certificate of the computer ID: {e}");
        }
    }
}

/// Searches in a thread and repaints when done.
fn spawn(ctx: &egui::Context, id: Option<String>, wait: Duration) -> Receiver<Vec<Found>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let found = discovery::search(id.as_deref(), wait).unwrap_or_else(|e| {
            tracing::warn!("network search: {e}");
            Vec::new()
        });
        let _ = tx.send(found);
        ctx.request_repaint();
    });
    rx
}

impl App {
    /// True when the connection can proceed. If the computer field holds an ID
    /// still to be found, starts the search and returns false.
    pub(crate) fn find_id(&mut self, ctx: &egui::Context, retry: bool) -> bool {
        let Some(id) = discovery::parse_id(&self.host) else {
            return true;
        };
        let ready = std::mem::take(&mut self.find.ready);
        // a retry (certificate confirmation) keeps the address already found
        if (ready || retry) && self.find.address(&self.host).is_some() {
            return true;
        }
        self.error = None;
        let rx = spawn(ctx, Some(id.clone()), Duration::from_secs(3));
        self.find.lookup = Some((id, rx));
        false
    }

    /// Collects the search results.
    pub(crate) fn poll_find(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.find.scan {
            match rx.try_recv() {
                Ok(list) => {
                    self.find.list = Some(list);
                    self.find.scan = None;
                }
                Err(TryRecvError::Disconnected) => self.find.scan = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        let Some((id, rx)) = &self.find.lookup else {
            return;
        };
        let found = match rx.try_recv() {
            Ok(f) => f,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Vec::new(),
        };
        let id = id.clone();
        self.find.lookup = None;
        // the user changed the field meanwhile
        if discovery::parse_id(&self.host).as_deref() != Some(id.as_str()) {
            return;
        }
        let Some(f) = found.first() else {
            self.error = Some(format!(
                "computer {} was not found on this network",
                discovery::format_id(&id)
            ));
            return;
        };
        let address = std::net::SocketAddr::new(f.ip, f.announcement.port).to_string();
        self.find
            .seen
            .retain(|s| s.announcement.id != f.announcement.id);
        self.find.seen.push(f.clone());
        self.find.resolved = Some((id, address));
        self.find.ready = true;
        self.connect_with(ctx, false);
    }

    /// Button and list of computers, under the computer field.
    pub(crate) fn find_ui(&mut self, ui: &mut egui::Ui) {
        if self.find.lookup.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("looking for the computer...");
            });
        }
        if self.find.scan.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("searching the network...");
            });
        } else if ui.button("Computers on this network").clicked() {
            self.find.scan = Some(spawn(ui.ctx(), None, Duration::from_secs(2)));
        }
        let Some(list) = &self.find.list else {
            return;
        };
        if list.is_empty() {
            ui.label(egui::RichText::new("No computer answered").weak());
        }
        let mut chosen = None;
        for f in list {
            let a = &f.announcement;
            let text = format!("{}  {}", discovery::format_id(&a.id), a.name);
            if ui.button(text).clicked() {
                chosen = Some(discovery::format_id(&a.id));
            }
        }
        if let Some(id) = chosen {
            self.host = id;
            self.find.list = None;
        }
    }
}

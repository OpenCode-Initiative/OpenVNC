//! Desktop file transfer.
//!
//! The screen stays on RFB; files go over a second connection, on the
//! native protocol, opened in "files only" mode (frames discarded without
//! acknowledgment, so the server stops sending video). The network task runs
//! on the tokio runtime and publishes its state in a `Mutex` read by the UI.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui;
use openvnc_client::native::{
    NativeAuth, NativeClient, NativeEvent, NativeOptions, NativeTransport,
};
use openvnc_protocol::{FsOp, FsReply};
use openvnc_transport::tls::ClientTls;
use tokio::sync::{mpsc, oneshot};

/// Maximum size accepted per received file.
const MAX_DOWNLOAD: u64 = 16 * 1024 * 1024 * 1024;

/// Transfer direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// From this computer to the server.
    Up,
    /// From the server to this computer.
    Down,
}

/// Row of the transfer list.
#[derive(Debug, Clone)]
pub struct Item {
    pub id: u32,
    pub dir: Dir,
    pub name: String,
    pub size: u64,
    pub done: u64,
    /// State text ("waiting", "sent", failure reason...).
    pub state: String,
    /// Finished (successfully or not)?
    pub finished: bool,
    /// Final path of a received file.
    pub path: Option<PathBuf>,
}

/// State read by the UI.
#[derive(Debug, Default)]
pub struct Shared {
    pub status: String,
    pub connected: bool,
    pub items: Vec<Item>,
    /// Server offers awaiting a decision: (id, name, size).
    pub offers: Vec<(u32, String, u64)>,
    /// Remote computer's mouse and keyboard locked (confirmed by the
    /// server).
    pub lock_on: bool,
    /// Last reason reported by the server about the lock.
    pub lock_msg: String,
    /// Remote monitor shown and total number of monitors.
    pub screen: (u8, u8),
    /// Server notice not yet dismissed by the user (e.g. Ctrl+Alt+Del
    /// refused by Windows).
    pub notice: Option<String>,
}

enum Cmd {
    Offer(PathBuf),
    Accept(u32),
    Reject(u32),
    Fs(FsOp, oneshot::Sender<FsReply>),
    Lock(bool),
    Screen(u8),
}

/// Access to the remote explorer over the file connection (cloneable, used
/// by the transfer tasks).
#[derive(Clone)]
pub struct FsClient(mpsc::UnboundedSender<Cmd>);

impl FsClient {
    /// Runs an operation and waits for the reply.
    pub async fn call(&self, op: FsOp) -> FsReply {
        let (tx, rx) = oneshot::channel();
        if self.0.send(Cmd::Fs(op, tx)).is_err() {
            return closed();
        }
        rx.await.unwrap_or_else(|_| closed())
    }
}

fn closed() -> FsReply {
    FsReply::Error {
        message: "file connection closed".into(),
    }
}

/// Background file connection.
pub struct FileLink {
    tx: mpsc::UnboundedSender<Cmd>,
    pub shared: Arc<Mutex<Shared>>,
    pub download_dir: PathBuf,
}

/// Default download folder: the user's `Downloads\OpenVNC`.
pub fn default_download_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join("Downloads").join("OpenVNC")
}

impl FileLink {
    /// Starts the connection to `address` (native protocol host:port).
    pub fn spawn(
        rt: &tokio::runtime::Handle,
        address: String,
        tls: ClientTls,
        auth: NativeAuth,
        ctx: egui::Context,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Mutex::new(Shared {
            status: format!("connecting to {address}..."),
            ..Default::default()
        }));
        let download_dir = default_download_dir();
        let opts = NativeOptions {
            address,
            tls,
            transport: NativeTransport::Auto,
            auth,
            timeout: Duration::from_secs(45),
        };
        rt.spawn(run(opts, download_dir.clone(), rx, shared.clone(), ctx));
        FileLink {
            tx,
            shared,
            download_dir,
        }
    }

    /// Offers a file to the server.
    pub fn offer(&self, path: PathBuf) {
        let _ = self.tx.send(Cmd::Offer(path));
    }

    /// Accepts an offer from the server.
    pub fn accept(&self, id: u32) {
        let _ = self.tx.send(Cmd::Accept(id));
    }

    /// Rejects an offer from the server.
    pub fn reject(&self, id: u32) {
        let _ = self.tx.send(Cmd::Reject(id));
    }

    /// Remote explorer client.
    pub fn fs(&self) -> FsClient {
        FsClient(self.tx.clone())
    }

    /// Asks to lock (or unlock) the remote computer's mouse and keyboard.
    pub fn lock(&self, on: bool) {
        let _ = self.tx.send(Cmd::Lock(on));
    }

    /// Requests the remote computer's next monitor.
    pub fn next_screen(&self) {
        let _ = self.tx.send(Cmd::Screen(u8::MAX));
    }

    /// Open server notice, if any.
    pub fn notice(&self) -> Option<String> {
        self.shared.lock().ok().and_then(|s| s.notice.clone())
    }

    /// The user dismissed the notice.
    pub fn clear_notice(&self) {
        if let Ok(mut s) = self.shared.lock() {
            s.notice = None;
        }
    }

    /// Status of this connection while it is not working.
    pub fn problem(&self) -> Option<String> {
        let s = self.shared.lock().ok()?;
        (!s.connected).then(|| s.status.clone())
    }

    /// How many monitors the remote computer has (0 if not reported).
    pub fn screen_count(&self) -> u8 {
        self.shared.lock().map(|s| s.screen.1).unwrap_or(0)
    }
}

fn with(shared: &Mutex<Shared>, ctx: &egui::Context, f: impl FnOnce(&mut Shared)) {
    if let Ok(mut s) = shared.lock() {
        f(&mut s);
    }
    ctx.request_repaint();
}

fn item(s: &mut Shared, dir: Dir, id: u32) -> Option<&mut Item> {
    s.items
        .iter_mut()
        .rev()
        .find(|i| i.dir == dir && i.id == id && !i.finished)
}

async fn run(
    opts: NativeOptions,
    dir: PathBuf,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    shared: Arc<Mutex<Shared>>,
    ctx: egui::Context,
) {
    let mut c = match NativeClient::connect(&opts).await {
        Ok(c) => c,
        Err(e) => {
            with(&shared, &ctx, |s| {
                s.status = format!("files unavailable: {e}");
            });
            return;
        }
    };
    c.set_files_only(true);
    c.set_download_dir(dir, MAX_DOWNLOAD);
    with(&shared, &ctx, |s| {
        s.connected = true;
        s.status = format!("ready ({})", c.transport());
    });
    let sender = c.sender();
    let mut waiting: std::collections::HashMap<u32, oneshot::Sender<FsReply>> =
        std::collections::HashMap::new();
    let mut next_fs = 0u32;
    let mut locked = false;
    // heartbeat: with the lock on, the server releases everything after 10 s
    // without traffic, so a stuck connection never traps the remote user
    let mut beat = tokio::time::interval(Duration::from_secs(3));
    let mut nonce = 0u64;
    loop {
        tokio::select! {
            _ = beat.tick(), if locked => {
                nonce += 1;
                let _ = sender.ping(nonce);
            }
            ev = c.next_event() => match ev {
                Ok(NativeEvent::FsResponse { id, reply }) => {
                    if let Some(w) = waiting.remove(&id) {
                        let _ = w.send(reply);
                    }
                }
                Ok(NativeEvent::InputLockState { on, reason }) => {
                    locked = on;
                    with(&shared, &ctx, |s| {
                        s.lock_on = on;
                        s.lock_msg = reason;
                    });
                }
                Ok(NativeEvent::ScreenInfo { index, count }) => {
                    with(&shared, &ctx, |s| s.screen = (index, count));
                }
                Ok(NativeEvent::Notice(text)) => {
                    // text from the network: no control chars, length capped
                    let text: String = text
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(300)
                        .collect();
                    with(&shared, &ctx, |s| {
                        s.status = format!("server notice: {text}");
                        s.notice = Some(text);
                    });
                }
                Ok(ev) => on_event(&shared, &ctx, ev),
                Err(e) => {
                    with(&shared, &ctx, |s| {
                        s.connected = false;
                        s.lock_on = false;
                        s.status = format!("file connection closed: {e}");
                        s.offers.clear();
                        for i in s.items.iter_mut().filter(|i| !i.finished) {
                            i.finished = true;
                            i.state = "interrupted".into();
                        }
                    });
                    return;
                }
            },
            cmd = rx.recv() => match cmd {
                None => {
                    c.close().await;
                    return;
                }
                Some(Cmd::Offer(path)) => {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    let r = c.offer_file(path);
                    with(&shared, &ctx, |s| match r {
                        Ok(id) => s.items.push(Item {
                            id,
                            dir: Dir::Up,
                            name,
                            size,
                            done: 0,
                            state: "waiting for the server".into(),
                            finished: false,
                            path: None,
                        }),
                        Err(e) => s.status = format!("could not send {name}: {e}"),
                    });
                }
                Some(Cmd::Accept(id)) => {
                    let r = c.accept_file(id);
                    with(&shared, &ctx, |s| {
                        let Some(pos) = s.offers.iter().position(|o| o.0 == id) else {
                            return;
                        };
                        let (_, name, size) = s.offers.remove(pos);
                        s.items.push(Item {
                            id,
                            dir: Dir::Down,
                            name,
                            size,
                            done: 0,
                            finished: r.is_err(),
                            state: match &r {
                                Ok(_) => "receiving".into(),
                                Err(e) => e.to_string(),
                            },
                            path: None,
                        });
                    });
                }
                Some(Cmd::Fs(op, w)) => {
                    next_fs = next_fs.wrapping_add(1);
                    if sender.fs(next_fs, op).is_ok() {
                        waiting.insert(next_fs, w);
                    } else {
                        let _ = w.send(closed());
                    }
                }
                Some(Cmd::Lock(on)) => {
                    // start the heartbeat before the confirmation arrives
                    locked = locked || on;
                    let _ = sender.input_lock(on);
                }
                Some(Cmd::Screen(i)) => {
                    let _ = sender.select_screen(i);
                }
                Some(Cmd::Reject(id)) => {
                    let _ = c.reject_file(id);
                    with(&shared, &ctx, |s| s.offers.retain(|o| o.0 != id));
                }
            },
        }
    }
}

fn on_event(shared: &Mutex<Shared>, ctx: &egui::Context, ev: NativeEvent) {
    match ev {
        NativeEvent::FileOffer { id, name, size } => {
            with(shared, ctx, |s| s.offers.push((id, name, size)));
        }
        NativeEvent::FileProgress { id, done, .. } => with(shared, ctx, |s| {
            if let Some(i) = item(s, Dir::Down, id) {
                i.done = done;
            }
        }),
        NativeEvent::FileReceived { id, path, size } => with(shared, ctx, |s| {
            if let Some(i) = item(s, Dir::Down, id) {
                i.done = size;
                i.finished = true;
                i.state = "received".into();
                i.name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| i.name.clone());
                i.path = Some(path);
            }
        }),
        NativeEvent::FileAnswer { id, accepted } => with(shared, ctx, |s| {
            if let Some(i) = item(s, Dir::Up, id) {
                if accepted {
                    i.state = "sending".into();
                } else {
                    i.finished = true;
                    i.state = "rejected by the server".into();
                }
            }
        }),
        NativeEvent::FileSent { id, bytes } => with(shared, ctx, |s| {
            if let Some(i) = item(s, Dir::Up, id) {
                i.done = bytes;
                i.finished = true;
                i.state = "sent".into();
            }
        }),
        NativeEvent::FileFailed { id, reason } => with(shared, ctx, |s| {
            // the id may belong to either direction: mark whichever is active
            let target = s.items.iter_mut().rev().find(|i| i.id == id && !i.finished);
            if let Some(i) = target {
                i.finished = true;
                i.state = format!("failed: {reason}");
            }
        }),
        _ => {}
    }
}

/// Formats bytes for human reading.
pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < U.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[u])
    }
}

/// Native protocol host and port from the RFB address `host:port`.
pub fn native_address(rfb: &str, port: u16) -> String {
    let host = rfb.rsplit_once(':').map_or(rfb, |(h, _)| h);
    format!("{host}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_address_and_human() {
        assert_eq!(native_address("pc:5900", 5901), "pc:5901");
        assert_eq!(native_address("[::1]:5900", 5901), "[::1]:5901");
        assert_eq!(human(1536), "1.5 KB");
        assert_eq!(human(10), "10 B");
    }
}

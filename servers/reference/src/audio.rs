//! Sound of this computer, shared by every session that asks for it. The
//! capture runs only while someone is listening.

use std::sync::Mutex;

use tokio::sync::broadcast;

/// Packets a slow session may fall behind before old sound is dropped.
const QUEUE: usize = 16;

/// Frames per packet (20 ms at 48 kHz).
const FRAMES: usize = 960;

#[cfg_attr(not(windows), allow(dead_code))]
struct Running {
    tx: broadcast::Sender<Vec<u8>>,
    #[cfg(windows)]
    _capture: openvnc_platform::loopback::Loopback,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Can this computer share its sound?
pub const SUPPORTED: bool = cfg!(windows);

/// Sound of one session; the capture stops with the last one.
pub struct Listener(Option<broadcast::Receiver<Vec<u8>>>);

impl Listener {
    /// Starts listening.
    pub fn start() -> Result<Self, String> {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        if running.is_none() {
            *running = Some(begin()?);
        }
        let rx = running.as_ref().expect("just created").tx.subscribe();
        Ok(Listener(Some(rx)))
    }

    /// Next packet; old ones are skipped when the session falls behind.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        let rx = self.0.as_mut()?;
        loop {
            match rx.recv().await {
                Ok(p) => return Some(p),
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        self.0 = None;
        if running.as_ref().is_some_and(|r| r.tx.receiver_count() == 0) {
            *running = None;
        }
    }
}

#[cfg(windows)]
fn begin() -> Result<Running, String> {
    let (tx, _) = broadcast::channel(QUEUE);
    let out = tx.clone();
    let mut encoder = openvnc_codecs::audio::Encoder::default();
    let mut pending: Vec<i16> = Vec::new();
    let capture = openvnc_platform::loopback::start(move |rate, samples| {
        pending.extend_from_slice(samples);
        while pending.len() >= FRAMES * 2 {
            let _ = out.send(encoder.encode(rate, &pending[..FRAMES * 2]));
            pending.drain(..FRAMES * 2);
        }
    })
    .map_err(|e| e.to_string())?;
    Ok(Running {
        tx,
        _capture: capture,
    })
}

#[cfg(not(windows))]
fn begin() -> Result<Running, String> {
    let _ = (QUEUE, FRAMES);
    Err("sound is only shared by Windows computers".into())
}

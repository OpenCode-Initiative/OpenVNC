//! Plays the sound of the remote computer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use openvnc_client::AudioSink;

/// Sound kept waiting to play; beyond this the oldest is dropped, so that a
/// network hiccup does not leave the sound late for the rest of the session.
const MAX_DELAY_MS: u32 = 150;

/// Samples waiting to play, already at the rate of this device (stereo).
#[derive(Default)]
struct Queue {
    samples: VecDeque<f32>,
    rate: u32,
}

impl Queue {
    /// Adds a packet, converting its sample rate (linear interpolation).
    fn push(&mut self, rate: u32, samples: &[i16]) {
        let frames = samples.len() / 2;
        if frames == 0 || self.rate == 0 {
            return;
        }
        let out = (frames as u64 * u64::from(self.rate) / u64::from(rate)) as usize;
        for i in 0..out {
            let at = i as f64 * f64::from(rate) / f64::from(self.rate);
            let first = (at as usize).min(frames - 1);
            let next = (first + 1).min(frames - 1);
            let mix = (at - first as f64) as f32;
            for c in 0..2 {
                let a = f32::from(samples[first * 2 + c]) / 32768.0;
                let b = f32::from(samples[next * 2 + c]) / 32768.0;
                self.samples.push_back(a + (b - a) * mix);
            }
        }
        let limit = (self.rate * MAX_DELAY_MS / 1000) as usize * 2;
        if self.samples.len() > limit {
            self.samples.drain(..self.samples.len() - limit);
        }
    }

    /// Fills an output buffer with `channels` channels; silence when empty.
    // no output on Linux yet
    #[cfg_attr(
        not(any(windows, target_os = "macos", target_os = "android")),
        allow(dead_code)
    )]
    fn fill(&mut self, out: &mut [f32], channels: usize) {
        for frame in out.chunks_mut(channels.max(1)) {
            let left = self.samples.pop_front().unwrap_or(0.0);
            let right = self.samples.pop_front().unwrap_or(0.0);
            if frame.len() == 1 {
                frame[0] = (left + right) / 2.0;
                continue;
            }
            frame.fill(0.0);
            frame[0] = left;
            frame[1] = right;
        }
    }
}

/// Open audio output; silent again when dropped.
pub struct Player {
    queue: Arc<Mutex<Queue>>,
    #[cfg(any(windows, target_os = "macos", target_os = "android"))]
    _stream: cpal::Stream,
}

impl Player {
    /// Opens the default output of this device.
    #[cfg(any(windows, target_os = "macos", target_os = "android"))]
    pub fn new() -> Result<Self, String> {
        use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
        let device = cpal::default_host()
            .default_output_device()
            .ok_or("this device has no audio output")?;
        let config: cpal::StreamConfig = device
            .default_output_config()
            .map_err(|e| e.to_string())?
            .into();
        let queue = Arc::new(Mutex::new(Queue {
            rate: config.sample_rate,
            ..Default::default()
        }));
        let channels = usize::from(config.channels);
        let source = queue.clone();
        let stream = device
            .build_output_stream::<f32, _, _>(
                config,
                move |out, _| match source.lock() {
                    Ok(mut q) => q.fill(out, channels),
                    Err(_) => out.fill(0.0),
                },
                |e| tracing::warn!("sound: {e}"),
                None,
            )
            .map_err(|e| e.to_string())?;
        stream.play().map_err(|e| e.to_string())?;
        Ok(Player {
            queue,
            _stream: stream,
        })
    }

    /// Linux builds do not include audio yet.
    #[cfg(not(any(windows, target_os = "macos", target_os = "android")))]
    pub fn new() -> Result<Self, String> {
        Err("sound is not available on Linux yet".into())
    }

    /// Where the session delivers the packets.
    pub fn sink(&self) -> AudioSink {
        let queue = self.queue.clone();
        AudioSink::new(move |packet| {
            if let (Ok((rate, samples)), Ok(mut q)) =
                (openvnc_client::decode_audio(packet), queue.lock())
            {
                q.push(rate, &samples);
            }
        })
    }
}

/// Sound of one connection.
#[derive(Default)]
pub struct Sound {
    /// The host shares its sound.
    pub available: bool,
    /// Wanted by the user.
    pub on: bool,
    /// Why it could not be played.
    pub problem: Option<String>,
    player: Option<Player>,
    applied: bool,
}

impl Sound {
    /// The connection was lost: ask again on the next one.
    pub fn disconnected(&mut self) {
        self.available = false;
        self.applied = false;
    }

    /// Runs once per frame; returns the command to send, if anything changed.
    pub fn update(&mut self) -> Option<openvnc_client::Command> {
        let want = self.on && self.available;
        if want == self.applied {
            return None;
        }
        self.applied = want;
        if !want {
            // keeps nothing playing; the host stops sending
            self.player = None;
            return self
                .available
                .then_some(openvnc_client::Command::Audio(None));
        }
        match Player::new() {
            Ok(p) => {
                let sink = p.sink();
                self.player = Some(p);
                self.problem = None;
                Some(openvnc_client::Command::Audio(Some(sink)))
            }
            Err(e) => {
                self.problem = Some(e);
                self.on = false;
                self.applied = false;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_the_rate_and_limits_the_delay() {
        let mut q = Queue {
            rate: 48_000,
            ..Default::default()
        };
        // 10 ms at 44.1 kHz become 10 ms at 48 kHz
        q.push(44_100, &[1000; 882]);
        assert_eq!(q.samples.len(), 960);
        for _ in 0..100 {
            q.push(48_000, &[0; 960]);
        }
        assert_eq!(q.samples.len(), 48 * 150 * 2);
        let mut out = [1.0f32; 6];
        Queue::default().fill(&mut out, 2);
        assert_eq!(out, [0.0; 6]);
    }
}

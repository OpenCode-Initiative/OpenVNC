//! Capture of what this computer is playing (Windows, WASAPI loopback).
//! The microphone is never opened.

use std::sync::mpsc;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use openvnc_core::{Error, Result};

/// Running capture; stops when dropped.
pub struct Loopback {
    _stop: mpsc::Sender<()>,
}

/// Starts capturing the default output. `sink` receives the sample rate and
/// interleaved stereo samples; nothing arrives while the computer is silent.
pub fn start(sink: impl FnMut(u32, &[i16]) + Send + 'static) -> Result<Loopback> {
    let (stop, stopped) = mpsc::channel::<()>();
    let (ready, started) = mpsc::channel::<std::result::Result<(), String>>();
    // the stream lives on its own thread until `Loopback` is dropped
    std::thread::Builder::new()
        .name("sound".into())
        .spawn(move || match open(sink) {
            Ok(_stream) => {
                let _ = ready.send(Ok(()));
                let _ = stopped.recv();
            }
            Err(e) => {
                let _ = ready.send(Err(e));
            }
        })
        .map_err(Error::Io)?;
    match started.recv() {
        Ok(Ok(())) => Ok(Loopback { _stop: stop }),
        Ok(Err(e)) => Err(Error::Unsupported(format!("sound capture: {e}"))),
        Err(_) => Err(Error::Unsupported("sound capture stopped".into())),
    }
}

fn open(
    mut sink: impl FnMut(u32, &[i16]) + Send + 'static,
) -> std::result::Result<cpal::Stream, String> {
    let device = cpal::default_host()
        .default_output_device()
        .ok_or("no audio output on this computer")?;
    let config: cpal::StreamConfig = device
        .default_output_config()
        .map_err(|e| e.to_string())?
        .into();
    let (rate, channels) = (config.sample_rate, usize::from(config.channels.max(1)));
    let mut stereo = Vec::new();
    // an input stream on an output device is a loopback capture
    let stream = device
        .build_input_stream::<f32, _, _>(
            config,
            move |data, _| {
                stereo.clear();
                for frame in data.chunks_exact(channels) {
                    for c in [0, 1.min(channels - 1)] {
                        stereo.push((frame[c].clamp(-1.0, 1.0) * 32767.0) as i16);
                    }
                }
                sink(rate, &stereo);
            },
            |e| tracing::warn!("sound capture: {e}"),
            None,
        )
        .map_err(|e| e.to_string())?;
    stream.play().map_err(|e| e.to_string())?;
    Ok(stream)
}

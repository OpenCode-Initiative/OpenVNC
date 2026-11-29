//! Sound packets: stereo 16-bit compressed 4:1 with IMA ADPCM.
//!
//! Layout: sample rate (u32, big endian), then for each channel the first
//! sample (i16, big endian) and the step index (u8), then one byte per
//! following frame (left in the low nibble, right in the high one). Every
//! packet stands alone, so a lost one only leaves a gap.

use openvnc_core::{Error, Result};

/// Largest packet accepted.
pub const MAX_PACKET: usize = 64 * 1024;

const HEADER: usize = 4 + 2 * 3;

const INDEX: [i32; 8] = [-1, -1, -1, -1, 2, 4, 6, 8];

const STEP: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[derive(Clone, Copy, Default)]
struct Channel {
    predictor: i32,
    index: usize,
}

impl Channel {
    fn decode(&mut self, code: u8) -> i16 {
        let step = STEP[self.index];
        let mut diff = step >> 3;
        if code & 4 != 0 {
            diff += step;
        }
        if code & 2 != 0 {
            diff += step >> 1;
        }
        if code & 1 != 0 {
            diff += step >> 2;
        }
        if code & 8 != 0 {
            diff = -diff;
        }
        self.predictor = (self.predictor + diff).clamp(-32768, 32767);
        self.index = (self.index as i32 + INDEX[usize::from(code & 7)]).clamp(0, 88) as usize;
        self.predictor as i16
    }

    fn encode(&mut self, sample: i16) -> u8 {
        let mut step = STEP[self.index];
        let mut diff = i32::from(sample) - self.predictor;
        let mut code = 0;
        if diff < 0 {
            code = 8;
            diff = -diff;
        }
        for bit in [4, 2, 1] {
            if diff >= step {
                code |= bit;
                diff -= step;
            }
            step >>= 1;
        }
        // the predictor follows what the decoder will compute
        self.decode(code);
        code
    }
}

/// Encoder; keeps the step size from one packet to the next.
#[derive(Default)]
pub struct Encoder {
    channels: [Channel; 2],
}

impl Encoder {
    /// Encodes interleaved stereo samples (a trailing odd sample is ignored).
    pub fn encode(&mut self, rate: u32, samples: &[i16]) -> Vec<u8> {
        let frames = samples.len() / 2;
        let mut out = Vec::with_capacity(HEADER + frames);
        out.extend_from_slice(&rate.to_be_bytes());
        if frames == 0 {
            return out;
        }
        for (c, channel) in self.channels.iter_mut().enumerate() {
            channel.predictor = i32::from(samples[c]);
            out.extend_from_slice(&samples[c].to_be_bytes());
            out.push(channel.index as u8);
        }
        for frame in samples.chunks_exact(2).skip(1) {
            let left = self.channels[0].encode(frame[0]);
            let right = self.channels[1].encode(frame[1]);
            out.push(left | (right << 4));
        }
        out
    }
}

/// Decodes one packet into `(sample rate, interleaved stereo samples)`.
pub fn decode(packet: &[u8]) -> Result<(u32, Vec<i16>)> {
    let bad = || Error::Protocol("invalid sound packet".into());
    if packet.len() < HEADER || packet.len() > MAX_PACKET {
        return Err(bad());
    }
    let rate = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    if !(8_000..=192_000).contains(&rate) {
        return Err(bad());
    }
    let mut channels = [Channel::default(); 2];
    let mut out = Vec::with_capacity((packet.len() - HEADER + 1) * 2);
    for (channel, h) in channels.iter_mut().zip(packet[4..HEADER].chunks_exact(3)) {
        if h[2] > 88 {
            return Err(bad());
        }
        let first = i16::from_be_bytes([h[0], h[1]]);
        channel.predictor = i32::from(first);
        channel.index = usize::from(h[2]);
        out.push(first);
    }
    for &b in &packet[HEADER..] {
        out.push(channels[0].decode(b & 15));
        out.push(channels[1].decode(b >> 4));
    }
    Ok((rate, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tone_survives_compression() {
        let tone: Vec<i16> = (0..1920)
            .map(|i| {
                let t = f64::from(i / 2) / 48_000.0;
                ((t * 440.0 * std::f64::consts::TAU).sin() * 10_000.0) as i16
            })
            .collect();
        let mut enc = Encoder::default();
        enc.encode(48_000, &tone);
        // the second packet: the step size has already adapted
        let packet = enc.encode(48_000, &tone);
        assert_eq!(packet.len(), HEADER + 959);
        let (rate, out) = decode(&packet).unwrap();
        assert_eq!((rate, out.len()), (48_000, tone.len()));
        let error: f64 = tone
            .iter()
            .zip(&out)
            .map(|(a, b)| f64::from((i32::from(*a) - i32::from(*b)).abs()))
            .sum::<f64>()
            / tone.len() as f64;
        assert!(error < 300.0, "mean error {error}");
    }

    #[test]
    fn malformed_packets_are_refused() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0; HEADER]).is_err()); // rate zero
        let mut packet = Encoder::default().encode(48_000, &[0; 8]);
        packet[6] = 200; // step index out of range
        assert!(decode(&packet).is_err());
        assert!(decode(&vec![0; MAX_PACKET + 1]).is_err());
    }
}

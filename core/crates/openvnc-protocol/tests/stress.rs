//! Stress and robustness battery for the native protocol (draft 0).
//!
//! Black-box: uses only the public API. A small deterministic PRNG keeps the
//! runs reproducible without extra dependencies. Iteration counts can be raised
//! with `OPENVNC_STRESS_ITERS`.

use std::time::Instant;

use openvnc_protocol::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn upto(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }
    fn string(&mut self, max: usize) -> String {
        let n = self.below(max + 1);
        (0..n)
            .map(|_| match self.below(4) {
                0 => 'é',
                1 => '字',
                _ => (b'a' + self.below(26) as u8) as char,
            })
            .collect::<String>()
            .chars()
            .take(max / 3)
            .collect()
    }
}

fn iters(default: usize) -> usize {
    std::env::var("OPENVNC_STRESS_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn random_message(r: &mut Rng) -> Message {
    match r.below(26) {
        0 => {
            let a = r.next() as u16;
            let b = r.next() as u16;
            Message::ClientHello {
                min_version: a.min(b),
                max_version: a.max(b),
                capabilities: (0..r.below(MAX_CAPABILITIES + 1))
                    .map(|_| r.next() as u32)
                    .collect(),
                name: r.string(64),
            }
        }
        1 => Message::ServerHello {
            version: r.next() as u16,
            capabilities: (0..r.below(MAX_CAPABILITIES + 1))
                .map(|_| r.next() as u32)
                .collect(),
            auth_methods: r.upto(17),
            name: r.string(64),
        },
        2 => Message::AuthRequest {
            method: r.next() as u8,
            user: r.string(64),
            secret: r.upto(MAX_SECRET + 1),
        },
        3 => Message::AuthResult {
            ok: r.below(2) == 1,
            reason: r.string(200),
        },
        4 => Message::OidcConfig {
            issuer: r.string(100),
            client_id: r.string(100),
            scope: r.string(100),
        },
        5 => Message::DisplayInfo {
            width: r.next() as u16,
            height: r.next() as u16,
            name: r.string(64),
        },
        6 => Message::FrameUpdate {
            seq: r.next(),
            rects: (0..r.below(20))
                .map(|_| FrameRect {
                    x: r.next() as u16,
                    y: r.next() as u16,
                    width: r.next() as u16,
                    height: r.next() as u16,
                    encoding: r.next() as u16,
                    data: r.upto(2048),
                })
                .collect(),
        },
        7 => Message::FrameAck { seq: r.next() },
        8 => Message::InputEvent(Input::Pointer {
            x: r.next() as u16,
            y: r.next() as u16,
            buttons: r.next() as u8,
        }),
        9 => Message::InputEvent(Input::Key {
            keysym: r.next() as u32,
            down: r.below(2) == 1,
        }),
        10 => {
            let w = r.below(257) as u16;
            let h = r.below(257) as u16;
            Message::CursorUpdate {
                hot_x: r.next() as u16,
                hot_y: r.next() as u16,
                width: w,
                height: h,
                rgba: r.bytes(usize::from(w) * usize::from(h) * 4),
            }
        }
        11 => Message::Clipboard {
            text: r.string(4000),
        },
        12 => Message::FileOffer {
            id: r.next() as u32,
            name: format!("file{}.txt", r.next() % 1000),
            size: r.next(),
        },
        13 => Message::FileAccept {
            id: r.next() as u32,
            accept: r.below(2) == 1,
        },
        14 => Message::FileChunk {
            id: r.next() as u32,
            offset: r.next(),
            data: r.upto(4096),
        },
        15 => {
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&r.bytes(32));
            Message::FileEnd {
                id: r.next() as u32,
                sha256,
            }
        }
        16 => Message::FsRequest {
            id: r.next() as u32,
            op: match r.below(7) {
                0 => FsOp::Roots,
                1 => FsOp::List { path: r.string(64) },
                2 => FsOp::Mkdir { path: r.string(64) },
                3 => FsOp::Rename {
                    from: r.string(64),
                    to: r.string(64),
                },
                4 => FsOp::Delete { path: r.string(64) },
                5 => FsOp::Read {
                    path: r.string(64),
                    offset: r.next(),
                    len: r.next() as u32,
                },
                _ => FsOp::Write {
                    path: r.string(64),
                    offset: r.next(),
                    overwrite: r.below(2) == 1,
                    data: r.upto(1024),
                },
            },
        },
        17 => Message::FsResponse {
            id: r.next() as u32,
            reply: match r.below(5) {
                0 => FsReply::Ok,
                1 => FsReply::Error {
                    message: r.string(64),
                },
                2 => FsReply::Roots {
                    roots: (0..r.below(MAX_FS_ROOTS + 1))
                        .map(|_| r.string(16))
                        .collect(),
                },
                3 => FsReply::Entries {
                    path: r.string(64),
                    entries: (0..r.below(50))
                        .map(|_| FsEntry {
                            name: format!("e{}", r.string(30)),
                            is_dir: r.below(2) == 1,
                            size: r.next(),
                            modified: r.next(),
                        })
                        .collect(),
                },
                _ => FsReply::Data {
                    eof: r.below(2) == 1,
                    data: r.upto(1024),
                },
            },
        },
        18 => Message::InputLock {
            on: r.below(2) == 1,
        },
        19 => Message::InputLockState {
            on: r.below(2) == 1,
            reason: r.string(64),
        },
        20 => Message::ScreenSelect {
            index: r.next() as u8,
        },
        21 => Message::ScreenInfo {
            index: r.next() as u8,
            count: r.next() as u8,
        },
        22 => Message::Notice {
            text: r.string(200),
        },
        23 => Message::Ping { nonce: r.next() },
        24 => Message::Pong { nonce: r.next() },
        _ => Message::Close {
            code: r.next() as u16,
            reason: r.string(64),
        },
    }
}

/// Every valid message survives encode -> decode unchanged.
#[test]
fn random_roundtrip() {
    let mut r = Rng(0x0BAD_5EED);
    for i in 0..iters(20_000) {
        let m = random_message(&mut r);
        let b = encode(&m).unwrap_or_else(|e| panic!("#{i} encode {m:?}: {e}"));
        let h = parse_header(b[..HEADER_LEN].try_into().unwrap(), DEFAULT_MAX_PAYLOAD).unwrap();
        assert_eq!(h.ty, m.type_code());
        assert_eq!(h.length as usize, b.len() - HEADER_LEN);
        let d = decode_payload(h.ty, &b[HEADER_LEN..])
            .unwrap_or_else(|e| panic!("#{i} decode {m:?}: {e}"));
        assert_eq!(d, m, "#{i}");
    }
}

/// A long stream cut at random points decodes into the same messages.
#[test]
fn stream_split_at_random_points() {
    let mut r = Rng(42);
    let msgs: Vec<Message> = (0..iters(5_000)).map(|_| random_message(&mut r)).collect();
    let mut wire = Vec::new();
    for m in &msgs {
        wire.extend(encode(m).unwrap());
    }
    let mut d = Decoder::default();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < wire.len() {
        let lim = if r.below(4) == 0 { 3 } else { 9000 };
        let n = 1 + r.below(lim);
        let end = (pos + n).min(wire.len());
        d.feed(&wire[pos..end]);
        pos = end;
        while let Some(m) = d.next_message().unwrap() {
            out.push(m);
        }
    }
    assert_eq!(d.buffered(), 0);
    assert_eq!(out, msgs);
}

/// Mutated valid payloads: never panic, and anything accepted is canonical
/// (re-encoding gives back exactly the same bytes). A non-canonical encoding
/// would let two peers disagree on what a message means.
#[test]
fn mutation_never_panics_and_is_canonical() {
    let mut r = Rng(7);
    let mut accepted = 0usize;
    for _ in 0..iters(200_000) {
        let m = random_message(&mut r);
        let b = encode(&m).unwrap();
        let ty = u16::from_be_bytes([b[2], b[3]]);
        let mut p = b[HEADER_LEN..].to_vec();
        for _ in 0..1 + r.below(4) {
            match r.below(4) {
                0 if !p.is_empty() => {
                    let i = r.below(p.len());
                    p[i] ^= 1 << r.below(8);
                }
                1 if !p.is_empty() => {
                    let i = r.below(p.len());
                    p[i] = r.next() as u8;
                }
                2 => {
                    let i = r.below(p.len() + 1);
                    p.insert(i, r.next() as u8);
                }
                _ if !p.is_empty() => {
                    let i = r.below(p.len());
                    p.remove(i);
                }
                _ => {}
            }
        }
        if let Ok(d) = decode_payload(ty, &p) {
            accepted += 1;
            let again = encode(&d).expect("decoded message must encode");
            assert_eq!(&again[HEADER_LEN..], &p[..], "non-canonical: {d:?}");
        }
    }
    eprintln!("mutation: {accepted} mutated payloads accepted");
}

/// Pure garbage in any amount: errors only, no panic, no runaway buffer.
#[test]
fn garbage_into_decoder() {
    let mut r = Rng(99);
    for _ in 0..iters(50_000) {
        let mut d = Decoder::new(1 << 20);
        let mut data = r.upto(64);
        // Half the time, a valid header in front of the garbage.
        if r.below(2) == 0 {
            let mut h = vec![0, 0];
            h.extend((r.below(0x100) as u16).to_be_bytes());
            h.extend([0, 0]);
            h.extend((data.len() as u32).to_be_bytes());
            h.extend(data);
            data = h;
        }
        d.feed(&data);
        loop {
            match d.next_message() {
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => break,
            }
        }
        for ty in [r.next() as u16, r.below(0x100) as u16] {
            let _ = decode_payload(ty, &data);
        }
    }
}

/// Every type code with every short prefix of a valid payload must fail
/// cleanly (truncation in the middle of any field).
#[test]
fn every_truncation_fails_cleanly() {
    let mut r = Rng(3);
    for _ in 0..iters(3_000) {
        let m = random_message(&mut r);
        let b = encode(&m).unwrap();
        let ty = m.type_code();
        let p = &b[HEADER_LEN..];
        for cut in 0..p.len().min(600) {
            assert!(
                decode_payload(ty, &p[..cut]).is_err(),
                "truncated {ty:#06x} at {cut} accepted"
            );
        }
    }
}

/// Headers announcing huge payloads are refused before any allocation.
#[test]
fn hostile_headers() {
    for len in [DEFAULT_MAX_PAYLOAD + 1, u32::MAX] {
        let mut h = [0u8; HEADER_LEN];
        h[2..4].copy_from_slice(&msg_type::PING.to_be_bytes());
        h[6..].copy_from_slice(&len.to_be_bytes());
        assert!(parse_header(&h, DEFAULT_MAX_PAYLOAD).is_err());
        let mut d = Decoder::default();
        d.feed(&h);
        assert!(d.next_message().is_err());
    }
    // Every nonzero flag bit is refused.
    for bit in 0..16 {
        let mut h = [0u8; HEADER_LEN];
        h[2..4].copy_from_slice(&msg_type::PING.to_be_bytes());
        h[4..6].copy_from_slice(&(1u16 << bit).to_be_bytes());
        h[9] = 8;
        assert!(parse_header(&h, DEFAULT_MAX_PAYLOAD).is_err());
    }
}

/// Many tiny messages delivered at once must decode in linear time.
#[test]
fn many_small_messages_in_one_read() {
    let n = iters(200_000);
    let one = encode(&Message::Ping { nonce: 1 }).unwrap();
    let mut d = Decoder::default();
    let wire: Vec<u8> = one.iter().copied().cycle().take(one.len() * n).collect();
    d.feed(&wire);
    let t = Instant::now();
    let mut count = 0;
    while let Some(_) = d.next_message().unwrap() {
        count += 1;
    }
    let el = t.elapsed();
    eprintln!("decoder: {n} PINGs ({} KiB) in {el:?}", wire.len() / 1024);
    assert_eq!(count, n);
    assert!(
        el.as_secs_f64() < 2.0,
        "decoder is quadratic on buffered messages: {el:?}"
    );
}

/// Large legitimate payloads near the limit.
#[test]
fn near_limit_payloads() {
    let big = Message::FrameUpdate {
        seq: 1,
        rects: vec![FrameRect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            encoding: encoding::RAW,
            data: vec![0xAB; DEFAULT_MAX_PAYLOAD as usize - 8 - 2 - 14],
        }],
    };
    let b = encode(&big).unwrap();
    assert_eq!(b.len(), HEADER_LEN + DEFAULT_MAX_PAYLOAD as usize);
    let mut d = Decoder::default();
    d.feed(&b);
    assert_eq!(d.next_message().unwrap().unwrap(), big);

    let over = Message::FrameUpdate {
        seq: 1,
        rects: vec![FrameRect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            encoding: encoding::RAW,
            data: vec![0; DEFAULT_MAX_PAYLOAD as usize],
        }],
    };
    assert!(encode(&over).is_err());
    let clip = Message::Clipboard {
        text: "x".repeat(MAX_CLIPBOARD + 1),
    };
    assert!(encode(&clip).is_err());
}

/// Whatever `encode` accepts, `decode` must accept too; otherwise a sender
/// built from this crate kills its own connection.
#[test]
fn encode_decode_symmetry() {
    let cases = vec![
        (
            "cursor wider than 256",
            Message::CursorUpdate {
                hot_x: 0,
                hot_y: 0,
                width: 300,
                height: 1,
                rgba: vec![0; 1200],
            },
        ),
        (
            "file offer with a path",
            Message::FileOffer {
                id: 1,
                name: "../evil".into(),
                size: 1,
            },
        ),
        (
            "fs entry with an empty name",
            Message::FsResponse {
                id: 1,
                reply: FsReply::Entries {
                    path: "/".into(),
                    entries: vec![FsEntry {
                        name: String::new(),
                        is_dir: false,
                        size: 0,
                        modified: 0,
                    }],
                },
            },
        ),
        (
            "inverted version range",
            Message::ClientHello {
                min_version: 2,
                max_version: 1,
                capabilities: vec![],
                name: String::new(),
            },
        ),
    ];
    let mut asym = Vec::new();
    for (what, m) in cases {
        if let Ok(b) = encode(&m) {
            if decode_payload(m.type_code(), &b[HEADER_LEN..]).is_err() {
                asym.push(what);
            }
        }
    }
    assert!(
        asym.is_empty(),
        "encode accepts what decode refuses: {asym:?}"
    );
}

/// Handshake rule (RFC 0001, "Version rule"): CLIENT_HELLO and SERVER_HELLO
/// always carry header version 0, whatever range they announce, because a
/// released version-0 peer refuses any other header. A future client that
/// speaks 0..=1 must reach negotiation this way, and a HELLO with another
/// header version is refused.
#[test]
fn hello_version_rule() {
    let m = Message::ClientHello {
        min_version: 0,
        max_version: 1,
        capabilities: vec![capability::TILE_RAW],
        name: "future".into(),
    };
    let mut b = encode(&m).unwrap();
    assert_eq!(&b[0..2], &[0, 0]);
    let mut d = Decoder::default();
    d.feed(&b);
    assert_eq!(d.next_message().unwrap(), Some(m));
    assert_eq!(negotiate_version(0, 1), Some(0));
    b[0..2].copy_from_slice(&1u16.to_be_bytes());
    let mut d = Decoder::default();
    d.feed(&b);
    assert!(d.next_message().is_err());
}

/// Duplicated capabilities must not survive negotiation.
#[test]
fn negotiation_dedups() {
    let c = [1, 2, 1, 2, 1];
    let s = [1, 2];
    assert_eq!(negotiate_capabilities(&c, &s), vec![1, 2]);
}

/// A peer that announces a payload and stalls or hangs up never makes the
/// reader allocate the announced size.
#[tokio::test]
async fn io_announced_but_missing_payload() {
    use tokio::io::AsyncWriteExt;
    let (mut a, mut b) = tokio::io::duplex(1 << 16);
    let mut h = vec![0, 0];
    h.extend(msg_type::CLIPBOARD.to_be_bytes());
    h.extend([0, 0]);
    h.extend((DEFAULT_MAX_PAYLOAD).to_be_bytes());
    h.extend([0, 0, 0, 1]);
    a.write_all(&h).await.unwrap();
    drop(a);
    assert!(io::read_message(&mut b, DEFAULT_MAX_PAYLOAD).await.is_err());
}

/// Throughput of encode + decode for a typical frame.
#[test]
fn throughput_report() {
    let m = Message::FrameUpdate {
        seq: 1,
        rects: (0..64)
            .map(|i| FrameRect {
                x: i,
                y: 0,
                width: 64,
                height: 64,
                encoding: encoding::ZLIB,
                data: vec![i as u8; 8192],
            })
            .collect(),
    };
    let n = iters(2_000).min(5_000);
    let t = Instant::now();
    let mut bytes = 0usize;
    for _ in 0..n {
        let b = encode(&m).unwrap();
        bytes += b.len();
        let _ = decode_payload(msg_type::FRAME_UPDATE, &b[HEADER_LEN..]).unwrap();
    }
    let el = t.elapsed().as_secs_f64();
    eprintln!(
        "throughput: {:.0} MiB/s encode+decode ({n} frames of {} KiB)",
        bytes as f64 / el / 1048576.0,
        bytes / n / 1024
    );
}

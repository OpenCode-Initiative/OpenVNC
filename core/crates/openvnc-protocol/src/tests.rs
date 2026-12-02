use super::*;

/// ADR 0001: these bytes are released. If this test needs a change, the
/// change to the protocol is not allowed.
#[test]
fn frozen_ticket_auth_request() {
    assert_eq!(auth_method::TICKET, 4);
    let m = Message::AuthRequest {
        method: auth_method::TICKET,
        user: String::new(),
        secret: (0u8..32).collect(),
    };
    let mut want = vec![0, 0, 0, 3, 0, 0, 0, 0, 0, 37, 4, 0, 0, 0, 32];
    want.extend(0u8..32);
    let bytes = encode(&m).unwrap();
    assert_eq!(bytes, want);
    let payload = &bytes[HEADER_LEN..];
    assert_eq!(decode_payload(msg_type::AUTH_REQUEST, payload).unwrap(), m);
}

/// ADR 0001: the messages and capabilities added after the first release
/// (SSO, file explorer, input lock, monitor choice, notices). These bytes are
/// released; if this test needs a change, the protocol change is not allowed.
#[test]
fn frozen_released_extensions() {
    assert_eq!(capability::FS_EXPLORER, 0x0031);
    assert_eq!(capability::INPUT_LOCK, 0x0040);
    assert_eq!(capability::SCREEN_SELECT, 0x0050);
    assert_eq!(capability::NOTICE, 0x0060);
    assert_eq!(capability::AUTH_OIDC, 0x0200);
    let cases: Vec<(Message, Vec<u8>)> = vec![
        (
            Message::OidcConfig {
                issuer: "i".into(),
                client_id: "c".into(),
                scope: "s".into(),
            },
            vec![
                0, 0, 0, 0x05, 0, 0, 0, 0, 0, 9, 0, 1, b'i', 0, 1, b'c', 0, 1, b's',
            ],
        ),
        (
            Message::FsRequest {
                id: 7,
                op: FsOp::List { path: "/".into() },
            },
            vec![0, 0, 0, 0x50, 0, 0, 0, 0, 0, 8, 0, 0, 0, 7, 1, 0, 1, b'/'],
        ),
        (
            Message::FsResponse {
                id: 7,
                reply: FsReply::Data {
                    data: vec![9],
                    eof: true,
                },
            },
            vec![
                0, 0, 0, 0x51, 0, 0, 0, 0, 0, 11, 0, 0, 0, 7, 4, 1, 0, 0, 0, 1, 9,
            ],
        ),
        (
            Message::InputLock { on: true },
            vec![0, 0, 0, 0x60, 0, 0, 0, 0, 0, 1, 1],
        ),
        (
            Message::InputLockState {
                on: false,
                reason: "x".into(),
            },
            vec![0, 0, 0, 0x61, 0, 0, 0, 0, 0, 4, 0, 0, 1, b'x'],
        ),
        (
            Message::ScreenSelect { index: 2 },
            vec![0, 0, 0, 0x70, 0, 0, 0, 0, 0, 1, 2],
        ),
        (
            Message::ScreenInfo { index: 1, count: 3 },
            vec![0, 0, 0, 0x71, 0, 0, 0, 0, 0, 2, 1, 3],
        ),
        (
            Message::Notice { text: "hi".into() },
            vec![0, 0, 0, 0x80, 0, 0, 0, 0, 0, 4, 0, 2, b'h', b'i'],
        ),
    ];
    for (m, want) in cases {
        let bytes = encode(&m).unwrap();
        assert_eq!(bytes, want, "{m:?}");
        let code = u16::from_be_bytes([bytes[2], bytes[3]]);
        assert_eq!(decode_payload(code, &bytes[HEADER_LEN..]).unwrap(), m);
    }
}

fn samples() -> Vec<Message> {
    vec![
        Message::ClientHello {
            min_version: 0,
            max_version: 0,
            capabilities: vec![capability::TILE_RAW, capability::TILE_ZLIB],
            name: "cli".into(),
        },
        Message::ServerHello {
            version: 0,
            capabilities: vec![1],
            auth_methods: vec![auth_method::PASSWORD],
            name: "srv".into(),
        },
        Message::AuthRequest {
            method: auth_method::DEVICE,
            user: "dev".into(),
            secret: vec![1, 2, 3],
        },
        Message::OidcConfig {
            issuer: "https://idp.company.local/realms/it".into(),
            client_id: "openvnc".into(),
            scope: "openid profile".into(),
        },
        Message::AuthRequest {
            method: 3,
            user: String::new(),
            secret: vec![b'a'; 20_000],
        },
        Message::AuthResult {
            ok: false,
            reason: "no".into(),
        },
        Message::DisplayInfo {
            width: 1920,
            height: 1080,
            name: ":0".into(),
        },
        Message::FrameUpdate {
            seq: 7,
            rects: vec![FrameRect {
                x: 1,
                y: 2,
                width: 1,
                height: 1,
                encoding: encoding::RAW,
                data: vec![1, 2, 3, 255],
            }],
        },
        Message::FrameAck { seq: 7 },
        Message::InputEvent(Input::Pointer {
            x: 3,
            y: 4,
            buttons: 1,
        }),
        Message::InputEvent(Input::Key {
            keysym: 0xff0d,
            down: true,
        }),
        Message::CursorUpdate {
            hot_x: 0,
            hot_y: 0,
            width: 1,
            height: 1,
            rgba: vec![0, 0, 0, 255],
        },
        Message::Clipboard {
            text: "hello".into(),
        },
        Message::FileOffer {
            id: 1,
            name: "a.txt".into(),
            size: 3,
        },
        Message::FileAccept {
            id: 1,
            accept: true,
        },
        Message::FileChunk {
            id: 1,
            offset: 0,
            data: b"abc".to_vec(),
        },
        Message::FileEnd {
            id: 1,
            sha256: [9; 32],
        },
        Message::Ping { nonce: 5 },
        Message::Pong { nonce: 5 },
        Message::Close {
            code: close_code::NORMAL,
            reason: String::new(),
        },
    ]
}

#[test]
fn roundtrip_byte_by_byte() {
    let mut d = Decoder::default();
    for m in samples() {
        for b in encode(&m).unwrap() {
            d.feed(&[b]);
        }
        assert_eq!(d.next_message().unwrap(), Some(m));
    }
    assert_eq!(d.next_message().unwrap(), None);
}

#[test]
fn payload_limit_before_allocating() {
    let mut h = vec![0, 0, 0, 0x11, 0, 0];
    h.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut d = Decoder::new(1024);
    d.feed(&h);
    assert!(d.next_message().is_err());
}

#[test]
fn invalid_version_and_flags() {
    let mut b = encode(&Message::Ping { nonce: 1 }).unwrap();
    b[1] = 9;
    let mut d = Decoder::default();
    d.feed(&b);
    assert!(d.next_message().is_err());
    let mut b = encode(&Message::Ping { nonce: 1 }).unwrap();
    b[5] = 1;
    let mut d = Decoder::default();
    d.feed(&b);
    assert!(d.next_message().is_err());
}

#[test]
fn trailing_bytes_and_unknown_type() {
    assert!(decode_payload(msg_type::PING, &[0; 9]).is_err());
    assert!(decode_payload(0x7777, &[]).is_err());
}

#[test]
fn valid_file_name() {
    for n in [
        "report.pdf",
        "console.txt",
        "com10",
        "lpt",
        "nul_x",
        ".bashrc",
        "a b.txt",
        "COMx",
    ] {
        assert_eq!(sanitize_file_name(n).unwrap(), n);
    }
}

#[test]
fn dangerous_file_name() {
    for n in [
        "../x",
        "a/b",
        "c:x",
        "a\\b",
        "",
        "..",
        "a\nb",
        "CON",
        "con",
        "Nul.txt",
        "aux.tar.gz",
        "PRN ",
        "com1",
        "COM9.log",
        "lpt0",
        "LPT\u{b9}.txt",
        "nul .txt",
        "a.",
        "a ",
        "a<b",
        "a>b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
    ] {
        assert!(sanitize_file_name(n).is_err(), "{n}");
    }
    let m = Message::FileOffer {
        id: 1,
        name: "../etc".into(),
        size: 1,
    };
    // Refused on both sides: the sender cannot build it, and the receiver
    // refuses the bytes a hostile peer sends.
    assert!(encode(&m).is_err());
    let mut p = vec![0, 0, 0, 1, 0, 6];
    p.extend(b"../etc");
    p.extend([0, 0, 0, 0, 0, 0, 0, 1]);
    assert!(decode_payload(msg_type::FILE_OFFER, &p).is_err());
}

#[test]
fn negotiation() {
    assert_eq!(negotiate_capabilities(&[1, 2, 3], &[3, 1]), vec![1, 3]);
    assert_eq!(negotiate_version(0, 2), Some(0));
    assert_eq!(negotiate_version(1, 2), None);
}

// ------------------------------------------- file explorer and input lock

fn fs_samples() -> Vec<Message> {
    let ops = vec![
        FsOp::Roots,
        FsOp::List {
            path: r"C:\Users".into(),
        },
        FsOp::Mkdir {
            path: "/tmp/new".into(),
        },
        FsOp::Rename {
            from: "/a".into(),
            to: "/b".into(),
        },
        FsOp::Delete { path: "/x".into() },
        FsOp::Read {
            path: "/f".into(),
            offset: 7,
            len: 65536,
        },
        FsOp::Write {
            path: "/f".into(),
            offset: 0,
            overwrite: true,
            data: vec![1, 2, 3],
        },
    ];
    let replies = vec![
        FsReply::Ok,
        FsReply::Error {
            message: "denied".into(),
        },
        FsReply::Roots {
            roots: vec!["C:\\".into(), "D:\\".into()],
        },
        FsReply::Entries {
            path: "/home".into(),
            entries: vec![
                FsEntry {
                    name: "a.txt".into(),
                    is_dir: false,
                    size: 10,
                    modified: 1_700_000_000,
                },
                FsEntry {
                    name: "folder".into(),
                    is_dir: true,
                    size: 0,
                    modified: 0,
                },
            ],
        },
        FsReply::Data {
            data: vec![9; 100],
            eof: true,
        },
    ];
    let mut v: Vec<Message> = ops
        .into_iter()
        .enumerate()
        .map(|(i, op)| Message::FsRequest { id: i as u32, op })
        .collect();
    v.extend(
        replies
            .into_iter()
            .enumerate()
            .map(|(i, reply)| Message::FsResponse {
                id: i as u32,
                reply,
            }),
    );
    v.push(Message::InputLock { on: true });
    v.push(Message::InputLock { on: false });
    v.push(Message::InputLockState {
        on: false,
        reason: "not supported".into(),
    });
    v.push(Message::Notice {
        text: "Ctrl+Alt+Del not sent".into(),
    });
    v
}

#[test]
fn fs_and_lock_roundtrip() {
    let mut d = Decoder::default();
    for m in fs_samples() {
        for b in encode(&m).unwrap() {
            d.feed(&[b]);
        }
        assert_eq!(d.next_message().unwrap(), Some(m));
    }
    assert_eq!(d.next_message().unwrap(), None);
}

#[test]
fn invalid_fs() {
    // unknown operation
    assert!(decode_payload(msg_type::FS_REQUEST, &[0, 0, 0, 1, 99]).is_err());
    // invalid bool in the lock
    assert!(decode_payload(msg_type::INPUT_LOCK, &[2]).is_err());
    // entry name with a separator
    let m = Message::FsResponse {
        id: 1,
        reply: FsReply::Entries {
            path: "/".into(),
            entries: vec![FsEntry {
                name: "../x".into(),
                is_dir: false,
                size: 0,
                modified: 0,
            }],
        },
    };
    assert!(encode(&m).is_err());
    let mut p = vec![0, 0, 0, 1, 3, 0, 1, b'/', 0, 0, 0, 1, 0, 4];
    p.extend(b"../x");
    p.push(0);
    p.extend([0u8; 16]);
    assert!(decode_payload(msg_type::FS_RESPONSE, &p).is_err());
    // chunk too large
    let m = Message::FsRequest {
        id: 1,
        op: FsOp::Write {
            path: "/f".into(),
            offset: 0,
            overwrite: false,
            data: vec![0; MAX_FILE_CHUNK + 1],
        },
    };
    assert!(encode(&m).is_err());
    // entry count above the limit is rejected before allocating
    let mut p = vec![0, 0, 0, 1, 3, 0, 1, b'/'];
    p.extend_from_slice(&(MAX_FS_ENTRIES as u32 + 1).to_be_bytes());
    assert!(decode_payload(msg_type::FS_RESPONSE, &p).is_err());
}

/// ADR 0001: the base messages of version 0, written by hand from the table
/// in RFC 0001 (not derived from the encoder). These bytes are released; if
/// this test needs a change, the protocol change is not allowed.
#[test]
fn frozen_v0_base_messages() {
    fn frame(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0, 0];
        v.extend(ty.to_be_bytes());
        v.extend([0, 0]);
        v.extend((payload.len() as u32).to_be_bytes());
        v.extend(payload);
        v
    }
    assert_eq!(
        (BASE_CAPS, HEADER_LEN, PROTOCOL_VERSION),
        ((0x0001, 0x0002, 0x0010, 0x0020, 0x0030, 0x0100), 10, 0)
    );
    let cases: Vec<(Message, Vec<u8>)> = vec![
        (
            Message::ClientHello {
                min_version: 0,
                max_version: 0,
                capabilities: vec![1, 2],
                name: "c".into(),
            },
            frame(
                0x0001,
                &[0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, b'c'],
            ),
        ),
        (
            Message::ServerHello {
                version: 0,
                capabilities: vec![1],
                auth_methods: vec![1, 4],
                name: "s".into(),
            },
            frame(0x0002, &[0, 0, 0, 1, 0, 0, 0, 1, 2, 1, 4, 0, 1, b's']),
        ),
        (
            Message::AuthRequest {
                method: 1,
                user: "u".into(),
                secret: vec![0x70],
            },
            frame(0x0003, &[1, 0, 1, b'u', 0, 1, 0x70]),
        ),
        (
            Message::AuthResult {
                ok: false,
                reason: "no".into(),
            },
            frame(0x0004, &[0, 0, 2, b'n', b'o']),
        ),
        (
            Message::DisplayInfo {
                width: 1920,
                height: 1080,
                name: "d".into(),
            },
            frame(0x0010, &[0x07, 0x80, 0x04, 0x38, 0, 1, b'd']),
        ),
        (
            Message::FrameUpdate {
                seq: 1,
                rects: vec![FrameRect {
                    x: 1,
                    y: 2,
                    width: 3,
                    height: 4,
                    encoding: 1,
                    data: vec![9],
                }],
            },
            frame(
                0x0011,
                &[
                    0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 2, 0, 3, 0, 4, 0, 1, 0, 0, 0, 1, 9,
                ],
            ),
        ),
        (
            Message::FrameAck { seq: 1 },
            frame(0x0012, &[0, 0, 0, 0, 0, 0, 0, 1]),
        ),
        (
            Message::InputEvent(Input::Pointer {
                x: 1,
                y: 2,
                buttons: 3,
            }),
            frame(0x0020, &[0, 0, 1, 0, 2, 3]),
        ),
        (
            Message::InputEvent(Input::Key {
                keysym: 0xff0d,
                down: true,
            }),
            frame(0x0020, &[1, 0, 0, 0xff, 0x0d, 1]),
        ),
        (
            Message::CursorUpdate {
                hot_x: 1,
                hot_y: 2,
                width: 1,
                height: 1,
                rgba: vec![1, 2, 3, 4],
            },
            frame(0x0021, &[0, 1, 0, 2, 0, 1, 0, 1, 1, 2, 3, 4]),
        ),
        (
            Message::Clipboard { text: "hi".into() },
            frame(0x0030, &[0, 0, 0, 2, b'h', b'i']),
        ),
        (
            Message::FileOffer {
                id: 1,
                name: "a".into(),
                size: 5,
            },
            frame(0x0040, &[0, 0, 0, 1, 0, 1, b'a', 0, 0, 0, 0, 0, 0, 0, 5]),
        ),
        (
            Message::FileAccept {
                id: 1,
                accept: true,
            },
            frame(0x0041, &[0, 0, 0, 1, 1]),
        ),
        (
            Message::FileChunk {
                id: 1,
                offset: 2,
                data: vec![7],
            },
            frame(0x0042, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 7]),
        ),
        (
            Message::FileEnd {
                id: 1,
                sha256: [0xAA; 32],
            },
            frame(0x0043, &[[0u8, 0, 0, 1].as_slice(), &[0xAA; 32]].concat()),
        ),
        (
            Message::Ping { nonce: 1 },
            frame(0x00F0, &[0, 0, 0, 0, 0, 0, 0, 1]),
        ),
        (
            Message::Pong { nonce: 1 },
            frame(0x00F1, &[0, 0, 0, 0, 0, 0, 0, 1]),
        ),
        (
            Message::Close {
                code: 2,
                reason: "x".into(),
            },
            frame(0x00FF, &[0, 2, 0, 1, b'x']),
        ),
    ];
    for (m, want) in cases {
        let got = encode(&m).unwrap();
        assert_eq!(got, want, "{m:?}");
        let mut d = Decoder::default();
        d.feed(&want);
        assert_eq!(d.next_message().unwrap().unwrap(), m);
    }
}

const BASE_CAPS: (u32, u32, u32, u32, u32, u32) = (
    capability::TILE_RAW,
    capability::TILE_ZLIB,
    capability::CURSOR,
    capability::CLIPBOARD_TEXT,
    capability::FILE_TRANSFER,
    capability::VIDEO_H264,
);

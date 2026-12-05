//! Stable OpenVNC C ABI (v0).
//!
//! Exposes the sans-IO native protocol through opaque handles. Rules: all
//! functions return [`OPENVNC_OK`], [`OPENVNC_AGAIN`] or a negative
//! code; buffers allocated by the library are only freed with
//! [`openvnc_buffer_free`]; no panic crosses the boundary. The C header
//! is in `include/openvnc.h`.
#![allow(unsafe_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use openvnc_protocol::{encode, Decoder, Input, Message, DEFAULT_MAX_PAYLOAD};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Success.
pub const OPENVNC_OK: i32 = 0;
/// No complete message yet.
pub const OPENVNC_AGAIN: i32 = 1;
/// Null pointer or invalid argument.
pub const OPENVNC_EINVAL: i32 = -1;
/// Protocol error (fatal for the connection).
pub const OPENVNC_EPROTO: i32 = -2;
/// Internal panic caught.
pub const OPENVNC_EPANIC: i32 = -3;

/// Opaque decoder handle.
pub struct OpenvncDecoder {
    inner: Decoder,
    last: Option<Message>,
}

/// Buffer allocated by the library.
#[repr(C)]
pub struct OpenvncBuffer {
    /// Data.
    pub data: *mut u8,
    /// Size.
    pub len: usize,
}

fn guard(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(OPENVNC_EPANIC)
}

fn give(v: Vec<u8>, out: &mut OpenvncBuffer) {
    let b = v.into_boxed_slice();
    out.len = b.len();
    out.data = Box::into_raw(b) as *mut u8;
}

fn encode_into(m: &Message, out: &mut OpenvncBuffer) -> i32 {
    match encode(m) {
        Ok(v) => {
            give(v, out);
            OPENVNC_OK
        }
        Err(_) => OPENVNC_EPROTO,
    }
}

/// Protocol version implemented.
#[no_mangle]
pub extern "C" fn openvnc_protocol_version() -> u16 {
    openvnc_protocol::PROTOCOL_VERSION
}

/// Creates a decoder. `max_payload` 0 uses the default. Free it with
/// [`openvnc_decoder_free`].
#[no_mangle]
pub extern "C" fn openvnc_decoder_new(max_payload: u32) -> *mut OpenvncDecoder {
    let max = if max_payload == 0 {
        DEFAULT_MAX_PAYLOAD
    } else {
        max_payload
    };
    Box::into_raw(Box::new(OpenvncDecoder {
        inner: Decoder::new(max),
        last: None,
    }))
}

/// Frees a decoder (accepts null).
///
/// # Safety
/// `d` must come from [`openvnc_decoder_new`] and not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn openvnc_decoder_free(d: *mut OpenvncDecoder) {
    if !d.is_null() {
        drop(Box::from_raw(d));
    }
}

/// Appends received bytes.
///
/// # Safety
/// `d` valid; `data` points to `len` readable bytes (or `len` 0).
#[no_mangle]
pub unsafe extern "C" fn openvnc_decoder_feed(
    d: *mut OpenvncDecoder,
    data: *const u8,
    len: usize,
) -> i32 {
    guard(|| {
        let Some(d) = d.as_mut() else {
            return OPENVNC_EINVAL;
        };
        if len == 0 {
            return OPENVNC_OK;
        }
        if data.is_null() {
            return OPENVNC_EINVAL;
        }
        d.inner.feed(std::slice::from_raw_parts(data, len));
        OPENVNC_OK
    })
}

/// Advances to the next message. On [`OPENVNC_OK`], `*msg_type` receives
/// the code; the details come from the `openvnc_msg_*` functions.
///
/// # Safety
/// `d` valid; `msg_type` writable.
#[no_mangle]
pub unsafe extern "C" fn openvnc_decoder_next(d: *mut OpenvncDecoder, msg_type: *mut u16) -> i32 {
    guard(|| {
        let (Some(d), Some(t)) = (d.as_mut(), msg_type.as_mut()) else {
            return OPENVNC_EINVAL;
        };
        match d.inner.next_message() {
            Ok(Some(m)) => {
                *t = m.type_code();
                d.last = Some(m);
                OPENVNC_OK
            }
            Ok(None) => OPENVNC_AGAIN,
            Err(_) => OPENVNC_EPROTO,
        }
    })
}

/// Last message as a pointer event.
///
/// # Safety
/// Valid, writable pointers.
#[no_mangle]
pub unsafe extern "C" fn openvnc_msg_pointer(
    d: *const OpenvncDecoder,
    x: *mut u16,
    y: *mut u16,
    buttons: *mut u8,
) -> i32 {
    guard(|| {
        let (Some(d), Some(x), Some(y), Some(b)) =
            (d.as_ref(), x.as_mut(), y.as_mut(), buttons.as_mut())
        else {
            return OPENVNC_EINVAL;
        };
        match d.last {
            Some(Message::InputEvent(Input::Pointer {
                x: px,
                y: py,
                buttons: pb,
            })) => {
                (*x, *y, *b) = (px, py, pb);
                OPENVNC_OK
            }
            _ => OPENVNC_EINVAL,
        }
    })
}

/// Last message as a key.
///
/// # Safety
/// Valid, writable pointers.
#[no_mangle]
pub unsafe extern "C" fn openvnc_msg_key(
    d: *const OpenvncDecoder,
    keysym: *mut u32,
    down: *mut u8,
) -> i32 {
    guard(|| {
        let (Some(d), Some(k), Some(dn)) = (d.as_ref(), keysym.as_mut(), down.as_mut()) else {
            return OPENVNC_EINVAL;
        };
        match d.last {
            Some(Message::InputEvent(Input::Key {
                keysym: ks,
                down: kd,
            })) => {
                *k = ks;
                *dn = u8::from(kd);
                OPENVNC_OK
            }
            _ => OPENVNC_EINVAL,
        }
    })
}

/// Last message as clipboard text (UTF-8, no NUL) in `out`.
///
/// # Safety
/// Valid pointers; free `out` with [`openvnc_buffer_free`].
#[no_mangle]
pub unsafe extern "C" fn openvnc_msg_clipboard(
    d: *const OpenvncDecoder,
    out: *mut OpenvncBuffer,
) -> i32 {
    guard(|| {
        let (Some(d), Some(out)) = (d.as_ref(), out.as_mut()) else {
            return OPENVNC_EINVAL;
        };
        match &d.last {
            Some(Message::Clipboard { text }) => {
                give(text.as_bytes().to_vec(), out);
                OPENVNC_OK
            }
            _ => OPENVNC_EINVAL,
        }
    })
}

/// Encodes a pointer INPUT_EVENT.
///
/// # Safety
/// `out` writable.
#[no_mangle]
pub unsafe extern "C" fn openvnc_encode_pointer(
    x: u16,
    y: u16,
    buttons: u8,
    out: *mut OpenvncBuffer,
) -> i32 {
    guard(|| {
        let Some(out) = out.as_mut() else {
            return OPENVNC_EINVAL;
        };
        encode_into(&Message::InputEvent(Input::Pointer { x, y, buttons }), out)
    })
}

/// Encodes a key INPUT_EVENT.
///
/// # Safety
/// `out` writable.
#[no_mangle]
pub unsafe extern "C" fn openvnc_encode_key(keysym: u32, down: u8, out: *mut OpenvncBuffer) -> i32 {
    guard(|| {
        let Some(out) = out.as_mut() else {
            return OPENVNC_EINVAL;
        };
        encode_into(
            &Message::InputEvent(Input::Key {
                keysym,
                down: down != 0,
            }),
            out,
        )
    })
}

/// Encodes a CLIPBOARD from `len` UTF-8 bytes.
///
/// # Safety
/// `text` points to `len` readable bytes; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn openvnc_encode_clipboard(
    text: *const u8,
    len: usize,
    out: *mut OpenvncBuffer,
) -> i32 {
    guard(|| {
        let Some(out) = out.as_mut() else {
            return OPENVNC_EINVAL;
        };
        let bytes: &[u8] = if len == 0 {
            &[]
        } else if text.is_null() {
            return OPENVNC_EINVAL;
        } else {
            std::slice::from_raw_parts(text, len)
        };
        let Ok(s) = std::str::from_utf8(bytes) else {
            return OPENVNC_EINVAL;
        };
        encode_into(
            &Message::Clipboard {
                text: s.to_string(),
            },
            out,
        )
    })
}

/// Frees a library buffer (accepts empty) and zeroes it.
///
/// # Safety
/// `b` must have been filled by this library.
#[no_mangle]
pub unsafe extern "C" fn openvnc_buffer_free(b: *mut OpenvncBuffer) {
    let Some(b) = b.as_mut() else { return };
    if !b.data.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            b.data, b.len,
        )));
    }
    b.data = std::ptr::null_mut();
    b.len = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header is written by hand; this test keeps it from diverging from Rust:
    /// every exported function must be declared and every return code
    /// must have the same value.
    #[test]
    fn header_in_sync() {
        let h = include_str!("../include/openvnc.h");
        let src = include_str!("lib.rs");
        let mut n = 0;
        for l in src.lines() {
            let l = l.trim();
            if let Some(rest) = l.strip_prefix("pub ") {
                if let Some(i) = rest.find("extern \"C\" fn ") {
                    let name = &rest[i + 14..];
                    let name = &name[..name.find('(').unwrap()];
                    assert!(
                        h.contains(&format!("{name}(")),
                        "{name} missing from the header"
                    );
                    n += 1;
                }
            }
        }
        let decl = h
            .lines()
            .filter_map(|l| l.split('(').next())
            .filter_map(|l| l.rsplit([' ', '*']).next())
            .filter(|n| n.starts_with("openvnc_"))
            .count();
        assert_eq!(
            decl, n,
            "header declares functions that Rust does not export"
        );
        for (k, v) in [
            ("OPENVNC_OK", OPENVNC_OK),
            ("OPENVNC_AGAIN", OPENVNC_AGAIN),
            ("OPENVNC_EINVAL", OPENVNC_EINVAL),
            ("OPENVNC_EPROTO", OPENVNC_EPROTO),
            ("OPENVNC_EPANIC", OPENVNC_EPANIC),
        ] {
            let want = if v < 0 {
                format!("#define {k} ({v})")
            } else {
                format!("#define {k} {v}")
            };
            assert!(h.contains(&want), "{k} differs from the header");
        }
    }

    #[test]
    fn roundtrip_through_abi() {
        // SAFETY: test of the C ABI contract: every pointer passed comes from this test or from the library and is freed once.
        unsafe {
            let mut buf = OpenvncBuffer {
                data: std::ptr::null_mut(),
                len: 0,
            };
            assert_eq!(openvnc_encode_pointer(10, 20, 1, &mut buf), OPENVNC_OK);
            let d = openvnc_decoder_new(0);
            let mut t = 0u16;
            assert_eq!(openvnc_decoder_next(d, &mut t), OPENVNC_AGAIN);
            assert_eq!(openvnc_decoder_feed(d, buf.data, buf.len), OPENVNC_OK);
            assert_eq!(openvnc_decoder_next(d, &mut t), OPENVNC_OK);
            assert_eq!(t, openvnc_protocol::msg_type::INPUT_EVENT);
            let (mut x, mut y, mut b) = (0, 0, 0);
            assert_eq!(openvnc_msg_pointer(d, &mut x, &mut y, &mut b), OPENVNC_OK);
            assert_eq!((x, y, b), (10, 20, 1));
            let (mut k, mut dn) = (0, 0);
            assert_eq!(openvnc_msg_key(d, &mut k, &mut dn), OPENVNC_EINVAL);
            openvnc_buffer_free(&mut buf);
            assert!(buf.data.is_null());

            let txt = "hello";
            assert_eq!(
                openvnc_encode_clipboard(txt.as_ptr(), txt.len(), &mut buf),
                OPENVNC_OK
            );
            openvnc_decoder_feed(d, buf.data, buf.len);
            openvnc_buffer_free(&mut buf);
            assert_eq!(openvnc_decoder_next(d, &mut t), OPENVNC_OK);
            assert_eq!(openvnc_msg_clipboard(d, &mut buf), OPENVNC_OK);
            assert_eq!(std::slice::from_raw_parts(buf.data, buf.len), b"hello");
            openvnc_buffer_free(&mut buf);

            let garbage = [0xffu8; 10];
            openvnc_decoder_feed(d, garbage.as_ptr(), garbage.len());
            assert_eq!(openvnc_decoder_next(d, &mut t), OPENVNC_EPROTO);
            openvnc_decoder_free(d);
            assert_eq!(
                openvnc_decoder_next(std::ptr::null_mut(), &mut t),
                OPENVNC_EINVAL
            );
        }
    }
}

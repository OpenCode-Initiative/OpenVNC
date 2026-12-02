#![no_main]
//! Native protocol: the decoder never panics, and anything it accepts is
//! canonical (re-encoding gives back exactly the same bytes).
use libfuzzer_sys::fuzz_target;
use openvnc_protocol::{decode_payload, encode, Decoder, HEADER_LEN};

fuzz_target!(|data: &[u8]| {
    // Raw payload of any type: the first two bytes pick the type.
    if data.len() >= 2 {
        let ty = u16::from_be_bytes([data[0], data[1]]);
        if let Ok(m) = decode_payload(ty, &data[2..]) {
            let again = encode(&m).expect("decoded message must encode");
            assert_eq!(&again[HEADER_LEN..], &data[2..]);
        }
    }
    // Framed stream in variable-size chunks (resumption).
    let mut d = Decoder::new(1 << 20);
    for chunk in data.chunks(5) {
        d.feed(chunk);
        loop {
            match d.next_message() {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
});

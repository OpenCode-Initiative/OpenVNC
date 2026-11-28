#![no_main]
use libfuzzer_sys::fuzz_target;
use openvnc_rfb::{Client, Config};

fuzz_target!(|data: &[u8]| {
    let mut c = Client::new(Config::default());
    // variable-size chunks exercise parser resumption
    for chunk in data.chunks(7) {
        if c.feed(chunk).is_err() {
            break;
        }
        while c.poll_event().is_some() {}
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;
use pqfoundry_wire::frame::{Frame, MAX_FRAME_BYTES};

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = Frame::decode(data) {
        let mut buffer = [0_u8; MAX_FRAME_BYTES];
        if let Ok(len) = frame.encode(&mut buffer) {
            if let Some(encoded) = buffer.get(..len) {
                assert_eq!(encoded, data, "decoded frames must re-encode canonically");
            }
        }
    }
});

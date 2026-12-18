#![no_main]

use libfuzzer_sys::fuzz_target;
use pqfoundry_device::csr::{MAX_CSR_BYTES, build_csr};

fuzz_target!(|data: &[u8]| {
    let name_end = data.len().min(32);
    let (name_bytes, rest) = data.split_at(name_end);
    let name = match core::str::from_utf8(name_bytes) {
        Ok(name) => name,
        Err(_) => return,
    };
    let key_end = rest.len().min(64);
    let (key, signature) = rest.split_at(key_end);
    let mut buffer = [0_u8; MAX_CSR_BYTES];
    if let Ok(len) = build_csr(name, key, signature, &mut buffer) {
        if let Some(encoded) = buffer.get(..len) {
            assert_eq!(
                encoded.first(),
                Some(&0x30),
                "CSR must start with a SEQUENCE"
            );
            assert!(
                encoded.last() == signature.last(),
                "signature must be the final content"
            );
        }
    }
});

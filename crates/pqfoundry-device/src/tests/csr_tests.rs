//! CSR template tests.

use crate::csr::{
    MAX_COMMON_NAME_BYTES, MAX_CSR_BYTES, MAX_PUBLIC_KEY_BYTES, MAX_SIGNATURE_BYTES, build_csr,
};
use crate::error::{ErrorCode, Result};

const NAME: &str = "PQFoundry ATE";

fn read_length(bytes: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *bytes.get(offset)?;
    if first < 0x80 {
        Some((usize::from(first), 1))
    } else if first == 0x81 {
        Some((usize::from(*bytes.get(offset.checked_add(1)?)?), 2))
    } else if first == 0x82 {
        let high = usize::from(*bytes.get(offset.checked_add(1)?)?);
        let low = usize::from(*bytes.get(offset.checked_add(2)?)?);
        Some(((high << 8) | low, 3))
    } else {
        None
    }
}

#[test]
fn csr_has_a_consistent_der_envelope() -> Result<()> {
    let key = [0x11_u8; 32];
    let signature = [0x22_u8; 64];
    let mut buffer = [0_u8; MAX_CSR_BYTES];
    let len = build_csr(NAME, &key, &signature, &mut buffer)?;

    let encoded = match buffer.get(..len) {
        Some(encoded) => encoded,
        None => return Err(crate::error::Error::internal(1)),
    };
    assert_eq!(encoded.first(), Some(&0x30));
    let (content, header) = match read_length(encoded, 1) {
        Some(parsed) => parsed,
        None => return Err(crate::error::Error::internal(2)),
    };
    assert_eq!(header + content + 1, len);

    let name = NAME.as_bytes();
    assert!(
        encoded.windows(name.len()).any(|window| window == name),
        "common name must be embedded"
    );
    assert!(
        encoded
            .windows(2)
            .any(|pair| matches!(pair, [0x0C, length] if usize::from(*length) == name.len())),
        "common name must use a UTF8String with its exact length"
    );
    let lab_arc = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x00];
    assert!(
        encoded
            .windows(lab_arc.len())
            .any(|window| window == lab_arc),
        "placeholder lab OID must be present"
    );
    assert!(
        encoded
            .windows(signature.len())
            .any(|window| window == signature),
        "signature must be embedded as provided"
    );
    Ok(())
}

#[test]
fn csr_is_deterministic() -> Result<()> {
    let mut first = [0_u8; MAX_CSR_BYTES];
    let mut second = [0_u8; MAX_CSR_BYTES];
    let first_len = build_csr(NAME, &[1, 2, 3], &[4, 5, 6], &mut first)?;
    let second_len = build_csr(NAME, &[1, 2, 3], &[4, 5, 6], &mut second)?;
    assert_eq!(first_len, second_len);
    assert_eq!(first.get(..first_len), second.get(..second_len));
    Ok(())
}

#[test]
fn csr_accepts_maximum_inputs() -> Result<()> {
    let name = [b'A'; MAX_COMMON_NAME_BYTES];
    let name = match core::str::from_utf8(&name) {
        Ok(name) => name,
        Err(_) => return Err(crate::error::Error::internal(3)),
    };
    let key = [0x33_u8; MAX_PUBLIC_KEY_BYTES];
    let signature = [0x44_u8; MAX_SIGNATURE_BYTES];
    let mut buffer = [0_u8; MAX_CSR_BYTES];
    let len = build_csr(name, &key, &signature, &mut buffer)?;
    assert!(len <= MAX_CSR_BYTES);
    Ok(())
}

#[test]
fn csr_rejects_invalid_inputs() {
    let mut buffer = [0_u8; MAX_CSR_BYTES];
    assert_eq!(
        build_csr("", &[1], &[1], &mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    let long_name = [b'A'; MAX_COMMON_NAME_BYTES + 1];
    let long_name = core::str::from_utf8(&long_name).unwrap_or("");
    assert_eq!(
        build_csr(long_name, &[1], &[1], &mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        build_csr("bad\nname", &[1], &[1], &mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        build_csr(NAME, &[], &[1], &mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        build_csr(NAME, &[1], &[], &mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
}

#[test]
fn csr_rejects_short_output_buffers() -> Result<()> {
    let mut full = [0_u8; MAX_CSR_BYTES];
    let len = build_csr(NAME, &[1, 2, 3], &[4, 5, 6], &mut full)?;
    let mut short = [0_u8; MAX_CSR_BYTES];
    let short_len = match len.checked_sub(1) {
        Some(short_len) => short_len,
        None => return Err(crate::error::Error::internal(4)),
    };
    let short_slice = match short.get_mut(..short_len) {
        Some(slice) => slice,
        None => return Err(crate::error::Error::internal(5)),
    };
    assert_eq!(
        build_csr(NAME, &[1, 2, 3], &[4, 5, 6], short_slice).map_err(|error| error.code()),
        Err(ErrorCode::LengthMismatch)
    );
    Ok(())
}

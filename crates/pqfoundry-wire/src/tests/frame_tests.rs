//! Frame codec tests.

use crate::Result;
use crate::auth::{MlDsaAteVerifier, tags_match};
use crate::error::ErrorCode;
use crate::frame::{AUTH_TAG_BYTES, Frame, FrameKind, MAX_PAYLOAD_BYTES};
use std::vec;
use std::vec::Vec;

const TAG: [u8; AUTH_TAG_BYTES] = [0x5A; AUTH_TAG_BYTES];

fn encoded(frame: &Frame<'_>) -> Result<Vec<u8>> {
    let mut buffer = vec![0_u8; crate::MAX_FRAME_BYTES];
    let len = frame.encode(&mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

#[test]
fn frames_roundtrip_and_borrow_the_payload() -> Result<()> {
    let payloads: [&[u8]; 3] = [&[], &[1, 2, 3], &[0xAA; MAX_PAYLOAD_BYTES]];
    for payload in payloads {
        let frame = Frame::new(FrameKind::Approval, 3, 9, &TAG, payload)?;
        let bytes = encoded(&frame)?;
        let decoded = Frame::decode(&bytes)?;
        assert_eq!(decoded.kind(), FrameKind::Approval);
        assert_eq!(decoded.epoch(), 3);
        assert_eq!(decoded.sequence(), 9);
        assert_eq!(decoded.auth_tag(), &TAG);
        assert_eq!(decoded.payload(), payload);
    }
    Ok(())
}

#[test]
fn frames_require_nonzero_epoch_and_sequence() {
    assert_eq!(
        Frame::new(FrameKind::Attestation, 0, 1, &TAG, &[]).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        Frame::new(FrameKind::Attestation, 1, 0, &TAG, &[]).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
}

#[test]
fn oversized_payloads_are_rejected() {
    let payload = [0_u8; MAX_PAYLOAD_BYTES + 1];
    assert_eq!(
        Frame::new(FrameKind::Error, 1, 1, &TAG, &payload).map_err(|error| error.code()),
        Err(ErrorCode::OutOfRange)
    );
}

#[test]
fn encode_rejects_short_buffers() -> Result<()> {
    let frame = Frame::new(FrameKind::ProvisionRequest, 1, 1, &TAG, &[1, 2, 3])?;
    let mut buffer = [0_u8; 8];
    assert_eq!(
        frame.encode(&mut buffer).map_err(|error| error.code()),
        Err(ErrorCode::LengthMismatch)
    );
    Ok(())
}

#[test]
fn decode_rejects_field_corruption() -> Result<()> {
    let frame = Frame::new(FrameKind::ProvisionRequest, 1, 1, &TAG, &[1, 2, 3])?;
    let encoded = encoded(&frame)?;

    let mut bad_magic = encoded.clone();
    if let Some(value) = bad_magic.first_mut() {
        *value ^= 0xFF;
    }
    assert!(Frame::decode(&bad_magic).is_err());

    let mut bad_version = encoded.clone();
    if let Some(value) = bad_version.get_mut(2) {
        *value = 2;
    }
    assert!(Frame::decode(&bad_version).is_err());

    let mut bad_kind = encoded.clone();
    if let Some(value) = bad_kind.get_mut(3) {
        *value = 9;
    }
    assert!(Frame::decode(&bad_kind).is_err());

    let mut bad_reserved = encoded.clone();
    if let Some(value) = bad_reserved.get_mut(15) {
        *value = 1;
    }
    assert!(Frame::decode(&bad_reserved).is_err());

    let mut zero_epoch = encoded.clone();
    crate::codec::write_u32(&mut zero_epoch, 4, 0)?;
    assert!(Frame::decode(&zero_epoch).is_err());

    let mut zero_sequence = encoded.clone();
    crate::codec::write_u32(&mut zero_sequence, 8, 0)?;
    assert!(Frame::decode(&zero_sequence).is_err());

    let mut oversized = encoded.clone();
    crate::codec::write_u16(&mut oversized, 12, 4096)?;
    assert!(Frame::decode(&oversized).is_err());

    let mut bad_crc = encoded.clone();
    if let Some(value) = bad_crc.last_mut() {
        *value ^= 0xFF;
    }
    assert!(Frame::decode(&bad_crc).is_err());

    if let Some((_, truncated)) = encoded.split_last() {
        assert!(Frame::decode(truncated).is_err());
    }
    let mut extended = encoded;
    extended.push(0);
    assert!(Frame::decode(&extended).is_err());
    Ok(())
}

#[test]
fn authentication_contract_accepts_only_matching_tags() -> Result<()> {
    let verifier = MlDsaAteVerifier::new(|_, _, _, _, tag| tags_match(&TAG, tag));
    let good = Frame::new(FrameKind::Approval, 1, 1, &TAG, &[7])?;
    assert_eq!(good.verify(&verifier), Ok(()));

    let other_tag = [0xA5; AUTH_TAG_BYTES];
    let bad = Frame::new(FrameKind::Approval, 1, 1, &other_tag, &[7])?;
    assert_eq!(
        bad.verify(&verifier).map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn tag_comparison_is_byte_exact() {
    let first = [1_u8; AUTH_TAG_BYTES];
    let mut second = first;
    assert!(tags_match(&first, &second));
    if let Some(byte) = second.first_mut() {
        *byte = 2;
    }
    assert!(!tags_match(&first, &second));
}

//! PQFW firmware image validation helpers used by the C ABI in `ffi.rs`.
//!
//! Validation is pure Rust: the pointer-taking entry points live in
//! [`crate::ffi`] and pass borrowed slices to these helpers.

use pqfoundry_image::{
    HEADER_BYTES, ImageHeader, SIGNED_PREFIX_BYTES, SignatureAlgorithm, VerifiedImage,
    verify_image, verify_image_signature,
};
use pqfoundry_wire::{Error, Result};

use crate::types::PqfoundryImageInfo;

/// The buffer length is not representable or not addressable.
pub(crate) const DETAIL_IMAGE_LEN: u32 = 0x1002;
/// The declared payload does not fit the supplied image buffer.
const DETAIL_IMAGE_BOUNDS: u32 = 0x1003;
/// The LMS/HSS staging length overflowed.
const DETAIL_STAGING: u32 = 0x1004;

pub(crate) fn verify_image_info(
    bytes: &[u8],
    image_len: u32,
    expected_sku_mask: u32,
    svn_floor: u32,
) -> Result<PqfoundryImageInfo> {
    verify_image(bytes, expected_sku_mask, svn_floor, image_len).map(info_from)
}

pub(crate) fn verify_signature_info(image: &[u8], public_key: &[u8]) -> Result<PqfoundryImageInfo> {
    verify_signature(image, public_key)
}

fn info_from(verified: VerifiedImage) -> PqfoundryImageInfo {
    PqfoundryImageInfo {
        svn: verified.svn(),
        image_size: verified.image_size(),
        algorithm: algorithm_code(verified.algorithm()),
        reserved: [0; 3],
    }
}

const fn algorithm_code(algorithm: SignatureAlgorithm) -> u8 {
    // Header algorithm ids are 1..=4, so the u8 ABI field cannot truncate.
    algorithm.id() as u8
}

fn verify_signature(image: &[u8], public_key: &[u8]) -> Result<PqfoundryImageInfo> {
    let header = ImageHeader::parse(image)?;
    let payload =
        usize::try_from(header.image_size()).map_err(|_| Error::out_of_range(DETAIL_IMAGE_LEN))?;
    let signed = HEADER_BYTES
        .checked_add(payload)
        .ok_or(Error::overflow(DETAIL_IMAGE_BOUNDS))?;
    if image.len() < signed {
        return Err(Error::length_mismatch(DETAIL_IMAGE_BOUNDS));
    }
    let mut staging = Vec::new();
    if matches!(
        header.algorithm(),
        SignatureAlgorithm::Lms | SignatureAlgorithm::Hss
    ) {
        let needed = SIGNED_PREFIX_BYTES
            .checked_add(payload)
            .ok_or(Error::overflow(DETAIL_STAGING))?;
        staging.resize(needed, 0);
    }
    let algorithm = verify_image_signature(image, public_key, &mut staging)?;
    Ok(PqfoundryImageInfo {
        svn: header.svn(),
        image_size: header.image_size(),
        algorithm: algorithm_code(algorithm),
        reserved: [0; 3],
    })
}

// The C ABI entry points live in the single unsafe boundary module.
pub use crate::ffi::{pqfoundry_image_verify, pqfoundry_image_verify_signature};

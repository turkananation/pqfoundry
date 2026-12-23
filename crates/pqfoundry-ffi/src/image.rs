//! C ABI entry points for PQFW firmware image validation.
//!
//! Both functions validate the caller's pointer and length once at the
//! boundary, convert them into a bounded slice, and then delegate to
//! `pqfoundry-image`. No read happens outside the supplied buffers and every
//! failure is a typed [`PqfoundryError`]; nothing panics across the boundary.

use core::slice;

use pqfoundry_image::{
    HEADER_BYTES, ImageHeader, SIGNED_PREFIX_BYTES, SignatureAlgorithm, VerifiedImage,
    verify_image, verify_image_signature,
};
use pqfoundry_wire::{Error, Result};

use crate::error::{DETAIL_NULL_POINTER, PqfoundryError};
use crate::types::PqfoundryImageInfo;

/// The buffer length is not representable or not addressable.
const DETAIL_IMAGE_LEN: u32 = 0x1002;
/// The declared payload does not fit the supplied image buffer.
const DETAIL_IMAGE_BOUNDS: u32 = 0x1003;
/// The LMS/HSS staging length overflowed.
const DETAIL_STAGING: u32 = 0x1004;

/// Validates one PQFW image: header policy, payload bounds, signature-field
/// structure, payload hash and SVN floor.
///
/// `image_len` is both the readable length and the maximum accepted payload
/// size, so the header's `image_size` must describe bytes inside the buffer.
/// The cryptographic signature is not checked here; call
/// [`pqfoundry_image_verify_signature`] for that.
///
/// # Safety
///
/// `image` must be non-null and valid for reading `image_len` bytes. `out`
/// must be non-null, aligned, and valid for writing one
/// `pqfoundry_image_info_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_image_verify(
    image: *const u8,
    image_len: u32,
    expected_sku_mask: u32,
    svn_floor: u32,
    out: *mut PqfoundryImageInfo,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: image is valid for image_len bytes per the caller contract.
    let bytes = match unsafe { bounded_slice(image, image_len) } {
        Ok(bytes) => bytes,
        Err(error) => return PqfoundryError::from_error(error),
    };
    let result = verify_image(bytes, expected_sku_mask, svn_floor, image_len).map(info_from);
    // SAFETY: out is non-null and valid for one write per the caller contract.
    unsafe { write_info(result, out) }
}

/// Verifies the PQFW image signature over the signed header prefix and payload.
///
/// `public_key` is the PQCore-encoded verification key for the algorithm named
/// in the header. LMS/HSS staging is sized from the validated header, so the
/// caller supplies only the image and the key.
///
/// # Safety
///
/// `image` must be non-null and valid for reading `image_len` bytes.
/// `public_key` must be non-null and valid for reading `public_key_len` bytes.
/// `out` must be non-null, aligned, and valid for writing one
/// `pqfoundry_image_info_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_image_verify_signature(
    image: *const u8,
    image_len: u32,
    public_key: *const u8,
    public_key_len: u32,
    out: *mut PqfoundryImageInfo,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: image is valid for image_len bytes per the caller contract.
    let image = match unsafe { bounded_slice(image, image_len) } {
        Ok(image) => image,
        Err(error) => return PqfoundryError::from_error(error),
    };
    // SAFETY: public_key is valid for public_key_len bytes per the caller contract.
    let public_key = match unsafe { bounded_slice(public_key, public_key_len) } {
        Ok(public_key) => public_key,
        Err(error) => return PqfoundryError::from_error(error),
    };
    let result = verify_signature(image, public_key);
    // SAFETY: out is non-null and valid for one write per the caller contract.
    unsafe { write_info(result, out) }
}

/// # Safety
///
/// `pointer` must be non-null and valid for reading `length` bytes.
unsafe fn bounded_slice<'a>(pointer: *const u8, length: u32) -> Result<&'a [u8]> {
    if pointer.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_POINTER));
    }
    let length = usize::try_from(length).map_err(|_| Error::out_of_range(DETAIL_IMAGE_LEN))?;
    let addressable = usize::try_from(isize::MAX).unwrap_or(usize::MAX);
    if length > addressable {
        return Err(Error::out_of_range(DETAIL_IMAGE_LEN));
    }
    // SAFETY: pointer is non-null and valid for length bytes per the caller contract.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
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

/// # Safety
///
/// `out` must be non-null and valid for writing one [`PqfoundryImageInfo`].
unsafe fn write_info(
    result: Result<PqfoundryImageInfo>,
    out: *mut PqfoundryImageInfo,
) -> PqfoundryError {
    match result {
        Ok(info) => {
            // SAFETY: out is non-null and valid for one write per the caller contract.
            unsafe { out.write(info) };
            PqfoundryError::OK
        }
        Err(error) => PqfoundryError::from_error(error),
    }
}

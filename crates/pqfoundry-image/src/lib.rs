//! PQFW firmware image header parsing and validation.
//!
//! This mirrors the 256-byte header defined by PQFirmware's
//! `include/pqfw/boot/image_header.hpp`: big-endian integers, an image magic,
//! a header version, the anti-rollback SVN, the target SKU mask, the payload
//! size, the signature algorithm id, a SHA3-256 payload hash, a CRC-32C over
//! the first `0x38` bytes, and a 196-byte signature field.
//!
//! Validation is a pure policy decision over caller-supplied bytes. It is not
//! a silicon claim, and it does not verify the signature itself: the signature
//! field is only checked structurally (inline, or a `SIG1` descriptor with
//! bounds). Callers must still verify the signature before trusting an image.
//!
//! All fallible functions return the shared [`Error`] contract with a `0x07xx`
//! detail value identifying the failed check.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

use pqcore_hash::Sha3_256;
use pqfoundry_wire::crc32c::crc32c;
use pqfoundry_wire::{Error, Result};
use subtle::ConstantTimeEq;

/// Size of the PQFW image header in bytes.
pub const HEADER_BYTES: usize = 256;
/// Image magic at offset `0x00`: ASCII `PQFW`.
pub const IMAGE_MAGIC: u32 = 0x5051_4657;
/// The only supported header version.
pub const HEADER_VERSION: u32 = 1;
/// Length of the SHA3-256 payload hash.
pub const HASH_BYTES: usize = 32;
/// Size of the signature field inside the header.
pub const SIGNATURE_BYTES: usize = 196;
/// Size of the detached-signature descriptor.
pub const SIGNATURE_DESCRIPTOR_BYTES: usize = 36;
/// Descriptor magic: ASCII `SIG1`.
pub const SIGNATURE_DESCRIPTOR_MAGIC: u32 = 0x5349_4731;

const MAGIC_OFFSET: usize = 0x00;
const VERSION_OFFSET: usize = 0x04;
const SVN_OFFSET: usize = 0x08;
const SKU_OFFSET: usize = 0x0C;
const IMAGE_SIZE_OFFSET: usize = 0x10;
const SIG_ALGO_OFFSET: usize = 0x14;
const HASH_OFFSET: usize = 0x18;
const CRC_OFFSET: usize = 0x38;
const SIGNATURE_OFFSET: usize = 0x3C;

const DESCRIPTOR_ALGORITHM_OFFSET: usize = 4;
const DESCRIPTOR_SIGNATURE_OFFSET: usize = 8;
const DESCRIPTOR_LENGTH_OFFSET: usize = 12;
const DESCRIPTOR_RESERVED_OFFSET: usize = 16;
const DESCRIPTOR_RESERVED_WORDS: usize = 5;

// Compile-time layout assertions against the documented offsets.
const _: [(); HEADER_BYTES] = [(); SIGNATURE_OFFSET + SIGNATURE_BYTES];
const _: [(); CRC_OFFSET] = [(); HASH_OFFSET + HASH_BYTES];

const DETAIL_TRUNCATED: u32 = 0x0701;
const DETAIL_MAGIC: u32 = 0x0702;
const DETAIL_VERSION: u32 = 0x0703;
const DETAIL_IMAGE_SIZE: u32 = 0x0704;
const DETAIL_SKU: u32 = 0x0705;
const DETAIL_ALGORITHM: u32 = 0x0706;
const DETAIL_HEADER_CRC: u32 = 0x0707;
const DETAIL_PAYLOAD_BOUNDS: u32 = 0x0708;
const DETAIL_PAYLOAD_HASH: u32 = 0x0709;
const DETAIL_SVN: u32 = 0x070A;
const DETAIL_DESCRIPTOR: u32 = 0x070B;
const DETAIL_DESCRIPTOR_ALGORITHM: u32 = 0x070C;
const DETAIL_DESCRIPTOR_OFFSET: u32 = 0x070D;
const DETAIL_DESCRIPTOR_LENGTH: u32 = 0x070E;
const DETAIL_DESCRIPTOR_BOUNDS: u32 = 0x070F;
const DETAIL_HASH: u32 = 0x0710;

/// Signature algorithm identifier carried in the image header.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// ML-DSA-65.
    MlDsa65 = 1,
    /// ML-DSA-87.
    MlDsa87 = 2,
    /// Single-level LMS (RFC 8554).
    Lms = 3,
    /// Multi-level HSS (RFC 8554).
    Hss = 4,
}

impl SignatureAlgorithm {
    /// Decodes a header algorithm id, returning `None` when it is unknown.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::MlDsa65),
            2 => Some(Self::MlDsa87),
            3 => Some(Self::Lms),
            4 => Some(Self::Hss),
            _ => None,
        }
    }

    /// Returns the header algorithm id.
    pub const fn id(self) -> u32 {
        self as u32
    }
}

/// Parsed PQFW image header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageHeader {
    version: u32,
    svn: u32,
    sku_mask: u32,
    image_size: u32,
    algorithm: SignatureAlgorithm,
    image_hash: [u8; HASH_BYTES],
    header_crc32c: u32,
    signature: [u8; SIGNATURE_BYTES],
}

impl ImageHeader {
    /// Parses exactly the first 256 bytes of `bytes`.
    ///
    /// Extra bytes are the payload and are ignored here.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LengthMismatch`] for a short header,
    /// [`ErrorCode::InvalidArgument`] for a wrong magic, and
    /// [`ErrorCode::Unsupported`] for an unknown signature algorithm.
    ///
    /// [`ErrorCode::LengthMismatch`]: pqfoundry_wire::ErrorCode::LengthMismatch
    /// [`ErrorCode::InvalidArgument`]: pqfoundry_wire::ErrorCode::InvalidArgument
    /// [`ErrorCode::Unsupported`]: pqfoundry_wire::ErrorCode::Unsupported
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_BYTES {
            return Err(Error::length_mismatch(DETAIL_TRUNCATED));
        }
        let magic = read_u32(bytes, MAGIC_OFFSET)?;
        if magic != IMAGE_MAGIC {
            return Err(Error::invalid_argument(DETAIL_MAGIC));
        }
        let version = read_u32(bytes, VERSION_OFFSET)?;
        let svn = read_u32(bytes, SVN_OFFSET)?;
        let sku_mask = read_u32(bytes, SKU_OFFSET)?;
        let image_size = read_u32(bytes, IMAGE_SIZE_OFFSET)?;
        let algorithm_id = read_u32(bytes, SIG_ALGO_OFFSET)?;
        let algorithm = SignatureAlgorithm::from_id(algorithm_id)
            .ok_or(Error::unsupported(DETAIL_ALGORITHM))?;
        let image_hash = read_array::<HASH_BYTES>(bytes, HASH_OFFSET)?;
        let header_crc32c = read_u32(bytes, CRC_OFFSET)?;
        let signature = read_array::<SIGNATURE_BYTES>(bytes, SIGNATURE_OFFSET)?;
        Ok(Self {
            version,
            svn,
            sku_mask,
            image_size,
            algorithm,
            image_hash,
            header_crc32c,
            signature,
        })
    }

    /// Returns the header version.
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns the anti-rollback security version number.
    pub const fn svn(&self) -> u32 {
        self.svn
    }

    /// Returns the target SKU mask.
    pub const fn sku_mask(&self) -> u32 {
        self.sku_mask
    }

    /// Returns the payload size in bytes.
    pub const fn image_size(&self) -> u32 {
        self.image_size
    }

    /// Returns the signature algorithm.
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Returns the declared SHA3-256 payload hash.
    pub const fn image_hash(&self) -> &[u8; HASH_BYTES] {
        &self.image_hash
    }

    /// Returns the declared header CRC-32C.
    pub const fn header_crc32c(&self) -> u32 {
        self.header_crc32c
    }

    /// Checks header policy against the caller's SKU mask and size limit.
    ///
    /// `image` must be the same bytes [`parse`](Self::parse) read the header
    /// from; the CRC is recomputed over its first `0x38` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unsupported`] for an unknown header version,
    /// [`ErrorCode::OutOfRange`] for a zero or oversized image,
    /// [`ErrorCode::PolicyDenied`] when the SKU masks do not intersect, and
    /// [`ErrorCode::InvalidArgument`] for a header CRC mismatch.
    ///
    /// [`ErrorCode::Unsupported`]: pqfoundry_wire::ErrorCode::Unsupported
    /// [`ErrorCode::OutOfRange`]: pqfoundry_wire::ErrorCode::OutOfRange
    /// [`ErrorCode::PolicyDenied`]: pqfoundry_wire::ErrorCode::PolicyDenied
    /// [`ErrorCode::InvalidArgument`]: pqfoundry_wire::ErrorCode::InvalidArgument
    pub fn validate(
        &self,
        image: &[u8],
        expected_sku_mask: u32,
        max_image_size: u32,
    ) -> Result<()> {
        if self.version != HEADER_VERSION {
            return Err(Error::unsupported(DETAIL_VERSION));
        }
        if self.image_size == 0 || self.image_size > max_image_size {
            return Err(Error::out_of_range(DETAIL_IMAGE_SIZE));
        }
        if self.sku_mask & expected_sku_mask == 0 {
            return Err(Error::policy_denied(DETAIL_SKU));
        }
        let prefix = image
            .get(..CRC_OFFSET)
            .ok_or(Error::length_mismatch(DETAIL_TRUNCATED))?;
        if crc32c(prefix) != self.header_crc32c {
            return Err(Error::invalid_argument(DETAIL_HEADER_CRC));
        }
        Ok(())
    }
}

/// Outcome of a fully verified image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedImage {
    svn: u32,
    image_size: u32,
    algorithm: SignatureAlgorithm,
}

impl VerifiedImage {
    /// Returns the accepted security version number.
    pub const fn svn(&self) -> u32 {
        self.svn
    }

    /// Returns the validated payload size.
    pub const fn image_size(&self) -> u32 {
        self.image_size
    }

    /// Returns the validated signature algorithm.
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

/// Validates a complete PQFW image before any provisioning state is burned.
///
/// The checks are, in order: header parse (magic and algorithm), header policy
/// (version, bounded non-zero size, SKU mask, CRC-32C), payload bounds,
/// signature-field structure, SHA3-256 of the payload compared in constant
/// time, and finally the SVN against `svn_floor`.
///
/// The signature itself is not verified; `image` may carry an inline signature
/// field or a `SIG1` descriptor pointing at a detached signature that ends
/// exactly at the end of `image`.
///
/// # Errors
///
/// Returns a typed [`Error`] for the first failing check. A stale SVN is
/// [`ErrorCode::RollbackDetected`].
///
/// [`ErrorCode::RollbackDetected`]: pqfoundry_wire::ErrorCode::RollbackDetected
pub fn verify_image(
    image: &[u8],
    expected_sku_mask: u32,
    svn_floor: u32,
    max_image_size: u32,
) -> Result<VerifiedImage> {
    let header = ImageHeader::parse(image)?;
    header.validate(image, expected_sku_mask, max_image_size)?;
    let signed_bytes = signed_bytes(header.image_size)?;
    let payload = image
        .get(HEADER_BYTES..signed_bytes)
        .ok_or(Error::length_mismatch(DETAIL_PAYLOAD_BOUNDS))?;
    check_signature(image, &header, signed_bytes)?;
    verify_payload_hash(payload, &header.image_hash)?;
    if header.svn < svn_floor {
        return Err(Error::rollback_detected(DETAIL_SVN));
    }
    Ok(VerifiedImage {
        svn: header.svn,
        image_size: header.image_size,
        algorithm: header.algorithm,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SignatureDescriptor {
    algorithm: u32,
    signature_offset: u32,
    signature_length: u32,
}

impl SignatureDescriptor {
    fn parse(field: &[u8; SIGNATURE_BYTES]) -> Result<Self> {
        let magic = read_u32(field, 0)?;
        if magic != SIGNATURE_DESCRIPTOR_MAGIC {
            return Err(Error::invalid_argument(DETAIL_DESCRIPTOR));
        }
        let algorithm = read_u32(field, DESCRIPTOR_ALGORITHM_OFFSET)?;
        let signature_offset = read_u32(field, DESCRIPTOR_SIGNATURE_OFFSET)?;
        let signature_length = read_u32(field, DESCRIPTOR_LENGTH_OFFSET)?;
        for index in 0..DESCRIPTOR_RESERVED_WORDS {
            let offset = DESCRIPTOR_RESERVED_OFFSET.saturating_add(index.saturating_mul(4));
            if read_u32(field, offset)? != 0 {
                return Err(Error::invalid_argument(DETAIL_DESCRIPTOR));
            }
        }
        Ok(Self {
            algorithm,
            signature_offset,
            signature_length,
        })
    }
}

fn signed_bytes(image_size: u32) -> Result<usize> {
    let payload_bytes =
        usize::try_from(image_size).map_err(|_| Error::out_of_range(DETAIL_IMAGE_SIZE))?;
    HEADER_BYTES
        .checked_add(payload_bytes)
        .ok_or(Error::overflow(DETAIL_PAYLOAD_BOUNDS))
}

fn check_signature(image: &[u8], header: &ImageHeader, signed_bytes: usize) -> Result<()> {
    if image.len() == signed_bytes {
        return Ok(());
    }
    if image.len() < signed_bytes {
        return Err(Error::length_mismatch(DETAIL_PAYLOAD_BOUNDS));
    }
    let descriptor = SignatureDescriptor::parse(&header.signature)?;
    if descriptor.algorithm != header.algorithm.id() {
        return Err(Error::invalid_argument(DETAIL_DESCRIPTOR_ALGORITHM));
    }
    let expected_offset =
        u32::try_from(signed_bytes).map_err(|_| Error::overflow(DETAIL_DESCRIPTOR_OFFSET))?;
    if descriptor.signature_offset != expected_offset {
        return Err(Error::invalid_argument(DETAIL_DESCRIPTOR_OFFSET));
    }
    if descriptor.signature_length == 0 {
        return Err(Error::invalid_argument(DETAIL_DESCRIPTOR_LENGTH));
    }
    let signature_length = usize::try_from(descriptor.signature_length)
        .map_err(|_| Error::length_mismatch(DETAIL_DESCRIPTOR_BOUNDS))?;
    let end = signed_bytes
        .checked_add(signature_length)
        .ok_or(Error::overflow(DETAIL_DESCRIPTOR_BOUNDS))?;
    if end != image.len() {
        return Err(Error::length_mismatch(DETAIL_DESCRIPTOR_BOUNDS));
    }
    let _detached = image
        .get(signed_bytes..end)
        .ok_or(Error::length_mismatch(DETAIL_DESCRIPTOR_BOUNDS))?;
    Ok(())
}

fn verify_payload_hash(payload: &[u8], expected: &[u8; HASH_BYTES]) -> Result<()> {
    let mut hasher = Sha3_256::new().map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher
        .update(payload)
        .map_err(|_| Error::internal(DETAIL_HASH))?;
    let digest = hasher.digest().map_err(|_| Error::internal(DETAIL_HASH))?;
    if bool::from(digest.as_slice().ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err(Error::invalid_argument(DETAIL_PAYLOAD_HASH))
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let field = read_array::<4>(bytes, offset)?;
    Ok(u32::from_be_bytes(field))
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or(Error::length_mismatch(DETAIL_TRUNCATED))?;
    let field = bytes
        .get(offset..end)
        .ok_or(Error::length_mismatch(DETAIL_TRUNCATED))?;
    field
        .try_into()
        .map_err(|_| Error::length_mismatch(DETAIL_TRUNCATED))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqcore_hash::Sha3_256;
    use pqfoundry_wire::ErrorCode;
    use pqfoundry_wire::crc32c::crc32c;
    use std::vec::Vec;

    const PAYLOAD: &[u8] = b"synthetic pqfw payload for pqfoundry";
    const DETACHED: &[u8] = b"detached-signature-bytes";
    const SKU: u32 = 0b101;
    const MATCHING_SKU: u32 = 0b001;
    const SVN: u32 = 7;
    const MAX_IMAGE_SIZE: u32 = 4096;

    fn sha3(data: &[u8]) -> Result<[u8; HASH_BYTES]> {
        let mut hasher = Sha3_256::new().map_err(|_| Error::internal(DETAIL_HASH))?;
        hasher
            .update(data)
            .map_err(|_| Error::internal(DETAIL_HASH))?;
        hasher.digest().map_err(|_| Error::internal(DETAIL_HASH))
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        if let Some(field) = bytes.get_mut(offset..offset.saturating_add(4)) {
            field.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn put_bytes(bytes: &mut [u8], offset: usize, value: &[u8]) {
        if let Some(field) = bytes.get_mut(offset..offset.saturating_add(value.len())) {
            field.copy_from_slice(value);
        }
    }

    fn flip_byte(bytes: &mut [u8], offset: usize) {
        if let Some(byte) = bytes.get_mut(offset) {
            *byte ^= 0x01;
        }
    }

    fn refresh_crc(header: &mut [u8]) {
        let crc = header.get(..CRC_OFFSET).map(crc32c).unwrap_or_default();
        put_u32(header, CRC_OFFSET, crc);
    }

    fn header_with(
        version: u32,
        svn: u32,
        sku_mask: u32,
        image_size: u32,
        algorithm: u32,
        hash: &[u8; HASH_BYTES],
    ) -> [u8; HEADER_BYTES] {
        let mut header = [0_u8; HEADER_BYTES];
        put_u32(&mut header, MAGIC_OFFSET, IMAGE_MAGIC);
        put_u32(&mut header, VERSION_OFFSET, version);
        put_u32(&mut header, SVN_OFFSET, svn);
        put_u32(&mut header, SKU_OFFSET, sku_mask);
        put_u32(&mut header, IMAGE_SIZE_OFFSET, image_size);
        put_u32(&mut header, SIG_ALGO_OFFSET, algorithm);
        put_bytes(&mut header, HASH_OFFSET, hash);
        refresh_crc(&mut header);
        header
    }

    fn default_header(payload: &[u8]) -> Result<[u8; HEADER_BYTES]> {
        let image_size =
            u32::try_from(payload.len()).map_err(|_| Error::internal(DETAIL_IMAGE_SIZE))?;
        Ok(header_with(
            HEADER_VERSION,
            SVN,
            SKU,
            image_size,
            SignatureAlgorithm::MlDsa65.id(),
            &sha3(payload)?,
        ))
    }

    fn inline_image(payload: &[u8]) -> Result<Vec<u8>> {
        let header = default_header(payload)?;
        let mut image = Vec::from(header);
        image.extend_from_slice(payload);
        Ok(image)
    }

    fn detached_image(payload: &[u8], signature: &[u8]) -> Result<Vec<u8>> {
        let mut header = default_header(payload)?;
        let signed = HEADER_BYTES.saturating_add(payload.len());
        let offset =
            u32::try_from(signed).map_err(|_| Error::internal(DETAIL_DESCRIPTOR_OFFSET))?;
        let length = u32::try_from(signature.len())
            .map_err(|_| Error::internal(DETAIL_DESCRIPTOR_LENGTH))?;
        put_u32(&mut header, SIGNATURE_OFFSET, SIGNATURE_DESCRIPTOR_MAGIC);
        put_u32(
            &mut header,
            SIGNATURE_OFFSET + DESCRIPTOR_ALGORITHM_OFFSET,
            SignatureAlgorithm::MlDsa65.id(),
        );
        put_u32(
            &mut header,
            SIGNATURE_OFFSET + DESCRIPTOR_SIGNATURE_OFFSET,
            offset,
        );
        put_u32(
            &mut header,
            SIGNATURE_OFFSET + DESCRIPTOR_LENGTH_OFFSET,
            length,
        );
        let mut image = Vec::from(header);
        image.extend_from_slice(payload);
        image.extend_from_slice(signature);
        Ok(image)
    }

    fn expect_error(
        image: &[u8],
        expected_sku_mask: u32,
        svn_floor: u32,
        code: ErrorCode,
        detail: u32,
    ) -> Result<()> {
        match verify_image(image, expected_sku_mask, svn_floor, MAX_IMAGE_SIZE) {
            Ok(_) => Err(Error::internal(0xFFFF)),
            Err(error) => {
                assert_eq!(error.code(), code);
                assert_eq!(error.detail(), detail);
                Ok(())
            }
        }
    }

    #[test]
    fn valid_inline_image_verifies() -> Result<()> {
        let image = inline_image(PAYLOAD)?;
        let verified = verify_image(&image, MATCHING_SKU, SVN, MAX_IMAGE_SIZE)?;
        assert_eq!(verified.svn(), SVN);
        assert_eq!(
            verified.image_size(),
            u32::try_from(PAYLOAD.len()).map_err(|_| Error::internal(DETAIL_IMAGE_SIZE))?
        );
        assert_eq!(verified.algorithm(), SignatureAlgorithm::MlDsa65);
        assert_eq!(ImageHeader::parse(&image)?.image_hash(), &sha3(PAYLOAD)?);
        Ok(())
    }

    #[test]
    fn valid_detached_image_verifies() -> Result<()> {
        let image = detached_image(PAYLOAD, DETACHED)?;
        let verified = verify_image(&image, MATCHING_SKU, 0, MAX_IMAGE_SIZE)?;
        assert_eq!(verified.algorithm(), SignatureAlgorithm::MlDsa65);
        assert_eq!(verified.svn(), SVN);
        Ok(())
    }

    #[test]
    fn wrong_magic_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, MAGIC_OFFSET, IMAGE_MAGIC ^ 1);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_MAGIC,
        )
    }

    #[test]
    fn unsupported_header_version_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, VERSION_OFFSET, HEADER_VERSION + 1);
        refresh_crc(&mut image);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::Unsupported,
            DETAIL_VERSION,
        )
    }

    #[test]
    fn sku_mismatch_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, SKU_OFFSET, 0b010);
        refresh_crc(&mut image);
        expect_error(&image, MATCHING_SKU, 0, ErrorCode::PolicyDenied, DETAIL_SKU)
    }

    #[test]
    fn zero_and_oversized_image_size_are_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, IMAGE_SIZE_OFFSET, 0);
        refresh_crc(&mut image);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::OutOfRange,
            DETAIL_IMAGE_SIZE,
        )?;

        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, IMAGE_SIZE_OFFSET, MAX_IMAGE_SIZE + 1);
        refresh_crc(&mut image);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::OutOfRange,
            DETAIL_IMAGE_SIZE,
        )
    }

    #[test]
    fn unknown_algorithm_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        put_u32(&mut image, SIG_ALGO_OFFSET, 9);
        refresh_crc(&mut image);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::Unsupported,
            DETAIL_ALGORITHM,
        )
    }

    #[test]
    fn header_crc_mismatch_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        flip_byte(&mut image, CRC_OFFSET);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_HEADER_CRC,
        )
    }

    #[test]
    fn payload_hash_mismatch_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        flip_byte(&mut image, HASH_OFFSET);
        refresh_crc(&mut image);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_PAYLOAD_HASH,
        )
    }

    #[test]
    fn truncated_header_is_rejected() -> Result<()> {
        let image = [0_u8; 16];
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::LengthMismatch,
            DETAIL_TRUNCATED,
        )
    }

    #[test]
    fn truncated_payload_is_rejected() -> Result<()> {
        let mut image = inline_image(PAYLOAD)?;
        image.truncate(image.len().saturating_sub(1));
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::LengthMismatch,
            DETAIL_PAYLOAD_BOUNDS,
        )
    }

    #[test]
    fn stale_svn_is_rejected() -> Result<()> {
        let image = inline_image(PAYLOAD)?;
        expect_error(
            &image,
            MATCHING_SKU,
            SVN + 1,
            ErrorCode::RollbackDetected,
            DETAIL_SVN,
        )?;
        verify_image(&image, MATCHING_SKU, SVN, MAX_IMAGE_SIZE)?;
        Ok(())
    }

    #[test]
    fn descriptor_magic_and_reserved_words_are_rejected() -> Result<()> {
        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(&mut image, SIGNATURE_OFFSET, SIGNATURE_DESCRIPTOR_MAGIC ^ 1);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR,
        )?;

        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(&mut image, SIGNATURE_OFFSET + DESCRIPTOR_RESERVED_OFFSET, 1);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR,
        )
    }

    #[test]
    fn descriptor_algorithm_offset_and_length_are_rejected() -> Result<()> {
        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(
            &mut image,
            SIGNATURE_OFFSET + DESCRIPTOR_ALGORITHM_OFFSET,
            SignatureAlgorithm::Lms.id(),
        );
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR_ALGORITHM,
        )?;

        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(
            &mut image,
            SIGNATURE_OFFSET + DESCRIPTOR_SIGNATURE_OFFSET,
            0,
        );
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR_OFFSET,
        )?;

        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(&mut image, SIGNATURE_OFFSET + DESCRIPTOR_LENGTH_OFFSET, 0);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR_LENGTH,
        )
    }

    #[test]
    fn descriptor_bounds_are_enforced() -> Result<()> {
        let mut image = detached_image(PAYLOAD, DETACHED)?;
        put_u32(
            &mut image,
            SIGNATURE_OFFSET + DESCRIPTOR_LENGTH_OFFSET,
            u32::try_from(DETACHED.len() + 1).map_err(|_| Error::internal(1))?,
        );
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::LengthMismatch,
            DETAIL_DESCRIPTOR_BOUNDS,
        )?;

        let mut image = inline_image(PAYLOAD)?;
        image.extend_from_slice(DETACHED);
        expect_error(
            &image,
            MATCHING_SKU,
            0,
            ErrorCode::InvalidArgument,
            DETAIL_DESCRIPTOR,
        )
    }

    #[test]
    fn payload_hash_matches_pqcore_hash_directly() -> Result<()> {
        let image = inline_image(PAYLOAD)?;
        let header = ImageHeader::parse(&image)?;
        let mut hasher = Sha3_256::new().map_err(|_| Error::internal(DETAIL_HASH))?;
        hasher
            .update(PAYLOAD)
            .map_err(|_| Error::internal(DETAIL_HASH))?;
        let expected = hasher.digest().map_err(|_| Error::internal(DETAIL_HASH))?;
        assert_eq!(header.image_hash(), &expected);
        verify_image(&image, MATCHING_SKU, 0, MAX_IMAGE_SIZE)?;
        Ok(())
    }
}

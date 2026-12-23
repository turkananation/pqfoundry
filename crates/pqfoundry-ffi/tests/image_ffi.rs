//! C ABI tests for PQFW image validation and signature verification.
//!
//! The vectors are the same real constructs as the `pqfoundry-image` unit
//! tests: a synthetic PQFW header plus genuine ML-DSA-65/87 and LMS/HSS
//! signatures from the PQCore path crates.

use pqcore_hash::Sha3_256;
use pqcore_lms::hss::{self as pq_hss, HssSpec, MAX_LEVELS};
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms as pq_lms;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_mldsa::{MlDsa65, MlDsa65Signature, MlDsa87, MlDsa87Signature};
use pqcore_types::traits::Rbg;
use pqfoundry_ffi::error::{
    PQFOUNDRY_AUTHENTICATION_FAILED, PQFOUNDRY_INVALID_ARGUMENT, PQFOUNDRY_LENGTH_MISMATCH,
    PQFOUNDRY_OK, PQFOUNDRY_OUT_OF_RANGE, PQFOUNDRY_POLICY_DENIED, PQFOUNDRY_ROLLBACK_DETECTED,
    PqfoundryError,
};
use pqfoundry_ffi::image::{pqfoundry_image_verify, pqfoundry_image_verify_signature};
use pqfoundry_ffi::types::PqfoundryImageInfo;
use pqfoundry_image::{HASH_BYTES, HEADER_BYTES, HEADER_VERSION, IMAGE_MAGIC, SIGNED_PREFIX_BYTES};
use pqfoundry_wire::crc32c::crc32c;
use pqfoundry_wire::{Error, Result};
use std::sync::OnceLock;
use std::vec::Vec;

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

// Detail values owned by `pqfoundry-image` (0x07xx) and this C ABI (0x10xx).
const DETAIL_TRUNCATED: u32 = 0x0701;
const DETAIL_MAGIC: u32 = 0x0702;
const DETAIL_IMAGE_SIZE: u32 = 0x0704;
const DETAIL_SKU: u32 = 0x0705;
const DETAIL_PAYLOAD_BOUNDS: u32 = 0x0708;
const DETAIL_SVN: u32 = 0x070A;
const DETAIL_SIGNATURE: u32 = 0x0711;
const DETAIL_SIGNATURE_LENGTH: u32 = 0x0712;
const DETAIL_NULL_POINTER: u32 = 0x1001;
const DETAIL_IMAGE_BOUNDS: u32 = 0x1003;

const PAYLOAD: &[u8] = b"synthetic pqfw payload for pqfoundry";
const SKU: u32 = 0b101;
const MATCHING_SKU: u32 = 0b001;
const SVN: u32 = 7;

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn sentinel_info() -> PqfoundryImageInfo {
    PqfoundryImageInfo {
        svn: u32::MAX,
        image_size: u32::MAX,
        algorithm: 0xFF,
        reserved: [0xAA; 3],
    }
}

fn verify(image: &[u8], sku: u32, floor: u32) -> (PqfoundryError, PqfoundryImageInfo) {
    let mut info = sentinel_info();
    // SAFETY: `image` is a live slice and `info` is writable for one value.
    let error = unsafe {
        pqfoundry_image_verify(image.as_ptr(), to_u32(image.len()), sku, floor, &mut info)
    };
    (error, info)
}

fn verify_signature(image: &[u8], key: &[u8]) -> (PqfoundryError, PqfoundryImageInfo) {
    let mut info = sentinel_info();
    // SAFETY: `image` and `key` are live slices and `info` is writable.
    let error = unsafe {
        pqfoundry_image_verify_signature(
            image.as_ptr(),
            to_u32(image.len()),
            key.as_ptr(),
            to_u32(key.len()),
            &mut info,
        )
    };
    (error, info)
}

fn expect_verify_error(image: &[u8], sku: u32, floor: u32, code: i32, detail: u32) {
    let (error, info) = verify(image, sku, floor);
    assert_eq!((error.code, error.detail), (code, detail));
    assert_eq!(info, sentinel_info(), "error must not write an output");
}

fn expect_signature_error(image: &[u8], key: &[u8], code: i32, detail: u32) {
    let (error, info) = verify_signature(image, key);
    assert_eq!((error.code, error.detail), (code, detail));
    assert_eq!(info, sentinel_info(), "error must not write an output");
}

fn sha3(data: &[u8]) -> Result<[u8; HASH_BYTES]> {
    let mut hasher = Sha3_256::new().map_err(|_| Error::internal(1))?;
    hasher.update(data).map_err(|_| Error::internal(1))?;
    hasher.digest().map_err(|_| Error::internal(1))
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

fn header_for(
    payload: &[u8],
    algorithm: pqfoundry_image::SignatureAlgorithm,
) -> Result<[u8; HEADER_BYTES]> {
    let image_size = to_u32(payload.len());
    let mut header = [0_u8; HEADER_BYTES];
    put_u32(&mut header, MAGIC_OFFSET, IMAGE_MAGIC);
    put_u32(&mut header, VERSION_OFFSET, HEADER_VERSION);
    put_u32(&mut header, SVN_OFFSET, SVN);
    put_u32(&mut header, SKU_OFFSET, SKU);
    put_u32(&mut header, IMAGE_SIZE_OFFSET, image_size);
    put_u32(&mut header, SIG_ALGO_OFFSET, algorithm.id());
    put_bytes(&mut header, HASH_OFFSET, &sha3(payload)?);
    refresh_crc(&mut header);
    Ok(header)
}

fn inline_image(payload: &[u8]) -> Result<Vec<u8>> {
    let header = header_for(payload, pqfoundry_image::SignatureAlgorithm::MlDsa65)?;
    let mut image = Vec::from(header);
    image.extend_from_slice(payload);
    Ok(image)
}

fn detached_image_for(
    payload: &[u8],
    algorithm: pqfoundry_image::SignatureAlgorithm,
    signature: &[u8],
) -> Result<Vec<u8>> {
    let mut header = header_for(payload, algorithm)?;
    let signed = HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(Error::internal(1))?;
    let offset = to_u32(signed);
    let length = to_u32(signature.len());
    put_u32(
        &mut header,
        SIGNATURE_OFFSET,
        pqfoundry_image::SIGNATURE_DESCRIPTOR_MAGIC,
    );
    put_u32(
        &mut header,
        SIGNATURE_OFFSET + DESCRIPTOR_ALGORITHM_OFFSET,
        algorithm.id(),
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

fn signed_message(header: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let prefix = header
        .get(..SIGNED_PREFIX_BYTES)
        .ok_or(Error::internal(1))?;
    let mut message = Vec::new();
    message.extend_from_slice(prefix);
    message.extend_from_slice(payload);
    Ok(message)
}

struct SignedFixture {
    public_key: Vec<u8>,
    image: Vec<u8>,
}

const MLDSA_SEED: [u8; 32] = [0x42; 32];
const MLDSA_RND: [u8; 32] = [0x24; 32];

fn mldsa65_fixture() -> Result<&'static SignedFixture> {
    static FIXTURE: OnceLock<Result<SignedFixture>> = OnceLock::new();
    match FIXTURE.get_or_init(build_mldsa65_fixture) {
        Ok(fixture) => Ok(fixture),
        Err(error) => Err(*error),
    }
}

fn mldsa87_fixture() -> Result<&'static SignedFixture> {
    static FIXTURE: OnceLock<Result<SignedFixture>> = OnceLock::new();
    match FIXTURE.get_or_init(build_mldsa87_fixture) {
        Ok(fixture) => Ok(fixture),
        Err(error) => Err(*error),
    }
}

fn build_mldsa65_fixture() -> Result<SignedFixture> {
    let (public_key, secret_key) = MlDsa65::keygen_derand(&MLDSA_SEED).map_err(map_pqcore_error)?;
    let header = header_for(PAYLOAD, pqfoundry_image::SignatureAlgorithm::MlDsa65)?;
    let prefix = header
        .get(..SIGNED_PREFIX_BYTES)
        .ok_or(Error::internal(1))?;
    let mut signature = MlDsa65Signature::zeroed();
    MlDsa65::sign(&secret_key, PAYLOAD, prefix, &MLDSA_RND, &mut signature)
        .map_err(map_pqcore_error)?;
    let image = detached_image_for(
        PAYLOAD,
        pqfoundry_image::SignatureAlgorithm::MlDsa65,
        signature.as_bytes(),
    )?;
    Ok(SignedFixture {
        public_key: Vec::from(public_key.as_bytes()),
        image,
    })
}

fn build_mldsa87_fixture() -> Result<SignedFixture> {
    let (public_key, secret_key) = MlDsa87::keygen_derand(&MLDSA_SEED).map_err(map_pqcore_error)?;
    let header = header_for(PAYLOAD, pqfoundry_image::SignatureAlgorithm::MlDsa87)?;
    let prefix = header
        .get(..SIGNED_PREFIX_BYTES)
        .ok_or(Error::internal(1))?;
    let mut signature = MlDsa87Signature::zeroed();
    MlDsa87::sign(&secret_key, PAYLOAD, prefix, &MLDSA_RND, &mut signature)
        .map_err(map_pqcore_error)?;
    let image = detached_image_for(
        PAYLOAD,
        pqfoundry_image::SignatureAlgorithm::MlDsa87,
        signature.as_bytes(),
    )?;
    Ok(SignedFixture {
        public_key: Vec::from(public_key.as_bytes()),
        image,
    })
}

const LMS_ID: [u8; 16] = [0x11; 16];
const LMS_SEED: [u8; 32] = [0x22; 32];
const LMS_RANDOMIZER: [u8; 32] = [0x33; 32];

fn lms_spec() -> LmsSpec {
    LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 1),
        ots_typecode: 0x01,
        lms_typecode: 0x05,
        height: 5,
    }
}

fn build_lms_fixture() -> Result<SignedFixture> {
    let kernel = PortableLmsKernel::new();
    let spec = lms_spec();
    let key_bytes = 24_usize
        .checked_add(spec.ots.n())
        .ok_or(Error::internal(1))?;
    let mut public_key = vec![0_u8; key_bytes];
    pq_lms::encode_public_key(&kernel, spec, &LMS_ID, &LMS_SEED, &mut public_key)
        .map_err(map_pqcore_error)?;
    let header = header_for(PAYLOAD, pqfoundry_image::SignatureAlgorithm::Lms)?;
    let message = signed_message(&header, PAYLOAD)?;
    let mut signature = vec![0_u8; pq_lms::tree_params(spec).signature_bytes()];
    pq_lms::sign(
        &kernel,
        spec,
        &LMS_ID,
        &LMS_SEED,
        0,
        &LMS_RANDOMIZER,
        &message,
        &mut signature,
    )
    .map_err(map_pqcore_error)?;
    let image = detached_image_for(
        PAYLOAD,
        pqfoundry_image::SignatureAlgorithm::Lms,
        &signature,
    )?;
    Ok(SignedFixture { public_key, image })
}

struct CountingRbg(u8);

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> pqcore_types::Result<()> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

fn hss_spec() -> Result<HssSpec> {
    let level = lms_spec();
    HssSpec::new(&[level; 2]).map_err(map_pqcore_error)
}

fn hss_fixture() -> Result<SignedFixture> {
    let kernel = PortableLmsKernel::new();
    let spec = hss_spec()?;
    let mut ids = [[0_u8; 16]; MAX_LEVELS];
    let mut seeds = [[0_u8; 32]; MAX_LEVELS];
    for (index, (id, seed)) in ids.iter_mut().zip(seeds.iter_mut()).enumerate() {
        let marker = u8::try_from(index).unwrap_or(0).wrapping_add(1);
        if let Some(first) = id.get_mut(0) {
            *first = marker;
        }
        if let Some(first) = seed.get_mut(0) {
            *first = marker.wrapping_add(0x40);
        }
    }
    let top_id = ids.first().ok_or(Error::internal(1))?;
    let top_seed = seeds.first().ok_or(Error::internal(1))?;
    let mut public_key = vec![0_u8; spec.public_key_bytes().map_err(map_pqcore_error)?];
    pq_hss::public_key(&kernel, &spec, top_id, top_seed, &mut public_key)
        .map_err(map_pqcore_error)?;
    let mut seed_refs: [&[u8]; MAX_LEVELS] = [&[]; MAX_LEVELS];
    for (slot, seed) in seed_refs.iter_mut().zip(seeds.iter()) {
        *slot = seed;
    }
    let index = [0_u32; MAX_LEVELS];
    let header = header_for(PAYLOAD, pqfoundry_image::SignatureAlgorithm::Hss)?;
    let message = signed_message(&header, PAYLOAD)?;
    let mut signature = vec![0_u8; pq_hss::signature_bytes(&spec).map_err(map_pqcore_error)?];
    pq_hss::sign(
        &kernel,
        &spec,
        &ids,
        &seed_refs,
        &index,
        &mut CountingRbg(0),
        &message,
        &mut signature,
    )
    .map_err(map_pqcore_error)?;
    let image = detached_image_for(
        PAYLOAD,
        pqfoundry_image::SignatureAlgorithm::Hss,
        &signature,
    )?;
    Ok(SignedFixture { public_key, image })
}

fn map_pqcore_error(error: pqcore_types::Error) -> Error {
    match error.code() {
        pqcore_types::ErrorCode::AuthenticationFailed => {
            Error::authentication_failed(DETAIL_SIGNATURE)
        }
        pqcore_types::ErrorCode::InvalidLength => Error::length_mismatch(DETAIL_SIGNATURE_LENGTH),
        _ => Error::internal(1),
    }
}

#[test]
fn valid_inline_image_reports_header_fields() -> Result<()> {
    let image = inline_image(PAYLOAD)?;
    let (error, info) = verify(&image, MATCHING_SKU, SVN);
    assert_eq!((error.code, error.detail), (PQFOUNDRY_OK, 0));
    assert_eq!(info.svn, SVN);
    assert_eq!(info.image_size, to_u32(PAYLOAD.len()));
    assert_eq!(info.algorithm, 1);
    assert_eq!(info.reserved, [0; 3]);
    Ok(())
}

#[test]
fn truncated_header_and_payload_are_rejected() -> Result<()> {
    expect_verify_error(
        &[0_u8; 16],
        MATCHING_SKU,
        0,
        PQFOUNDRY_LENGTH_MISMATCH,
        DETAIL_TRUNCATED,
    );
    let mut image = inline_image(PAYLOAD)?;
    image.truncate(image.len().saturating_sub(1));
    expect_verify_error(
        &image,
        MATCHING_SKU,
        0,
        PQFOUNDRY_LENGTH_MISMATCH,
        DETAIL_PAYLOAD_BOUNDS,
    );
    Ok(())
}

#[test]
fn bad_magic_and_sku_are_rejected() -> Result<()> {
    let mut image = inline_image(PAYLOAD)?;
    put_u32(&mut image, MAGIC_OFFSET, IMAGE_MAGIC ^ 1);
    expect_verify_error(
        &image,
        MATCHING_SKU,
        0,
        PQFOUNDRY_INVALID_ARGUMENT,
        DETAIL_MAGIC,
    );
    let mut image = inline_image(PAYLOAD)?;
    put_u32(&mut image, SKU_OFFSET, 0b010);
    refresh_crc(&mut image);
    expect_verify_error(&image, MATCHING_SKU, 0, PQFOUNDRY_POLICY_DENIED, DETAIL_SKU);
    Ok(())
}

#[test]
fn oversized_and_zero_image_size_are_rejected() -> Result<()> {
    let mut image = inline_image(PAYLOAD)?;
    let oversized = to_u32(image.len()).saturating_add(1);
    put_u32(&mut image, IMAGE_SIZE_OFFSET, oversized);
    refresh_crc(&mut image);
    expect_verify_error(
        &image,
        MATCHING_SKU,
        0,
        PQFOUNDRY_OUT_OF_RANGE,
        DETAIL_IMAGE_SIZE,
    );
    let mut image = inline_image(PAYLOAD)?;
    put_u32(&mut image, IMAGE_SIZE_OFFSET, 0);
    refresh_crc(&mut image);
    expect_verify_error(
        &image,
        MATCHING_SKU,
        0,
        PQFOUNDRY_OUT_OF_RANGE,
        DETAIL_IMAGE_SIZE,
    );
    Ok(())
}

#[test]
fn stale_svn_is_rejected() -> Result<()> {
    let image = inline_image(PAYLOAD)?;
    expect_verify_error(
        &image,
        MATCHING_SKU,
        SVN + 1,
        PQFOUNDRY_ROLLBACK_DETECTED,
        DETAIL_SVN,
    );
    let (error, _) = verify(&image, MATCHING_SKU, SVN);
    assert_eq!(error.code, PQFOUNDRY_OK);
    Ok(())
}

#[test]
fn null_image_and_null_out_are_rejected() {
    let mut info = sentinel_info();
    // SAFETY: a null image pointer is explicitly part of the tested contract.
    let error = unsafe { pqfoundry_image_verify(core::ptr::null(), 0, 0, 0, &mut info) };
    assert_eq!(
        (error.code, error.detail),
        (PQFOUNDRY_INVALID_ARGUMENT, DETAIL_NULL_POINTER)
    );
    let image = [0_u8; 4];
    // SAFETY: a null output pointer is explicitly part of the tested contract.
    let error = unsafe { pqfoundry_image_verify(image.as_ptr(), 4, 0, 0, core::ptr::null_mut()) };
    assert_eq!(
        (error.code, error.detail),
        (PQFOUNDRY_INVALID_ARGUMENT, DETAIL_NULL_POINTER)
    );
}

#[test]
fn mldsa65_and_mldsa87_signed_images_verify() -> Result<()> {
    let fixture = mldsa65_fixture()?;
    let (error, info) = verify_signature(&fixture.image, &fixture.public_key);
    assert_eq!((error.code, error.detail), (PQFOUNDRY_OK, 0));
    assert_eq!(info.algorithm, 1);
    let fixture = mldsa87_fixture()?;
    let (error, info) = verify_signature(&fixture.image, &fixture.public_key);
    assert_eq!((error.code, error.detail), (PQFOUNDRY_OK, 0));
    assert_eq!(info.algorithm, 2);
    Ok(())
}

#[test]
fn lms_and_hss_signed_images_verify() -> Result<()> {
    let fixture = build_lms_fixture()?;
    let (error, info) = verify_signature(&fixture.image, &fixture.public_key);
    assert_eq!((error.code, error.detail), (PQFOUNDRY_OK, 0));
    assert_eq!(info.algorithm, 3);
    let fixture = hss_fixture()?;
    let (error, info) = verify_signature(&fixture.image, &fixture.public_key);
    assert_eq!((error.code, error.detail), (PQFOUNDRY_OK, 0));
    assert_eq!(info.algorithm, 4);
    Ok(())
}

#[test]
fn tampered_signature_and_payload_are_rejected() -> Result<()> {
    let fixture = mldsa65_fixture()?;
    let mut image = fixture.image.clone();
    let signature_start = HEADER_BYTES
        .checked_add(PAYLOAD.len())
        .ok_or(Error::internal(1))?;
    flip_byte(&mut image, signature_start);
    expect_signature_error(
        &image,
        &fixture.public_key,
        PQFOUNDRY_AUTHENTICATION_FAILED,
        DETAIL_SIGNATURE,
    );
    let mut image = fixture.image.clone();
    flip_byte(&mut image, HEADER_BYTES);
    expect_signature_error(
        &image,
        &fixture.public_key,
        PQFOUNDRY_AUTHENTICATION_FAILED,
        DETAIL_SIGNATURE,
    );
    Ok(())
}

#[test]
fn wrong_public_key_length_is_rejected() -> Result<()> {
    let fixture = mldsa65_fixture()?;
    let short = fixture
        .public_key
        .len()
        .checked_sub(1)
        .ok_or(Error::internal(1))?;
    let truncated_key = fixture.public_key.get(..short).ok_or(Error::internal(1))?;
    expect_signature_error(
        &fixture.image,
        truncated_key,
        PQFOUNDRY_LENGTH_MISMATCH,
        DETAIL_SIGNATURE_LENGTH,
    );
    Ok(())
}

#[test]
fn signature_null_pointers_and_short_buffers_are_rejected() -> Result<()> {
    let mut info = sentinel_info();
    let key = [0_u8; 4];
    // SAFETY: null pointers are explicitly part of the tested contract.
    let error = unsafe {
        pqfoundry_image_verify_signature(core::ptr::null(), 0, key.as_ptr(), 4, &mut info)
    };
    assert_eq!(
        (error.code, error.detail),
        (PQFOUNDRY_INVALID_ARGUMENT, DETAIL_NULL_POINTER)
    );
    // SAFETY: null pointers are explicitly part of the tested contract.
    let error = unsafe {
        pqfoundry_image_verify_signature(key.as_ptr(), 4, core::ptr::null(), 0, &mut info)
    };
    assert_eq!(
        (error.code, error.detail),
        (PQFOUNDRY_INVALID_ARGUMENT, DETAIL_NULL_POINTER)
    );
    // SAFETY: null pointers are explicitly part of the tested contract.
    let error = unsafe {
        pqfoundry_image_verify_signature(key.as_ptr(), 4, key.as_ptr(), 4, core::ptr::null_mut())
    };
    assert_eq!(
        (error.code, error.detail),
        (PQFOUNDRY_INVALID_ARGUMENT, DETAIL_NULL_POINTER)
    );

    expect_signature_error(
        &[0_u8; 16],
        &key,
        PQFOUNDRY_LENGTH_MISMATCH,
        DETAIL_TRUNCATED,
    );
    let image = inline_image(PAYLOAD)?;
    let mut short_image = image.clone();
    short_image.truncate(HEADER_BYTES);
    expect_signature_error(
        &short_image,
        &key,
        PQFOUNDRY_LENGTH_MISMATCH,
        DETAIL_IMAGE_BOUNDS,
    );
    Ok(())
}

//! C ABI entry points.
//!
//! Every raw-pointer entry point is `unsafe` on the Rust side and documents
//! its pointer contract. Each `unsafe` block performs exactly one operation.

use core::ffi::c_void;
use core::slice;

use pqfoundry_ceremony::approval::{ApprovalRole, ApprovalVerifier, Decision, SignerId};
use pqfoundry_ceremony::coordinator::CeremonyCoordinator;
use pqfoundry_ceremony::policy::CeremonyPolicy;
use pqfoundry_ceremony::quorum::QuorumPolicy;
use pqfoundry_ceremony::transcript::{DIGEST_BYTES, Transcript};
use pqfoundry_wire::{Error, Result};

use crate::error::{DETAIL_NULL_POINTER, PqfoundryError};
use crate::handle::{self, with_entry};
use crate::image::{DETAIL_IMAGE_LEN, verify_image_info, verify_signature_info};
use crate::types::{
    PQFOUNDRY_ABI_VERSION, PqfoundryApproval, PqfoundryCeremony, PqfoundryCeremonyOutcome,
    PqfoundryImageInfo, PqfoundryQuorumPolicy,
};

fn to_c(result: Result<()>) -> PqfoundryError {
    match result {
        Ok(()) => PqfoundryError::OK,
        Err(error) => PqfoundryError::from_error(error),
    }
}

/// # Safety
///
/// `out` must be non-null and valid for writing one `T`.
unsafe fn write_result<T>(result: Result<T>, out: *mut T) -> PqfoundryError {
    match result {
        Ok(value) => {
            // SAFETY: the caller guarantees that `out` is valid for one write.
            unsafe { out.write(value) };
            PqfoundryError::OK
        }
        Err(error) => PqfoundryError::from_error(error),
    }
}

/// # Safety
///
/// `out` must be non-null and valid for `DIGEST_BYTES` writes.
unsafe fn write_digest(out: *mut u8, digest: &[u8; DIGEST_BYTES]) -> PqfoundryError {
    // SAFETY: the caller guarantees the output buffer.
    let target = unsafe { core::slice::from_raw_parts_mut(out, DIGEST_BYTES) };
    target.copy_from_slice(digest);
    PqfoundryError::OK
}

fn build_coordinator(threshold: u8, total: u8, max_rejections: u8) -> Result<CeremonyCoordinator> {
    let quorum = QuorumPolicy::new(threshold, total)?;
    let policy = CeremonyPolicy::new(quorum, max_rejections);
    let mut transcript = Transcript::new(b"PQFoundry ATE ceremony")?;
    transcript.append(&[threshold])?;
    transcript.append(&[total])?;
    transcript.append(&[max_rejections])?;
    CeremonyCoordinator::new(transcript, policy)
}

/// C attestation-verification callback.
///
/// The callback receives the signer ID, role, decision, transcript digest, and
/// opaque attestation. A return value of zero means the attestation is valid.
///
/// # Safety
///
/// Must be a valid function pointer. The pointer arguments reference live
/// buffers for the duration of the call, and `context` is forwarded unchanged.
pub type PqfoundryVerifyFn = unsafe extern "C" fn(
    context: *mut c_void,
    signer_id: *const u8,
    role: u8,
    decision: u8,
    transcript_digest: *const u8,
    attestation: *const u8,
) -> i32;

/// ATE attestation verifier passed to the finalize entry point.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqfoundryVerifier {
    /// Verification callback; must be a valid function pointer.
    pub verify: PqfoundryVerifyFn,
    /// Opaque context forwarded to the callback; may be null.
    pub context: *mut c_void,
}

const _: () =
    assert!(core::mem::size_of::<PqfoundryVerifier>() == 2 * core::mem::size_of::<usize>());
const _: () =
    assert!(core::mem::offset_of!(PqfoundryVerifier, context) == core::mem::size_of::<usize>());

struct CallbackVerifier {
    callback: PqfoundryVerifyFn,
    context: *mut c_void,
}

impl ApprovalVerifier for CallbackVerifier {
    fn verify(
        &self,
        signer: &SignerId,
        role: ApprovalRole,
        decision: Decision,
        transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; 64],
    ) -> Result<()> {
        // SAFETY: the callback is a valid function pointer supplied by the caller;
        // every pointer references a live buffer for the duration of the call, and
        // `context` is forwarded unchanged.
        let status = unsafe {
            (self.callback)(
                self.context,
                signer.as_bytes().as_ptr(),
                role.raw(),
                decision.raw(),
                transcript_digest.as_ptr(),
                attestation.as_ptr(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(Error::authentication_failed(0))
        }
    }
}

/// Returns the ABI version implemented by this library.
#[unsafe(no_mangle)]
pub extern "C" fn pqfoundry_abi_version() -> u32 {
    PQFOUNDRY_ABI_VERSION
}

/// Creates a ceremony and writes its handle to `out`.
///
/// # Safety
///
/// `out` must be non-null, aligned, and valid for writing one
/// `pqfoundry_ceremony_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_create(
    threshold: u8,
    total: u8,
    max_rejections: u8,
    out: *mut PqfoundryCeremony,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let result = build_coordinator(threshold, total, max_rejections).and_then(handle::create);
    // SAFETY: `out` was checked non-null and is valid for one write per the C
    // contract.
    unsafe { write_result(result, out) }
}

/// Destroys a ceremony handle.
///
/// Returns an invalid-argument error for a stale, forged, or already destroyed
/// handle.
#[unsafe(no_mangle)]
pub extern "C" fn pqfoundry_ceremony_destroy(handle: PqfoundryCeremony) -> PqfoundryError {
    to_c(handle::destroy(handle))
}

/// Starts collecting approvals.
#[unsafe(no_mangle)]
pub extern "C" fn pqfoundry_ceremony_begin(handle: PqfoundryCeremony) -> PqfoundryError {
    to_c(with_entry(handle, |entry| entry.coordinator.begin()))
}

/// Reads the ceremony state constant.
///
/// # Safety
///
/// `out` must be non-null, aligned, and valid for writing one `uint8_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_state(
    handle: PqfoundryCeremony,
    out: *mut u8,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `out` was checked non-null and is valid for one write per the C
    // contract.
    unsafe {
        write_result(
            with_entry(handle, |entry| Ok(entry.coordinator.state() as u8)),
            out,
        )
    }
}

/// Writes the 32-byte ceremony transcript digest.
///
/// # Safety
///
/// `out` must be non-null and valid for 32 writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_transcript_digest(
    handle: PqfoundryCeremony,
    out: *mut u8,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let digest = match with_entry(handle, |entry| Ok(entry.coordinator.transcript().digest())) {
        Ok(digest) => digest,
        Err(error) => return PqfoundryError::from_error(error),
    };
    // SAFETY: `out` is non-null and valid for 32 writes per the C contract.
    unsafe { write_digest(out, &digest) }
}

/// Submits one custodian approval.
///
/// # Safety
///
/// `approval` must be non-null, aligned, and valid for reading one
/// `pqfoundry_approval_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_submit(
    handle: PqfoundryCeremony,
    approval: *const PqfoundryApproval,
) -> PqfoundryError {
    if approval.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `approval` is non-null and valid for one read per the C contract.
    let raw = unsafe { approval.read() };
    to_c(
        raw.to_approval()
            .and_then(|approval| with_entry(handle, |entry| entry.coordinator.submit(approval))),
    )
}

/// Finalizes the ceremony with a C attestation verifier.
///
/// # Safety
///
/// `verifier` must be non-null, aligned, and valid for reading one
/// `pqfoundry_verifier_t` whose `verify` field is a valid function pointer for
/// the duration of the call. `out` must be non-null, aligned, and valid for
/// writing one `pqfoundry_ceremony_outcome_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_finalize(
    handle: PqfoundryCeremony,
    verifier: *const PqfoundryVerifier,
    out: *mut PqfoundryCeremonyOutcome,
) -> PqfoundryError {
    if verifier.is_null() || out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    // SAFETY: `verifier` is non-null and valid for one read per the C contract.
    let raw = unsafe { verifier.read() };
    let verifier = CallbackVerifier {
        callback: raw.verify,
        context: raw.context,
    };
    let result = with_entry(handle, |entry| {
        let quorum = entry.coordinator.finalize(&verifier)?;
        Ok(PqfoundryCeremonyOutcome::new(
            entry.coordinator.state() as u8,
            quorum.approvals(),
            quorum.rejections(),
            entry.coordinator.audit().digest(),
        ))
    });
    // SAFETY: `out` was checked non-null and is valid for one write per the C
    // contract.
    unsafe { write_result(result, out) }
}

/// Reads the ceremony quorum policy.
///
/// # Safety
///
/// `out` must be non-null, aligned, and valid for writing one
/// `pqfoundry_quorum_policy_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_policy(
    handle: PqfoundryCeremony,
    out: *mut PqfoundryQuorumPolicy,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let result = with_entry(handle, |entry| {
        let policy = entry.coordinator.policy();
        let quorum = policy.quorum();
        Ok(PqfoundryQuorumPolicy {
            threshold: quorum.threshold(),
            total: quorum.total(),
            max_rejections: policy.max_rejections(),
            reserved: 0,
        })
    });
    // SAFETY: `out` was checked non-null and is valid for one write per the C
    // contract.
    unsafe { write_result(result, out) }
}

/// Verifies the ceremony audit chain.
#[unsafe(no_mangle)]
pub extern "C" fn pqfoundry_ceremony_audit_verify(handle: PqfoundryCeremony) -> PqfoundryError {
    to_c(with_entry(handle, |entry| {
        entry.coordinator.audit().verify()
    }))
}

/// Writes the 32-byte audit-chain head digest.
///
/// # Safety
///
/// `out` must be non-null and valid for 32 writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqfoundry_ceremony_audit_digest(
    handle: PqfoundryCeremony,
    out: *mut u8,
) -> PqfoundryError {
    if out.is_null() {
        return PqfoundryError::invalid_argument(DETAIL_NULL_POINTER);
    }
    let digest = match with_entry(handle, |entry| Ok(entry.coordinator.audit().digest())) {
        Ok(digest) => digest,
        Err(error) => return PqfoundryError::from_error(error),
    };
    // SAFETY: `out` is non-null and valid for 32 writes per the C contract.
    unsafe { write_digest(out, &digest) }
}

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
    let result = verify_image_info(bytes, image_len, expected_sku_mask, svn_floor);
    // SAFETY: out is non-null and valid for one write per the caller contract.
    unsafe { write_result(result, out) }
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
    // SAFETY: out is non-null and valid for one write per the caller contract.
    unsafe { write_result(verify_signature_info(image, public_key), out) }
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

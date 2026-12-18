//! C ABI roundtrip tests, including stale handles and pointer validation.

use core::ffi::c_void;

use pqfoundry_ffi::error::{
    PQFOUNDRY_AUTHENTICATION_FAILED, PQFOUNDRY_INVALID_ARGUMENT, PqfoundryError,
};
use pqfoundry_ffi::ffi::{
    PqfoundryVerifier, pqfoundry_abi_version, pqfoundry_ceremony_audit_digest,
    pqfoundry_ceremony_audit_verify, pqfoundry_ceremony_begin, pqfoundry_ceremony_create,
    pqfoundry_ceremony_destroy, pqfoundry_ceremony_finalize, pqfoundry_ceremony_state,
    pqfoundry_ceremony_submit, pqfoundry_ceremony_transcript_digest,
};
use pqfoundry_ffi::types::{
    PQFOUNDRY_ABI_VERSION, PQFOUNDRY_CEREMONY_APPROVED, PQFOUNDRY_CEREMONY_COLLECTING,
    PQFOUNDRY_CEREMONY_DRAFT, PqfoundryApproval, PqfoundryCeremony, PqfoundryCeremonyOutcome,
};

/// Test verifier: accepts attestations whose first byte is `0x42`.
unsafe extern "C" fn accept_tag(
    _context: *mut c_void,
    _signer_id: *const u8,
    _role: u8,
    _decision: u8,
    _digest: *const u8,
    attestation: *const u8,
) -> i32 {
    if attestation.is_null() {
        return -1;
    }
    // SAFETY: the caller guarantees `attestation` points to 64 live bytes.
    let first = unsafe { *attestation };
    if first == 0x42 { 0 } else { -1 }
}

fn create(threshold: u8, total: u8) -> PqfoundryCeremony {
    let mut handle = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    let error = unsafe { pqfoundry_ceremony_create(threshold, total, 0, &mut handle) };
    assert!(error.is_ok());
    handle
}

fn transcript_digest(handle: PqfoundryCeremony) -> [u8; 32] {
    let mut digest = [0_u8; 32];
    // SAFETY: `digest` is 32 live writable bytes.
    let error = unsafe { pqfoundry_ceremony_transcript_digest(handle, digest.as_mut_ptr()) };
    assert!(error.is_ok());
    digest
}

fn approval(signer: u8, digest: [u8; 32], attestation: u8) -> PqfoundryApproval {
    PqfoundryApproval {
        signer_id: [signer; 16],
        role: 0,
        decision: 0,
        reserved: [0; 2],
        transcript_digest: digest,
        attestation: [attestation; 64],
    }
}

#[test]
fn abi_version_matches_the_header_contract() {
    assert_eq!(pqfoundry_abi_version(), PQFOUNDRY_ABI_VERSION);
}

#[test]
fn ceremony_roundtrip_through_the_c_abi() {
    let handle = create(2, 3);
    assert_ne!(handle, 0);

    let mut state = 9_u8;
    // SAFETY: `state` is a live stack value valid for one write.
    assert!(unsafe { pqfoundry_ceremony_state(handle, &mut state) }.is_ok());
    assert_eq!(state, PQFOUNDRY_CEREMONY_DRAFT);

    assert!(pqfoundry_ceremony_begin(handle).is_ok());
    // SAFETY: `state` is a live stack value valid for one write.
    assert!(unsafe { pqfoundry_ceremony_state(handle, &mut state) }.is_ok());
    assert_eq!(state, PQFOUNDRY_CEREMONY_COLLECTING);

    let digest = transcript_digest(handle);
    let first = approval(1, digest, 0x42);
    // SAFETY: `first` is a live stack value valid for one read.
    assert!(unsafe { pqfoundry_ceremony_submit(handle, &first) }.is_ok());
    let second = approval(2, digest, 0x42);
    // SAFETY: `second` is a live stack value valid for one read.
    assert!(unsafe { pqfoundry_ceremony_submit(handle, &second) }.is_ok());

    let mut outcome = PqfoundryCeremonyOutcome::new(0, 0, 0, [0; 32]);
    let verifier = PqfoundryVerifier {
        verify: accept_tag,
        context: core::ptr::null_mut(),
    };
    // SAFETY: `outcome` is writable and `verifier` holds a valid callback.
    let error = unsafe { pqfoundry_ceremony_finalize(handle, &verifier, &mut outcome) };
    assert!(error.is_ok());
    assert_eq!(outcome.state, PQFOUNDRY_CEREMONY_APPROVED);
    assert_eq!(outcome.approvals, 2);
    assert_eq!(outcome.rejections, 0);
    assert_eq!(outcome.reserved, 0);

    assert!(pqfoundry_ceremony_audit_verify(handle).is_ok());
    let mut audit = [0_u8; 32];
    // SAFETY: `audit` is 32 live writable bytes.
    assert!(unsafe { pqfoundry_ceremony_audit_digest(handle, audit.as_mut_ptr()) }.is_ok());
    assert_eq!(audit, outcome.audit_digest);

    assert!(pqfoundry_ceremony_destroy(handle).is_ok());
    assert_eq!(
        pqfoundry_ceremony_destroy(handle).code,
        PQFOUNDRY_INVALID_ARGUMENT,
        "a destroyed handle must be rejected"
    );
}

#[test]
fn duplicate_signer_is_rejected() {
    let handle = create(2, 2);
    assert!(pqfoundry_ceremony_begin(handle).is_ok());
    let digest = transcript_digest(handle);
    let first = approval(1, digest, 0x42);
    // SAFETY: `first` is a live stack value valid for one read.
    assert!(unsafe { pqfoundry_ceremony_submit(handle, &first) }.is_ok());
    let duplicate = approval(1, digest, 0x42);
    // SAFETY: `duplicate` is a live stack value valid for one read.
    let duplicate_error = unsafe { pqfoundry_ceremony_submit(handle, &duplicate) };
    assert_eq!(duplicate_error.code, PQFOUNDRY_INVALID_ARGUMENT);
    assert!(pqfoundry_ceremony_destroy(handle).is_ok());
}

#[test]
fn rejected_attestation_keeps_the_ceremony_collecting() {
    let handle = create(1, 1);
    assert!(pqfoundry_ceremony_begin(handle).is_ok());
    let digest = transcript_digest(handle);
    let bad = approval(1, digest, 0x11);
    // SAFETY: `bad` is a live stack value valid for one read.
    assert!(unsafe { pqfoundry_ceremony_submit(handle, &bad) }.is_ok());
    let mut outcome = PqfoundryCeremonyOutcome::new(0, 0, 0, [0; 32]);
    let verifier = PqfoundryVerifier {
        verify: accept_tag,
        context: core::ptr::null_mut(),
    };
    // SAFETY: `outcome` is writable and `verifier` holds a valid callback.
    let error = unsafe { pqfoundry_ceremony_finalize(handle, &verifier, &mut outcome) };
    assert_eq!(error.code, PQFOUNDRY_AUTHENTICATION_FAILED);
    assert_eq!(
        outcome.state, 0,
        "failed finalize must not write an outcome"
    );
    assert!(pqfoundry_ceremony_destroy(handle).is_ok());
}

#[test]
fn null_pointers_and_callbacks_are_rejected() {
    let mut handle = 0;
    // SAFETY: null is explicitly part of the tested contract.
    let null_error = unsafe { pqfoundry_ceremony_create(1, 1, 0, core::ptr::null_mut()) };
    assert_eq!(null_error.code, PQFOUNDRY_INVALID_ARGUMENT);
    // SAFETY: `handle` is live and writable.
    assert!(unsafe { pqfoundry_ceremony_create(1, 1, 0, &mut handle) }.is_ok());

    // SAFETY: null is explicitly part of the tested contract.
    let null_submit = unsafe { pqfoundry_ceremony_submit(handle, core::ptr::null()) };
    assert_eq!(null_submit.code, PQFOUNDRY_INVALID_ARGUMENT);
    let mut outcome = PqfoundryCeremonyOutcome::new(0, 0, 0, [0; 32]);
    // SAFETY: a null verifier is explicitly part of the tested contract.
    let null_verifier =
        unsafe { pqfoundry_ceremony_finalize(handle, core::ptr::null(), &mut outcome) };
    assert_eq!(null_verifier.code, PQFOUNDRY_INVALID_ARGUMENT);
    let verifier = PqfoundryVerifier {
        verify: accept_tag,
        context: core::ptr::null_mut(),
    };
    // SAFETY: `verifier` is valid; null `out` is explicitly tested.
    let null_out = unsafe { pqfoundry_ceremony_finalize(handle, &verifier, core::ptr::null_mut()) };
    assert_eq!(null_out.code, PQFOUNDRY_INVALID_ARGUMENT);
    assert!(pqfoundry_ceremony_destroy(handle).is_ok());
}

#[test]
fn handles_change_generation_across_slot_reuse() {
    let first = create(1, 1);
    assert!(pqfoundry_ceremony_destroy(first).is_ok());
    let second = create(1, 1);
    assert_ne!(second, first);
    assert_eq!(
        pqfoundry_ceremony_destroy(first).code,
        PQFOUNDRY_INVALID_ARGUMENT
    );
    assert!(pqfoundry_ceremony_destroy(second).is_ok());
}

#[test]
fn zero_handle_is_rejected() {
    assert_eq!(
        pqfoundry_ceremony_destroy(0),
        PqfoundryError {
            code: PQFOUNDRY_INVALID_ARGUMENT,
            detail: 0x1201,
        }
    );
}

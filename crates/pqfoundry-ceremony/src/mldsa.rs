//! PQCore-backed ML-DSA-65 approval verification.
//!
//! The 64-byte attestation in an [`Approval`](crate::approval::Approval) is a
//! commitment, not a signature: the custodian's public-key identifier and a
//! digest of the canonical approval message plus the full ML-DSA signature.
//! The signature itself travels through a detached side channel supplied to
//! the verifier. See `docs/ceremony-auth.md` for the protocol decision.
//!
//! This module verifies ML-DSA-65 only. It makes no FIPS 204 conformance or
//! side-channel claim; the underlying implementation is PQCore's.

use pqcore_mldsa::{MlDsa65, MlDsa65PublicKey, MlDsa65Signature};
use pqcore_types::{Error as PqcoreError, ErrorCode as PqcoreErrorCode};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::approval::{
    ATTESTATION_BYTES, ApprovalRole, ApprovalVerifier, Decision, SIGNER_ID_BYTES, SignerId,
};
use crate::error::{Error, Result};
use crate::transcript::DIGEST_BYTES;

/// FIPS 204 context string for approval signatures.
pub const APPROVAL_CONTEXT: &[u8] = b"PQFOUNDRY-APPROVAL-V1";
/// Domain prefix of the signature commitment.
pub const COMMIT_DOMAIN: &[u8] = b"PQFOUNDRY-APPROVAL-COMMIT-V1";
/// Length of the canonical approval message in bytes.
pub const APPROVAL_MESSAGE_BYTES: usize = SIGNER_ID_BYTES + 2 + DIGEST_BYTES;

const ROLE_OFFSET: usize = SIGNER_ID_BYTES;
const DECISION_OFFSET: usize = ROLE_OFFSET + 1;
const DIGEST_OFFSET: usize = DECISION_OFFSET + 1;
const DETAIL_KEY: u32 = 0x0701;
const DETAIL_SIGNATURE: u32 = 0x0702;
const DETAIL_COMMITMENT: u32 = 0x0703;
const DETAIL_PQCORE: u32 = 0x0704;

/// One custodian's ML-DSA-65 verification key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CustodianKey<'a> {
    signer: SignerId,
    public_key: &'a [u8],
}

impl<'a> CustodianKey<'a> {
    /// Creates a key entry.
    pub const fn new(signer: SignerId, public_key: &'a [u8]) -> Self {
        Self { signer, public_key }
    }

    /// Returns the signer this key belongs to.
    pub const fn signer(&self) -> SignerId {
        self.signer
    }

    /// Returns the encoded ML-DSA-65 public key.
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
}

/// One full ML-DSA-65 signature from the detached side channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DetachedApprovalSignature<'a> {
    signer: SignerId,
    signature: &'a [u8],
}

impl<'a> DetachedApprovalSignature<'a> {
    /// Creates a detached-signature entry.
    pub const fn new(signer: SignerId, signature: &'a [u8]) -> Self {
        Self { signer, signature }
    }

    /// Returns the signer this signature belongs to.
    pub const fn signer(&self) -> SignerId {
        self.signer
    }

    /// Returns the encoded ML-DSA-65 signature.
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }
}

/// Verifies approvals with real ML-DSA-65 signatures from a side channel.
///
/// The key table and the detached-signature table are both indexed by
/// [`SignerId`]; a verifier accepts an approval only when the commitment in the
/// attestation matches the supplied key and signature, and ML-DSA-65
/// verification over the canonical approval message succeeds.
pub struct MlDsa65ApprovalVerifier<'a> {
    keys: &'a [CustodianKey<'a>],
    signatures: &'a [DetachedApprovalSignature<'a>],
}

impl<'a> MlDsa65ApprovalVerifier<'a> {
    /// Creates a verifier over a key table and a detached-signature table.
    pub const fn new(
        keys: &'a [CustodianKey<'a>],
        signatures: &'a [DetachedApprovalSignature<'a>],
    ) -> Self {
        Self { keys, signatures }
    }
}

impl ApprovalVerifier for MlDsa65ApprovalVerifier<'_> {
    fn verify(
        &self,
        signer: &SignerId,
        role: ApprovalRole,
        decision: Decision,
        transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; ATTESTATION_BYTES],
    ) -> Result<()> {
        let key = self
            .keys
            .iter()
            .find(|entry| entry.signer == *signer)
            .ok_or(Error::authentication_failed(DETAIL_KEY))?;
        let detached = self
            .signatures
            .iter()
            .find(|entry| entry.signer == *signer)
            .ok_or(Error::authentication_failed(DETAIL_SIGNATURE))?;
        let message = approval_message(signer, role, decision, transcript_digest)?;
        let expected = approval_attestation(key.public_key, &message, detached.signature)?;
        if !bool::from(expected.as_slice().ct_eq(attestation.as_slice())) {
            return Err(Error::authentication_failed(DETAIL_COMMITMENT));
        }
        let public_key = MlDsa65PublicKey::from_bytes(key.public_key).map_err(map_pqcore_error)?;
        let signature =
            MlDsa65Signature::from_bytes(detached.signature).map_err(map_pqcore_error)?;
        MlDsa65::verify(&public_key, &message, APPROVAL_CONTEXT, &signature)
            .map_err(map_pqcore_error)
    }
}

/// Builds the canonical 50-byte approval message.
///
/// # Errors
///
/// Returns an internal error only if the fixed layout is inconsistent.
pub fn approval_message(
    signer: &SignerId,
    role: ApprovalRole,
    decision: Decision,
    transcript_digest: &[u8; DIGEST_BYTES],
) -> Result<[u8; APPROVAL_MESSAGE_BYTES]> {
    let mut message = [0_u8; APPROVAL_MESSAGE_BYTES];
    let signer_slot = message
        .get_mut(..SIGNER_ID_BYTES)
        .ok_or(Error::internal(DETAIL_COMMITMENT))?;
    signer_slot.copy_from_slice(signer.as_bytes());
    let role_slot = message
        .get_mut(ROLE_OFFSET)
        .ok_or(Error::internal(DETAIL_COMMITMENT))?;
    *role_slot = role.raw();
    let decision_slot = message
        .get_mut(DECISION_OFFSET)
        .ok_or(Error::internal(DETAIL_COMMITMENT))?;
    *decision_slot = decision.raw();
    let digest_slot = message
        .get_mut(DIGEST_OFFSET..)
        .ok_or(Error::internal(DETAIL_COMMITMENT))?;
    digest_slot.copy_from_slice(transcript_digest);
    Ok(message)
}

/// Builds the 64-byte attestation commitment.
///
/// `attestation[0..32]` is the SHA3-256 of the public key;
/// `attestation[32..64]` is the SHA3-256 of the commitment domain, the canonical
/// approval message, and the full signature.
///
/// # Errors
///
/// Returns an internal error only if the fixed layout is inconsistent.
pub fn approval_attestation(
    public_key: &[u8],
    message: &[u8; APPROVAL_MESSAGE_BYTES],
    signature: &[u8],
) -> Result<[u8; ATTESTATION_BYTES]> {
    let mut key_hasher = Sha3_256::new();
    key_hasher.update(public_key);
    let key_id = key_hasher.finalize();

    let mut commit_hasher = Sha3_256::new();
    commit_hasher.update(COMMIT_DOMAIN);
    commit_hasher.update(message);
    commit_hasher.update(signature);
    let signature_id = commit_hasher.finalize();

    let mut attestation = [0_u8; ATTESTATION_BYTES];
    let (key_slot, signature_slot) = attestation.split_at_mut(DIGEST_BYTES);
    key_slot.copy_from_slice(&key_id);
    signature_slot.copy_from_slice(&signature_id);
    Ok(attestation)
}

pub(crate) fn map_pqcore_error(error: PqcoreError) -> Error {
    match error.code() {
        PqcoreErrorCode::AuthenticationFailed => Error::authentication_failed(DETAIL_PQCORE),
        PqcoreErrorCode::InvalidLength => Error::length_mismatch(DETAIL_PQCORE),
        PqcoreErrorCode::InvalidArgument => Error::invalid_argument(DETAIL_PQCORE),
        PqcoreErrorCode::OutOfRange => Error::out_of_range(DETAIL_PQCORE),
        PqcoreErrorCode::Overflow => Error::overflow(DETAIL_PQCORE),
        PqcoreErrorCode::Unsupported => Error::unsupported(DETAIL_PQCORE),
        PqcoreErrorCode::NotInitialized | PqcoreErrorCode::InvalidState => {
            Error::authentication_failed(DETAIL_PQCORE)
        }
        PqcoreErrorCode::Ok
        | PqcoreErrorCode::SelfTestFailed
        | PqcoreErrorCode::IntegrityFailed
        | PqcoreErrorCode::EntropyFailure
        | PqcoreErrorCode::Internal => Error::internal(DETAIL_PQCORE),
    }
}

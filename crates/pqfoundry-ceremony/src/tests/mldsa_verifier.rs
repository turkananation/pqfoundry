//! Real ML-DSA-65 approval verification through PQCore.
//!
//! Each test generates a key pair, signs the canonical approval message, and
//! builds the 64-byte commitment exactly as an ATE would. The negative cases
//! recombine valid pieces so only the intended check can reject them.

use pqcore_mldsa::{MlDsa65, MlDsa65Signature};

use crate::approval::{Approval, ApprovalRole, Decision, SignerId};
use crate::error::{ErrorCode, Result};
use crate::mldsa::{
    APPROVAL_CONTEXT, APPROVAL_MESSAGE_BYTES, CustodianKey, DetachedApprovalSignature,
    MlDsa65ApprovalVerifier, approval_attestation, approval_message, map_pqcore_error,
};
use crate::quorum::{QuorumPolicy, evaluate};
use crate::tests::{signer, transcript};
use crate::transcript::Transcript;

const KEY_SEED: [u8; 32] = [0x42; 32];
const OTHER_KEY_SEED: [u8; 32] = [0x43; 32];
const RND: [u8; 32] = [0x24; 32];

/// One signed approval message plus the material a verifier receives.
struct Signed {
    signer: SignerId,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    message: [u8; APPROVAL_MESSAGE_BYTES],
}

impl Signed {
    fn new(seed: u8, key_seed: &[u8; 32], transcript: &Transcript) -> Result<Self> {
        let signer = signer(seed)?;
        let (public_key, secret_key) =
            MlDsa65::keygen_derand(key_seed).map_err(map_pqcore_error)?;
        let message = approval_message(
            &signer,
            ApprovalRole::Custodian,
            Decision::Approve,
            &transcript.digest(),
        )?;
        let mut signature = MlDsa65Signature::zeroed();
        MlDsa65::sign(
            &secret_key,
            &message,
            APPROVAL_CONTEXT,
            &RND,
            &mut signature,
        )
        .map_err(map_pqcore_error)?;
        Ok(Self {
            signer,
            public_key: Vec::from(public_key.as_bytes()),
            signature: Vec::from(signature.as_bytes()),
            message,
        })
    }

    fn attestation(&self) -> Result<[u8; 64]> {
        approval_attestation(&self.public_key, &self.message, &self.signature)
    }

    fn approval(&self, transcript: &Transcript, attestation: [u8; 64]) -> Result<Approval> {
        Ok(Approval::new(
            self.signer,
            ApprovalRole::Custodian,
            Decision::Approve,
            transcript,
            attestation,
        ))
    }

    fn verify(&self, approval: &Approval, transcript: &Transcript) -> Result<()> {
        let keys = [CustodianKey::new(self.signer, &self.public_key)];
        let signatures = [DetachedApprovalSignature::new(self.signer, &self.signature)];
        let verifier = MlDsa65ApprovalVerifier::new(&keys, &signatures);
        approval.verify(transcript, &verifier)
    }
}

#[test]
fn mldsa65_approval_verifies_with_a_real_signature() -> Result<()> {
    let transcript = transcript()?;
    let signed = Signed::new(7, &KEY_SEED, &transcript)?;
    let approval = signed.approval(&transcript, signed.attestation()?)?;
    signed.verify(&approval, &transcript)
}

#[test]
fn mldsa65_rejects_a_signature_from_another_key() -> Result<()> {
    let transcript = transcript()?;
    let trusted = Signed::new(7, &KEY_SEED, &transcript)?;
    let attacker = Signed::new(7, &OTHER_KEY_SEED, &transcript)?;
    // Key identifier and signature commitment are both self-consistent, but
    // the signature was made by a key the verifier does not trust.
    let attestation =
        approval_attestation(&trusted.public_key, &attacker.message, &attacker.signature)?;
    let approval = attacker.approval(&transcript, attestation)?;
    let keys = [CustodianKey::new(trusted.signer, &trusted.public_key)];
    let signatures = [DetachedApprovalSignature::new(
        attacker.signer,
        &attacker.signature,
    )];
    let verifier = MlDsa65ApprovalVerifier::new(&keys, &signatures);
    assert_eq!(
        approval
            .verify(&transcript, &verifier)
            .map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn mldsa65_rejects_an_approval_for_another_frame() -> Result<()> {
    let approved = transcript()?;
    let mut other = Transcript::new(b"test-ceremony")?;
    other.append(b"other-payload")?;
    let signed = Signed::new(7, &KEY_SEED, &approved)?;
    let approval = signed.approval(&approved, signed.attestation()?)?;
    assert_eq!(
        signed
            .verify(&approval, &other)
            .map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed),
        "an approval must not verify against another transcript"
    );
    // A signature over the other transcript also fails: the verifier rebuilds
    // the message from the approval's bound digest.
    let swapped = Signed::new(7, &KEY_SEED, &other)?;
    let attestation =
        approval_attestation(&signed.public_key, &swapped.message, &swapped.signature)?;
    let approval = signed.approval(&approved, attestation)?;
    let keys = [CustodianKey::new(signed.signer, &signed.public_key)];
    let signatures = [DetachedApprovalSignature::new(
        swapped.signer,
        &swapped.signature,
    )];
    let verifier = MlDsa65ApprovalVerifier::new(&keys, &signatures);
    assert_eq!(
        approval
            .verify(&approved, &verifier)
            .map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn duplicate_signer_is_rejected_after_real_verification() -> Result<()> {
    let transcript = transcript()?;
    let signed = Signed::new(7, &KEY_SEED, &transcript)?;
    let attestation = signed.attestation()?;
    let approvals = [
        signed.approval(&transcript, attestation)?,
        signed.approval(&transcript, attestation)?,
    ];
    let keys = [CustodianKey::new(signed.signer, &signed.public_key)];
    let signatures = [DetachedApprovalSignature::new(
        signed.signer,
        &signed.signature,
    )];
    let verifier = MlDsa65ApprovalVerifier::new(&keys, &signatures);
    let policy = QuorumPolicy::new(2, 2)?;
    assert_eq!(
        evaluate(&approvals, policy, &transcript, &verifier).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    Ok(())
}

//! Ceremony unit tests and shared test helpers.

mod audit_chain_tests;
mod duplicate_signer;
mod mldsa_verifier;
mod quorum_tests;

use crate::approval::{Approval, ApprovalRole, ApprovalVerifier, Decision, SignerId};
use crate::error::{Error, Result};
use crate::transcript::{DIGEST_BYTES, Transcript};

/// Test verifier: accepts attestations whose first byte is `0x42`.
pub(crate) struct TagVerifier;

impl ApprovalVerifier for TagVerifier {
    fn verify(
        &self,
        _signer: &SignerId,
        _role: ApprovalRole,
        _decision: Decision,
        _transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; 64],
    ) -> Result<()> {
        if attestation.first() == Some(&0x42) {
            Ok(())
        } else {
            Err(Error::authentication_failed(9))
        }
    }
}

pub(crate) fn transcript() -> Result<Transcript> {
    let mut transcript = Transcript::new(b"test-ceremony")?;
    transcript.append(b"payload")?;
    Ok(transcript)
}

pub(crate) fn signer(seed: u8) -> Result<SignerId> {
    SignerId::new([seed; 16])
}

pub(crate) fn approval(seed: u8, decision: Decision, transcript: &Transcript) -> Result<Approval> {
    Ok(Approval::new(
        signer(seed)?,
        ApprovalRole::Custodian,
        decision,
        transcript,
        [0x42; 64],
    ))
}

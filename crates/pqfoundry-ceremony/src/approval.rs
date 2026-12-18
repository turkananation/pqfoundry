//! Custodian approvals and the attestation-verification contract.
//!
//! This crate does not implement ML-DSA or threshold signing. An approval is
//! one custodian's signed statement over a canonical transcript digest; the
//! attestation bytes are verified by a platform-supplied
//! [`ApprovalVerifier`].

use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::transcript::{DIGEST_BYTES, Transcript};

/// Signer identifier length.
pub const SIGNER_ID_BYTES: usize = 16;
/// Opaque attestation length.
pub const ATTESTATION_BYTES: usize = 64;

const DETAIL_SIGNER: u32 = 0x0201;
const DETAIL_DIGEST: u32 = 0x0202;

/// Custodian role.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalRole {
    /// Holds a provisioning key share.
    Custodian = 0,
    /// Security officer.
    SecurityOfficer = 1,
    /// Independent auditor.
    Auditor = 2,
}

impl ApprovalRole {
    /// Decodes a role.
    pub const fn from_raw(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::Custodian),
            1 => Ok(Self::SecurityOfficer),
            2 => Ok(Self::Auditor),
            _ => Err(Error::invalid_argument(DETAIL_SIGNER)),
        }
    }

    /// Returns the wire value.
    pub const fn raw(self) -> u8 {
        self as u8
    }
}

/// Approval decision.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Approve the ceremony.
    Approve = 0,
    /// Reject the ceremony.
    Reject = 1,
}

impl Decision {
    /// Decodes a decision.
    pub const fn from_raw(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::Approve),
            1 => Ok(Self::Reject),
            _ => Err(Error::invalid_argument(DETAIL_SIGNER)),
        }
    }

    /// Returns the wire value.
    pub const fn raw(self) -> u8 {
        self as u8
    }
}

/// Opaque signer identifier; all-zero is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SignerId([u8; SIGNER_ID_BYTES]);

impl SignerId {
    /// Creates a signer ID, rejecting all-zero values.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidArgument`] for an all-zero ID.
    ///
    /// [`ErrorCode::InvalidArgument`]: crate::error::ErrorCode::InvalidArgument
    pub fn new(bytes: [u8; SIGNER_ID_BYTES]) -> Result<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(Error::invalid_argument(DETAIL_SIGNER));
        }
        Ok(Self(bytes))
    }

    /// Returns the raw bytes.
    pub const fn as_bytes(&self) -> &[u8; SIGNER_ID_BYTES] {
        &self.0
    }
}

/// One custodian's approval over a transcript.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    signer: SignerId,
    role: ApprovalRole,
    decision: Decision,
    transcript_digest: [u8; DIGEST_BYTES],
    attestation: [u8; ATTESTATION_BYTES],
}

impl Approval {
    /// Creates an approval bound to `transcript`.
    pub fn new(
        signer: SignerId,
        role: ApprovalRole,
        decision: Decision,
        transcript: &Transcript,
        attestation: [u8; ATTESTATION_BYTES],
    ) -> Self {
        Self {
            signer,
            role,
            decision,
            transcript_digest: transcript.digest(),
            attestation,
        }
    }

    /// Creates an approval from an already-computed digest.
    ///
    /// Binding to the ceremony transcript happens in [`Approval::verify`].
    pub const fn from_parts(
        signer: SignerId,
        role: ApprovalRole,
        decision: Decision,
        transcript_digest: [u8; DIGEST_BYTES],
        attestation: [u8; ATTESTATION_BYTES],
    ) -> Self {
        Self {
            signer,
            role,
            decision,
            transcript_digest,
            attestation,
        }
    }

    /// Returns the signer.
    pub const fn signer(&self) -> SignerId {
        self.signer
    }

    /// Returns the role.
    pub const fn role(&self) -> ApprovalRole {
        self.role
    }

    /// Returns the decision.
    pub const fn decision(&self) -> Decision {
        self.decision
    }

    /// Returns the bound transcript digest.
    pub const fn transcript_digest(&self) -> &[u8; DIGEST_BYTES] {
        &self.transcript_digest
    }

    /// Returns the opaque attestation.
    pub const fn attestation(&self) -> &[u8; ATTESTATION_BYTES] {
        &self.attestation
    }

    /// Compares the bound digest with `transcript` in constant time.
    pub fn matches_transcript(&self, transcript: &Transcript) -> bool {
        let expected = transcript.digest();
        bool::from(self.transcript_digest.as_slice().ct_eq(expected.as_slice()))
    }

    /// Checks transcript binding and verifies the attestation.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AuthenticationFailed`] when the digest does not
    /// match or the verifier rejects the attestation.
    ///
    /// [`ErrorCode::AuthenticationFailed`]: crate::error::ErrorCode::AuthenticationFailed
    pub fn verify(&self, transcript: &Transcript, verifier: &impl ApprovalVerifier) -> Result<()> {
        if !self.matches_transcript(transcript) {
            return Err(Error::authentication_failed(DETAIL_DIGEST));
        }
        verifier.verify(
            &self.signer,
            self.role,
            self.decision,
            &self.transcript_digest,
            &self.attestation,
        )
    }
}

/// Verifies a custodian attestation. The platform supplies the ML-DSA
/// implementation; this crate only defines the boundary.
pub trait ApprovalVerifier {
    /// Verifies one attestation.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the attestation is invalid.
    fn verify(
        &self,
        signer: &SignerId,
        role: ApprovalRole,
        decision: Decision,
        transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; ATTESTATION_BYTES],
    ) -> Result<()>;
}

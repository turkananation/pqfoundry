//! t-of-n custodian quorum evaluation.
//!
//! Quorum here means **distinct custodian approvals** over one canonical
//! transcript. It is not threshold ML-DSA signing, and this crate makes no
//! claim about the cryptographic construction behind an attestation.

use crate::approval::{Approval, ApprovalVerifier, Decision, SignerId};
use crate::error::{Error, Result};
use crate::transcript::Transcript;

const DETAIL_POLICY: u32 = 0x0301;
const DETAIL_DUPLICATE: u32 = 0x0302;
const DETAIL_OVERFLOW: u32 = 0x0303;

/// Threshold policy for a ceremony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuorumPolicy {
    threshold: u8,
    total: u8,
}

impl QuorumPolicy {
    /// Creates a policy with `0 < threshold <= total`.
    ///
    /// # Errors
    ///
    /// Rejects zero values and a threshold above the total.
    pub const fn new(threshold: u8, total: u8) -> Result<Self> {
        if threshold == 0 || total == 0 || threshold > total {
            return Err(Error::invalid_argument(DETAIL_POLICY));
        }
        Ok(Self { threshold, total })
    }

    /// Returns the required number of approvals.
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Returns the number of eligible custodians.
    pub const fn total(&self) -> u8 {
        self.total
    }

    /// Returns `true` when `approvals` meets the threshold.
    pub const fn is_met(&self, approvals: u8) -> bool {
        approvals >= self.threshold
    }
}

/// Outcome of evaluating a set of approvals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumResult {
    approvals: u8,
    rejections: u8,
    signers: Vec<SignerId>,
}

impl QuorumResult {
    /// Returns the number of approving custodians.
    pub const fn approvals(&self) -> u8 {
        self.approvals
    }

    /// Returns the number of rejecting custodians.
    pub const fn rejections(&self) -> u8 {
        self.rejections
    }

    /// Returns the distinct signers in submission order.
    pub fn signers(&self) -> &[SignerId] {
        &self.signers
    }

    /// Returns `true` when the policy threshold is met.
    pub const fn is_approved(&self, policy: QuorumPolicy) -> bool {
        policy.is_met(self.approvals)
    }
}

/// Verifies every approval and counts distinct custodians.
///
/// # Errors
///
/// Returns a typed error for invalid attestations, duplicate signers, count
/// overflow, or an unmet threshold.
pub fn evaluate(
    approvals: &[Approval],
    policy: QuorumPolicy,
    transcript: &Transcript,
    verifier: &impl ApprovalVerifier,
) -> Result<QuorumResult> {
    let mut signers: Vec<SignerId> = Vec::new();
    let mut approve_count = 0_u8;
    let mut reject_count = 0_u8;
    for approval in approvals {
        approval.verify(transcript, verifier)?;
        if signers.contains(&approval.signer()) {
            return Err(Error::invalid_argument(DETAIL_DUPLICATE));
        }
        signers.push(approval.signer());
        match approval.decision() {
            Decision::Approve => {
                approve_count = approve_count
                    .checked_add(1)
                    .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
            }
            Decision::Reject => {
                reject_count = reject_count
                    .checked_add(1)
                    .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
            }
        }
    }
    if !policy.is_met(approve_count) {
        return Err(Error::quorum_not_met(u32::from(approve_count)));
    }
    Ok(QuorumResult {
        approvals: approve_count,
        rejections: reject_count,
        signers,
    })
}

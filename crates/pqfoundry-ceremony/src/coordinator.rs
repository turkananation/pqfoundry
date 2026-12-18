//! Ceremony coordinator state machine.

use crate::approval::{Approval, ApprovalVerifier, SignerId};
use crate::audit::AuditLog;
use crate::error::{Error, Result};
use crate::policy::CeremonyPolicy;
use crate::quorum::{self, QuorumResult};
use crate::transcript::{DIGEST_BYTES, Transcript};

const DETAIL_STATE: u32 = 0x0601;
const DETAIL_DUPLICATE: u32 = 0x0602;

/// Ceremony lifecycle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CeremonyState {
    /// Policy and transcript are set; approval collection has not started.
    Draft = 0,
    /// Approvals are being collected.
    Collecting = 1,
    /// The quorum and policy authorized the ceremony.
    Approved = 2,
    /// The ceremony was explicitly rejected.
    Rejected = 3,
    /// The authorized action was executed.
    Executed = 4,
}

/// Coordinates approvals, quorum evaluation, and the audit chain.
#[derive(Debug)]
pub struct CeremonyCoordinator {
    transcript: Transcript,
    policy: CeremonyPolicy,
    approvals: Vec<Approval>,
    signers: Vec<SignerId>,
    state: CeremonyState,
    audit: AuditLog,
}

impl CeremonyCoordinator {
    /// Creates a draft ceremony and records it in the audit log.
    ///
    /// # Errors
    ///
    /// Propagates audit-chain errors.
    pub fn new(transcript: Transcript, policy: CeremonyPolicy) -> Result<Self> {
        let mut coordinator = Self {
            transcript,
            policy,
            approvals: Vec::new(),
            signers: Vec::new(),
            state: CeremonyState::Draft,
            audit: AuditLog::new(),
        };
        coordinator.audit.append(b"ceremony-created")?;
        Ok(coordinator)
    }

    /// Returns the lifecycle state.
    pub const fn state(&self) -> CeremonyState {
        self.state
    }

    /// Returns the ceremony transcript.
    pub const fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Returns the ceremony policy.
    pub const fn policy(&self) -> CeremonyPolicy {
        self.policy
    }

    /// Returns the submitted approvals.
    pub fn approvals(&self) -> &[Approval] {
        &self.approvals
    }

    /// Returns the audit log.
    pub const fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Moves from draft to collecting.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn begin(&mut self) -> Result<()> {
        if self.state != CeremonyState::Draft {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.state = CeremonyState::Collecting;
        self.audit.append(b"ceremony-begin")?;
        Ok(())
    }

    /// Adds one custodian approval.
    ///
    /// # Errors
    ///
    /// Rejects approvals outside the collecting state and duplicate signers.
    pub fn submit(&mut self, approval: Approval) -> Result<()> {
        if self.state != CeremonyState::Collecting {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        if self.signers.contains(&approval.signer()) {
            return Err(Error::invalid_argument(DETAIL_DUPLICATE));
        }
        self.signers.push(approval.signer());
        let mut payload = Vec::new();
        payload.extend_from_slice(b"approval");
        payload.extend_from_slice(approval.signer().as_bytes());
        payload.push(approval.role().raw());
        payload.push(approval.decision().raw());
        self.audit.append(&payload)?;
        self.approvals.push(approval);
        Ok(())
    }

    /// Evaluates the quorum, applies policy, and marks the ceremony approved.
    ///
    /// # Errors
    ///
    /// Rejects non-collecting states, failed attestations, duplicate signers,
    /// unmet quorum, and policy denials. The state stays `Collecting` on error
    /// so more approvals can be submitted.
    pub fn finalize(&mut self, verifier: &impl ApprovalVerifier) -> Result<QuorumResult> {
        if self.state != CeremonyState::Collecting {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let result = quorum::evaluate(
            &self.approvals,
            self.policy.quorum(),
            &self.transcript,
            verifier,
        )?;
        self.policy.authorize(&result)?;
        self.state = CeremonyState::Approved;
        self.audit.append(b"ceremony-approved")?;
        Ok(result)
    }

    /// Marks a collecting ceremony rejected.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn reject(&mut self) -> Result<()> {
        if self.state != CeremonyState::Collecting {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.state = CeremonyState::Rejected;
        self.audit.append(b"ceremony-rejected")?;
        Ok(())
    }

    /// Executes an approved ceremony and returns the audit head digest.
    ///
    /// # Errors
    ///
    /// Rejects any state other than approved.
    pub fn execute(&mut self) -> Result<[u8; DIGEST_BYTES]> {
        if self.state != CeremonyState::Approved {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.state = CeremonyState::Executed;
        self.audit.append(b"ceremony-executed")?;
        Ok(self.audit.digest())
    }
}

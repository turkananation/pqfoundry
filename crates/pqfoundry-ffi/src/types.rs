//! C ABI data types and Rust conversions.

use pqfoundry_ceremony::approval::{Approval, ApprovalRole, Decision, SignerId};
use pqfoundry_ceremony::coordinator::CeremonyState;
use pqfoundry_ceremony::transcript::DIGEST_BYTES;
use pqfoundry_wire::{Error, Result};

/// ABI version implemented by this library.
pub const PQFOUNDRY_ABI_VERSION: u32 = 1;
/// Digest length in bytes for transcript and audit values.
pub const PQFOUNDRY_DIGEST_BYTES: u32 = 32;

/// Opaque ceremony handle. Zero is never valid.
pub type PqfoundryCeremony = u64;

/// Ceremony is in the draft state.
pub const PQFOUNDRY_CEREMONY_DRAFT: u8 = 0;
/// Ceremony is collecting approvals.
pub const PQFOUNDRY_CEREMONY_COLLECTING: u8 = 1;
/// Ceremony is approved.
pub const PQFOUNDRY_CEREMONY_APPROVED: u8 = 2;
/// Ceremony was rejected.
pub const PQFOUNDRY_CEREMONY_REJECTED: u8 = 3;
/// Ceremony was executed.
pub const PQFOUNDRY_CEREMONY_EXECUTED: u8 = 4;

const DETAIL_RESERVED: u32 = 0x1101;

/// C mirror of one custodian approval.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqfoundryApproval {
    /// Signer identifier; all-zero is invalid.
    pub signer_id: [u8; 16],
    /// Approval role.
    pub role: u8,
    /// Decision.
    pub decision: u8,
    /// Reserved; must be zero.
    pub reserved: [u8; 2],
    /// Digest of the bound ceremony transcript.
    pub transcript_digest: [u8; PQFOUNDRY_DIGEST_BYTES as usize],
    /// Opaque attestation verified by the callback.
    pub attestation: [u8; 64],
}

impl PqfoundryApproval {
    /// Converts the C fields into a validated Rust approval.
    ///
    /// # Errors
    ///
    /// Rejects non-zero reserved bytes, an all-zero signer, and unknown role or
    /// decision values.
    pub fn to_approval(self) -> Result<Approval> {
        if self.reserved != [0; 2] {
            return Err(Error::invalid_argument(DETAIL_RESERVED));
        }
        let signer = SignerId::new(self.signer_id)?;
        let role = ApprovalRole::from_raw(self.role)?;
        let decision = Decision::from_raw(self.decision)?;
        Ok(Approval::from_parts(
            signer,
            role,
            decision,
            self.transcript_digest,
            self.attestation,
        ))
    }

    /// Mirrors a Rust approval into C fields.
    pub fn from_approval(approval: &Approval) -> Self {
        Self {
            signer_id: *approval.signer().as_bytes(),
            role: approval.role().raw(),
            decision: approval.decision().raw(),
            reserved: [0; 2],
            transcript_digest: *approval.transcript_digest(),
            attestation: *approval.attestation(),
        }
    }
}

/// C mirror of a quorum policy.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqfoundryQuorumPolicy {
    /// Required approvals.
    pub threshold: u8,
    /// Eligible custodians.
    pub total: u8,
    /// Rejection budget.
    pub max_rejections: u8,
    /// Reserved; must be zero.
    pub reserved: u8,
}

/// C mirror of a fully validated PQFW firmware image.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqfoundryImageInfo {
    /// Accepted security version number.
    pub svn: u32,
    /// Validated payload size in bytes.
    pub image_size: u32,
    /// Signature algorithm id: 1 ML-DSA-65, 2 ML-DSA-87, 3 LMS, 4 HSS.
    pub algorithm: u8,
    /// Reserved; always zero.
    pub reserved: [u8; 3],
}

/// C mirror of a finalized ceremony.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqfoundryCeremonyOutcome {
    /// Ceremony state constant.
    pub state: u8,
    /// Number of approving custodians.
    pub approvals: u8,
    /// Number of rejecting custodians.
    pub rejections: u8,
    /// Reserved; always zero.
    pub reserved: u8,
    /// Audit-chain head digest.
    pub audit_digest: [u8; PQFOUNDRY_DIGEST_BYTES as usize],
}

impl PqfoundryCeremonyOutcome {
    /// Creates an outcome from its parts.
    pub const fn new(
        state: u8,
        approvals: u8,
        rejections: u8,
        audit_digest: [u8; PQFOUNDRY_DIGEST_BYTES as usize],
    ) -> Self {
        Self {
            state,
            approvals,
            rejections,
            reserved: 0,
            audit_digest,
        }
    }
}

const _: () = assert!(PQFOUNDRY_DIGEST_BYTES as usize == DIGEST_BYTES);
const _: () = assert!(PQFOUNDRY_CEREMONY_DRAFT == CeremonyState::Draft as u8);
const _: () = assert!(PQFOUNDRY_CEREMONY_COLLECTING == CeremonyState::Collecting as u8);
const _: () = assert!(PQFOUNDRY_CEREMONY_APPROVED == CeremonyState::Approved as u8);
const _: () = assert!(PQFOUNDRY_CEREMONY_REJECTED == CeremonyState::Rejected as u8);
const _: () = assert!(PQFOUNDRY_CEREMONY_EXECUTED == CeremonyState::Executed as u8);

const _: () = assert!(core::mem::size_of::<PqfoundryCeremony>() == 8);
const _: () = assert!(core::mem::size_of::<PqfoundryApproval>() == 116);
const _: () = assert!(core::mem::offset_of!(PqfoundryApproval, role) == 16);
const _: () = assert!(core::mem::offset_of!(PqfoundryApproval, reserved) == 18);
const _: () = assert!(core::mem::offset_of!(PqfoundryApproval, transcript_digest) == 20);
const _: () = assert!(core::mem::offset_of!(PqfoundryApproval, attestation) == 52);
const _: () = assert!(core::mem::size_of::<PqfoundryQuorumPolicy>() == 4);
const _: () = assert!(core::mem::size_of::<PqfoundryCeremonyOutcome>() == 36);
const _: () = assert!(core::mem::offset_of!(PqfoundryCeremonyOutcome, audit_digest) == 4);
const _: () = assert!(core::mem::size_of::<PqfoundryImageInfo>() == 12);
const _: () = assert!(core::mem::offset_of!(PqfoundryImageInfo, image_size) == 4);
const _: () = assert!(core::mem::offset_of!(PqfoundryImageInfo, algorithm) == 8);
const _: () = assert!(core::mem::offset_of!(PqfoundryImageInfo, reserved) == 9);

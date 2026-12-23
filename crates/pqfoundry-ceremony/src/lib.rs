//! Host-side PQFoundry provisioning ceremony.
//!
//! `std`-enabled, `unsafe`-free. This crate owns canonical transcripts,
//! custodian approvals, t-of-n distinct-signer quorum evaluation, ceremony
//! coordination, and the tamper-evident audit chain. It does not implement
//! ML-DSA or threshold signing; attestations are verified through a
//! platform-supplied [`approval::ApprovalVerifier`].

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

pub mod approval;
pub mod audit;
pub mod coordinator;
pub mod error;
pub mod mldsa;
pub mod policy;
pub mod quorum;
pub mod transcript;

#[cfg(test)]
mod tests;

pub use approval::{
    ATTESTATION_BYTES, Approval, ApprovalRole, ApprovalVerifier, Decision, SIGNER_ID_BYTES,
    SignerId,
};
pub use audit::{AuditEntry, AuditLog, GENESIS_DIGEST};
pub use coordinator::{CeremonyCoordinator, CeremonyState};
pub use error::{Error, ErrorCode, Result};
pub use mldsa::{
    APPROVAL_CONTEXT, APPROVAL_MESSAGE_BYTES, COMMIT_DOMAIN, CustodianKey,
    DetachedApprovalSignature, MlDsa65ApprovalVerifier, approval_attestation, approval_message,
};
pub use policy::CeremonyPolicy;
pub use quorum::{QuorumPolicy, QuorumResult, evaluate};
pub use transcript::{DIGEST_BYTES, Transcript};

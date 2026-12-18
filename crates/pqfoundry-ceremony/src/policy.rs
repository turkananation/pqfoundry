//! Ceremony authorization policy.

use crate::error::{Error, Result};
use crate::quorum::{QuorumPolicy, QuorumResult};

const DETAIL_REJECTIONS: u32 = 0x0401;

/// Combines a quorum threshold with a rejection budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CeremonyPolicy {
    quorum: QuorumPolicy,
    max_rejections: u8,
}

impl CeremonyPolicy {
    /// Creates a policy.
    pub const fn new(quorum: QuorumPolicy, max_rejections: u8) -> Self {
        Self {
            quorum,
            max_rejections,
        }
    }

    /// Returns the quorum policy.
    pub const fn quorum(&self) -> QuorumPolicy {
        self.quorum
    }

    /// Returns the rejection budget.
    pub const fn max_rejections(&self) -> u8 {
        self.max_rejections
    }

    /// Authorizes a quorum result.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::QuorumNotMet`] or [`ErrorCode::PolicyDenied`].
    ///
    /// [`ErrorCode::QuorumNotMet`]: crate::error::ErrorCode::QuorumNotMet
    /// [`ErrorCode::PolicyDenied`]: crate::error::ErrorCode::PolicyDenied
    pub fn authorize(&self, result: &QuorumResult) -> Result<()> {
        if !self.quorum.is_met(result.approvals()) {
            return Err(Error::quorum_not_met(u32::from(result.approvals())));
        }
        if result.rejections() > self.max_rejections {
            return Err(Error::policy_denied(DETAIL_REJECTIONS));
        }
        Ok(())
    }
}

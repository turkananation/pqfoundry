//! PUF enrollment state machine with a platform-provided provider.
//!
//! This crate does not characterize SRAM PUF entropy, stability, or aging.
//! The platform supplies the PUF algorithm; this module owns the enrollment
//! lifecycle, helper-data storage, and secret zeroization discipline.

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Device-secret length in bytes.
pub const PUF_SECRET_BYTES: usize = 32;
/// Helper-data length in bytes.
pub const PUF_HELPER_BYTES: usize = 64;

const DETAIL_STATE: u32 = 0x0301;
const DETAIL_HELPER: u32 = 0x0302;

/// Platform PUF implementation.
pub trait PufProvider {
    /// Produces helper data and a device secret during enrollment.
    ///
    /// # Errors
    ///
    /// Implementations report hardware failures as typed errors.
    fn enroll(
        &mut self,
        helper: &mut [u8; PUF_HELPER_BYTES],
        secret: &mut [u8; PUF_SECRET_BYTES],
    ) -> Result<()>;

    /// Reproduces the device secret from helper data.
    ///
    /// # Errors
    ///
    /// Implementations report unstable responses or hardware failures.
    fn reproduce(
        &mut self,
        helper: &[u8; PUF_HELPER_BYTES],
        secret: &mut [u8; PUF_SECRET_BYTES],
    ) -> Result<()>;
}

/// Enrollment lifecycle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PufState {
    /// No helper data exists.
    Unenrolled = 0,
    /// Helper data exists and can be reproduced.
    Enrolled = 1,
    /// The helper data is locked against re-enrollment.
    Locked = 2,
}

/// Owns helper data and its lifecycle.
pub struct PufEnrollment {
    state: PufState,
    helper: [u8; PUF_HELPER_BYTES],
}

impl PufEnrollment {
    /// Creates an unenrolled instance.
    pub const fn new() -> Self {
        Self {
            state: PufState::Unenrolled,
            helper: [0; PUF_HELPER_BYTES],
        }
    }

    /// Returns the lifecycle state.
    pub const fn state(&self) -> PufState {
        self.state
    }

    /// Returns helper data when enrolled.
    ///
    /// # Errors
    ///
    /// Rejects the unenrolled state.
    pub fn helper(&self) -> Result<&[u8; PUF_HELPER_BYTES]> {
        if self.state == PufState::Unenrolled {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        Ok(&self.helper)
    }

    /// Runs provider enrollment exactly once.
    ///
    /// # Errors
    ///
    /// Rejects re-enrollment and provider failures. The temporary secret is
    /// zeroized whether the provider succeeds or fails.
    pub fn enroll(&mut self, provider: &mut impl PufProvider) -> Result<()> {
        if self.state != PufState::Unenrolled {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let mut helper = [0_u8; PUF_HELPER_BYTES];
        let mut secret = Zeroizing::new([0_u8; PUF_SECRET_BYTES]);
        let result = provider.enroll(&mut helper, &mut secret);
        result?;
        if helper.iter().all(|byte| *byte == 0) {
            return Err(Error::internal(DETAIL_HELPER));
        }
        self.helper = helper;
        self.state = PufState::Enrolled;
        Ok(())
    }

    /// Reproduces the device secret.
    ///
    /// # Errors
    ///
    /// Rejects the unenrolled state and provider failures.
    pub fn reproduce(
        &mut self,
        provider: &mut impl PufProvider,
    ) -> Result<Zeroizing<[u8; PUF_SECRET_BYTES]>> {
        if self.state == PufState::Unenrolled {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let mut secret = Zeroizing::new([0_u8; PUF_SECRET_BYTES]);
        provider.reproduce(&self.helper, &mut secret)?;
        Ok(secret)
    }

    /// Locks helper data against re-enrollment.
    ///
    /// # Errors
    ///
    /// Rejects the unenrolled state.
    pub fn lock(&mut self) -> Result<()> {
        if self.state != PufState::Enrolled {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        self.state = PufState::Locked;
        Ok(())
    }
}

impl Default for PufEnrollment {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PufEnrollment {
    fn drop(&mut self) {
        self.helper.zeroize();
    }
}

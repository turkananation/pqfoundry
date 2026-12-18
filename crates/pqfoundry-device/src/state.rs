//! Provisioning lifecycle state machine.
//!
//! Every transition is explicit; invalid transitions return
//! `ErrorCode::InvalidState`. The failed state is terminal until an explicit
//! maintenance reset.

use crate::error::{Error, Result};

const DETAIL_TRANSITION: u32 = 0x0401;

/// Provisioning lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionState {
    /// Nothing has been enrolled.
    Unprovisioned = 0,
    /// PUF helper data exists.
    PufEnrolled = 1,
    /// The signing index is initialized.
    IndexReady = 2,
    /// The ceremony has authorized provisioning.
    Authorized = 3,
    /// Provisioning completed.
    Provisioned = 4,
    /// The device is failed and requires maintenance.
    Failed = 5,
}

/// Owns and validates the provisioning state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvisioningState {
    state: ProvisionState,
}

impl ProvisioningState {
    /// Creates the unprovisioned state.
    pub const fn new() -> Self {
        Self {
            state: ProvisionState::Unprovisioned,
        }
    }

    /// Returns the current state.
    pub const fn state(&self) -> ProvisionState {
        self.state
    }

    /// Moves `Unprovisioned` to `PufEnrolled`.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn enroll(&mut self) -> Result<()> {
        self.transition(ProvisionState::Unprovisioned, ProvisionState::PufEnrolled)
    }

    /// Moves `PufEnrolled` to `IndexReady`.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn initialize_index(&mut self) -> Result<()> {
        self.transition(ProvisionState::PufEnrolled, ProvisionState::IndexReady)
    }

    /// Moves `IndexReady` to `Authorized`.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn authorize(&mut self) -> Result<()> {
        self.transition(ProvisionState::IndexReady, ProvisionState::Authorized)
    }

    /// Moves `Authorized` to `Provisioned`.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn complete(&mut self) -> Result<()> {
        self.transition(ProvisionState::Authorized, ProvisionState::Provisioned)
    }

    /// Moves any non-terminal state to `Failed`.
    ///
    /// # Errors
    ///
    /// Rejects the terminal states.
    pub fn fail(&mut self) -> Result<()> {
        match self.state {
            ProvisionState::Provisioned => Err(Error::invalid_state(DETAIL_TRANSITION)),
            ProvisionState::Failed => Err(Error::invalid_state(DETAIL_TRANSITION)),
            _ => {
                self.state = ProvisionState::Failed;
                Ok(())
            }
        }
    }

    /// Moves `Failed` back to `Unprovisioned` after maintenance.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn reset_after_maintenance(&mut self) -> Result<()> {
        self.transition(ProvisionState::Failed, ProvisionState::Unprovisioned)
    }

    fn transition(&mut self, from: ProvisionState, to: ProvisionState) -> Result<()> {
        if self.state != from {
            return Err(Error::invalid_state(DETAIL_TRANSITION));
        }
        self.state = to;
        Ok(())
    }
}

impl Default for ProvisioningState {
    fn default() -> Self {
        Self::new()
    }
}

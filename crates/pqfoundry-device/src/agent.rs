//! Provisioning agent tying the lifecycle state to reserve-burn-commit.

use crate::error::Result;
use crate::index::{IndexManager, IndexStorage};
use crate::state::{ProvisionState, ProvisioningState};

/// Outcome of one reserve-sign-commit cycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureReservation {
    index: u32,
    committed: bool,
}

impl SignatureReservation {
    /// Returns the reserved leaf index.
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Returns `true` when the signature succeeded and the index was committed.
    pub const fn committed(&self) -> bool {
        self.committed
    }
}

/// Coordinates provisioning state with the durable signing index.
#[derive(Clone, Debug)]
pub struct ProvisioningAgent<S: IndexStorage> {
    state: ProvisioningState,
    index: IndexManager<S>,
}

impl<S: IndexStorage> ProvisioningAgent<S> {
    /// Creates an agent in the unprovisioned state.
    pub const fn new(storage: S) -> Self {
        Self {
            state: ProvisioningState::new(),
            index: IndexManager::new(storage),
        }
    }

    /// Returns the lifecycle state.
    pub const fn state(&self) -> ProvisionState {
        self.state.state()
    }

    /// Returns the reserved index, if any.
    pub const fn reserved_index(&self) -> Option<u32> {
        self.index.reserved()
    }

    /// Consumes the agent and returns its storage.
    ///
    /// A reserved index stays burned because the durable counter advanced.
    pub fn into_storage(self) -> S {
        self.index.into_storage()
    }

    /// Records that PUF enrollment happened.
    ///
    /// # Errors
    ///
    /// Rejects invalid lifecycle transitions.
    pub fn mark_puf_enrolled(&mut self) -> Result<()> {
        self.state.enroll()
    }

    /// Records that the signing index is initialized.
    ///
    /// # Errors
    ///
    /// Rejects invalid lifecycle transitions.
    pub fn initialize_index(&mut self) -> Result<()> {
        self.state.initialize_index()
    }

    /// Reserves an index, runs `sign`, then commits on success or burns on
    /// failure.
    ///
    /// # Errors
    ///
    /// Propagates lifecycle, storage, and signing errors. A signing failure
    /// consumes the index and moves the device to the failed state.
    pub fn sign<F>(&mut self, sign: F) -> Result<SignatureReservation>
    where
        F: FnOnce(u32) -> Result<()>,
    {
        self.state.authorize()?;
        let index = self.index.reserve()?;
        match sign(index) {
            Ok(()) => {
                self.index.commit()?;
                self.state.complete()?;
                Ok(SignatureReservation {
                    index,
                    committed: true,
                })
            }
            Err(sign_error) => {
                self.index.burn()?;
                self.state.fail()?;
                Err(sign_error)
            }
        }
    }
}

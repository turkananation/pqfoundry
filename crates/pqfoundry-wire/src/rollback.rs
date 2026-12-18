//! Monotonic epoch and firmware-version rollback guard.
//!
//! The guard stores a durable floor. Values below the floor are rejected;
//! committing a value can only move the floor forward.

use crate::error::{Error, Result};

const DETAIL_EPOCH: u32 = 0x0501;
const DETAIL_VERSION: u32 = 0x0502;

/// Rollback floor for provisioning epochs and firmware versions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackGuard {
    epoch_floor: u32,
    version_floor: u32,
}

impl RollbackGuard {
    /// Creates a guard with explicit floors.
    pub const fn new(epoch_floor: u32, version_floor: u32) -> Self {
        Self {
            epoch_floor,
            version_floor,
        }
    }

    /// Returns the epoch floor.
    pub const fn epoch_floor(&self) -> u32 {
        self.epoch_floor
    }

    /// Returns the firmware-version floor.
    pub const fn version_floor(&self) -> u32 {
        self.version_floor
    }

    /// Checks an epoch without committing it.
    ///
    /// # Errors
    ///
    /// Rejects an epoch below the floor.
    pub fn check_epoch(&self, epoch: u32) -> Result<()> {
        if epoch < self.epoch_floor {
            Err(Error::rollback_detected(DETAIL_EPOCH))
        } else {
            Ok(())
        }
    }

    /// Raises the epoch floor to `epoch`.
    ///
    /// # Errors
    ///
    /// Rejects an epoch below the floor; the floor never decreases.
    pub fn commit_epoch(&mut self, epoch: u32) -> Result<()> {
        self.check_epoch(epoch)?;
        self.epoch_floor = epoch;
        Ok(())
    }

    /// Checks a firmware version without committing it.
    ///
    /// # Errors
    ///
    /// Rejects a version below the floor.
    pub fn check_version(&self, version: u32) -> Result<()> {
        if version < self.version_floor {
            Err(Error::rollback_detected(DETAIL_VERSION))
        } else {
            Ok(())
        }
    }

    /// Raises the firmware-version floor to `version`.
    ///
    /// # Errors
    ///
    /// Rejects a version below the floor; the floor never decreases.
    pub fn commit_version(&mut self, version: u32) -> Result<()> {
        self.check_version(version)?;
        self.version_floor = version;
        Ok(())
    }
}

//! Sliding-window anti-replay filter.
//!
//! The window remembers the highest accepted sequence for one epoch plus a
//! 64-bit bitmap of the preceding 63 sequence numbers. A frame is accepted at
//! most once; stale frames outside the window are rejected.

use crate::error::{Error, Result};

/// Width of the replay bitmap in bits.
pub const WINDOW_BITS: u32 = 64;

const DETAIL_SEQUENCE: u32 = 0x0401;
const DETAIL_EPOCH: u32 = 0x0402;
const DETAIL_TOO_OLD: u32 = 0x0403;
const DETAIL_DUPLICATE: u32 = 0x0404;
const DETAIL_SHIFT: u32 = 0x0405;
const DETAIL_ROLLBACK: u32 = 0x0406;

/// Anti-replay window for one provisioning epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayWindow {
    epoch: u32,
    highest: u32,
    bitmap: u64,
}

impl ReplayWindow {
    /// Creates a window for `epoch` with no accepted sequences.
    pub const fn new(epoch: u32) -> Self {
        Self {
            epoch,
            highest: 0,
            bitmap: 0,
        }
    }

    /// Returns the current epoch.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns the highest accepted sequence, or zero before the first frame.
    pub const fn highest(&self) -> u32 {
        self.highest
    }

    /// Returns the replay bitmap; bit 0 corresponds to `highest`.
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// Checks a frame sequence and records it when accepted.
    ///
    /// # Errors
    ///
    /// Rejects a zero sequence, a different epoch, duplicates, and sequences
    /// older than the window.
    pub fn check_and_update(&mut self, epoch: u32, sequence: u32) -> Result<()> {
        if sequence == 0 {
            return Err(Error::invalid_argument(DETAIL_SEQUENCE));
        }
        if epoch != self.epoch {
            return Err(Error::replay_detected(DETAIL_EPOCH));
        }
        if sequence > self.highest {
            let distance = sequence - self.highest;
            self.bitmap = if distance >= WINDOW_BITS {
                1
            } else {
                match self.bitmap.checked_shl(distance) {
                    Some(shifted) => shifted | 1,
                    None => 1,
                }
            };
            self.highest = sequence;
            return Ok(());
        }
        let distance = self.highest - sequence;
        if distance >= WINDOW_BITS {
            return Err(Error::replay_detected(DETAIL_TOO_OLD));
        }
        let mask = match 1_u64.checked_shl(distance) {
            Some(mask) => mask,
            None => return Err(Error::internal(DETAIL_SHIFT)),
        };
        if self.bitmap & mask != 0 {
            return Err(Error::replay_detected(DETAIL_DUPLICATE));
        }
        self.bitmap |= mask;
        Ok(())
    }

    /// Resets the window for a strictly newer epoch.
    ///
    /// # Errors
    ///
    /// Rejects the same or an older epoch as a rollback.
    pub fn reset_epoch(&mut self, epoch: u32) -> Result<()> {
        if epoch <= self.epoch {
            return Err(Error::rollback_detected(DETAIL_ROLLBACK));
        }
        self.epoch = epoch;
        self.highest = 0;
        self.bitmap = 0;
        Ok(())
    }
}

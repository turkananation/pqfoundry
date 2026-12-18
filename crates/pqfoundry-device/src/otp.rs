//! Simulated one-way OTP/eFuse storage.
//!
//! Bits can only be burned from zero to one, exactly like eFuse. The logical
//! index counter uses a unary (thermometer) encoding: the counter value is the
//! number of burned bits. Incrementing burns one more bit, which is the only
//! monotonic write an OTP can perform.

use crate::error::{Error, Result};
use crate::index::IndexStorage;

/// Number of 32-bit words in the simulated OTP image.
pub const OTP_WORDS: usize = 8;
/// Total number of one-way bits.
pub const OTP_BITS: u32 = (OTP_WORDS as u32) * 32;

const DETAIL_RANGE: u32 = 0x0601;
const DETAIL_BURNED: u32 = 0x0602;
const DETAIL_STALE: u32 = 0x0603;
const DETAIL_STEP: u32 = 0x0604;
const DETAIL_EXHAUSTED: u32 = 0x0605;
const DETAIL_COUNT: u32 = 0x0606;

/// One-way simulated eFuse image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimOtp {
    words: [u32; OTP_WORDS],
}

impl SimOtp {
    /// Creates a fully unburned image.
    pub const fn new() -> Self {
        Self {
            words: [0; OTP_WORDS],
        }
    }

    /// Returns the raw OTP words.
    pub const fn words(&self) -> &[u32; OTP_WORDS] {
        &self.words
    }

    /// Burns one bit. A bit can be burned only once.
    ///
    /// # Errors
    ///
    /// Rejects out-of-range words or bits and already-burned bits.
    pub fn burn_bit(&mut self, word_index: usize, bit: u32) -> Result<()> {
        let mask = match 1_u32.checked_shl(bit) {
            Some(mask) => mask,
            None => return Err(Error::out_of_range(DETAIL_RANGE)),
        };
        let word = self
            .words
            .get_mut(word_index)
            .ok_or(Error::out_of_range(DETAIL_RANGE))?;
        if *word & mask != 0 {
            return Err(Error::invalid_state(DETAIL_BURNED));
        }
        *word |= mask;
        Ok(())
    }

    /// Counts burned bits, which is the logical counter value.
    ///
    /// # Errors
    ///
    /// Returns an overflow error if the count cannot be represented.
    pub fn burned_count(&self) -> Result<u32> {
        let mut total = 0_u32;
        for word in &self.words {
            total = total
                .checked_add(word.count_ones())
                .ok_or(Error::overflow(DETAIL_COUNT))?;
        }
        Ok(total)
    }

    /// Burns the next unburned bit.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::IndexExhausted`] when every bit is burned.
    ///
    /// [`ErrorCode::IndexExhausted`]: crate::error::ErrorCode::IndexExhausted
    pub fn burn_next(&mut self) -> Result<()> {
        let mut target = None;
        for (word_index, word) in self.words.iter().enumerate() {
            if *word != u32::MAX {
                target = Some((word_index, (!*word).trailing_zeros()));
                break;
            }
        }
        match target {
            Some((word_index, bit)) => self.burn_bit(word_index, bit),
            None => Err(Error::index_exhausted(DETAIL_EXHAUSTED)),
        }
    }
}

impl Default for SimOtp {
    fn default() -> Self {
        Self::new()
    }
}

impl IndexStorage for SimOtp {
    fn read_counter(&self) -> Result<u32> {
        self.burned_count()
    }

    fn advance(&mut self, expected: u32, next: u32) -> Result<()> {
        let current = self.burned_count()?;
        if current != expected {
            return Err(Error::invalid_state(DETAIL_STALE));
        }
        match expected.checked_add(1) {
            Some(required) if next == required => {}
            Some(_) => return Err(Error::invalid_argument(DETAIL_STEP)),
            None => return Err(Error::index_exhausted(DETAIL_EXHAUSTED)),
        }
        self.burn_next()
    }
}

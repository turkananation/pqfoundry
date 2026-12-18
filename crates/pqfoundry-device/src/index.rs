//! Reserve-burn-commit safety for LMS/XMSS leaf indices.
//!
//! The durable counter is advanced **before** an index is handed out. A
//! signature failure, abort, or power loss therefore burns the index instead
//! of reusing it. There is no operation that decrements the counter.

use crate::error::{Error, Result};

const DETAIL_INVALID_STATE: u32 = 0x0201;
const DETAIL_EXHAUSTED: u32 = 0x0202;

/// Durable monotonic index storage, normally OTP/eFuse.
pub trait IndexStorage {
    /// Returns the next unused index.
    fn read_counter(&self) -> Result<u32>;

    /// Durably advances the counter from `expected` to `next`.
    ///
    /// Implementations must either persist the new value or leave the old one
    /// unchanged; a torn write that loses the increment is a contract
    /// violation because it could allow index reuse.
    fn advance(&mut self, expected: u32, next: u32) -> Result<()>;
}

/// Owns one reserved index at a time over durable storage.
#[derive(Clone, Debug)]
pub struct IndexManager<S: IndexStorage> {
    storage: S,
    reserved: Option<u32>,
}

impl<S: IndexStorage> IndexManager<S> {
    /// Creates a manager with no reservation.
    pub const fn new(storage: S) -> Self {
        Self {
            storage,
            reserved: None,
        }
    }

    /// Returns the currently reserved index, if any.
    pub const fn reserved(&self) -> Option<u32> {
        self.reserved
    }

    /// Borrows the underlying storage.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Consumes the manager and returns its storage.
    ///
    /// A still-reserved index is left burned: the durable counter has already
    /// advanced.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Reserves the next index and durably advances the counter first.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] when an index is already reserved,
    /// and [`ErrorCode::IndexExhausted`] when the counter cannot advance.
    ///
    /// [`ErrorCode::InvalidState`]: crate::error::ErrorCode::InvalidState
    /// [`ErrorCode::IndexExhausted`]: crate::error::ErrorCode::IndexExhausted
    pub fn reserve(&mut self) -> Result<u32> {
        if self.reserved.is_some() {
            return Err(Error::invalid_state(DETAIL_INVALID_STATE));
        }
        let current = self.storage.read_counter()?;
        let next = current
            .checked_add(1)
            .ok_or(Error::index_exhausted(DETAIL_EXHAUSTED))?;
        self.storage.advance(current, next)?;
        self.reserved = Some(current);
        Ok(current)
    }

    /// Commits the reserved index after a successful signature.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] when nothing is reserved.
    ///
    /// [`ErrorCode::InvalidState`]: crate::error::ErrorCode::InvalidState
    pub fn commit(&mut self) -> Result<u32> {
        match self.reserved.take() {
            Some(index) => Ok(index),
            None => Err(Error::invalid_state(DETAIL_INVALID_STATE)),
        }
    }

    /// Burns the reserved index after a failed signature or abort.
    ///
    /// Burning is indistinguishable from committing at the storage level: the
    /// index is consumed either way. It never decrements the counter.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] when nothing is reserved.
    ///
    /// [`ErrorCode::InvalidState`]: crate::error::ErrorCode::InvalidState
    pub fn burn(&mut self) -> Result<u32> {
        match self.reserved.take() {
            Some(index) => Ok(index),
            None => Err(Error::invalid_state(DETAIL_INVALID_STATE)),
        }
    }
}

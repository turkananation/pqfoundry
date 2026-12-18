//! C error type and stable status constants.

use pqfoundry_wire::{Error, ErrorCode};

/// Success status.
pub const PQFOUNDRY_OK: i32 = 0;
/// A caller-supplied argument failed validation.
pub const PQFOUNDRY_INVALID_ARGUMENT: i32 = -1;
/// The operation is not valid for the current state.
pub const PQFOUNDRY_INVALID_STATE: i32 = -2;
/// A supplied buffer has an unexpected length.
pub const PQFOUNDRY_LENGTH_MISMATCH: i32 = -4;
/// A register, index, or address is outside its permitted range.
pub const PQFOUNDRY_OUT_OF_RANGE: i32 = -5;
/// A checked arithmetic operation would overflow.
pub const PQFOUNDRY_OVERFLOW: i32 = -6;
/// Frame authentication failed.
pub const PQFOUNDRY_AUTHENTICATION_FAILED: i32 = -7;
/// A replayed frame was rejected.
pub const PQFOUNDRY_REPLAY_DETECTED: i32 = -8;
/// A stale epoch or firmware version was rejected.
pub const PQFOUNDRY_ROLLBACK_DETECTED: i32 = -9;
/// The approval quorum is not satisfied.
pub const PQFOUNDRY_QUORUM_NOT_MET: i32 = -10;
/// The signing index space is exhausted.
pub const PQFOUNDRY_INDEX_EXHAUSTED: i32 = -11;
/// A policy denied the operation.
pub const PQFOUNDRY_POLICY_DENIED: i32 = -12;
/// A simulated or real power interruption occurred.
pub const PQFOUNDRY_INTERRUPTED: i32 = -13;
/// The request is not supported by this revision.
pub const PQFOUNDRY_UNSUPPORTED: i32 = -16;
/// An internal invariant was violated.
pub const PQFOUNDRY_INTERNAL: i32 = -18;

pub(crate) const DETAIL_NULL_POINTER: u32 = 0x1001;

/// Error value returned by every C entry point.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqfoundryError {
    /// Stable status code.
    pub code: i32,
    /// Module-defined detail value.
    pub detail: u32,
}

impl PqfoundryError {
    pub(crate) const OK: Self = Self {
        code: PQFOUNDRY_OK,
        detail: 0,
    };

    /// Converts an internal error into its stable C representation.
    pub const fn from_error(error: Error) -> Self {
        Self {
            code: error.status(),
            detail: error.detail(),
        }
    }

    /// Returns `true` when the status is success.
    pub const fn is_ok(self) -> bool {
        self.code == PQFOUNDRY_OK
    }

    pub(crate) const fn invalid_argument(detail: u32) -> Self {
        Self {
            code: PQFOUNDRY_INVALID_ARGUMENT,
            detail,
        }
    }
}

const _: () = assert!(PQFOUNDRY_OK == ErrorCode::Ok.status());
const _: () = assert!(PQFOUNDRY_INVALID_ARGUMENT == ErrorCode::InvalidArgument.status());
const _: () = assert!(PQFOUNDRY_INVALID_STATE == ErrorCode::InvalidState.status());
const _: () = assert!(PQFOUNDRY_LENGTH_MISMATCH == ErrorCode::LengthMismatch.status());
const _: () = assert!(PQFOUNDRY_OUT_OF_RANGE == ErrorCode::OutOfRange.status());
const _: () = assert!(PQFOUNDRY_OVERFLOW == ErrorCode::Overflow.status());
const _: () = assert!(PQFOUNDRY_AUTHENTICATION_FAILED == ErrorCode::AuthenticationFailed.status());
const _: () = assert!(PQFOUNDRY_REPLAY_DETECTED == ErrorCode::ReplayDetected.status());
const _: () = assert!(PQFOUNDRY_ROLLBACK_DETECTED == ErrorCode::RollbackDetected.status());
const _: () = assert!(PQFOUNDRY_QUORUM_NOT_MET == ErrorCode::QuorumNotMet.status());
const _: () = assert!(PQFOUNDRY_INDEX_EXHAUSTED == ErrorCode::IndexExhausted.status());
const _: () = assert!(PQFOUNDRY_POLICY_DENIED == ErrorCode::PolicyDenied.status());
const _: () = assert!(PQFOUNDRY_INTERRUPTED == ErrorCode::Interrupted.status());
const _: () = assert!(PQFOUNDRY_UNSUPPORTED == ErrorCode::Unsupported.status());
const _: () = assert!(PQFOUNDRY_INTERNAL == ErrorCode::Internal.status());
const _: () = assert!(core::mem::size_of::<PqfoundryError>() == 8);
const _: () = assert!(core::mem::offset_of!(PqfoundryError, detail) == 4);

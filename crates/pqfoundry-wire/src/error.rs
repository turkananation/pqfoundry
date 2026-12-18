//! Stable status codes shared by every PQFoundry crate.
//!
//! Numeric values are part of the hardware and C ABI contract. Existing
//! discriminants must never be renumbered; new failures take new values.

use core::fmt;

/// Exhaustive status code returned by every fallible PQFoundry operation.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Operation completed successfully.
    Ok = 0,
    /// A caller-supplied argument failed validation.
    InvalidArgument = -1,
    /// The operation is not valid for the current state.
    InvalidState = -2,
    /// A supplied buffer or slice has an unexpected length.
    LengthMismatch = -4,
    /// A register, index, or address is outside its permitted range.
    OutOfRange = -5,
    /// A checked arithmetic operation would overflow.
    Overflow = -6,
    /// Frame authentication failed.
    AuthenticationFailed = -7,
    /// A replayed frame was rejected.
    ReplayDetected = -8,
    /// A stale epoch or firmware version was rejected.
    RollbackDetected = -9,
    /// The approval quorum is not satisfied.
    QuorumNotMet = -10,
    /// The signing index space is exhausted.
    IndexExhausted = -11,
    /// A policy denied the operation.
    PolicyDenied = -12,
    /// A simulated or real power interruption occurred.
    Interrupted = -13,
    /// The request is not supported by this revision.
    Unsupported = -16,
    /// An internal invariant was violated.
    Internal = -18,
}

impl ErrorCode {
    /// Returns the stable numeric status used across the C ABI.
    pub const fn status(self) -> i32 {
        self as i32
    }

    /// Decodes a stable numeric status, returning `None` for unknown values.
    pub const fn from_status(status: i32) -> Option<Self> {
        match status {
            0 => Some(Self::Ok),
            -1 => Some(Self::InvalidArgument),
            -2 => Some(Self::InvalidState),
            -4 => Some(Self::LengthMismatch),
            -5 => Some(Self::OutOfRange),
            -6 => Some(Self::Overflow),
            -7 => Some(Self::AuthenticationFailed),
            -8 => Some(Self::ReplayDetected),
            -9 => Some(Self::RollbackDetected),
            -10 => Some(Self::QuorumNotMet),
            -11 => Some(Self::IndexExhausted),
            -12 => Some(Self::PolicyDenied),
            -13 => Some(Self::Interrupted),
            -16 => Some(Self::Unsupported),
            -18 => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Error value with a stable status code and a small numeric detail field.
///
/// The layout is fixed at eight bytes so the same value crosses the C ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    pub(crate) code: ErrorCode,
    pub(crate) detail: u32,
}

impl Error {
    /// Creates an error from a status code and a module-defined detail value.
    pub const fn new(code: ErrorCode, detail: u32) -> Self {
        Self { code, detail }
    }

    /// Returns the status code.
    pub const fn code(self) -> ErrorCode {
        self.code
    }

    /// Returns the module-defined detail value.
    pub const fn detail(self) -> u32 {
        self.detail
    }

    /// Returns the stable numeric status.
    pub const fn status(self) -> i32 {
        self.code.status()
    }

    /// Returns `true` when the status is [`ErrorCode::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self.code, ErrorCode::Ok)
    }

    /// Creates an invalid-argument error.
    pub const fn invalid_argument(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidArgument, detail)
    }

    /// Creates an invalid-state error.
    pub const fn invalid_state(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidState, detail)
    }

    /// Creates a length-mismatch error.
    pub const fn length_mismatch(detail: u32) -> Self {
        Self::new(ErrorCode::LengthMismatch, detail)
    }

    /// Creates an out-of-range error.
    pub const fn out_of_range(detail: u32) -> Self {
        Self::new(ErrorCode::OutOfRange, detail)
    }

    /// Creates an overflow error.
    pub const fn overflow(detail: u32) -> Self {
        Self::new(ErrorCode::Overflow, detail)
    }

    /// Creates an authentication-failure error.
    pub const fn authentication_failed(detail: u32) -> Self {
        Self::new(ErrorCode::AuthenticationFailed, detail)
    }

    /// Creates a replay-detection error.
    pub const fn replay_detected(detail: u32) -> Self {
        Self::new(ErrorCode::ReplayDetected, detail)
    }

    /// Creates a rollback-detection error.
    pub const fn rollback_detected(detail: u32) -> Self {
        Self::new(ErrorCode::RollbackDetected, detail)
    }

    /// Creates a quorum-not-met error.
    pub const fn quorum_not_met(detail: u32) -> Self {
        Self::new(ErrorCode::QuorumNotMet, detail)
    }

    /// Creates an index-exhausted error.
    pub const fn index_exhausted(detail: u32) -> Self {
        Self::new(ErrorCode::IndexExhausted, detail)
    }

    /// Creates a policy-denied error.
    pub const fn policy_denied(detail: u32) -> Self {
        Self::new(ErrorCode::PolicyDenied, detail)
    }

    /// Creates an interruption error.
    pub const fn interrupted(detail: u32) -> Self {
        Self::new(ErrorCode::Interrupted, detail)
    }

    /// Creates an unsupported-operation error.
    pub const fn unsupported(detail: u32) -> Self {
        Self::new(ErrorCode::Unsupported, detail)
    }

    /// Creates an internal-invariant error.
    pub const fn internal(detail: u32) -> Self {
        Self::new(ErrorCode::Internal, detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.code {
            ErrorCode::Ok => "ok",
            ErrorCode::InvalidArgument => "invalid-argument",
            ErrorCode::InvalidState => "invalid-state",
            ErrorCode::LengthMismatch => "length-mismatch",
            ErrorCode::OutOfRange => "out-of-range",
            ErrorCode::Overflow => "overflow",
            ErrorCode::AuthenticationFailed => "authentication-failed",
            ErrorCode::ReplayDetected => "replay-detected",
            ErrorCode::RollbackDetected => "rollback-detected",
            ErrorCode::QuorumNotMet => "quorum-not-met",
            ErrorCode::IndexExhausted => "index-exhausted",
            ErrorCode::PolicyDenied => "policy-denied",
            ErrorCode::Interrupted => "interrupted",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::Internal => "internal",
        };
        write!(
            formatter,
            "pqfoundry error {name} (detail {:#010x})",
            self.detail
        )
    }
}

impl core::error::Error for Error {}

/// Result alias used by every PQFoundry crate.
pub type Result<T> = core::result::Result<T, Error>;

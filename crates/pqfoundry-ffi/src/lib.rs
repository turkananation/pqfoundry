//! C ABI for PQFoundry ATE integration.
//!
//! The `unsafe` operations are confined to `ffi.rs`; every block documents its
//! pointer contract and performs one operation. Ceremony handles are opaque
//! 64-bit values with generation counters; image validation helpers are pure
//! Rust in `image.rs` and their pointer entry points live in `ffi.rs`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

pub mod error;
pub mod ffi;
pub mod handle;
pub mod image;
pub mod types;

pub use error::{
    PQFOUNDRY_AUTHENTICATION_FAILED, PQFOUNDRY_INDEX_EXHAUSTED, PQFOUNDRY_INTERNAL,
    PQFOUNDRY_INTERRUPTED, PQFOUNDRY_INVALID_ARGUMENT, PQFOUNDRY_INVALID_STATE,
    PQFOUNDRY_LENGTH_MISMATCH, PQFOUNDRY_OK, PQFOUNDRY_OUT_OF_RANGE, PQFOUNDRY_OVERFLOW,
    PQFOUNDRY_POLICY_DENIED, PQFOUNDRY_QUORUM_NOT_MET, PQFOUNDRY_REPLAY_DETECTED,
    PQFOUNDRY_ROLLBACK_DETECTED, PQFOUNDRY_UNSUPPORTED, PqfoundryError,
};
pub use ffi::{
    PqfoundryVerifier, PqfoundryVerifyFn, pqfoundry_image_verify, pqfoundry_image_verify_signature,
};
pub use types::{
    PQFOUNDRY_ABI_VERSION, PQFOUNDRY_CEREMONY_APPROVED, PQFOUNDRY_CEREMONY_COLLECTING,
    PQFOUNDRY_CEREMONY_DRAFT, PQFOUNDRY_CEREMONY_EXECUTED, PQFOUNDRY_CEREMONY_REJECTED,
    PqfoundryApproval, PqfoundryCeremony, PqfoundryCeremonyOutcome, PqfoundryImageInfo,
    PqfoundryQuorumPolicy,
};

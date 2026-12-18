//! PQFoundry provisioning wire protocol.
//!
//! `no_std`, allocation-free, and free of `unsafe`. This crate owns the stable
//! status contract, CRC-32C framing, big-endian codec helpers, the sliding
//! replay window, the rollback guard, and the frame-authentication boundary.
//! It does not implement ML-DSA.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

pub mod anti_replay;
pub mod auth;
pub mod codec;
pub mod crc32c;
pub mod error;
pub mod frame;
pub mod rollback;

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "../../../kani/replay_window.rs"]
mod kani_replay_window;

pub use anti_replay::{ReplayWindow, WINDOW_BITS};
pub use auth::{FrameAuthenticator, MlDsaAteVerifier, tags_match};
pub use error::{Error, ErrorCode, Result};
pub use frame::{
    AUTH_TAG_BYTES, AUTH_TAG_OFFSET, FRAME_CRC_BYTES, FRAME_HEADER_BYTES, FRAME_MAGIC,
    FRAME_OVERHEAD, FRAME_VERSION, Frame, FrameKind, MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES,
    PAYLOAD_OFFSET,
};
pub use rollback::RollbackGuard;

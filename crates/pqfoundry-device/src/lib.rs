//! PQFoundry device provisioning agent.
//!
//! `no_std`, allocation-free, and free of `unsafe`. This crate owns the
//! device-side provisioning lifecycle: PUF enrollment state, simulated
//! one-way OTP storage, the reserve-burn-commit signing index, the fixed
//! CSR template, and the agent that ties them together. It does not
//! characterize real silicon.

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

pub mod agent;
pub mod csr;
pub mod error;
pub mod index;
pub mod otp;
pub mod pqforge;
pub mod puf;
pub mod state;

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "../../../kani/index_never_reused.rs"]
mod kani_index_never_reused;

pub use agent::{ProvisioningAgent, SignatureReservation};
pub use error::{Error, ErrorCode, Result};
pub use index::{IndexManager, IndexStorage};
pub use otp::{OTP_BITS, OTP_WORDS, SimOtp};
pub use puf::{PUF_HELPER_BYTES, PUF_SECRET_BYTES, PufEnrollment, PufProvider, PufState};
pub use state::{ProvisionState, ProvisioningState};

//! Host-only terminal console for the PQFoundry provisioning ceremony.
//!
//! The crate separates a pure state model ([`app::App`]) from three skins: a
//! ratatui terminal view, a line-oriented plain renderer, and a JSON custody
//! record. The ceremony itself is owned by
//! [`ceremony::CeremonySession`], which drives
//! `pqfoundry_ceremony::CeremonyCoordinator`; the console never re-implements
//! quorum, policy, attestation, or audit logic.
//!
//! Headless-first: when stdout is not a TTY, or `--plain`/`--json` is passed,
//! the binary never enters raw mode or the alternate screen. Attestation
//! bytes, PUF secrets, and raw approvals are never printed.

#![forbid(unsafe_code)]

pub mod app;
pub mod approval_input;
pub mod ceremony;
pub mod cli;
pub mod command;
pub mod device;
pub mod headless;
pub mod render;
pub mod terminal;
pub mod view;

pub use app::{Action, App, Confirm, Focus, Key, Prompt};
pub use ceremony::{CeremonySession, CeremonySpec, ConsoleVerifier, SubmitError};
pub use pqfoundry_ceremony::CeremonyState;
pub use render::{Theme, render};
pub use view::{
    ApprovalRow, AttestationState, AuditStatus, AuditView, CeremonyView, DeviceView, Event,
    EventKind, PolicyView, QuorumView,
};

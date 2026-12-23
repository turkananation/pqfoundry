//! PQForge accelerator register-window contract.
//!
//! PQFoundry provisions PQForge devices and shares the accelerator's 64 KiB
//! MMIO window map with `pqforge_hal` (the schema owner) and `pqfirmware` (the
//! consumer). These constants are the values PQFoundry uses; the conformance
//! test in `tests/register_conformance.rs` re-derives them from the sibling
//! `register_schema.toml` and generated header instead of trusting this file.
//!
//! No register is accessed by this crate: it models the device, it does not
//! drive MMIO. The map is a contract, not a silicon claim.

/// Register schema version this crate was checked against.
pub const SCHEMA_VERSION: u32 = 1;
/// SHA-256 of the `register_schema.toml` revision this crate was checked
/// against (`1e8006158408d8022145705c5a8518c11a396d242d816892a5c59ff5f2c10161`).
pub const SCHEMA_SHA256: [u8; 32] = [
    0x1e, 0x80, 0x06, 0x15, 0x84, 0x08, 0xd8, 0x02, 0x21, 0x45, 0x70, 0x5c, 0x5a, 0x85, 0x18, 0xc1,
    0x1a, 0x39, 0x6d, 0x24, 0x2d, 0x81, 0x68, 0x92, 0xa5, 0xc5, 0x9f, 0xf5, 0xf2, 0xc1, 0x01, 0x61,
];

/// Base address of the accelerator MMIO window.
pub const ACCELERATOR_BASE: u32 = 0x3000_0000;
/// Size of the accelerator MMIO window in bytes.
pub const ACCELERATOR_WINDOW_BYTES: u32 = 0x0001_0000;
/// Register ABI version reported by `CSR.VERSION` bits 15..0.
pub const ABI_VERSION: u32 = 1;
/// Hardware identifier reported by `CSR.VERSION` bits 31..16.
pub const HARDWARE_ID: u32 = 0x5046;

/// CSR window offset: control, status, interrupts, and the H2D ring.
pub const CSR_WINDOW_OFFSET: u32 = 0x0000;
/// CSR window size in bytes.
pub const CSR_WINDOW_BYTES: u32 = 0x1000;
/// Mailbox window offset: FIFOs, payload RAM, and the D2H ring.
pub const MAILBOX_WINDOW_OFFSET: u32 = 0x1000;
/// Mailbox window size in bytes.
pub const MAILBOX_WINDOW_BYTES: u32 = 0x1000;
/// Instruction RAM window offset.
pub const INSTRUCTION_WINDOW_OFFSET: u32 = 0x2000;
/// Instruction RAM window size in bytes.
pub const INSTRUCTION_WINDOW_BYTES: u32 = 0x4000;
/// Shared I/O window offset: host-visible data, never secrets.
pub const SHARED_IO_WINDOW_OFFSET: u32 = 0x6000;
/// Shared I/O window size in bytes.
pub const SHARED_IO_WINDOW_BYTES: u32 = 0x8000;
/// Key vault window offset: write-only key material and zeroize.
pub const KEY_VAULT_WINDOW_OFFSET: u32 = 0xE000;
/// Key vault window size in bytes.
pub const KEY_VAULT_WINDOW_BYTES: u32 = 0x1000;
/// Reserved window offset: bring-up registers and the OTP/eFuse array.
pub const RESERVED_WINDOW_OFFSET: u32 = 0xF000;
/// Reserved window size in bytes.
pub const RESERVED_WINDOW_BYTES: u32 = 0x1000;

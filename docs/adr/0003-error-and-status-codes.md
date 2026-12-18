# ADR 0003: Stable error and status-code contract

## Status

Accepted.

## Context

Provisioning errors cross Rust logic, durable device state, the wire protocol,
and the C ABI. Drifting enums would break the numeric contract.

## Decision

- `pqfoundry-wire::error::ErrorCode` is the single `#[repr(i32)]` status enum:
  0 success; -1 invalid argument; -2 invalid state; -4 length mismatch;
  -5 out of range; -6 overflow; -7 authentication failed; -8 replay detected;
  -9 rollback detected; -10 quorum not met; -11 index exhausted;
  -12 policy denied; -13 interrupted; -16 unsupported; -18 internal.
- `Error` is `#[repr(C)]` with a status and `u32` detail; it is eight bytes.
- The C ABI mirrors it as `pqfoundry_error_t` plus `PQFOUNDRY_*` constants,
  tied by compile-time assertions.
- Values are never renumbered; new failures take new negative values.
  `detail` is not stable.

## Consequences

Hardware, Rust, and C share one vocabulary. Context is limited to one `u32`,
so rich messages stay on the Rust `Display` side.

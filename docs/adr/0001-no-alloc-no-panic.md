# ADR 0001: No allocation and no panics in wire and device crates

## Status

Accepted.

## Context

Provisioning code runs next to OTP, PUF, and signing hardware. An allocation
failure or unwind can leave durable state and secrets in an unknown state.

## Decision

- `pqfoundry-wire` and `pqfoundry-device` are `#![no_std]` and allocation-free.
- `crates/**/*.rs` contains no `unwrap`, `expect`, `panic!`, `todo!`,
  `unimplemented!`, `unreachable!`, implicit indexing, or lint suppression,
  enforced by workspace lints and `scripts/check-hygiene.sh`.
- Host crates (`pqfoundry-ceremony`, `pqfoundry-ffi`) may use `std` but keep
  the same panic prohibition.
- Compile-time assertions are allowed because they cannot fail at runtime.

## Consequences

Every failure path is a typed value. Fixed-size buffers and caller-provided
output slices replace `Vec` in core. The host ceremony pays for `std`
allocation, recorded as a claim limit.

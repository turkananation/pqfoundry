# ADR 0002: Unsafe only in the C ABI boundary

## Status

Accepted.

## Context

Wire parsing, device state, and ceremony logic are pure Rust. Raw pointers
exist only where C callers meet the library.

## Decision

- Only `pqfoundry-ffi` may contain `unsafe`; every other crate declares
  `#![forbid(unsafe_code)]`.
- Unsafe blocks live in `pqfoundry-ffi/src/ffi.rs` or FFI tests.
- Pointer-taking functions are `unsafe extern "C"` with `# Safety` docs.
- Each block performs one operation and carries a `SAFETY` justification.
- `clippy::undocumented_unsafe_blocks` and
  `clippy::multiple_unsafe_ops_per_block` are denied.
- `scripts/check-unsafe.sh` enforces the file allowlist.

## Consequences

The unsafe surface is one file plus tests. A new boundary requires updating
this ADR, the script, and the review packet.

# Contributing

1. One responsibility per crate; keep the trust boundaries in
   `docs/architecture.md` intact.
2. No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`,
   implicit indexing, or lint suppression in `crates/**/*.rs`.
3. `unsafe` only in `pqfoundry-ffi/src/ffi.rs` (or its tests), one operation
   per block, with a `SAFETY` justification.
4. Any index-related change must preserve reserve-burn-commit and add
   power-loss coverage.
5. Any ABI or wire-layout change requires a version decision, header
   regeneration, and updated `_Static_assert`s.
6. Update the crate `REVIEW.md`, requirements, and verification matrix.
7. Run `scripts/check.sh`, `cargo kani -p pqfoundry-wire`,
   `cargo kani -p pqfoundry-device`, and `cargo-deny check` when available.

Rust 2024, pinned toolchain, 100-column formatting, functions under 60 lines,
no recursion.

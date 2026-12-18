# Review checklist

## Review packet (per crate)

- [ ] Purpose and non-goals are accurate.
- [ ] Trust boundary and dataflow diagram matches the code.
- [ ] Every public API item is documented.
- [ ] State machine and invariants are stated and testable.
- [ ] Unsafe justification lists every boundary and `SAFETY` argument.
- [ ] Requirement IDs map to real tests or gates.
- [ ] Residual risks and claim limits are honest.
- [ ] Estimated review time is plausible.

## Code

- [ ] No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`,
      `unreachable!`, implicit indexing, or lint suppression.
- [ ] Every fallible path returns `Result<T, Error>`.
- [ ] Validation precedes mutation and pointer arithmetic.
- [ ] Checked arithmetic on counters, offsets, and lengths.
- [ ] Loops are bounded; no recursion.
- [ ] Secrets use `Zeroizing`/`Zeroize`; comparisons use `ConstantTimeEq`.
- [ ] `#[repr(C)]` types have reserved fields and layout assertions.
- [ ] Each `unsafe` block is one operation with a valid `SAFETY` comment.
- [ ] The signing index advances before use and never decrements.
- [ ] Quorum counts distinct signers and is not described as threshold signing.
- [ ] No secret appears in `Debug`, errors, or shared buffers.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo test --workspace --doc --locked`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] RISC-V `no_std` builds for wire and device
- [ ] `scripts/check-no-alloc.sh`
- [ ] `scripts/check-unsafe.sh`
- [ ] `scripts/check-hygiene.sh`
- [ ] `scripts/check-size.sh`
- [ ] `scripts/check-headers.sh`
- [ ] `scripts/check-ffi-smoke.sh`
- [ ] `cargo kani -p pqfoundry-wire`
- [ ] `cargo kani -p pqfoundry-device`
- [ ] `cargo-deny check`
- [ ] `cargo check --manifest-path fuzz/Cargo.toml --locked`

## Sign-off

| Role | Name | Date | Scope |
| --- | --- | --- | --- |
| Author | | | |
| Reviewer | | | |
| Security reviewer | | | |
| Safety reviewer | | | |

Sign-off records a review of the packet, not NASA/JPL certification.

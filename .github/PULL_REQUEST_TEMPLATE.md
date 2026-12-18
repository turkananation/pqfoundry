## Summary

<!-- What changed and why. -->

## Scope

- [ ] ABI change (header regenerated, version considered)
- [ ] Wire format change
- [ ] Index-safety change (power-loss tests added)
- [ ] Unsafe boundary change (ADR 0002 updated)
- [ ] Status-code change (never renumber existing values)

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo test --workspace --doc --locked`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] `scripts/check-no-std.sh`
- [ ] `scripts/check-no-alloc.sh`
- [ ] `scripts/check-unsafe.sh`
- [ ] `scripts/check-hygiene.sh`
- [ ] `scripts/check-size.sh`
- [ ] `scripts/check-headers.sh`
- [ ] `scripts/check-ffi-smoke.sh`
- [ ] `cargo kani -p pqfoundry-wire`
- [ ] `cargo kani -p pqfoundry-device`
- [ ] `cargo-deny check`

## Claim boundary

- [ ] No documentation claims certification, full conformance, or silicon validation.
- [ ] Quorum is described as distinct approvals, not threshold signing.

# Safety case

## Claim

**G1:** Within the claim boundary, PQFoundry provides its documented wire,
device-provisioning, ceremony, and C ABI behaviors in memory-safe Rust, with
panic-capable constructs excluded from `crates/`, unsafe confined to the C ABI,
and the reserve-burn-commit invariant never violated by the tested software
model.

G1 is not a claim that the device is secure in silicon, that the PUF or OTP is
physically reliable, that ML-DSA is implemented correctly, or that the system
is flight-safe.

## Strategy

**S1 – Design:** separate pure wire logic, device state, ceremony logic, and
the ABI; one responsibility per crate (`docs/architecture.md`).

**S2 – Verification:** every requirement maps to tests, Kani harnesses,
static-boundary scans, layout assertions, and C smoke (`docs/verification-matrix.md`).

**S3 – Configuration:** pinned toolchain, exact dependencies, committed lockfile,
cbindgen header diff, cargo-deny.

**S4 – Fault containment:** durable index advance precedes use; replay and
rollback are filtered; quorum requires distinct signers; audit chain detects
tampering; abort burns the index.

## Evidence

| Evidence | Location |
| --- | --- |
| Requirements and traceability | `docs/requirements.md`, `docs/verification-matrix.md` |
| Index-never-reused proof | `kani/index_never_reused.rs`, exhaustive four-step power-loss test |
| Replay-window proof | `kani/replay_window.rs` |
| Exhaustive bounded power-loss model | `crates/pqfoundry-device/src/tests/power_loss.rs` |
| Ceremony e2e | `crates/pqfoundry-ceremony/tests/ceremony_e2e.rs` |
| C ABI | `tests/ffi_header_smoke.c`, `crates/pqfoundry-ffi/tests/ffi_roundtrip.rs` |
| Boundary scans | `scripts/check-{unsafe,hygiene,no-alloc}.sh` |
| Review packets | `crates/*/REVIEW.md` |

## Defeaters

- **D1:** PUF, OTP, and accelerator behavior are software doubles; silicon
  wear, tearing, and PUF instability are unvalidated.
- **D2:** Kani and power-loss tests are bounded models, not unbounded proofs.
- **D3:** No independent V&V or external assessment.
- **D4:** ML-DSA and threshold signing are not implemented; the verifier is
  pluggable.
- **D5:** The audit chain is tamper-evident only with an external anchor.
- **D6:** The CSR uses placeholder OIDs and has no CA interoperability.
- **D7:** No side-channel or fault-injection evaluation.

## Conclusion

G1 is supported for the tested software, subject to D1–D7. This is an internal
argument, **aligned with, not certified to** NASA/JPL practices, and not a
flight-safety case.

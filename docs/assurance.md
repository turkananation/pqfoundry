# Assurance basis and claim boundary

**Claim: this software is aligned with the practices below, not certified to
them.** No NASA, JPL, or other external body has reviewed or certified this
repository. There is no flight-safety certification, no FIPS 140-3/CMVP
validation, and no ACVP conformance claim.

## Standards cited

| Document | How it is cited | Verification |
| --- | --- | --- |
| NPR 7150.2D, *NASA Software Engineering Requirements* | Lifecycle, requirements, reviews, configuration management | Revision D confirmed via NODIS on 2026-12-18; effective 2022-03-08, expires 2027-03-08 |
| NASA-STD-8739.8, *Software Assurance and Software Safety Standard* | Assurance and safety-analysis practices | Cited by document number only; current revision **not verified** in this environment |
| NASA-STD-8719.13, *Software Safety Standard* | Hazard analysis and safety-case structure | Cited by document number only; current revision **not verified** in this environment |
| *The Power of Ten – Rules for Developing Safety Critical Code* (Holzmann, IEEE Computer, 2006) | Coding rules | Applied as described below |
| SpaceX-style practices | Hardware-in-the-loop, fault containment, deterministic recovery | No public SpaceX software certification standard exists; nothing is labelled "SpaceX certified" |

Confirm the current revision of each NASA standard at `standards.nasa.gov`
before reusing this alignment claim.

## JPL Power of Ten

| Rule | How this repository addresses it | Status |
| --- | --- | --- |
| 1. Simple control flow, no goto/setjmp, no recursion | Rust has no `goto`/`setjmp`; no recursive functions | Full (review) |
| 2. Fixed upper bounds on loops | Loops iterate slices, fixed arrays, or bounded windows; Kani harnesses declare unwind bounds | Full |
| 3. No dynamic allocation after initialization | `no_std` wire/device crates allocate nothing; ceremony/FFI use `std` collections | Partial: core crates full, host layers use `std` |
| 4. Functions under 60 lines | `clippy::too_many_lines` with threshold 60 | Full (CI gate) |
| 5. Assertion density ≥ 2 per function | Tests and Kani harnesses are assertion-heavy; production code prefers typed validation | Partial |
| 6. Smallest scope for data | Rust ownership, private fields, module-private internals | Full (review) |
| 7. Check return values and parameters | `unused_must_use = deny`, `Result` everywhere, validation before mutation | Full |
| 8. Preprocessor limited | No C preprocessor; minimal `macro_rules!`, `cfg(test)`/`cfg(kani)` only | Partial / applicable as written |
| 9. Restricted pointers, one dereference level | Unsafe only in the FFI boundary; one operation per block | Full (review + script) |
| 10. All warnings, static analysis, zero warnings, test every change | `clippy -D warnings`, `rustdoc -D warnings`, Kani, cargo-deny, CI per push/PR | Full for per-change cadence |

## NPR 7150.2D practices mapped to artifacts

| Practice area | Artifact |
| --- | --- |
| Requirements | `docs/requirements.md` |
| Architecture and interface control | `docs/architecture.md`, `docs/interface-control.md` |
| Verification | `docs/verification-matrix.md`, Kani harnesses, CI |
| Reviews | `crates/*/REVIEW.md`, `docs/review-checklist.md` |
| Configuration management | `Cargo.lock`, pinned toolchain, exact-pinned dependencies |
| Safety | `docs/safety-case.md`, `docs/hazard-log.md` |
| Assurance | This document, `deny.toml`, supply-chain CI |

## What is not claimed

- Not NASA or JPL certified, approved, or flight-qualified.
- Not FIPS 140-3 validated or CMVP listed.
- Not ACVP conformant; no ML-DSA implementation is provided.
- No real SRAM PUF characterization, OTP/eFuse behavior, or silicon validation.
- No true threshold ML-DSA signing.
- No public-CA interoperability for the CSR template.
- No side-channel or fault-injection certification.
- No independent V&V or formal RTL equivalence.

The honest summary: a disciplined internal assurance argument for a
foundation scaffold, not a certified safety-critical software package.

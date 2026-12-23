# PQFoundry

Threshold-governed PQC silicon provisioning: the fab-to-cloud root of trust
for PQForge devices, written in Rust with a stable C ABI.

> **Status: host builds and software models only.** No silicon, SRAM PUF,
> OTP/eFuse array, or production provisioning line has been exercised.
> Nothing here is validated, certified, or approved: there is no FIPS 140-3 or
> CMVP certificate, no ACVP result, no Common Criteria/EUCC claim, and no
> side-channel or fault-injection certification.

The bottleneck: provisioning happens once per device, but a single reused
LMS/XMSS leaf index, replayed frame, or duplicate-signer quorum can silently
destroy the device's long-term security. PQFoundry makes those invariants
explicit, testable, and hard to bypass.

**Assurance wording:** the engineering practices are *aligned with, not
certified to* NASA and JPL standards. No external certification has been
performed. See [`docs/assurance.md`](docs/assurance.md).

## What it is

A set of `no_std` protocol and device-model crates plus host ceremony, console,
and FFI crates:

- wire framing with CRC-32C, replay windows, and rollback floors;
- a device model with PUF lifecycle, an OTP double, a reserve-burn-commit
  signing index, CSR templates, and provisioning state;
- a ceremony coordinator with canonical transcripts, distinct-signer quorum,
  policy, and a SHA3-256 audit chain;
- PQFW firmware image header validation before any provisioning state moves;
- a C ABI for ATE, host, and Dart callers.

## What it is not

- Not a threshold-signature implementation. Quorum counts distinct approvals;
  it does not perform threshold ML-DSA signing, and there is no ML-DSA
  implementation in this repository.
- Not a hardware driver. The PUF, OTP, and attestation verifier are supplied
  by the platform; this repository models them.
- Not certified, validated, or flight-qualified in any sense.

## Crates

| Crate | Responsibility | `no_std` | Unsafe |
| --- | --- | ---: | --- |
| `pqfoundry-wire` | Status codes, CRC-32C frames, codec, replay window, rollback guard, auth boundary | yes | forbidden |
| `pqfoundry-device` | PUF lifecycle, OTP double, reserve-burn-commit index, CSR template, provisioning state | yes | forbidden |
| `pqfoundry-image` | PQFW firmware image header validation: magic, version, bounds, SKU mask, SVN floor, SHA3-256 payload digest | yes | forbidden |
| `pqfoundry-ceremony` | Canonical transcripts, approvals, t-of-n quorum, policy, coordinator, audit chain | no | forbidden |
| `pqfoundry-console` | Host-only ceremony console: panes, headless and JSON output | no | forbidden |
| `pqfoundry-ffi` | C ABI, `#[repr(C)]` mirrors, generation-checked handles, callback verifier | no | isolated, documented |

## Architecture

```text
+-------------------- ATE / host / Dart FFI ---------------------+
|  C: pqfoundry.h                Rust: CeremonyCoordinator        |
|             |                              |                    |
|             v                              v                    |
|  +----------------- pqfoundry-ffi (std) --------------------+   |
|  | generation-checked handles | repr(C) mirrors | callback  |   |
|  +-----------------------------+-----------------------------+   |
|                                |                                 |
|  +-----------------------------v-----------------------------+   |
|  | pqfoundry-ceremony (std)  transcripts | quorum | policy |   |
|  |                           coordinator | SHA3 audit chain|   |
|  +-----------------------------+-----------------------------+   |
|                                |                                 |
|  +-----------------------------v-----------------------------+   |
|  | pqfoundry-wire (no_std)   frames | CRC-32C | replay     |   |
|  |                           rollback guard | auth contract|   |
|  +-----------------------------+-----------------------------+   |
|                                |                                 |
|  +-----------------------------v-----------------------------+   |
|  | pqfoundry-device (no_std) PUF | OTP | index | CSR | agent |   |
|  +-----------------------------+-----------------------------+   |
+--------------------------------|---------------------------------+
                                 v
             PQForge accelerator / key vault / OTP / PUF silicon
```

`pqfoundry-image` sits beside the device model: it validates a PQFW image
header and payload digest with PQCore SHA3-256 before provisioning code burns
an OTP word or advances the signing index.

Trust boundaries: the C caller is untrusted, wire bytes are untrusted, OTP is
one-way, and the platform supplies the PUF and attestation verifier. Every
layer validates before it mutates or dereferences.

## Guarantees

- No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`,
  implicit indexing, or lint suppression in `crates/**/*.rs`.
- Typed `Result<T, Error>` with one stable `#[repr(i32)]` status contract and
  an eight-byte `#[repr(C)]` error.
- The signing index is advanced durably **before** use and can never
  decrement; commit, burn, abort, and power loss all consume it.
- Replay and rollback are rejected by a sliding window and monotonic floors.
- Quorum counts **distinct** custodian approvals; duplicate signers fail.
  This is not threshold signing.
- The audit chain is append-only and SHA3-256 hash-linked; verification
  recomputes every link.
- PUF secrets use `Zeroizing`; the C ABI uses generation-checked handles and
  compile-time layout assertions mirrored by C `_Static_assert`s.

## Non-claims

- No actual SRAM PUF characterization; entropy, stability, and aging require
  silicon measurement.
- No actual OTP/eFuse behavior without silicon.
- No true threshold ML-DSA signing, and no ML-DSA implementation at all.
- No public-CA interoperability for the CSR template (placeholder OIDs).
- No PQC signature verification for firmware images; the signature field is
  checked structurally only.
- No FIPS 140-3, CMVP, ACVP, side-channel, or fault-injection certification.
- Not NASA/JPL certified or flight-qualified.

## Build and test

The workspace pins Rust 1.100.0 through `rust-toolchain.toml`.

```bash
# Fast loop
cargo test --workspace --all-targets --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# Documentation and doctests
cargo test --workspace --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Static gates
scripts/check-no-std.sh       # wire, device and image for riscv32imac
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh        # wire and device .text budgets
scripts/check-headers.sh     # requires cbindgen 0.29.4
scripts/check-ffi-smoke.sh   # C link/run against libpqfoundry_ffi.a
cargo check --manifest-path fuzz/Cargo.toml --locked

# Kani 0.68.0 installed via scripts/install-kani.sh:
cargo kani -p pqfoundry-wire
cargo kani -p pqfoundry-device
```

## Verification

Recorded on the pinned toolchain. Re-run the commands to refresh; a passing
gate is evidence for that build only, not a certification.

| Gate | Evidence |
| --- | --- |
| Format / lint | `cargo fmt --check`, clippy `-D warnings` (60-line function threshold) |
| Tests | 130 tests across six crates: 19 wire, 15 device, 28 image, 16 ceremony, 7 FFI, 45 console (plus one ignored PTY probe) |
| Kani | last recorded pass: 4 harnesses (replay window 3, index-never-reused 1) |
| RISC-V `no_std` | wire, device and image build for `riscv32imac-unknown-none-elf` |
| Size budget | wire 2816/4096 B, device 2635/4096 B `.text` (image has no size gate) |
| C header | cbindgen diff, C11 `_Static_assert`s, C++17 include |
| FFI smoke | C link/run against `libpqfoundry_ffi.a` |
| Memory safety | no-alloc, unsafe-boundary, and hygiene scripts |
| Supply chain | exact-pinned deps, committed lockfile, cargo-deny |

## Repository layout

```text
pqfoundry/
├── Cargo.toml / Cargo.lock / rust-toolchain.toml
├── cbindgen.toml / clippy.toml / deny.toml / rustfmt.toml
├── include/pqfoundry.h          generated C header
├── crates/
│   ├── pqfoundry-wire/         no_std protocol layer
│   ├── pqfoundry-device/       no_std device/provisioning model
│   ├── pqfoundry-image/        no_std PQFW image header validation
│   ├── pqfoundry-ceremony/     std ceremony coordinator
│   ├── pqfoundry-console/      host-only ceremony terminal console
│   └── pqfoundry-ffi/          C ABI
├── docs/                       architecture, requirements, assurance,
│                               safety case, hazard log, threat model,
│                               interface control, verification matrix, ADRs
├── kani/                       replay-window and index-never-reused harnesses
├── fuzz/                       optional cargo-fuzz targets
├── tests/ffi_header_smoke.c
└── scripts/                    local and CI verification gates
```

Conventions: every public item is documented (`missing_docs = deny`), every
fallible path returns `Result`, and tests live in `tests/` or `#[cfg(test)]`
modules of host crates. New protocol behaviour belongs in `pqfoundry-wire`;
new provisioning invariants belong in `pqfoundry-device`; ceremony policy
belongs in `pqfoundry-ceremony`.

## Where evidence lives

- [`docs/verification-matrix.md`](docs/verification-matrix.md): requirement to
  test/gate mapping.
- [`docs/assurance.md`](docs/assurance.md): assurance basis and claim limits.
- [`docs/architecture.md`](docs/architecture.md),
  [`docs/requirements.md`](docs/requirements.md),
  [`docs/interface-control.md`](docs/interface-control.md): design and
  interface contracts.
- [`docs/safety-case.md`](docs/safety-case.md),
  [`docs/hazard-log.md`](docs/hazard-log.md),
  [`docs/threat-model.md`](docs/threat-model.md): safety and security
  analysis.
- [`docs/pqcore_integration.md`](docs/pqcore_integration.md): how the
  sibling PQCore and PQFW image format plug in, with recorded results.
- [`docs/README.md`](docs/README.md): the full document index.

## Integration with the Yardenah stack

- **PQForge HAL** drives the accelerator register map and key vault that
  PQFoundry provisions.
- **PQVerify** provides the golden-model/RTL differential harness for the PQC
  operations authorized during provisioning.
- **PQFirmware** consumes the validated PQFW image and the provisioning state
  conventions.
- **ATE / Dart hosts** consume the C ABI through `pqfoundry.h`.

## Security

Report suspected vulnerabilities privately as described in `SECURITY.md`.
Never place key material, PUF responses, or attestations in logs or shared I/O.

## License

Apache-2.0. See `LICENSE`.

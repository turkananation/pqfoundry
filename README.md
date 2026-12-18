# PQFoundry

Threshold-governed PQC silicon provisioning: the fab-to-cloud root of trust
for PQForge devices, written in Rust with a stable C ABI.

The bottleneck: provisioning happens once per device, but a single reused
LMS/XMSS leaf index, replayed frame, or duplicate-signer quorum can silently
destroy the device's long-term security. PQFoundry makes those invariants
explicit, testable, and hard to bypass.

**Assurance wording:** the engineering practices are *aligned with, not
certified to* NASA and JPL standards. No external certification has been
performed. See [`docs/assurance.md`](docs/assurance.md).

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

Trust boundaries: the C caller is untrusted, wire bytes are untrusted, OTP is
one-way, and the platform supplies the PUF and attestation verifier. Every
layer validates before it mutates or dereferences.

## Crates

| Crate | Responsibility | `no_std` | Unsafe |
| --- | --- | ---: | --- |
| `pqfoundry-wire` | Status codes, CRC-32C frames, codec, replay window, rollback guard, auth boundary | yes | forbidden |
| `pqfoundry-device` | PUF lifecycle, OTP double, reserve-burn-commit index, CSR template, provisioning state | yes | forbidden |
| `pqfoundry-ceremony` | Canonical transcripts, approvals, t-of-n quorum, policy, coordinator, audit chain | no | forbidden |
| `pqfoundry-ffi` | C ABI, `#[repr(C)]` mirrors, generation-checked handles, callback verifier | no | isolated, documented |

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
- No FIPS 140-3, CMVP, ACVP, side-channel, or fault-injection certification.
- Not NASA/JPL certified or flight-qualified.

## Verification

| Gate | Evidence |
| --- | --- |
| Format / lint | `cargo fmt --check`, clippy `-D warnings` (60-line function threshold) |
| Tests | 57 tests across four crates (19 wire, 15 device, 16 ceremony, 7 FFI) |
| Kani | pass: 4 harnesses (replay window 3, index non-reuse 1) |
| RISC-V `no_std` | wire and device build for `riscv32imac-unknown-none-elf` |
| Size budget | wire 2816/4096 B, device 2635/4096 B `.text` |
| C header | cbindgen diff, C11 `_Static_assert`s, C++17 include |
| FFI smoke | C link/run against `libpqfoundry_ffi.a` |
| Memory safety | no-alloc, unsafe-boundary, and hygiene scripts |
| Supply chain | exact-pinned deps, committed lockfile, cargo-deny |

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

scripts/check-no-std.sh
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh
scripts/check-headers.sh      # requires cbindgen 0.29.4
scripts/check-ffi-smoke.sh
cargo check --manifest-path fuzz/Cargo.toml --locked

# Kani 0.68.0 installed via scripts/install-kani.sh:
cargo kani -p pqfoundry-wire
cargo kani -p pqfoundry-device
```

## Repository layout

```text
pqfoundry/
├── Cargo.toml / Cargo.lock / rust-toolchain.toml
├── cbindgen.toml / clippy.toml / deny.toml / rustfmt.toml
├── include/pqfoundry.h
├── crates/
│   ├── pqfoundry-wire/
│   ├── pqfoundry-device/
│   ├── pqfoundry-ceremony/
│   └── pqfoundry-ffi/
├── docs/                  architecture, requirements, assurance, safety case,
│                          hazard log, threat model, interface control, ADRs
├── kani/                  replay-window and index-never-reused harnesses
├── fuzz/                  optional cargo-fuzz targets
├── tests/ffi_header_smoke.c
└── scripts/               local and CI verification gates
```

## Integration with the Yardenah stack

- **PQForge HAL** drives the accelerator register map and key vault that
  PQFoundry provisions.
- **PQVerify** provides the golden-model/RTL differential harness for the PQC
  operations authorized during provisioning.
- **ATE / Dart hosts** consume the C ABI through `pqfoundry.h`.

## Security

Report suspected vulnerabilities privately as described in `SECURITY.md`.
Never place key material, PUF responses, or attestations in logs or shared I/O.

## License

Apache-2.0. See `LICENSE`.

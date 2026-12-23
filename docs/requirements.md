# Requirements

Requirement IDs are stable and each is mapped to evidence in
`docs/verification-matrix.md`. These are software requirements for this
repository, not silicon or certification claims.

## System

- **SYS-R1**: `crates/**/*.rs` shall contain no `unwrap`, `expect`, `panic!`,
  `todo!`, `unimplemented!`, `unreachable!`, implicit indexing, or lint
  suppression.
- **SYS-R2**: `unsafe` shall appear only in `pqfoundry-ffi`, in `src/ffi.rs` or
  its tests, with one operation per block and a `SAFETY` justification.
- **SYS-R3**: `pqfoundry-wire` and `pqfoundry-device` shall be `#![no_std]`
  and free of explicit allocator use.
- **SYS-R4**: Every crate shall carry a `REVIEW.md`.
- **SYS-R5**: Every fallible operation shall return `Result<T, Error>` with a
  `#[repr(C)]` eight-byte error and a stable `#[repr(i32)]` code.

## Wire (`WIRE-*`)

- **WIRE-R1**: CRC-32C shall match the standard check value and stream.
- **WIRE-R2**: Frames shall round-trip and reject truncation, trailing bytes,
  wrong magic/version/kind, zero epoch/sequence, non-zero reserved fields,
  oversize payloads, and CRC mismatch.
- **WIRE-R3**: Codec helpers shall reject out-of-range offsets without
  panicking.
- **WIRE-R4**: The replay window shall accept a sequence at most once, reject
  stale and foreign-epoch frames, and never decrease its high-water mark.
- **WIRE-R5**: Rollback floors shall only move forward.
- **WIRE-R6**: Authentication tags shall compare in constant time and an
  adapter shall fail closed on rejection.

## Device (`DEV-*`)

- **DEV-R1**: Reserve, commit, and burn shall consume each index exactly once.
- **DEV-R2**: OTP bits shall be one-way and the counter monotonic.
- **DEV-R3**: Provisioning lifecycle transitions shall be explicit and
  validated.
- **DEV-R4**: PUF enrollment shall be one-shot, and secrets shall be zeroized.
- **DEV-R5**: A failed signature shall burn the reserved index.
- **DEV-R6**: Power loss shall never cause index reuse.
- **DEV-R7**: CSR output shall be bounded, deterministic DER in a
  caller-provided buffer.
- **DEV-R8**: The PQForge register-window contract shall agree with the
  sibling `pqforge_hal` schema and generated header, and with the firmware's
  vendored copy when it is available.
- **DEV-R9**: The reserve-burn-commit index shall replay the same state-machine
  vectors as PQCore's `ReservationToken` journal without either side reissuing
  an index.

## Ceremony (`CER-*`)

- **CER-R1**: Transcripts shall be deterministic, length-prefixed, and
  domain-separated.
- **CER-R2**: Quorum shall require distinct approvals meeting the threshold.
- **CER-R3**: Duplicate signers shall be rejected.
- **CER-R4**: Attestation or transcript mismatches shall fail closed.
- **CER-R5**: Policy shall enforce quorum and the rejection budget.
- **CER-R6**: The audit chain shall detect payload and link tampering.
- **CER-R7**: The coordinator shall run draft to executed with a valid audit
  chain.
- **CER-R8**: Failed quorum shall leave the ceremony collecting.
- **CER-R9**: The PQCore-backed approval verifier shall verify real ML-DSA-65
  signatures over the canonical approval message and reject a wrong signature,
  a wrong transcript, and a duplicate signer.

## C ABI (`FFI-*`)

- **FFI-R1**: The ABI version shall be stable and exported.
- **FFI-R2**: Create, submit, finalize, and destroy shall work end to end.
- **FFI-R3**: Stale, forged, and zero handles shall be rejected.
- **FFI-R4**: Duplicate signers shall be rejected across the ABI.
- **FFI-R5**: A rejected attestation shall not write an outcome.
- **FFI-R6**: Null pointers and null verifiers shall be rejected without
  dereference.
- **FFI-R7**: C layouts shall match Rust via `_Static_assert` and compile-time
  Rust assertions.
- **FFI-R8**: The checked-in header shall be reproducible with cbindgen.

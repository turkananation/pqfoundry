# Changelog

## [Unreleased]

### Added

- Four-crate workspace: `pqfoundry-wire`, `pqfoundry-device`,
  `pqfoundry-ceremony`, and `pqfoundry-ffi`.
- CRC-32C wire frames with epoch, sequence, auth tag, and typed status codes.
- Sliding replay window and monotonic rollback guard.
- Reserve-burn-commit index manager over one-way simulated OTP, with
  exhaustive bounded power-loss tests and a Kani harness.
- PUF enrollment lifecycle, provisioning state machine, bounded DER CSR
  template, and provisioning agent.
- Canonical transcripts, t-of-n distinct-signer quorum, authorization policy,
  ceremony coordinator, and SHA3-256 audit chain.
- C ABI with generation-checked handles, `repr(C)` mirrors, a callback
  verifier, and a cbindgen-generated header.
- Review packets, assurance documents, hazard log, threat model, and ADRs.
- Ceremony authentication decision (`docs/ceremony-auth.md`) and a
  PQCore-backed ML-DSA-65 approval verifier with real sign/verify tests.
- Shared index state-machine vectors replayed against PQCore's
  `ReservationToken` journal, with documented semantic differences.
- PQForge register-schema conformance test derived from the sibling
  `pqforge_hal` schema and generated header, plus the firmware vendored header
  when available.
- C ABI exports for PQFW image validation:
  `pqfoundry_image_verify` and `pqfoundry_image_verify_signature` with the
  new `pqfoundry_image_info_t` output, bounds-checked lengths, null checks and
  typed errors. Signature verification covers ML-DSA-65/87 and LMS/HSS with
  internally sized staging.

[Unreleased]: https://github.com/turkananation/pqfoundry

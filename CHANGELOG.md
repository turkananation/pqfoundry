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

[Unreleased]: https://github.com/turkananation/pqfoundry

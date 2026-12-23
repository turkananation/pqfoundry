# Architecture

PQFoundry is the threshold-governed provisioning layer for PQC silicon: the
software path from fab/ATE bring-up to a device that holds a durable signing
identity and an auditable custody record.

```text
+---------------------- ATE / host / Dart FFI ----------------------+
|  C callers: pqfoundry.h          Rust: CeremonyCoordinator         |
|              |                              |                     |
|              v                              v                     |
|  +-------------------- pqfoundry-ffi (std) --------------------+  |
|  | generation-checked handles | repr(C) mirrors | C callback   |  |
|  +------------------------------+-------------------------------+  |
|                                 |                                  |
|  +------------------------------v-------------------------------+  |
|  | pqfoundry-ceremony (std)  transcripts | quorum | policy     |  |
|  |                           coordinator | audit hash chain   |  |
|  +------------------------------+-------------------------------+  |
|                                 |                                  |
|  +------------------------------v-------------------------------+  |
|  | pqfoundry-wire (no_std)   frames | CRC-32C | replay window  |  |
|  |                           rollback guard | auth contract    |  |
|  +------------------------------+-------------------------------+  |
|                                 |                                  |
|  +------------------------------v-------------------------------+  |
|  | pqfoundry-device (no_std) PUF | OTP | index | CSR | agent    |  |
|  +------------------------------+-------------------------------+  |
+---------------------------------|----------------------------------+
                                  v
              PQForge accelerator / key vault / OTP / PUF silicon
```

## Crate responsibilities

| Crate | Responsibility | `no_std` | Unsafe |
| --- | --- | ---: | --- |
| `pqfoundry-wire` | Status codes, CRC-32C, codec, frames, replay window, rollback guard, auth boundary | yes | forbidden |
| `pqfoundry-device` | PUF lifecycle, OTP double, reserve-burn-commit index, CSR template, provisioning state, PQForge register-window contract | yes | forbidden |
| `pqfoundry-image` | PQFW firmware image header validation (magic, version, bounds, SKU mask, SVN floor, SHA3-256 payload digest) | yes | forbidden |
| `pqfoundry-ceremony` | Canonical transcript, approvals, t-of-n quorum, policy, coordinator, audit chain, PQCore-backed ML-DSA-65 approval verifier | no | forbidden |
| `pqfoundry-ffi` | C ABI, `#[repr(C)]` mirrors, generation-checked handles, callback verifier, PQFW image verification | no | isolated, documented |

## Provisioning flow

1. The device agent enrolls a PUF (platform provider) and initializes the
   durable index.
2. `pqfoundry-image` validates the PQFW image header and payload digest before
   provisioning state changes; an invalid image must not burn OTP or an index.
3. The ATE opens a ceremony with a threshold policy and a canonical transcript.
4. Custodians submit approvals bound to the transcript digest; a callback
   verifies each attestation.
5. Quorum counts **distinct** signers. It is not threshold signing.
6. On approval, the agent reserves an LMS/XMSS leaf index, signs, then commits.
   Failure, abort, or power loss burns the index.
7. Every step is appended to a SHA3-256 hash chain.

## Trust boundaries

1. **C caller -> FFI**: handles, pointers, approvals, and the callback are
   untrusted; null checks and generation checks come first.
2. **Wire -> device**: frame bytes are untrusted; CRC and exact length are
   validated, then replay and rollback filters run.
3. **Device -> OTP**: OTP bits are one-way; the index counter advances before
   use and can never decrement.
4. **Ceremony -> policy**: approvals are verified by a platform verifier; the
   crate counts distinct signers and applies the policy.

## Claim boundary

This is a foundation scaffold with software doubles for PUF, OTP, and
accelerator behavior. It is not silicon-validated and has no FIPS 140-3,
CMVP, side-channel, or fault-injection certification. See
`docs/assurance.md`.

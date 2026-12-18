# Threat model

## Assets

- LMS/XMSS signing index state (reuse destroys the scheme's security).
- PUF-derived device secret and helper data.
- OTP/eFuse provisioning state.
- Custodian approvals, attestations, and quorum decisions.
- Audit-chain evidence and ceremony transcript digests.
- The C ABI handle space and shared buffers.

## Adversaries and failure sources

| Source | Capability |
| --- | --- |
| Malicious C caller | Arbitrary handles, pointers, approvals, callback |
| Malformed wire data | Arbitrary frames, epochs, sequences |
| Faulty or adversarial hardware | PUF instability, OTP tearing, bus faults |
| Compromised custodian | Forged or duplicated approvals |
| Power loss | Interruption at any instruction |
| Supply chain | Vulnerable or malicious dependency |

Physical attackers (probing, power analysis, fault injection) are out of scope.

## Trust boundaries and mitigations

| Boundary | Threats | Mitigations | Residual |
| --- | --- | --- | --- |
| C caller -> FFI | Null/dangling pointers, forged handles | Null checks, generation-checked handles, `unsafe` contracts | Invalid non-null pointer is UB |
| Wire -> device | Replay, rollback, corruption | CRC-32C, exact length, replay window, rollback floors | CRC is not authentication |
| Ceremony -> quorum | Duplicate signer, quorum bypass, wrong transcript | Distinct-signer counting, digest binding, policy, callback verifier | Verifier quality is external |
| Device -> OTP | Index reuse, torn write | Advance-before-use, one-way bits, exhaustive bounded power-loss tests | Real eFuse behavior unvalidated |
| PUF -> agent | Secret leakage | `Zeroizing` buffers, redacted debug, helper zeroized on drop | Real PUF entropy uncharacterized |
| Audit | Silent tampering | SHA3-256 hash chain, recomputation on verify | No external anchor |
| Supply chain | Vulnerable dependency | Exact pins, lockfile, cargo-deny | No SBOM signature yet |

## Entry points

- `pqfoundry-ffi` C functions and callback.
- `pqfoundry-wire::frame::Frame::decode` and `ReplayWindow::check_and_update`.
- `pqfoundry-device` PUF provider, OTP storage, and template inputs.
- `pqfoundry-ceremony` approval submission and verifier.

## Out of scope

- Physical side channels, fault injection, and invasive attacks.
- Compromised host OS, allocator, or compiler.
- Real ML-DSA/threshold-signature cryptanalysis.
- Public CA behavior for the CSR template.

## Residual risk summary

Index reuse, a bypassed quorum, and a leaked PUF secret are the catastrophic
risks. Each is mitigated in software and each depends on a hardware or
external component that this scaffold cannot validate.

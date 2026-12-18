# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainers before opening a
public issue. Include the affected crate, a minimal reproduction, and the
toolchain version. Never include real key material, PUF responses, or
proprietary firmware.

## Scope

In scope: index reuse, replay or rollback bypass, quorum or duplicate-signer
bypass, audit-chain forgery, secret retention, panics on malformed input, and
memory-safety defects in the C ABI.

Out of scope for this scaffold: physical side-channel or fault-injection
attacks, silicon behavior of PUF/OTP, and cryptanalysis of ML-DSA (not
implemented here).

## Secrets

PUF secrets use `Zeroizing`; helper data is zeroized on drop; shared I/O never
carries secrets; error details never encode secret bytes.

## Supported versions

Version 0.1.x while the ABI is version 1.

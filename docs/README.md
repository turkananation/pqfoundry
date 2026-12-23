# PQFoundry documentation index

Start with the repository [README](../README.md) for status, build commands,
and the claim boundary. Every document here inherits that boundary: no
silicon was exercised and nothing is certified or validated.

## Start here

| Document | What it answers |
| --- | --- |
| [architecture.md](architecture.md) | Crate layers, trust boundaries, data flow |
| [requirements.md](requirements.md) | Requirement IDs and what they demand |
| [verification-matrix.md](verification-matrix.md) | Which test or gate supports each requirement |

## Assurance and compliance boundary

| Document | What it covers |
| --- | --- |
| [assurance.md](assurance.md) | Standards cited, alignment wording, what is not claimed |
| [safety-case.md](safety-case.md) | Safety argument structure |
| [hazard-log.md](hazard-log.md) | Identified hazards and mitigations |
| [threat-model.md](threat-model.md) | Adversaries and trust boundaries |
| [review-checklist.md](review-checklist.md) | Per-crate and per-change review checklist |

## Interfaces and integration

| Document | What it covers |
| --- | --- |
| [interface-control.md](interface-control.md) | C ABI, `#[repr(C)]` types, status contract |
| [console.md](console.md) | Host-only ceremony console: panes, keys, commands, headless behavior |
| [ceremony-auth.md](ceremony-auth.md) | What a ceremony signs, where the ML-DSA signature travels, replay rules |
| [index-conformance.md](index-conformance.md) | Shared index state-machine vectors and PQCore semantic differences |
| [register-conformance.md](register-conformance.md) | Cross-repo PQForge register-schema assertions |
| [pqcore_integration.md](pqcore_integration.md) | PQCore SHA3, PQFW image validation, recorded results |

## Decisions

| Document | Decision |
| --- | --- |
| [adr/0001-no-alloc-no-panic.md](adr/0001-no-alloc-no-panic.md) | No allocation, no panicking constructs |
| [adr/0002-unsafe-boundaries.md](adr/0002-unsafe-boundaries.md) | Where `unsafe` may live and how it is justified |
| [adr/0003-error-and-status-codes.md](adr/0003-error-and-status-codes.md) | Stable error and status contract |

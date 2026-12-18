# Review packet: `pqfoundry-wire`

Estimated human review time: **25–35 minutes**.

## 1. Purpose and non-goals

`pqfoundry-wire` is the `no_std` provisioning wire contract: stable status
codes, CRC-32C, bounds-checked big-endian codec helpers, length-prefixed
frames with epoch/sequence/auth-tag fields, a sliding replay window, a
rollback guard, and the frame-authentication boundary.

Non-goals: implementing ML-DSA, provisioning device state, ceremony policy,
transport drivers, or the C ABI.

## 2. Trust boundary and dataflow

```text
Untrusted wire bytes and sequence numbers
                    |
                    v
+--------------------------------------------------------------+
| pqfoundry-wire  (no_std, forbid unsafe, no alloc)            |
| codec -> frame -> replay window -> rollback guard             |
| auth.rs: opaque tag contract + ATE verifier adapter           |
+--------------------------------------------------------------+
                    |
                    v
Validated borrowed frames or typed errors; no panics
```

## 3. Public API

- `error::{Error, ErrorCode, Result}`.
- `crc32c::{crc32c, Crc32c, CRC32C_CHECK}`.
- `codec` read/write helpers.
- `frame::{Frame, FrameKind, constants}`.
- `anti_replay::{ReplayWindow, WINDOW_BITS}`.
- `rollback::RollbackGuard`.
- `auth::{FrameAuthenticator, MlDsaAteVerifier, tags_match}`.

## 4. State machine and invariants

- `Frame::decode` validates exact length before borrowing, checks magic,
  version, kind, epoch/sequence non-zero, reserved, payload bound, and CRC.
- `ReplayWindow`: one epoch at a time; a sequence is accepted at most once;
  `highest` never decreases; reset only to a strictly newer epoch.
- `RollbackGuard`: floors only move forward; stale epochs or versions are
  rejected.
- All offsets use checked arithmetic; all shifts are guarded below 64/32.

## 5. Unsafe justification

None. `#![forbid(unsafe_code)]`, no allocation.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| WIRE-R1 | CRC-32C matches the standard check value | `crc32c` unit tests |
| WIRE-R2 | Frames round-trip and reject every malformed field | `tests::frame_tests::*` |
| WIRE-R3 | Codec helpers reject out-of-range offsets | `codec::tests::*` |
| WIRE-R4 | Replay window accepts each sequence once and rejects stale/foreign epochs | `tests::replay_tests::*`, Kani `kani/replay_window.rs` |
| WIRE-R5 | Rollback floors never decrease | `tests::rollback_tests::*` |
| WIRE-R6 | Authentication tags compare in constant time and only matching tags verify | `tests::frame_tests::{authentication_contract_accepts_only_matching_tags, tag_comparison_is_byte_exact}` |

## 7. Residual risks and claim limits

- The auth tag is opaque and only as strong as the platform verifier. No
  ML-DSA implementation or FIPS 204 conformance is provided.
- CRC-32C detects accidental corruption, not tampering.
- Kani proves bounded window properties for sequences up to 128 over six
  steps; unbounded liveness is not proven.
- The replay window assumes one epoch at a time; epoch advancement is a
  caller decision coordinated with the rollback guard.

## 8. Review checklist

- [ ] Confirm length is validated before any slice is returned.
- [ ] Confirm shift distances are guarded before shifting.
- [ ] Confirm epoch and sequence semantics match `docs/interface-control.md`.

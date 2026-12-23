# Interface control

## Versions

| Interface | Version | Source of truth |
| --- | --- | --- |
| C ABI | 1 (`PQFOUNDRY_ABI_VERSION`) | `crates/pqfoundry-ffi/src/types.rs` |
| C header | `include/pqfoundry.h`, guard `PQFOUNDRY_H` | cbindgen 0.29.4 |
| Wire frame | 1 (`FRAME_VERSION`) | `crates/pqfoundry-wire/src/frame.rs` |
| Authentication tag | 32 bytes (`AUTH_TAG_BYTES`) | `crates/pqfoundry-wire/src/auth.rs` |
| Transcript/audit digest | SHA3-256, 32 bytes | `crates/pqfoundry-ceremony/src/transcript.rs` |

Any incompatible layout or signature change bumps the ABI version, regenerates
the header, and updates the C `_Static_assert`s. Status values are never
renumbered.

## Wire frame (version 1)

Big-endian, 52-byte overhead plus payload (maximum 1024 bytes):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | magic `0x5044` |
| 2 | 1 | version 1 |
| 3 | 1 | kind (1 request, 2 response, 3 attestation, 4 approval, 5 error) |
| 4 | 4 | epoch (non-zero) |
| 8 | 4 | sequence (non-zero) |
| 12 | 2 | payload length |
| 14 | 2 | reserved (0) |
| 16 | 32 | authentication tag (opaque) |
| 48 | N | payload |
| 48+N | 4 | CRC-32C over bytes 0..48+N |

The CRC is integrity against accidental corruption, not authentication. The
tag contract is in `pqfoundry_wire::auth`; this repository does not implement
ML-DSA.

## Anti-replay and rollback

`ReplayWindow` tracks one epoch, the highest accepted sequence, and a 64-bit
bitmap. A sequence is accepted at most once. `reset_epoch` accepts only a
strictly newer epoch. `RollbackGuard` holds monotonic epoch and firmware-version
floors.

## Device index

The simulated OTP uses unary encoding: the logical index is the number of
burned bits. `IndexManager::reserve` durably advances the counter before
returning the previous value. Commit, burn, abort, and power loss all leave the
counter advanced. The counter can never decrease.

## CSR template

PKCS#10 DER with one UTF8String common name, a caller public key, and a caller
signature. OIDs are deliberate placeholders under the unassigned enterprise arc
`1.3.6.1.4.1.0`; they are not registered PENs and no public-CA
interoperability is claimed.

## Ceremony handle

`pqfoundry_ceremony_t` is an opaque `uint64_t`: generation in bits 63..32,
slot index in bits 31..0. Zero is invalid. The table holds 16 live handles. A
destroyed handle fails with `PQFOUNDRY_INVALID_ARGUMENT`.

## C structures

| Type | Size | Key offsets |
| --- | ---: | --- |
| `pqfoundry_error_t` | 8 | `code` 0, `detail` 4 |
| `pqfoundry_approval_t` | 116 | `role` 16, `reserved` 18, `transcript_digest` 20, `attestation` 52 |
| `pqfoundry_quorum_policy_t` | 4 | `threshold` 0, `total` 1, `max_rejections` 2, `reserved` 3 |
| `pqfoundry_ceremony_outcome_t` | 36 | `state` 0, `approvals` 1, `rejections` 2, `reserved` 3, `audit_digest` 4 |
| `pqfoundry_image_info_t` | 12 | `svn` 0, `image_size` 4, `algorithm` 8, `reserved` 9 |
| `pqfoundry_verifier_t` | 2 pointers | `verify` 0, `context` pointer-size |

Exact values are asserted in `tests/ffi_header_smoke.c`.

## Ceremony states

| Value | Constant |
| ---: | --- |
| 0 | `PQFOUNDRY_CEREMONY_DRAFT` |
| 1 | `PQFOUNDRY_CEREMONY_COLLECTING` |
| 2 | `PQFOUNDRY_CEREMONY_APPROVED` |
| 3 | `PQFOUNDRY_CEREMONY_REJECTED` |
| 4 | `PQFOUNDRY_CEREMONY_EXECUTED` |

## Status codes

| Value | Name |
| ---: | --- |
| 0 | `PQFOUNDRY_OK` |
| -1 | `PQFOUNDRY_INVALID_ARGUMENT` |
| -2 | `PQFOUNDRY_INVALID_STATE` |
| -4 | `PQFOUNDRY_LENGTH_MISMATCH` |
| -5 | `PQFOUNDRY_OUT_OF_RANGE` |
| -6 | `PQFOUNDRY_OVERFLOW` |
| -7 | `PQFOUNDRY_AUTHENTICATION_FAILED` |
| -8 | `PQFOUNDRY_REPLAY_DETECTED` |
| -9 | `PQFOUNDRY_ROLLBACK_DETECTED` |
| -10 | `PQFOUNDRY_QUORUM_NOT_MET` |
| -11 | `PQFOUNDRY_INDEX_EXHAUSTED` |
| -12 | `PQFOUNDRY_POLICY_DENIED` |
| -13 | `PQFOUNDRY_INTERRUPTED` |
| -16 | `PQFOUNDRY_UNSUPPORTED` |
| -18 | `PQFOUNDRY_INTERNAL` |

`detail` is diagnostic and not stable.

## PQFW image verification

| Entry point | Contract |
| --- | --- |
| `pqfoundry_image_verify` | Header policy, payload bounds, signature-field structure, SHA3-256 payload hash and SVN floor. `image_len` doubles as the maximum payload size, so the header's `image_size` must describe bytes inside the buffer. |
| `pqfoundry_image_verify_signature` | ML-DSA-65/87 or LMS/HSS signature over the signed header prefix and payload. LMS/HSS staging is sized from the validated header inside the library. |

Both write `pqfoundry_image_info_t` only on success: `svn`, `image_size`, and
`algorithm` (1 ML-DSA-65, 2 ML-DSA-87, 3 LMS, 4 HSS) with `reserved` zero.
Every pointer is null-checked, `image_len` is bounded before any read, and
failures return the same typed `pqfoundry_error_t` as the ceremony API.

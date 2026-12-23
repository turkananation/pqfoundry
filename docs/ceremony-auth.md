# Ceremony authentication

Status: accepted design decision. The approval half is implemented in
`pqfoundry-ceremony::mldsa`; the frame half remains the documented contract
behind the existing `FrameAuthenticator` callback. This is a software model:
no silicon was exercised and no FIPS 204, FIPS 140-3, or side-channel claim is
made.

## The problem

Two fixed-width authentication fields exist today:

- `pqfoundry-wire`: a frame carries `AUTH_TAG_BYTES` (32) opaque bytes.
- `pqfoundry-ceremony`: an approval carries `ATTESTATION_BYTES` (64) opaque
  bytes.

Neither field can hold an ML-DSA signature. ML-DSA-65 signatures are 3309
bytes and ML-DSA-87 signatures are 4627 bytes; a frame payload is capped at
1024 bytes, and the C approval mirror is a fixed 116-byte `#[repr(C)]` struct.
`MlDsaAteVerifier` is therefore a callback over the fields, not a verifier.

## Why a digest tag is not authentication

A hash of the frame (or of the approval) is unkeyed: anyone who can write the
frame can recompute the digest, so it proves nothing about who wrote it. The
frame already has a CRC-32C for accidental corruption; a second unkeyed digest
adds no authority. A *truncation* of an ML-DSA signature is not a substitute
either: ML-DSA verification consumes the whole signature, so a truncated value
cannot be verified, and 32 bytes does not preserve the parameter set's
security level.

A 32- or 64-byte value can only be part of authentication when it is a
commitment to something a verifier checks against a trusted key, or a MAC
under a key the verifier holds. This design uses the first: the short field is
a commitment, and the actual authentication decision is made by full ML-DSA
verification.

## Decision 1: what is signed

### Frames

The signed message is the canonical frame bytes, exactly the encoded frame
with the authentication tag and the CRC trailer removed:

```text
offset  size  field
0       2     magic 0x5044 (big-endian)
2       1     version (1)
3       1     kind
4       4     epoch (big-endian)
8       4     sequence (big-endian)
12      2     payload length (big-endian)
14      2     reserved (0)
16      N     payload
```

FIPS 204 context string: `PQFOUNDRY-FRAME-AUTH-V1`. The tag field is excluded
because it cannot sign itself; the CRC is excluded because it is a transport
check that the decoder already enforces. The epoch and sequence are inside the
signed bytes, so a valid signature cannot be moved to another epoch or
position.

### Approvals

The signed message is 50 bytes:

```text
field              size
signer_id          16
role               1
decision           1
transcript_digest  32
```

FIPS 204 context string: `PQFOUNDRY-APPROVAL-V1`. The transcript digest is
SHA3-256 over the canonical, length-prefixed transcript, so one approval binds
the signer, role, decision, and the whole ceremony (device identity, epoch,
threshold, and every other transcript field). A transcript must include the
ceremony epoch and device identity; the console transcript does.

## Decision 2: how the full signature travels

The full signature travels through a **detached side channel**, not inside the
frame or approval:

- a frame's signature is stored by `(epoch, sequence)` in the ATE's signature
  store;
- an approval's signature is stored by `signer_id` in the approval signature
  store.

The short field is a commitment:

```text
frame tag       = SHA3-256("PQFOUNDRY-FRAME-TAG-V1"    || canonical frame bytes || signature)
approval[0..32] = SHA3-256(public key)
approval[32..64]= SHA3-256("PQFOUNDRY-APPROVAL-COMMIT-V1" || approval message || signature)
```

A verifier fetches the signature, recomputes the commitment, compares it in
constant time, and only then runs ML-DSA verification over the same message.
Either check failing rejects the frame or approval.

Why this option:

- A separate field inside the existing structures would change the wire format
  and the C ABI (`pqfoundry_approval_t` is fixed at 116 bytes), breaking callers.
- The frame payload (1024 bytes) cannot carry an ML-DSA-65 signature anyway.
- A challenge-response needs a live round trip to the custodian, which the
  synchronous `ApprovalVerifier` and `FrameAuthenticator` traits cannot
  express.

The side channel is not implicitly trusted. It must be integrity-protected and
access-controlled by the ATE; the commitment stops a signature from being
swapped onto a different frame or approval, and ML-DSA verification is what
actually authenticates the holder of the custodian key. If the side channel is
compromised, an attacker can only replay a signature for the exact message it
already covers, which the replay rules below reject.

## Decision 3: replay, epoch, and sequence rules

1. Epoch and sequence are non-zero (`Frame::new` and `Frame::decode` enforce
   this). The epoch names one provisioning ceremony; the sequence is monotonic
   per sender stream within that epoch.
2. Verification order is: decode and CRC, authenticate the full signature over
   the canonical bytes, check the rollback floor, then update the replay
   window. Authentication comes before the replay window so an unauthenticated
   frame cannot advance it.
3. `ReplayWindow` is a 64-bit sliding window: each `(epoch, sequence)` is
   accepted at most once; a duplicate or a sequence older than the window is
   rejected as `ReplayDetected`; `reset_epoch` only accepts a strictly newer
   epoch.
4. `RollbackGuard` holds a durable epoch and firmware-version floor. A value
   below the floor is rejected; committing only moves the floor forward.
5. An approval is valid only for the transcript digest it signed. A new epoch,
   device, or policy changes the transcript, so every old approval fails
   `matches_transcript` before any signature check.
6. Quorum counts distinct signers. A second approval from an already-seen
   signer is rejected, whether it arrives through `CeremonyCoordinator::submit`
   or through `quorum::evaluate`.
7. A rejected frame or approval leaves the ceremony `Collecting`, appends no
   approval to the audit chain, and reserves no signing index.

## Failure contract

Every authentication failure maps to the shared `Error` contract:
`AuthenticationFailed` for a bad commitment or ML-DSA rejection,
`ReplayDetected` for the window, and `RollbackDetected` for the floor. Detail
codes identify the check but are not stable.

## Implementation

`pqfoundry-ceremony::mldsa` provides:

- `approval_message(signer, role, decision, transcript_digest)` - the canonical
  50-byte message;
- `approval_attestation(public_key, message, signature)` - the 64-byte
  commitment;
- `CustodianKey` and `DetachedApprovalSignature` - the key and side-channel
  tables;
- `MlDsa65ApprovalVerifier` - an `ApprovalVerifier` backed by
  `pqcore-mldsa`'s ML-DSA-65 implementation.

The existing `ApprovalVerifier` trait, `MlDsaAteVerifier` callback, and C
callback verifier are unchanged. Tests use real ML-DSA-65 key generation,
signing, and verification, plus a wrong-signature, wrong-frame, and
duplicate-signer case.

## Non-claims

- This does not make the 32- or 64-byte field a signature.
- The frame-side verifier is still a callback; only the approval verifier is
  PQCore-backed today.
- No hardware-backed ML-DSA module, side-channel resistance, or certification
  is claimed.

# Index state-machine conformance

Status: software-model conformance only. No OTP/eFuse, no silicon, and no
certification claim.

## What is compared

Two durable one-time-index implementations replay the same operation vectors
(`tests/vectors/index_state_machine.json`):

| Side | Implementation | Durable state |
| --- | --- | --- |
| PQFoundry | `pqfoundry_device::IndexManager` over `SimOtp` | 256 one-way bits, unary counter |
| PQCore | `pqcore_lms::state::Journal` + `pqcore_abi::ReservationAuthority` | HMAC-tagged record with generation and index vector |

The replay lives in
`crates/pqfoundry-device/tests/index_conformance.rs` and uses a one-level LMS
tree (`height = 3`), so PQCore's bottom-level index is a scalar comparable with
PQFoundry's leaf counter. PQCore's journal is provisioned with an all-zero
authentication path: the vectors exercise the reservation state machine, not
tree traversal or signing.

## Vector semantics

Each operation is applied to both sides in order:

| Operation | Meaning |
| --- | --- |
| `reserve` | Durably advance the counter, then hand out the previous value |
| `commit` | Finish the outstanding reservation as used |
| `abort` | Finish the outstanding reservation as burned |
| `power_loss` | Drop in-memory reservation state and reopen from durable bytes |
| `torn_write` | The durable advance persists fully but the caller sees an error, then the process reboots |

A `torn_write` while a reservation is outstanding is a no-op on both sides:
PQFoundry's `reserve` rejects a second reservation before touching storage, and
the PQCore driver rejects it before minting a token.

## Invariant: an index is never reissued

Both sides enforce the same rule from opposite directions:

- PQFoundry advances the one-way OTP counter **before** returning an index.
  There is no operation that decrements it; commit and burn are identical at
  the storage level.
- PQCore writes and syncs the next index through `StateStore::advance` before
  returning a `ReservedIndex`, and a `ReservationToken` is single-use and bound
  to the journal generation.

The test asserts it three ways: each side's ledger must be strictly
increasing, the two ledgers must be equal, and the final durable counters must
be equal. A vector that never reserves anything is rejected so the comparison
cannot pass vacuously.

## Intentional semantic differences

These are real differences in the two designs, not test gaps:

1. **Reservation authority.** PQCore requires a `ReservationToken` bound to a
   key handle, epoch, index, and sequence; a replayed or skipped token is
   rejected before the durable write. PQFoundry has no token: the durable OTP
   advance *is* the reservation.
2. **Index shape.** PQCore journals the whole HSS index vector plus a
   generation and an authentication path. PQFoundry models one scalar leaf
   counter. The vectors use one level so the comparison is exact; multi-level
   carry is covered by PQCore's own tests, not here.
3. **Request phase.** PQCore can `request` and `abort` before any durable
   advance. PQFoundry has no pre-reserve phase, so an abort before reserve is
   only "commit/burn with nothing reserved", which both sides reject.
4. **Torn-write atomicity.** PQFoundry's unary OTP encoding makes an
   increment intrinsically durable: once the bit is burned, an error return
   cannot lose it. PQCore depends on the `StateStore` contract ("persist the new
   value or leave the old one"). A torn prefix that destroys the record is a
   contract violation; PQCore then fails closed on reopen instead of reissuing
   (`pqcore_torn_prefix_fails_closed_instead_of_reissuing`). PQFoundry cannot
   represent that case because a burned bit cannot be un-burned
   (`foundry_interrupted_otp_write_still_consumes_the_index`).
5. **Two counters in PQCore.** The authority sequence and the journal
   generation advance separately. If the authority issues a token but the
   journal write fails before persisting, the journal will reject every later
   token (fail closed) until an operator reconciles state. That is safe but a
   liveness loss, and it is deliberately not part of the shared vectors.
6. **XMSS.** `pqcore-xmss` implements the same `ReservationToken` protocol
   with its own journal. The conformance test drives the LMS journal; the XMSS
   journal is not separately replayed here.

## Tests

`cargo test -p pqfoundry-device --test index_conformance`:

- `shared_vectors_agree_and_never_reissue_an_index` - all nine vectors;
- `pqcore_torn_prefix_fails_closed_instead_of_reissuing`;
- `foundry_interrupted_otp_write_still_consumes_the_index`.

## Non-claims

The OTP double is not eFuse behavior, the PQCore journal is a software model
over a test store, and no hardware, power-loss campaign, or side-channel
resistance was measured.

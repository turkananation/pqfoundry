# Review packet: `pqfoundry-device`

Estimated human review time: **35–45 minutes**.

## 1. Purpose and non-goals

`pqfoundry-device` is the `no_std` device-side provisioning layer: PUF
enrollment lifecycle, simulated one-way OTP, reserve-burn-commit signing index,
fixed-template CSR encoding, provisioning lifecycle state, the PQForge
register-window contract, and the agent that ties them together.

Non-goals: real SRAM PUF characterization, real eFuse behavior, MLS/FIPS 140-3
claims, public-CA interoperability, or wire transport.

## 2. Trust boundary and dataflow

```text
Platform PUF provider, durable OTP counter, ATE-supplied template inputs
                                |
                                v
+--------------------------------------------------------------+
| pqfoundry-device  (no_std, forbid unsafe, no alloc)           |
| puf -> agent -> index -> OTP                                  |
| state: explicit lifecycle transitions                         |
| csr: bounded DER writer into a caller buffer                  |
+--------------------------------------------------------------+
                                |
                                v
Zeroizing secrets, burned (never reused) indices, encoded CSR
```

## 3. Public API

- `index::{IndexStorage, IndexManager}`.
- `otp::{SimOtp, OTP_WORDS, OTP_BITS}`.
- `puf::{PufProvider, PufEnrollment, PufState, PUF_SECRET_BYTES, PUF_HELPER_BYTES}`.
- `csr::build_csr` and size constants.
- `state::{ProvisionState, ProvisioningState}`.
- `agent::{ProvisioningAgent, SignatureReservation}`.
- `pqforge::*`: accelerator window offsets/sizes, ABI version, hardware ID,
  schema version and SHA-256.

## 4. State machine and invariants

- **Index never reused:** `reserve` persists `current + 1` before returning
  `current`. Commit, burn, abort, and power loss all leave the counter
  advanced. There is no decrement operation.
- OTP bits are one-way; the counter is the number of burned bits.
- PUF enrollment runs once; provider secrets are `Zeroizing`; helper data is
  zeroized on drop.
- Provisioning state is a strict DAG with a terminal failed state that needs
  an explicit maintenance reset.
- CSR lengths are computed first with checked arithmetic and then written
  through a bounds-checked writer.

## 5. Unsafe justification

None. `#![forbid(unsafe_code)]`, no allocation.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| DEV-R1 | Reserve/commit/burn consume each index exactly once | `tests::index_safety::index_reserve_commit_and_burn_consume_every_index` |
| DEV-R2 | OTP is one-way and the counter advances monotonically | `tests::index_safety::otp_is_one_way_and_monotonic` |
| DEV-R3 | Lifecycle transitions are validated | `tests::index_safety::provisioning_state_machine_validates_transitions` |
| DEV-R4 | PUF enrollment is one-shot and zeroizes secrets | `tests::index_safety::{puf_enrollment_lifecycle_is_enforced, puf_failures_do_not_advance_state, secret_helper_zeroizes_on_drop}` |
| DEV-R5 | A failed signature burns the index | `tests::index_safety::agent_commits_on_success_and_burns_on_failure` |
| DEV-R6 | Power loss never reuses an index | `tests::power_loss::*` (exhaustive over 256 four-step sequences), Kani `kani/index_never_reused.rs` |
| DEV-R7 | CSR output is bounded, deterministic DER | `tests::csr_tests::*` |
| DEV-R8 | Register contract agrees with `pqforge_hal` and the firmware | `tests/register_conformance.rs::*` |
| DEV-R9 | Index state machine agrees with PQCore and never reissues | `tests/index_conformance.rs::*` |

## 7. Residual risks and claim limits

- The OTP and PUF are software doubles. Silicon wear, tearing, and PUF
  instability are not characterized.
- Power-loss testing is exhaustive only over a bounded four-step model.
- The CSR uses placeholder unassigned OIDs and makes no public-CA claim.
- Signature generation is represented by a caller closure; this crate does not
  produce LMS/XMSS signatures.
- The register-conformance test requires the `pqforge_hal` sibling checkout and
  silently skips only the `pqfirmware` half when that checkout is absent.
- The index vectors compare a one-level LMS journal; multi-level carry is
  covered by PQCore's own tests.
- RISC-V `.text` budget is 8192 B; the measured value is recorded in the
  verification matrix.

## 8. Review checklist

- [ ] Confirm `advance` happens before an index is returned.
- [ ] Confirm no code path can decrease the OTP counter.
- [ ] Confirm secrets are `Zeroizing` and never debug-printed.
- [ ] Confirm the DER plan and the writer agree on every length.

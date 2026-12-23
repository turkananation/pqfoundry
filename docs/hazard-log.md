# Hazard log

Severity is qualitative: **Catastrophic**, **Critical**, **Marginal**,
**Negligible**. No quantitative likelihood analysis has been performed, and
hardware behavior is simulated.

| ID | Hazard | Cause | Effect | Severity | Mitigation | Verification | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HZ-001 | LMS/XMSS index reuse | Counter rolled back or reused after power loss | Signature forgery | Catastrophic | Advance OTP before returning index; no decrement API; burn on failure | Exhaustive four-step power-loss test, Kani `index_never_reused` | Real eFuse tearing unvalidated |
| HZ-002 | Replayed provisioning frame | Duplicate wire bytes | Repeated privileged action | Critical | Sliding window rejects duplicates and stale sequences | Replay tests, Kani `replay_window` | CRC is not authentication |
| HZ-003 | Epoch rollback | Old frame replayed with an old epoch | Downgrade to stale provisioning state | Critical | `RollbackGuard` floors never decrease | Rollback tests | Durable floor storage is external |
| HZ-004 | Quorum bypass by duplicate signer | Same custodian submitted twice | Unauthorized provisioning | Catastrophic | Distinct `SignerId` set, duplicate rejection | `duplicate_signer` tests, FFI test | Signer identity quality is external |
| HZ-005 | Wrong-transcript approval | Approval copied from another ceremony | Authorization confusion | Critical | Approval binds the transcript digest; constant-time comparison | `approval_for_another_transcript_is_rejected` | Verifier must check the digest |
| HZ-006 | Attestation forgery | Weak platform verifier | Unauthorized approval | Catastrophic | Callback verifier contract; fail closed | `invalid_attestation_is_rejected`, FFI test | Verifier implementation is external |
| HZ-007 | Audit tampering | Entry payload or link altered | Lost custody evidence | Critical | SHA3-256 chain recomputed on verify | `audit_chain_tests` | No external anchoring |
| HZ-008 | PUF secret retention | Secret copied outside `Zeroizing` | Key exposure | Catastrophic | `Zeroizing` buffers, helper zeroized on drop | `puf` tests, review | Stack copies and hardware are out of scope |
| HZ-009 | PUF instability | Noisy SRAM response | Cannot reproduce device identity | Critical | Typed error; state machine blocks enrollment reuse | `puf_failures_do_not_advance_state` | Real characterization needed |
| HZ-010 | OTP exhaustion | Many signatures | Device cannot sign further | Marginal | `checked_add` -> `IndexExhausted` | `otp_is_one_way_and_monotonic` | Operational planning |
| HZ-011 | Stale C handle | Destroyed ceremony reused | Cross-session control | Critical | Generation + slot encoding, bounded table | `handles_change_generation_across_slot_reuse` | Invalid non-null pointers remain UB |
| HZ-012 | C header drift | Manual edit or stale generation | ABI memory corruption | Critical | cbindgen diff, C `_Static_assert`s, Rust const asserts | `check-headers.sh` | Header/library must ship together |
| HZ-013 | CSR OID mistaken for a real PEN | Placeholder `1.3.6.1.4.1.0...` | CA rejection or trust confusion | Marginal | Documented unassigned arc, no CA claim | Review, `csr_tests` | External CA behavior |
| HZ-014 | Callback corrupts memory or panics | Malicious C verifier | UB or abort | Critical | Callback is a documented unsafe contract; one call per block | Review, FFI tests | C-side behavior cannot be enforced |
| HZ-015 | Key-vault zeroize silently fails | Hardware ignores strobe | Key retained after abort | Catastrophic | Zeroize request + `Zeroizing` drop | Software zeroize tests | **Open**: hardware confirmation required |
| HZ-016 | Detached-signature substitution or replay | Side-channel signature store is compromised or replays an old signature | Approval accepted with a signature from another frame | Critical | Commitment binds key, message, and signature; ML-DSA verifies the same message; approval binds the transcript digest | `mldsa65_rejects_a_signature_from_another_key`, `mldsa65_rejects_an_approval_for_another_frame` | Side-channel integrity is platform-supplied |
| HZ-017 | Register-map drift between ATE, HAL, and firmware | One repository regenerates the schema while another keeps stale offsets | Writes to the wrong accelerator register | Critical | Cross-repo test re-derives TOML/header values and checks firmware provenance; no copied literals | `tests/register_conformance.rs` | No RTL or Verilator model |

Open items HZ-001 (real OTP) and HZ-015 (hardware erase confirmation) require
silicon bring-up and are not closed by this repository.

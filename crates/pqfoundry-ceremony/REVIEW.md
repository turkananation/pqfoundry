# Review packet: `pqfoundry-ceremony`

Estimated human review time: **30–40 minutes**.

## 1. Purpose and non-goals

`pqfoundry-ceremony` is the `std` host-side provisioning ceremony: canonical
transcripts, custodian approvals, t-of-n distinct-signer quorum, authorization
policy, coordinator lifecycle, a tamper-evident audit chain, and a
PQCore-backed ML-DSA-65 approval verifier.

Non-goals: implementing ML-DSA or threshold signing, driving hardware, or
claiming FIPS 140-3/CMVP validation. Attestations are verified by a
platform-supplied `ApprovalVerifier`; the optional PQCore verifier is one
implementation of that trait.

## 2. Trust boundary and dataflow

```text
Untrusted approvals, attestations, digests, policy inputs
                            |
                            v
+--------------------------------------------------------------+
| pqfoundry-ceremony  (std, forbid unsafe)                     |
| transcript: canonical length-prefixed fields + SHA3-256       |
| quorum: distinct signers, threshold, duplicate rejection      |
| coordinator: Draft -> Collecting -> Approved/Executed         |
| audit: append-only SHA3-256 hash chain                        |
+--------------------------------------------------------------+
                            |
                            v
QuorumResult, audit digest, or typed errors
```

## 3. Public API

- `transcript::{Transcript, DIGEST_BYTES}`.
- `approval::{Approval, ApprovalRole, Decision, SignerId, ApprovalVerifier,
  SIGNER_ID_BYTES, ATTESTATION_BYTES}`.
- `quorum::{QuorumPolicy, QuorumResult, evaluate}`.
- `policy::CeremonyPolicy`.
- `coordinator::{CeremonyCoordinator, CeremonyState}`.
- `audit::{AuditLog, AuditEntry, GENESIS_DIGEST}`.
- `mldsa::{MlDsa65ApprovalVerifier, CustodianKey, DetachedApprovalSignature,
  approval_message, approval_attestation, APPROVAL_CONTEXT, COMMIT_DOMAIN,
  APPROVAL_MESSAGE_BYTES}`.

## 4. State machine and invariants

- Transcripts are unambiguous: every field is length-prefixed and
  domain-separated.
- An approval binds one transcript digest; verification checks it in constant
  time and then delegates attestation checking.
- Quorum counts **distinct** signers; duplicates fail with `InvalidArgument`.
  This is not threshold signing.
- `CeremonyCoordinator`: `Draft -> Collecting -> Approved -> Executed`, or
  `Collecting -> Rejected`. Failed finalization keeps collecting.
- The audit chain binds sequence, previous digest, and payload; verification
  recomputes every link.

## 5. Unsafe justification

None. `#![forbid(unsafe_code)]`.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| CER-R1 | Transcripts are deterministic and domain-separated | `transcript` unit behavior via ceremony e2e digests; field framing reviewed in `transcript.rs` |
| CER-R2 | Threshold requires distinct approvals | `tests::quorum_tests::*` |
| CER-R3 | Duplicate signers are rejected | `tests::duplicate_signer::*` |
| CER-R4 | Attestation and transcript mismatches fail closed | `tests::quorum_tests::{invalid_attestation_is_rejected, approval_for_another_transcript_is_rejected}` |
| CER-R5 | Policy enforces quorum and rejection budget | `tests::quorum_tests::policy_authorizes_quorum_and_enforces_rejection_budget` |
| CER-R6 | Audit chain detects payload and link tampering | `tests::audit_chain_tests::{tampered_payload_is_detected, tampered_link_is_detected}` |
| CER-R7 | Coordinator runs draft to executed with a valid audit chain | `tests/ceremony_e2e.rs::ceremony_runs_from_draft_to_executed_with_a_verified_audit_chain` |
| CER-R8 | Failed quorum leaves the ceremony collecting | `tests/ceremony_e2e.rs::ceremony_without_threshold_stays_collecting` |
| CER-R9 | PQCore verifier accepts a real ML-DSA-65 approval and rejects wrong signature/transcript/duplicate | `tests::mldsa_verifier::*` |

## 7. Residual risks and claim limits

- The approval verifier is a plug-in; security depends on the platform's
  ML-DSA implementation. No threshold signing is implemented or claimed.
- The PQCore-backed verifier handles ML-DSA-65 only, and its detached
  signature store is trusted to be integrity-protected by the platform; the
  commitment binds a signature to one approval but does not authenticate the
  store itself.
- SHA3-256 preimage/collision resistance is assumed, not proven.
- Attestation semantics are opaque to this crate.
- The audit log is tamper-evident only if its head digest is anchored
  externally; no anchoring is implemented.

## 8. Review checklist

- [ ] Confirm a duplicate signer cannot satisfy quorum.
- [ ] Confirm a digest from another transcript cannot verify.
- [ ] Confirm every state transition is explicit and audited.
- [ ] Confirm the audit verifier recomputes rather than trusts stored digests.

# Review packet: `pqfoundry-ffi`

Estimated human review time: **30–40 minutes**.

## 1. Purpose and non-goals

`pqfoundry-ffi` is the ATE-facing C ABI: stable status constants,
`#[repr(C)]` approval/outcome/policy mirrors, an opaque generation-checked
ceremony handle, a C attestation-verifier callback, and pointer-safe entry
points.

Non-goals: cryptographic verification itself, device drivers, or thread
scalability beyond one mutex.

## 2. Trust boundary and dataflow

```text
Untrusted C caller: handles, pointers, approvals, callback
                            |
                            v
+--------------------------------------------------------------+
| pqfoundry-ffi  (std)                                          |
| ffi.rs: C ABI null checks + documented boundary dereferences   |
| image.rs: pure image/signature validation helpers              |
| handle.rs: mutex table + generation validation                 |
| types.rs: repr(C) mirrors + compile-time layout assertions     |
+--------------------------------------------------------------+
                            |
                            v
pqfoundry-ceremony; pqfoundry_error_t { code, detail }
```

## 3. Public API

- `error::{PqfoundryError, PQFOUNDRY_*}`.
- `types::{PqfoundryCeremony, PqfoundryApproval, PqfoundryQuorumPolicy,
  PqfoundryCeremonyOutcome, PqfoundryVerifier, PqfoundryVerifyFn,
  PQFOUNDRY_ABI_VERSION, PQFOUNDRY_DIGEST_BYTES, PQFOUNDRY_CEREMONY_*}`.
- `ffi::{pqfoundry_abi_version, pqfoundry_ceremony::{create, destroy, begin,
  state, policy, transcript_digest, submit, finalize, audit_verify,
  audit_digest}}`.

## 4. State machine and invariants

- Handles are `(generation, slot)`; zero is invalid; a destroyed handle stays
  invalid after slot reuse.
- The table is one mutex; poison is recovered, never unwrapped.
- Every pointer is null-checked before dereference; every length is bounded.
- The callback is reached only through a non-null `pqfoundry_verifier_t`; the
  verifier returns zero for "valid".
- Status constants are tied to the Rust enum by compile-time assertions.

## 5. Unsafe justification

`unsafe` appears only in `ffi.rs` and FFI tests, enforced by
`scripts/check-unsafe.sh`. The image validation helpers in `image.rs` are pure
Rust; their pointer-taking C entry points and bounds-checked slice conversion
are in `ffi.rs`.

- Pointer-taking entry points are `unsafe extern "C"` with `# Safety` docs.
- One operation per block: one `ptr::read`, one `ptr::write`, one
  `slice::from_raw_parts_mut`, or one callback invocation.
- The callback call is justified by the caller-supplied valid function
  pointer, live buffers, and opaque context.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| FFI-R1 | ABI version stable | `abi_version_matches_the_header_contract` |
| FFI-R2 | Create/submit/finalize/destroy path works | `ceremony_roundtrip_through_the_c_abi` |
| FFI-R3 | Stale handles rejected | `handles_change_generation_across_slot_reuse`, `zero_handle_is_rejected` |
| FFI-R4 | Duplicate signers rejected | `duplicate_signer_is_rejected` |
| FFI-R5 | Bad attestations fail without writing an outcome | `rejected_attestation_keeps_the_ceremony_collecting` |
| FFI-R6 | Null pointers and verifiers rejected | `null_pointers_and_callbacks_are_rejected` |
| FFI-R7 | C layout matches Rust | `types.rs`/`error.rs` const assertions, `tests/ffi_header_smoke.c` |
| FFI-R8 | Header reproducible | `scripts/check-headers.sh` |

## 7. Residual risks and claim limits

- Invalid non-null pointers remain UB; the ABI documents but cannot detect them.
- The handle table is bounded at 16; generation wrap is a documented limit.
- The C callback is trusted to behave; a callback that panics or corrupts
  memory is outside Rust's guarantees.
- The exposed backend is the ceremony coordinator, not the device agent.
- One mutex serializes all handles; throughput is not claimed.

## 8. Review checklist

- [ ] Confirm every pointer is checked before use.
- [ ] Confirm each unsafe block is one operation with a valid `SAFETY` argument.
- [ ] Confirm the header diff matches the layout assertions.

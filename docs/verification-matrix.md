# Verification matrix

Status is what this repository actually ran on the pinned toolchain.
`pass` means the gate passed locally; CI runs the same commands.

| Requirement | Method | Evidence | Status |
| --- | --- | --- | --- |
| SYS-R1 | static scan | `scripts/check-hygiene.sh` | pass |
| SYS-R2 | static scan + clippy | `scripts/check-unsafe.sh`, `undocumented_unsafe_blocks` | pass |
| SYS-R3 | build + scan | `scripts/check-no-alloc.sh`, RISC-V builds | pass |
| SYS-R4 | review | `crates/*/REVIEW.md` | pass |
| SYS-R5 | layout assertions + tests | `error.rs`/`types.rs` const assertions, FFI tests | pass |
| WIRE-R1 | unit test | `crc32c::tests::{matches_the_standard_check_value, streaming_equals_one_shot}` | pass |
| WIRE-R2 | unit test | `tests::frame_tests::*` | pass |
| WIRE-R3 | unit test | `codec::tests::*` | pass |
| WIRE-R4 | unit + Kani | `tests::replay_tests::*`; Kani `kani/replay_window.rs` | pass (3 harnesses) |
| WIRE-R5 | unit test | `tests::rollback_tests::*` | pass |
| WIRE-R6 | unit test | `tests::frame_tests::{authentication_contract_accepts_only_matching_tags, tag_comparison_is_byte_exact}` | pass |
| DEV-R1 | unit test | `tests::index_safety::index_reserve_commit_and_burn_consume_every_index` | pass |
| DEV-R2 | unit test | `tests::index_safety::otp_is_one_way_and_monotonic` | pass |
| DEV-R3 | unit test | `tests::index_safety::provisioning_state_machine_validates_transitions` | pass |
| DEV-R4 | unit test | `tests::index_safety::{puf_enrollment_lifecycle_is_enforced, puf_failures_do_not_advance_state, secret_helper_zeroizes_on_drop}` | pass |
| DEV-R5 | unit test | `tests::index_safety::agent_commits_on_success_and_burns_on_failure` | pass |
| DEV-R6 | exhaustive test + Kani | `tests::power_loss::*` (256 four-step sequences); Kani `kani/index_never_reused.rs` | pass (1 harness) |
| DEV-R7 | unit test | `tests::csr_tests::*` | pass |
| DEV-R8 | cross-repo test | `tests/register_conformance.rs::{schema_and_generated_header_agree_with_pqfoundry, firmware_vendored_header_agrees_when_available}` | pass |
| DEV-R9 | vector replay | `tests/index_conformance.rs::{shared_vectors_agree_and_never_reissue_an_index, pqcore_torn_prefix_fails_closed_instead_of_reissuing, foundry_interrupted_otp_write_still_consumes_the_index}` | pass |
| CER-R1 | unit test | `tests::quorum_tests::transcripts_are_deterministic_and_domain_separated` | pass |
| CER-R2 | unit test | `tests::quorum_tests::{threshold_is_met_by_distinct_approvals, missing_threshold_is_rejected, rejections_do_not_count_toward_the_threshold}` | pass |
| CER-R3 | unit test | `tests::duplicate_signer::*`, `tests::mldsa_verifier::duplicate_signer_is_rejected_after_real_verification` | pass |
| CER-R4 | unit test | `tests::quorum_tests::{invalid_attestation_is_rejected, approval_for_another_transcript_is_rejected}`, `tests::mldsa_verifier::{mldsa65_rejects_a_signature_from_another_key, mldsa65_rejects_an_approval_for_another_frame}` | pass |
| CER-R5 | unit test | `tests::quorum_tests::policy_authorizes_quorum_and_enforces_rejection_budget` | pass |
| CER-R6 | unit test | `tests::audit_chain_tests::{tampered_payload_is_detected, tampered_link_is_detected}` | pass |
| CER-R7 | integration | `tests/ceremony_e2e.rs::ceremony_runs_from_draft_to_executed_with_a_verified_audit_chain` | pass |
| CER-R8 | integration | `tests/ceremony_e2e.rs::ceremony_without_threshold_stays_collecting` | pass |
| CER-R9 | unit test | `tests::mldsa_verifier::mldsa65_approval_verifies_with_a_real_signature` plus the three rejection tests | pass |
| FFI-R1 | integration | `abi_version_matches_the_header_contract` | pass |
| FFI-R2 | integration | `ceremony_roundtrip_through_the_c_abi` | pass |
| FFI-R3 | integration | `handles_change_generation_across_slot_reuse`, `zero_handle_is_rejected` | pass |
| FFI-R4 | integration | `duplicate_signer_is_rejected` | pass |
| FFI-R5 | integration | `rejected_attestation_keeps_the_ceremony_collecting` | pass |
| FFI-R6 | integration | `null_pointers_and_callbacks_are_rejected` | pass |
| FFI-R7 | C + Rust static assertions | `tests/ffi_header_smoke.c`, `types.rs`/`error.rs` const assertions | pass |
| FFI-R8 | header diff | `scripts/check-headers.sh` | pass |

## Gates

| Gate | Command | Status |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | pass |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-targets --locked` | pass: 139 passed, 0 failed, 1 ignored |
| Doc tests | `cargo test --workspace --doc --locked` | pass |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| RISC-V `no_std` | `scripts/check-no-std.sh` | pass |
| Size budget | `scripts/check-size.sh` | pass: wire 2816/4096 B, device 2635/4096 B |
| Kani | `cargo kani -p pqfoundry-wire`, `cargo kani -p pqfoundry-device` | pass: 4 harnesses (3 wire, 1 device) |
| C header | cbindgen diff, C11 smoke, C++17 include | pass |
| FFI smoke | C link/run over the static library | pass |
| Supply chain | `cargo-deny check` | pass |

Fuzz targets under `fuzz/` compile-check with
`cargo check --manifest-path fuzz/Cargo.toml --locked`; they are optional
longer-running campaigns, not part of the blocking deterministic suite.

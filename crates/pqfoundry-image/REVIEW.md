# Review packet: `pqfoundry-image`

Estimated human review time: **20-30 minutes**.

## 1. Purpose and non-goals

`pqfoundry-image` is the `no_std`, allocation-free PQFW firmware image header
validator. It parses the 256-byte header defined by PQFirmware's
`include/pqfw/boot/image_header.hpp` and refuses an image before any
provisioning state is burned.

Non-goals: silicon/PUF/OTP behavior, a new wire protocol, and any
certification claim. `verify_image` keeps its structural signature-field
check; cryptographic verification is the separate `verify_image_signature`
entry point.

## 2. Trust boundary and dataflow

```text
Untrusted firmware image bytes (header + payload + optional detached signature)
                                |
                                v
+--------------------------------------------------------------+
| pqfoundry-image  (no_std, forbid unsafe, no alloc)            |
| parse header -> policy checks -> signature-field structure    |
|              -> SHA3-256 payload hash (pqcore-hash)           |
|              -> constant-time hash compare -> SVN floor       |
+--------------------------------------------------------------+
                                |
                                v
Validated summary (SVN, image size, signature algorithm) or a
typed Error; no bytes are written and no state is changed.
```

## 3. Public API

- Header constants: `HEADER_BYTES`, `IMAGE_MAGIC`, `HEADER_VERSION`,
  `HASH_BYTES`, `SIGNATURE_BYTES`, `SIGNATURE_DESCRIPTOR_BYTES`,
  `SIGNATURE_DESCRIPTOR_MAGIC`.
- `SignatureAlgorithm` with `from_id`/`id`.
- `ImageHeader::parse`/`validate` plus field accessors.
- `VerifiedImage` and `verify_image(image, expected_sku_mask, svn_floor,
  max_image_size)`.
- `verify_image_signature(image, public_key, staging)` returning the verified
  `SignatureAlgorithm`, plus `SIGNED_PREFIX_BYTES` (`0x38`).

## 4. Invariants

- The signature field is only structural inside `verify_image`: inline when
  there are no trailing bytes, otherwise a `SIG1` descriptor whose algorithm
  matches the header, whose offset starts exactly after the payload, whose
  length is non-zero, and whose detached signature ends exactly at the end of
  the image.
- `verify_image_signature` verifies the signature over the header prefix
  (`0x00..0x37`) followed by the payload. ML-DSA-65/87 verify the payload with
  the header prefix as the FIPS 204 context string, matching PQFirmware's
  `PqcoreSignatureVerifier`; LMS/HSS copy the message into the caller's
  staging buffer and use `pqcore-lms`.
- The payload hash is SHA3-256 through `pqcore-hash` and is compared in
  constant time with `subtle`.
- The header CRC-32C is computed over the original first `0x38` bytes via
  `pqfoundry-wire::crc32c`, never over a re-serialized header.
- All bounds use `checked_add` and checked conversions; there is no indexing.

## 5. Unsafe justification

None. `#![forbid(unsafe_code)]`, no allocation.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| IMG-R1 | A valid inline or detached image verifies | `tests::{valid_inline_image_verifies, valid_detached_image_verifies}` |
| IMG-R2 | Magic, version, SKU, size, algorithm, hash and CRC corruption is rejected | `tests::{wrong_magic_is_rejected, unsupported_header_version_is_rejected, sku_mismatch_is_rejected, zero_and_oversized_image_size_are_rejected, unknown_algorithm_is_rejected, payload_hash_mismatch_is_rejected, header_crc_mismatch_is_rejected}` |
| IMG-R3 | Truncated header or payload is rejected | `tests::{truncated_header_is_rejected, truncated_payload_is_rejected}` |
| IMG-R4 | Stale SVN is rejected and the floor is inclusive | `tests::stale_svn_is_rejected` |
| IMG-R5 | Malformed or out-of-bounds descriptors are rejected | `tests::{descriptor_magic_and_reserved_words_are_rejected, descriptor_algorithm_offset_and_length_are_rejected, descriptor_bounds_are_enforced}` |
| IMG-R6 | The payload hash agrees with `pqcore-hash` directly | `tests::payload_hash_matches_pqcore_hash_directly` |
| IMG-R7 | A PQCore-signed image verifies; wrong key, payload, prefix, algorithm, truncated signature and malformed descriptor are rejected | `tests::{mldsa65_signed_image_verifies, mldsa87_signed_image_verifies, mldsa65_rejects_wrong_public_key, mldsa65_rejects_tampered_payload, mldsa65_rejects_tampered_header_prefix, mldsa65_rejects_wrong_algorithm_id, mldsa65_rejects_truncated_detached_signature, mldsa65_rejects_malformed_descriptor, inline_signature_field_is_verified, lms_signed_image_verifies_with_staging, lms_rejects_tampered_payload_and_short_staging, hss_signed_image_verifies_with_staging}` |

## 7. Residual risks and claim limits

- `verify_image` alone still does not cryptographically verify the signature;
  call `verify_image_signature` (and supply a staging buffer for LMS/HSS).
- Tests are synthetic host builds; no PQFirmware binary or silicon was run.
- The RISC-V build is checked manually via
  `cargo build -p pqfoundry-image --target riscv32imac-unknown-none-elf`.

## 8. Review checklist

- [ ] Confirm the CRC covers the raw prefix, not a re-serialized header.
- [ ] Confirm the descriptor offset is tied to the declared payload size.
- [ ] Confirm the payload hash comparison is constant time.
- [ ] Confirm a stale SVN is rejected before the caller burns OTP/index state.

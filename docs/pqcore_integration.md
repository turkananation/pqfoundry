# PQCore integration notes

Status: analysis and proposed slices. Nothing here is a validation or
certification claim, and no registry row changes because of it.

PQCore now provides a 36-function C ABI, ML-DSA/ML-KEM/SLH-DSA/LMS/XMSS
implementations with official corpora, a hardware seam, and a firmware
consumer whose boot image format is concrete. PQFoundry provisions devices
before they run that firmware, so it needs to agree with both the image
format and the stateful-signature state machine.

## Where PQCore can plug in

| Slice | PQCore input | PQFoundry output |
| --- | --- | --- |
| Firmware image validation | `pqcore-hash` SHA3-256, header contract | Refuse to burn OTP/index for an invalid image |
| Stateful index conformance | Reserve-before-sign journal and `ReservationToken` | Same commit/abort/power-loss/replay invariants in the ATE flow |
| Register-schema conformance | Vendored `pqforge_hal_regs.hpp` | Offsets and policy bits agree with the HAL and firmware |
| ATE authentication | ML-DSA-65/87 verify through the C ABI | Real signature verification instead of a callback placeholder |

## The ML-DSA auth design constraint

`pqfoundry-wire`'s `MlDsaAteVerifier` is a callback over
`(kind, epoch, sequence, payload, tag)` with a fixed `AUTH_TAG_BYTES` tag.
That tag is not a full ML-DSA signature, so a PQCore-backed verifier cannot
simply forward it to `pqcore_mldsa65_verify`. The protocol decision (what the
ATE signs, where the signature travels, and whether the tag is a digest or a
truncated signature) must be made and reviewed before implementation. This
note deliberately does not invent that protocol.

## Proposed first slice: firmware image validation

Add a `firmware_image` module to `pqfoundry-device` (or a new
`pqfoundry-image` crate) that parses the 256-byte PQFW image header and
validates it with PQCore hashing:

1. Magic `PQFW`, header version, SKU mask, image size bounds.
2. SHA3-256 of the payload compared in constant time with the header hash,
   via `pqcore-hash`.
3. CRC-32C over the first 0x38 header bytes, reusing
   `pqfoundry-wire::crc32c`.
4. SVN monotonicity against a supplied floor.
5. Signature algorithm id is one of ML-DSA-65/87, LMS, HSS; the signature
   field is either inline or a well-formed descriptor pointing at a detached
   signature after the payload.

Tests use synthetic images: a valid image, each single-field corruption, a
truncated payload, a bad CRC, a stale SVN and a malformed signature
descriptor. Cross-check the SHA3-256 result against `pqcore-hash` directly.

Rules:

- Path dependency on `../../../pqcore`, never copied code.
- No new wire protocol, no new OTP semantics, no claim that OTP/PUF behavior
  was tested without silicon.
- `no_std` where the target crate is `no_std`, with the repository's existing
  lint and hygiene rules.

## Constraints and non-claims

- SRAM PUF characterization, OTP/eFuse behavior and attestation roots
  require silicon and remain blocked.
- No FIPS 140-3, CMVP, ACVP or side-channel claim is made here.

## Result

The first slice is implemented as a new workspace member,
`crates/pqfoundry-image`, rather than a module in `pqfoundry-device`. The
device crate is `no_std` with a 4096-byte RISC-V `.text` budget; adding the
header parser plus PQCore SHA3-256 measured 5885 bytes (1789 over budget),
while the new crate keeps the device crate at its existing 2635 bytes. The
new crate is `no_std`, allocation-free and `#![forbid(unsafe_code)]`; its only
PQCore dependency is
`pqcore-hash = { path = "../../../pqcore/crates/core/pqcore-hash" }`.

Public API: `verify_image(image, expected_sku_mask, svn_floor,
max_image_size) -> Result<VerifiedImage>`, `ImageHeader::{parse, validate}` with
field accessors, `SignatureAlgorithm::{from_id, id}`, and the header constants
`HEADER_BYTES`, `IMAGE_MAGIC`, `HEADER_VERSION`, `HASH_BYTES`,
`SIGNATURE_BYTES`, `SIGNATURE_DESCRIPTOR_BYTES` and
`SIGNATURE_DESCRIPTOR_MAGIC`. Errors use the shared `Error`/`ErrorCode`
contract with `0x07xx` details. The module validates magic, header version,
non-zero bounded image size, SKU-mask intersection, algorithm id, header
CRC-32C, payload bounds, inline/`SIG1` signature-field structure, the SHA3-256
payload hash in constant time via `pqcore-hash`, and the SVN floor.
`pqfoundry-device` itself is unchanged.

Commands run on the pinned 1.100.0 toolchain:

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| `cargo test --workspace --all-targets --locked` | pass: 73 tests, 0 failed (16 in `pqfoundry-image`) |
| `cargo test --workspace --doc --locked` | pass: 0 doc tests |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| `scripts/check-no-std.sh` | pass (wire, device and image build for `riscv32imac-unknown-none-elf`) |
| `scripts/check-no-alloc.sh` | pass |
| `scripts/check-unsafe.sh` | pass |
| `scripts/check-hygiene.sh` | pass |
| `scripts/check-size.sh` | pass: wire 2816/4096 B, device 2635/4096 B |

Limitations: the signature is checked only structurally; ML-DSA/LMS/HSS
verification is not performed. Tests are synthetic host builds; no
PQFirmware binary, real OTP/PUF hardware or silicon was exercised, and no
certification claim is made.

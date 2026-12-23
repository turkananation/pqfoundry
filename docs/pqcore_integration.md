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

Limitations at that slice: the signature was checked only structurally; the
next section adds real ML-DSA/LMS/HSS verification. Tests are synthetic host
builds; no PQFirmware binary, real OTP/PUF hardware or silicon was exercised,
and no certification claim is made.

## Result: PQCore signature verification

`verify_image_signature(image, public_key, staging) ->
Result<SignatureAlgorithm>` now verifies the PQFW image signature over header
bytes `0x00..0x37` followed by the payload. The signature is the inline
196-byte field when the image ends after the payload, or the detached signature
at the `SIG1` descriptor offset/length. ML-DSA-65/87 verify the payload with
the 56-byte header prefix as the FIPS 204 context string through
`pqcore-mldsa`, matching PQFirmware's `PqcoreSignatureVerifier`; LMS/HSS stage
the prefix and payload into the caller-provided `staging` buffer and verify
through `pqcore-lms`. The crate stays `no_std`, allocation-free and
`#![forbid(unsafe_code)]`. New path dependencies: `pqcore-mldsa`, `pqcore-lms`
and `pqcore-types`, all at `=0.1.0` under `../../../pqcore`.

Supported algorithms: ML-DSA-65, ML-DSA-87, LMS and HSS. The inline field is
196 bytes, which is smaller than every ML-DSA-65/87 and LMS/HSS signature, so
real signatures travel in the detached descriptor; the inline path is still
verified (an inline ML-DSA image is rejected with a signature-length error).

Commands run on the pinned 1.100.0 toolchain:

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| `cargo test --workspace --all-targets --locked` | pass: 85 tests, 0 failed (28 in `pqfoundry-image`, 12 of them signature tests) |
| `scripts/check-no-std.sh` | pass (wire, device and image build for `riscv32imac-unknown-none-elf`) |
| `scripts/check-no-alloc.sh` | pass |
| `scripts/check-unsafe.sh` | pass |
| `scripts/check-hygiene.sh` | pass |

ML-DSA tests use ML-DSA-65 (the smallest algorithm the header supports) with a
full negative matrix plus one ML-DSA-87 positive case, with signatures produced
under the same contract the verifier applies (context = header prefix, message =
payload); LMS uses the cheapest approved SP 800-208 set (`h = 5`, LM-OTS
`w = 1`, SHA-256/32) and HSS uses two such levels. Negative cases cover a wrong
public key, a tampered payload, a tampered header prefix, a wrong algorithm id,
a truncated detached signature, a malformed descriptor, and a short LMS staging
buffer.

Remaining limitations: `verify_image_signature` checks the signature only; call
`verify_image` for the header policy, payload hash and SVN floor. The inline
196-byte field cannot hold any supported ML-DSA-65/87 or LMS/HSS signature, so
real signatures must use the detached descriptor. Hardware-backed PQCore
modules, real OTP/PUF/silicon and certification were not exercised.

## Result: PQFW image verification over the C ABI

`pqfoundry-ffi` now exports the image crate through
`pqfoundry_image_verify(image, image_len, expected_sku_mask, svn_floor, out)`
and
`pqfoundry_image_verify_signature(image, image_len, public_key, public_key_len,
out)`, both writing `pqfoundry_image_info_t { svn, image_size, algorithm,
reserved }`. The wrapper validates `out` and every input pointer for null,
converts `u32` lengths into bounded slices (including the `isize::MAX`
addressability check), and passes `image_len` as the image crate's maximum
payload size so the header's `image_size` is checked against the real buffer
before any payload read. The signature entry point parses the header first,
bounds the declared payload against `image_len`, and sizes LMS/HSS staging
from the validated header, so C callers do not supply a staging buffer.
Errors are the shared `pqfoundry_error_t`; no panic crosses the boundary.

The new `pqfoundry-ffi/tests/image_ffi.rs` replays the image crate's real
vector matrix through the C ABI: valid inline ML-DSA-65 header, truncated
header and payload, bad magic, wrong SKU, stale SVN, zero and oversized image
size, real ML-DSA-65/87 and LMS/HSS signatures, a tampered signature and
payload, a wrong public-key length, null pointers and short buffers. The C
header smoke test asserts `sizeof(pqfoundry_image_info_t) == 12` and its field
offsets.

## Result: ceremony authentication and the PQCore approval verifier

The protocol decision was written first in `docs/ceremony-auth.md`: the short
fields are commitments, not signatures. A frame's 32-byte tag and an
approval's 64-byte attestation commit to a full ML-DSA signature that travels
through a detached side channel; the verifier checks the commitment and then
performs the real signature verification. A digest alone is not
authentication because it is unkeyed, and a truncated ML-DSA signature cannot
be verified at all.

`pqfoundry-ceremony::mldsa` implements `MlDsa65ApprovalVerifier` as an
`ApprovalVerifier` over `pqcore-mldsa`: a key table (`CustodianKey`), a
detached-signature table (`DetachedApprovalSignature`), the canonical
`approval_message` (signer, role, decision, transcript digest), and
`approval_attestation` (SHA3-256 of the public key plus a commitment to the
message and signature). The existing `ApprovalVerifier` trait,
`MlDsaAteVerifier` callback, and C callback verifier are unchanged. New path
dependencies: `pqcore-mldsa` and `pqcore-types`.

Tests use real ML-DSA-65 key generation and signing: a valid approval, a
signature from an untrusted key, an approval for another transcript (plus a
swapped signature), and a duplicate signer through quorum.

## Result: index state-machine conformance

`tests/vectors/index_state_machine.json` holds nine shared vectors over
`reserve`, `commit`, `abort`, `torn_write`, and `power_loss`.
`crates/pqfoundry-device/tests/index_conformance.rs` replays each one against
`IndexManager` over the OTP double and against PQCore's LMS `Journal` plus
`ReservationAuthority` (path dependency on `pqcore-lms`, `pqcore-abi`,
`pqcore-types`, `pqcore-hash`). Both sides must produce a strictly increasing
ledger, the same ledger, and the same final durable counter. Intentional
semantic differences - token binding, index shape, request phase, torn-write
atomicity, two counters, and XMSS not being separately replayed - are listed
in `docs/index-conformance.md` rather than hidden.

## Result: register-schema conformance

`pqfoundry-device::pqforge` records the accelerator window contract PQFoundry
shares with the HAL. `crates/pqfoundry-device/tests/register_conformance.rs`
re-derives it at run time from `pqforge_hal/register_schema.toml` and
`pqforge_hal_regs.hpp`: schema version and SHA-256, accelerator base and
window size, ABI version, hardware ID, and every window offset/size. When the
`pqfirmware` checkout exists it also compares the vendored header byte for
byte with the HAL header and checks its `PROVENANCE` SHA-256 digests. No value
is asserted against a copied literal. The `pqforge_hal` sibling is required;
CI checks it out next to the workspace, and the firmware check is optional.

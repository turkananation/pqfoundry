# Register-schema conformance

Status: software contract check only. No RTL, Verilator model, or silicon was
exercised, and no certification claim is made.

## Sources re-derived at test time

`crates/pqfoundry-device/tests/register_conformance.rs` reads the sibling
repositories instead of comparing copied literals:

| Source | What is read |
| --- | --- |
| `../pqforge_hal/register_schema.toml` | `schema_version`, accelerator base/window/ABI/hardware ID, every window name, C++ name, offset, size |
| `../pqforge_hal/include/pqforge_hal_regs.hpp` | `kAccelerator*`, `k*WindowOffset`, `k*WindowBytes`, `kAbiVersion`, `kHardwareId` |
| `../pqfirmware/include/pqfirmware/vendor/pqforge_hal_regs.hpp` | the firmware's vendored copy, when that checkout exists |
| `../pqfirmware/include/pqfirmware/vendor/PROVENANCE` | recorded SHA-256 of the schema and of the generated header |

The values under test are `pqfoundry_device::pqforge`'s constants, the window
map PQFoundry shares with the accelerator. PQFoundry models the device and
does not drive MMIO; the map is a contract.

## Assertions

1. `schema_version` equals `pqforge::SCHEMA_VERSION`.
2. SHA-256 of the actual schema file equals `pqforge::SCHEMA_SHA256`
   (`1e8006158408d8022145705c5a8518c11a396d242d816892a5c59ff5f2c10161`).
3. Accelerator base, window size, ABI version, and hardware ID parsed from the
   TOML equal the PQFoundry constants, and the generated header agrees with
   both.
4. Every window is contiguous from offset zero, ends exactly at the
   accelerator window size, and its TOML offset/size, generated-header
   offset/size, and PQFoundry constant all agree.
5. When `pqfirmware` is available: the vendored header is byte-identical to
   `pqforge_hal`'s generated header, its constants agree with PQFoundry, and
   its `PROVENANCE` SHA-256 digests match the current schema and header bytes.

The schema hash is a drift alarm for changes that have no named constant yet;
the offset/ABI assertions are derived from the files on every run.

## Running it

```sh
cargo test -p pqfoundry-device --test register_conformance
```

The `pqforge_hal` checkout is required; the test fails with a path-specific
message when it is missing. CI clones it at a pinned commit next to the
workspace. The `pqfirmware` cross-check is optional because that checkout may
not be available, and it prints a skip when absent.

## Non-claims

Agreement between the schema, the generated header, and PQFoundry's constants
says nothing about the accelerator hardware. Register behavior still needs an
RTL model, a Verilator co-simulation, and eventually silicon.

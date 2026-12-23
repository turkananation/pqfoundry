//! Register-schema conformance against `pqforge_hal` and `pqfirmware`.
//!
//! The values are re-derived at test time from the sibling repositories:
//!
//! - `pqforge_hal/register_schema.toml` - the schema source of truth;
//! - `pqforge_hal/include/pqforge_hal_regs.hpp` - the generated C++ header;
//! - `pqfirmware/include/pqfirmware/vendor/pqforge_hal_regs.hpp` and
//!   `PROVENANCE` - the firmware's vendored copy and its recorded SHA-256
//!   digests, when that checkout is available.
//!
//! Nothing is compared against a copied literal: the schema is parsed, the
//! header constants are read by name, and both are checked against the
//! constants `pqfoundry_device::pqforge` uses. The schema hash is checked
//! against the pinned digest, the current file, and the firmware provenance.

use std::error::Error as StdError;
use std::path::PathBuf;

use pqcore_hash::Sha256;
use pqfoundry_device::pqforge;

type TestResult = Result<(), Box<dyn StdError>>;

#[derive(Default)]
struct WindowEntry {
    name: String,
    cpp_name: Option<String>,
    offset: Option<u32>,
    size: Option<u32>,
}

#[derive(Default)]
struct Schema {
    schema_version: Option<u32>,
    base: Option<u32>,
    window_bytes: Option<u32>,
    abi_version: Option<u32>,
    hardware_id: Option<u32>,
    windows: Vec<WindowEntry>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Section {
    Top,
    Accelerator,
    Window,
    Other,
}

fn parse_u32(value: &str) -> Option<u32> {
    let cleaned: String = value
        .chars()
        .filter(|character| *character != '_' && *character != '\'')
        .collect();
    match cleaned.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => cleaned.parse::<u32>().ok(),
    }
}

fn parse_string(value: &str) -> Option<&str> {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
}

fn flush(windows: &mut Vec<WindowEntry>, window: &mut Option<WindowEntry>) {
    if let Some(entry) = window.take() {
        windows.push(entry);
    }
}

fn parse_schema(text: &str) -> Option<Schema> {
    let mut schema = Schema::default();
    let mut section = Section::Top;
    let mut window: Option<WindowEntry> = None;
    for raw in text.lines() {
        let line = match raw.split('#').next() {
            Some(line) => line.trim(),
            None => "",
        };
        if line.is_empty() {
            continue;
        }
        if line == "[[windows]]" {
            flush(&mut schema.windows, &mut window);
            window = Some(WindowEntry::default());
            section = Section::Window;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut schema.windows, &mut window);
            section = if line == "[accelerator]" {
                Section::Accelerator
            } else {
                Section::Other
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match section {
            Section::Top => {
                if key == "schema_version" {
                    schema.schema_version = parse_u32(value);
                }
            }
            Section::Accelerator => match key {
                "base" => schema.base = parse_u32(value),
                "window_bytes" => schema.window_bytes = parse_u32(value),
                "abi_version" => schema.abi_version = parse_u32(value),
                "hardware_id" => schema.hardware_id = parse_u32(value),
                _ => {}
            },
            Section::Window => {
                let entry = window.as_mut()?;
                match key {
                    "name" => entry.name = parse_string(value)?.to_owned(),
                    "cpp_name" => entry.cpp_name = Some(parse_string(value)?.to_owned()),
                    "offset" => entry.offset = parse_u32(value),
                    "size" => entry.size = parse_u32(value),
                    _ => {}
                }
            }
            Section::Other => {}
        }
    }
    flush(&mut schema.windows, &mut window);
    Some(schema)
}

fn header_constant(header: &str, name: &str) -> Option<u32> {
    for line in header.lines() {
        if !line.contains("constexpr") {
            continue;
        }
        let Some(position) = line.find(name) else {
            continue;
        };
        let start = position.checked_add(name.len())?;
        let after = line.get(start..)?;
        let Some(after) = after.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = after.trim().trim_end_matches(';').trim();
        let value = value.strip_suffix('u').unwrap_or(value);
        return parse_u32(value);
    }
    None
}

fn sha256(bytes: &[u8]) -> Result<[u8; 32], Box<dyn StdError>> {
    let mut hasher = Sha256::new();
    hasher.update(bytes)?;
    Ok(hasher.digest()?)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hal_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../pqforge_hal"))
}

fn firmware_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../pqfirmware"))
}

fn pqfoundry_window(name: &str) -> Option<(u32, u32)> {
    match name {
        "csr" => Some((pqforge::CSR_WINDOW_OFFSET, pqforge::CSR_WINDOW_BYTES)),
        "mailbox" => Some((
            pqforge::MAILBOX_WINDOW_OFFSET,
            pqforge::MAILBOX_WINDOW_BYTES,
        )),
        "instruction" => Some((
            pqforge::INSTRUCTION_WINDOW_OFFSET,
            pqforge::INSTRUCTION_WINDOW_BYTES,
        )),
        "shared_io" => Some((
            pqforge::SHARED_IO_WINDOW_OFFSET,
            pqforge::SHARED_IO_WINDOW_BYTES,
        )),
        "key_vault" => Some((
            pqforge::KEY_VAULT_WINDOW_OFFSET,
            pqforge::KEY_VAULT_WINDOW_BYTES,
        )),
        "reserved" => Some((
            pqforge::RESERVED_WINDOW_OFFSET,
            pqforge::RESERVED_WINDOW_BYTES,
        )),
        _ => None,
    }
}

fn check_accelerator(schema: &Schema, header: &str) -> TestResult {
    assert_eq!(schema.base, Some(pqforge::ACCELERATOR_BASE));
    assert_eq!(schema.window_bytes, Some(pqforge::ACCELERATOR_WINDOW_BYTES));
    assert_eq!(schema.abi_version, Some(pqforge::ABI_VERSION));
    assert_eq!(schema.hardware_id, Some(pqforge::HARDWARE_ID));
    assert_eq!(
        header_constant(header, "kAcceleratorBase"),
        Some(pqforge::ACCELERATOR_BASE)
    );
    assert_eq!(
        header_constant(header, "kAcceleratorWindowBytes"),
        Some(pqforge::ACCELERATOR_WINDOW_BYTES)
    );
    assert_eq!(
        header_constant(header, "kAbiVersion"),
        Some(pqforge::ABI_VERSION)
    );
    assert_eq!(
        header_constant(header, "kHardwareId"),
        Some(pqforge::HARDWARE_ID)
    );
    Ok(())
}

fn check_windows(schema: &Schema, header: &str) -> TestResult {
    let mut next = 0_u32;
    for window in &schema.windows {
        assert_eq!(
            window.offset,
            Some(next),
            "{} is not contiguous",
            window.name
        );
        let size = window.size.ok_or("window has no size")?;
        next = next.checked_add(size).ok_or("window range overflow")?;
        let (ours_offset, ours_size) = pqfoundry_window(&window.name)
            .ok_or_else(|| format!("unknown window {}", window.name))?;
        assert_eq!(window.offset, Some(ours_offset), "{} offset", window.name);
        assert_eq!(window.size, Some(ours_size), "{} size", window.name);
        let cpp = window.cpp_name.as_deref().ok_or("window has no cpp_name")?;
        assert_eq!(
            header_constant(header, &format!("k{cpp}WindowOffset")),
            Some(ours_offset),
            "{cpp} offset"
        );
        assert_eq!(
            header_constant(header, &format!("k{cpp}WindowBytes")),
            Some(ours_size),
            "{cpp} bytes"
        );
    }
    assert_eq!(next, pqforge::ACCELERATOR_WINDOW_BYTES);
    Ok(())
}

#[test]
fn schema_and_generated_header_agree_with_pqfoundry() -> TestResult {
    let schema_path = hal_root().join("register_schema.toml");
    let header_path = hal_root().join("include/pqforge_hal_regs.hpp");
    let schema_text = std::fs::read_to_string(&schema_path).map_err(|error| {
        format!(
            "cannot read {}: {error} (check out the pqforge_hal sibling)",
            schema_path.display()
        )
    })?;
    let header = std::fs::read_to_string(&header_path)?;
    let schema = parse_schema(&schema_text).ok_or("could not parse register_schema.toml")?;
    assert_eq!(schema.schema_version, Some(pqforge::SCHEMA_VERSION));
    assert_eq!(sha256(schema_text.as_bytes())?, pqforge::SCHEMA_SHA256);
    check_accelerator(&schema, &header)?;
    check_windows(&schema, &header)
}

fn check_provenance(provenance: &str, header: &[u8], schema: &[u8]) -> TestResult {
    let header_hash = hex(&sha256(header)?);
    let schema_hash = hex(&sha256(schema)?);
    let mut saw_header = false;
    let mut saw_schema = false;
    for line in provenance.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let digest = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default();
        if path.ends_with("pqforge_hal_regs.hpp") {
            assert_eq!(digest, header_hash, "vendored header digest");
            saw_header = true;
        }
        if path.ends_with("register_schema.toml") {
            assert_eq!(digest, schema_hash, "schema digest");
            saw_schema = true;
        }
    }
    assert!(
        saw_header && saw_schema,
        "provenance did not record both digests"
    );
    Ok(())
}

fn check_vendored_header(vendored: &str, hal_header: &str) -> TestResult {
    assert_eq!(vendored, hal_header, "vendored header drifted");
    let windows = [
        ("Csr", "csr"),
        ("Mailbox", "mailbox"),
        ("Instruction", "instruction"),
        ("SharedIo", "shared_io"),
        ("KeyVault", "key_vault"),
        ("Reserved", "reserved"),
    ];
    for (cpp, name) in windows {
        let (offset, size) = pqfoundry_window(name).ok_or("unknown window")?;
        assert_eq!(
            header_constant(vendored, &format!("k{cpp}WindowOffset")),
            Some(offset)
        );
        assert_eq!(
            header_constant(vendored, &format!("k{cpp}WindowBytes")),
            Some(size)
        );
    }
    assert_eq!(
        header_constant(vendored, "kAbiVersion"),
        Some(pqforge::ABI_VERSION)
    );
    assert_eq!(
        header_constant(vendored, "kHardwareId"),
        Some(pqforge::HARDWARE_ID)
    );
    Ok(())
}

#[test]
fn firmware_vendored_header_agrees_when_available() -> TestResult {
    let vendor = firmware_root().join("include/pqfirmware/vendor");
    let vendored_path = vendor.join("pqforge_hal_regs.hpp");
    if !vendored_path.exists() {
        eprintln!("pqfirmware checkout not available; skipping vendored-header cross-check");
        return Ok(());
    }
    let hal_header_path = hal_root().join("include/pqforge_hal_regs.hpp");
    let hal_header = std::fs::read_to_string(&hal_header_path)?;
    let vendored = std::fs::read_to_string(&vendored_path)?;
    check_vendored_header(&vendored, &hal_header)?;
    let schema_text = std::fs::read_to_string(hal_root().join("register_schema.toml"))?;
    let provenance = std::fs::read_to_string(vendor.join("PROVENANCE"))?;
    check_provenance(&provenance, hal_header.as_bytes(), schema_text.as_bytes())
}

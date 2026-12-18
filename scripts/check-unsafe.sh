#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Only the C ABI may contain unsafe code. Every other crate must forbid it,
# and unsafe blocks must live in src/ffi.rs (or FFI tests) with documented
# SAFETY comments.
boundary_crates=("pqfoundry-ffi")

is_boundary_crate() {
    local name="$1"
    local boundary
    for boundary in "${boundary_crates[@]}"; do
        if [[ "$name" == "$boundary" ]]; then
            return 0
        fi
    done
    return 1
}

is_allowed_location() {
    local location="$1"
    case "$location" in
        crates/pqfoundry-ffi/src/ffi.rs:*|crates/pqfoundry-ffi/tests/*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

status=0

while IFS= read -r -d '' manifest; do
    crate_dir="$(dirname "$manifest")"
    crate_name="$(basename "$crate_dir")"
    lib="$crate_dir/src/lib.rs"
    if [[ ! -f "$lib" ]]; then
        echo "missing library root: $lib" >&2
        status=1
        continue
    fi
    if is_boundary_crate "$crate_name"; then
        continue
    fi
    if ! grep -q '^#!\[forbid(unsafe_code)\]' "$lib"; then
        echo "missing #![forbid(unsafe_code)]: $lib" >&2
        status=1
    fi
done < <(find crates -mindepth 2 -maxdepth 2 -name Cargo.toml -print0 | sort -z)

required="crates/pqfoundry-ffi/src/ffi.rs"
if [[ ! -f "$required" ]]; then
    echo "missing isolated unsafe boundary: $required" >&2
    status=1
elif ! grep -q '// SAFETY:' "$required"; then
    echo "missing SAFETY documentation in $required" >&2
    status=1
fi

matches="$(grep -rnE '\bunsafe\b' crates --include='*.rs' || true)"
code_matches="$(printf '%s\n' "$matches" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"

while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    if ! is_allowed_location "$line"; then
        echo "unsafe code outside an allowlisted boundary: $line" >&2
        status=1
    fi
done <<< "$code_matches"

if [[ "$status" -eq 0 ]]; then
    echo "unsafe check: passed (forbid unsafe in logic crates; documented FFI boundary)"
fi
exit "$status"

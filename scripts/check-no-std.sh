#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

for crate in pqfoundry-wire pqfoundry-device; do
    cargo build -p "$crate" --target riscv32imac-unknown-none-elf --release --locked
done

echo "no-std check: passed (wire and device build for riscv32imac)"

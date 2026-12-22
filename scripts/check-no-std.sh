#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

for crate in pqfoundry-wire pqfoundry-device pqfoundry-image; do
    cargo build -p "$crate" --target riscv32imac-unknown-none-elf --release --locked
done

echo "no-std check: passed (wire, device and image build for riscv32imac)"

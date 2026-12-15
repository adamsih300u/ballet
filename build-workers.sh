#!/usr/bin/env bash
# Build per-microarchitecture Ballet worker binaries.
#
# The default `cargo build --release` stays portable (baseline x86-64) so the
# coordinator Docker image runs on any amd64 K8s node. Worker binaries, which
# pay the heavy scrypt cost per candidate, are tuned here to the CPU that will
# run them via `-C target-cpu`.
#
# Usage:
#   ./build-workers.sh              # build the standard worker set
#   ./build-workers.sh znver4       # add a one-off microarch (Linux + Windows)
#
# Output: dist/<os>/ballet-<arch>[.exe]
set -euo pipefail

# rustup shims are broken on this box; use the real toolchain binaries.
TOOLCHAIN="${BALLET_TOOLCHAIN:-/home/adam/.rustup/toolchains/stable-x86_64-unknown-linux-gnu}"
export PATH="$TOOLCHAIN/bin:$PATH"
CARGO="$TOOLCHAIN/bin/cargo"

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
mkdir -p dist/linux dist/windows

LINUX_TARGET="x86_64-unknown-linux-gnu"
WIN_TARGET="x86_64-pc-windows-gnu"

# arch=target-cpu. x86-64-v3 is the portable modern level (AVX2/FMA/BMI2) that
# runs on Intel Haswell+ AND AMD Zen1+. skylake tunes the i7-9850H laptop.
# znver2 is a safe Ryzen build across Zen2/3/4/5.
build_arch() {
    local arch="$1"
    echo "=== building target-cpu=$arch ==="

    RUSTFLAGS="-C target-cpu=$arch" "$CARGO" build --release \
        --target "$LINUX_TARGET" --bin ballet
    cp "target/$LINUX_TARGET/release/ballet" "dist/linux/ballet-$arch"

    RUSTFLAGS="-C target-cpu=$arch" "$CARGO" build --release \
        --target "$WIN_TARGET" --bin ballet
    cp "target/$WIN_TARGET/release/ballet.exe" "dist/windows/ballet-$arch.exe"
}

if [ "$#" -ge 1 ]; then
    for a in "$@"; do build_arch "$a"; done
else
    build_arch x86-64-v3   # portable modern: laptop + any modern Ryzen
    build_arch skylake     # tuned for the i7-9850H laptop
    build_arch znver2      # Ryzen: Zen2/3/4/5
fi

echo
echo "=== built binaries ==="
ls -la dist/linux dist/windows

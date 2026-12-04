#!/usr/bin/env bash
# Stable Rust + LLVM SanitizerCoverage + system libFuzzer. No nightly,
# cargo-fuzz installation, network service, or permanent build directory.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
runs="${AUTHORITY_FUZZ_RUNS:-100000}"
[[ "$runs" =~ ^[1-9][0-9]{0,6}$ ]] || { echo "Invalid fuzz run count" >&2; exit 2; }
command -v clang++ >/dev/null
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/corpus" "$root/target/authority-fuzz-artifacts"
cp fuzz/corpus/* "$tmp/corpus/"
# Compile the production core and harness with coverage instrumentation.
# This is coverage-guided crash/invariant testing, not ASan/UBSan.
export RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table -C llvm-args=-sanitizer-coverage-trace-compares"
CARGO_TARGET_DIR="$tmp/build" cargo build --locked --manifest-path fuzz/Cargo.toml -j 2
clang++ -fsanitize=fuzzer "$tmp/build/debug/libauthority_manifest_fuzz.a" -o "$tmp/manifest-fuzz" -lpthread -ldl -lm
# Preserve any reproducer under ignored target/; disposable evolved corpus.
"$tmp/manifest-fuzz" "$tmp/corpus" -dict="$root/fuzz/dictionary.txt" -seed=20261204 \
    -runs="$runs" -max_len=65537 -timeout=5 -rss_limit_mb=1024 \
    -artifact_prefix="$root/target/authority-fuzz-artifacts/" -print_final_stats=1

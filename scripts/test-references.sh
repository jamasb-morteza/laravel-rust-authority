#!/usr/bin/env bash
# Independent facade consumer, never pointed at existing application services.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
manifest="$root/examples/reference-app/Cargo.toml"
export CARGO_TARGET_DIR="$root/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo fmt --manifest-path "$manifest" -- --check
cargo clippy --locked --manifest-path "$manifest" --all-targets -- -D warnings
# Compile first to avoid keeping idle disposable services while building.
cargo build --locked --manifest-path "$manifest"
scripts/test-distributed.sh timeout --kill-after=5s 120s "$CARGO_TARGET_DIR/debug/authority-reference-app"

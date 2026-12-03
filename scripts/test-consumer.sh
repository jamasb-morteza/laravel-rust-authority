#!/usr/bin/env bash
# Compile and run an independent Cargo consumer, without making a Git worktree.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/src"
cp "$root/crates/laravel-authority/examples/consumer.rs" "$tmp/src/main.rs"
cat > "$tmp/Cargo.toml" <<MANIFEST
[package]
name = "authority-consumer-smoke"
version = "0.0.0"
edition = "2024"
publish = false
[workspace]
[features]
default = ["laravel", "dynamic-policy"]
laravel = ["laravel-authority/laravel"]
dynamic-policy = ["laravel-authority/dynamic-policy"]
[dependencies]
laravel-authority = { path = "$root/crates/laravel-authority", default-features = false }
[profile.dev]
debug = 0
incremental = false
MANIFEST
# Reuse compiled dependencies; the independent crate remains disposable.
export CARGO_TARGET_DIR="$root/target"
cargo check --manifest-path "$tmp/Cargo.toml" -j 4
cargo run --manifest-path "$tmp/Cargo.toml" --no-default-features -j 4

#!/usr/bin/env bash
# Exact clean committed source bundle; not a Cargo registry release.
# No Git worktree, tag, push, upload, publish or credentials required.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
[[ -z "$(git status --porcelain --untracked-files=normal)" ]] || {
    echo "Source bundle requires a clean committed checkout" >&2
    exit 2
}
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid bundle version" >&2; exit 2; }
revision=$(git rev-parse --short=12 HEAD)
prefix="laravel-authority-$version"
out="$root/target/release-bundles"
file="$prefix-$revision-source.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$out"
# Archive only committed files, with no .git, local secrets or build products.
git archive --format=tar --prefix="$prefix/" HEAD | gzip -n >"$tmp/$file"
tar -xzf "$tmp/$file" -C "$tmp"
(
    cd "$tmp/$prefix"
    test -f LICENSE
    test -f Cargo.lock
    test -f crates/authority-laravel/database/migrations/2026_12_04_000008_create_authority_approvals.rs
    test -f crates/authority-laravel/database/migrations/2026_12_04_000009_extend_authority_read_approvals.rs
    test -f fuzz/Cargo.lock
    test -f docs/RELEASE-GATES.md
    # Compile from the extracted archive, reusing dependency builds.
    export CARGO_TARGET_DIR="$root/target"
    cargo check --workspace --all-features --locked -j 3
    cargo test -p laravel-authority --no-default-features --locked -j 3
)
mv "$tmp/$file" "$out/$file"
(cd "$out" && sha256sum "$file" >"$file.sha256" && sha256sum -c "$file.sha256")
printf 'SOURCE_BUNDLE=%s/%s\n' "$out" "$file"
printf 'SOURCE_BUNDLE_VALIDATION=PASS\n'

#!/usr/bin/env bash
# Assemble all five crates in Cargo's local staging registry, without
# uploading anything or enabling publication in the real checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -z "$(git status --porcelain --untracked-files=normal)" ]] || {
    echo "Registry assembly requires a clean committed source" >&2
    exit 2
}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
git archive HEAD | tar -xf - -C "$tmp"
(
    cd "$tmp"
    grep -Fxq 'publish = false' Cargo.toml
    # Cargo excludes non-publishable crates from its temporary registry.
    # This is an extracted source copy, not a branch/worktree or release.
    sed -i 's/^publish = false$/publish = true/' Cargo.toml
    export CARGO_TARGET_DIR="$tmp/target"
    export CARGO_NET_OFFLINE=true
    cargo package --workspace --locked --offline --no-verify
    python3 - <<'PY'
from pathlib import Path
import tarfile, tomllib
version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
expected = {"authority-core", "authority-relational", "authority-derive",
            "authority-laravel", "laravel-authority"}
actual = {p.name for p in Path("target/package").glob("*.crate")}
assert actual == {f"{name}-{version}.crate" for name in expected}, actual
for name in sorted(expected):
    prefix = f"{name}-{version}/"
    with tarfile.open(Path("target/package") / f"{name}-{version}.crate") as archive:
        members = {m.name for m in archive.getmembers() if m.isfile()}
        for required in ("LICENSE", "README.md", "Cargo.toml", "Cargo.lock"):
            assert prefix + required in members, (name, required)
        assert archive.extractfile(prefix + "LICENSE").read() == Path("LICENSE").read_bytes()
        meta = tomllib.loads(archive.extractfile(prefix + "Cargo.toml").read().decode())
        assert meta["package"]["name"] == name
        assert meta["package"]["version"] == version
        assert meta["package"]["license"] == "MIT"
        if name == "authority-laravel":
            for migration in Path("crates/authority-laravel/database/migrations").glob("*.rs"):
                assert prefix + str(migration.relative_to("crates/authority-laravel")) in members
    print(f"STAGED_PACKAGE_CONTENTS,{name},PASS")
PY
)
grep -Fxq 'publish = false' Cargo.toml
printf 'LOCAL_REGISTRY_ASSEMBLY=PASS\n'
printf 'REGISTRY_UPLOAD=NOT_ATTEMPTED\n'

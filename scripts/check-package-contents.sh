#!/usr/bin/env bash
# Validate each publishable crate's file inventory without publication.
set -euo pipefail
cd "$(dirname "$0")/.."
for package in authority-core authority-relational authority-derive authority-laravel laravel-authority; do
    cmp LICENSE "crates/$package/LICENSE"
    files=$(cargo package -p "$package" --list --locked --allow-dirty)
    for required in LICENSE README.md Cargo.toml Cargo.lock; do
        grep -Fxq "$required" <<<"$files" || {
            printf 'Missing %s in %s\n' "$required" "$package" >&2
            exit 1
        }
    done
    if [[ "$package" == authority-laravel ]]; then
        for migration in crates/authority-laravel/database/migrations/*.rs; do
            grep -Fxq "${migration#crates/authority-laravel/}" <<<"$files"
        done
    fi
    if grep -Eq '(^|/)\.env($|\.)|(^|/)target/|(^|/)\.git/' <<<"$files"; then
        echo "Unexpected private/build path in $package" >&2
        exit 1
    fi
    echo "PACKAGE_CONTENTS,$package,PASS"
done

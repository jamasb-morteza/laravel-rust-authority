#!/usr/bin/env bash
# Reproducible pre-release validation, never publish/tag/push or touch host DBs.
# Manual gates in docs/RELEASE-GATES.md remain mandatory.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export AUTHORITY_FUZZ_CASES="${AUTHORITY_FUZZ_CASES:-250000}"
unset AUTHORITY_TEST_RLS_ONLY AUTHORITY_TEST_WORKER_MODE
# All service-backed checks use disposable fixtures.
cargo fmt --all -- --check
git diff --check
cargo check --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test -p laravel-authority --no-default-features --locked
cargo test -p laravel-authority --no-default-features --features derive --locked
cargo doc --workspace --all-features --no-deps --locked
scripts/test-consumer.sh
scripts/test-distributed.sh
for test in workers::native_revision_worker metrics::authorization_observability operator::guarded_operator_workflows release::generated_native_sql_equivalence release::forward_migration_preserves_security_state approvals::durable_administrative_approvals workflows::final_guarded_workflows production::protected_capability_provisioning; do
    scripts/test-postgres.sh cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact "$test"
done
scripts/test-backup-restore.sh
scripts/test-physical-recovery.sh
scripts/test-references.sh
scripts/bench-distributed.py
scripts/fuzz-manifest.sh
scripts/audit-dependencies.py
scripts/check-dependency-archives.py --available
scripts/check-package-contents.sh
printf '\nAUTOMATED_PRE_RELEASE_CHECKS=PASS\n'
printf 'Publication remains subject to manual release gates (docs/RELEASE-GATES.md).\n'

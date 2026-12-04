#!/usr/bin/env bash
# Real custom-format pg_dump/pg_restore in an isolated ephemeral cluster.
# Never accept externally supplied DB URLs, data paths or service names.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --inside-fixture ]]; then
    # The fixture begins minting verification contexts only after compilation.
    exec scripts/test-postgres.sh "$0" --inside-fixture
fi
# This path is only reached via the disposable fixture runner.
# Require its private initdb directory and Unix socket; no externally named DB.
[[ -n ${AUTHORITY_TEST_PG_SOCKET:-} && -f "$AUTHORITY_TEST_PG_SOCKET/db/PG_VERSION" && -S "$AUTHORITY_TEST_PG_SOCKET/.s.PGSQL.$AUTHORITY_TEST_PG_PORT" ]]
[[ "$AUTHORITY_TEST_PG_SOCKET" == /tmp/tmp.* ]]
root="$AUTHORITY_TEST_PG_SOCKET"
[[ "$AUTHORITY_TEST_PG_PORT" =~ ^[0-9]{1,5}$ ]]
password=$(cat -- "$root/password")
[[ "$password" =~ ^[0-9a-f]{48}$ ]]
# Reconstruct the local URL; never use an externally supplied database URL.
base="postgresql://authority_test:$password@127.0.0.1:$AUTHORITY_TEST_PG_PORT/postgres"
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
run_phase() {
    AUTHORITY_RESTORE_PHASE="$1" AUTHORITY_TEST_DATABASE_URL="$2" \
      cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact production::backup_restore_security_state --nocapture
}
pg=( -h "$root" -p "$AUTHORITY_TEST_PG_PORT" -U authority_test )
run_phase prepare "$base"
pg_dump "${pg[@]}" -Fc --no-owner --no-acl -f "$root/stale.dump" postgres
run_phase consume "$base"
read_checkpoint="$root/independent-read.checkpoint"
PGHOST="$root" PGPORT="$AUTHORITY_TEST_PG_PORT" PGUSER=authority_test PGDATABASE=postgres scripts/recovery-checkpoint.sh capture "$read_checkpoint"
run_phase revoke "$base"
# Capture independently from the dump, with the fixture quiesced.
checkpoint="$root/independent.checkpoint"
PGHOST="$root" PGPORT="$AUTHORITY_TEST_PG_PORT" PGUSER=authority_test PGDATABASE=postgres scripts/recovery-checkpoint.sh capture "$checkpoint"
pg_dump "${pg[@]}" -Fc --no-owner --no-acl -f "$root/current.dump" postgres
for snapshot in stale current; do
    createdb "${pg[@]}" "restore_$snapshot"
    pg_restore "${pg[@]}" --exit-on-error --no-owner --no-privileges -d "restore_$snapshot" "$root/$snapshot.dump"
done
# Require an actual mismatch, not a generic connection or SQL error.
for marker in "$read_checkpoint" "$checkpoint"; do
    set +e
    result=$(PGHOST="$root" PGPORT="$AUTHORITY_TEST_PG_PORT" PGUSER=authority_test PGDATABASE=restore_stale scripts/recovery-checkpoint.sh verify "$marker" 2>&1)
    rc=$?
    set -e
    [[ "$rc" == 1 && "$result" == RECOVERY_CHECKPOINT_MISMATCH ]] || { echo "Expected stale checkpoint mismatch" >&2; exit 1; }
    echo "$result"
done
PGHOST="$root" PGPORT="$AUTHORITY_TEST_PG_PORT" PGUSER=authority_test PGDATABASE=restore_current scripts/recovery-checkpoint.sh verify "$checkpoint"
run_phase verify_stale "${base%/postgres}/restore_stale"
run_phase verify "${base%/postgres}/restore_current"
echo BACKUP_RESTORE_FIXTURE=PASS

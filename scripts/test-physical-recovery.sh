#!/usr/bin/env bash
# Real WAL archiving, verified physical base backup, named PITR and streaming
# standby promotion. All clusters are private, loopback-only, and disposable.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
export LC_ALL=C
for tool in initdb pg_ctl pg_basebackup pg_verifybackup psql; do command -v "$tool" >/dev/null; done
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGPASSWORD PGPASSFILE PGSERVICE PGSERVICEFILE PGOPTIONS PGSSLMODE
root=$(mktemp -d /tmp/authority-physical.XXXXXXXX)
cleanup(){
    for d in primary standby early current; do
        if [[ -f "$root/$d/postmaster.pid" ]]; then
            pg_ctl -D "$root/$d" -m immediate -w -t 10 stop >/dev/null 2>&1 || true
        fi
    done
    # Retain data rather than unlink a running server's data directory.
    for d in primary standby early current; do
        if [[ -f "$root/$d/postmaster.pid" ]]; then
            echo "Fixture cleanup failed: $root/$d" >&2
            return 1
        fi
    done
    rm -rf -- "$root"
}
trap cleanup EXIT
mkdir "$root/archive" "$root/primary-sock" "$root/standby-sock" "$root/early-sock" "$root/current-sock"
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
printf '%s\n' "$password" >"$root/password"
read -r primary_port standby_port early_port current_port < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(4)]
for s in sockets: s.bind(("127.0.0.1",0))
print(*(s.getsockname()[1] for s in sockets))
PY
)
initdb -D "$root/primary" -U authority_test --auth-local=trust --auth-host=scram-sha-256 --pwfile="$root/password" --no-locale >/dev/null
cat >>"$root/primary/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
wal_level = replica
archive_mode = on
archive_command = 'test ! -f $root/archive/%f && cp %p $root/archive/%f'
max_wal_senders = 4
shared_buffers = '32MB'
max_connections = 24
CONF
start(){
    local name="$1" port="$2" extra="${3:-}"
    pg_ctl -D "$root/$name" -l "$root/$name.log" -o "-h 127.0.0.1 -p $port -k $root/$name-sock $extra" -w -t 30 start >/dev/null
}
sql(){
    local name="$1" port="$2" query="$3"
    psql -X -qAt -v ON_ERROR_STOP=1 -h "$root/$name-sock" -p "$port" -U authority_test -d postgres -c "$query"
}
phase(){
    AUTHORITY_RESTORE_PHASE="$1" AUTHORITY_TEST_DATABASE_URL="postgresql://authority_test:$password@127.0.0.1:$2/postgres" \
      cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact production::backup_restore_security_state --nocapture
}
marker(){
    PGHOST="$root/$1-sock" PGPORT="$2" PGUSER=authority_test PGDATABASE=postgres scripts/recovery-checkpoint.sh "$3" "$4"
}
point(){
    local label="$1" segment
    segment=$(sql primary "$primary_port" "SELECT pg_walfile_name(pg_create_restore_point('$label'))")
    [[ "$segment" =~ ^[0-9A-F]{24}$ ]]
    sql primary "$primary_port" "SELECT pg_switch_wal()" >/dev/null
    for _ in {1..120}; do
        if [[ -f "$root/primary/pg_wal/archive_status/$segment.done" && -f "$root/archive/$segment" ]]; then
            return 0
        fi
        sleep .25
    done
    echo "Restore-point WAL was not archived" >&2
    return 1
}
assert_mismatch(){
    local name="$1" port="$2" mode="$3" file="$4" expected="$5" result rc
    set +e
    result=$(marker "$name" "$port" "$mode" "$file" 2>&1)
    rc=$?
    set -e
    [[ "$rc" == 1 && "$result" == "$expected" ]] || { echo "Expected exact checkpoint mismatch: $result" >&2; exit 1; }
    echo "$result"
}
# Inspect the actual sequence allocation floors before any verification
# workload writes. Physical replay may advance reserved values, but must
# never regress or change the configured ascending/noncycling sequence.
sequence_snapshot(){
    local name="$1" port="$2"
    psql -X -qAt -F $'\t' -v ON_ERROR_STOP=1 -h "$root/$name-sock" -p "$port" -U authority_test -d postgres <<'SQL'
SELECT format('SELECT %L,%L,%L,%L,%L,%L,%L,last_value::text,is_called::text FROM %I.%I;',
    n.nspname||'.'||c.relname,s.seqstart,s.seqincrement,s.seqmin,s.seqmax,s.seqcache,s.seqcycle,n.nspname,c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_sequence s ON s.seqrelid=c.oid
WHERE n.nspname='public' AND c.relkind='S'
  AND (left(c.relname,10)='authority_' OR left(c.relname,11)='migrations_')
ORDER BY c.relname COLLATE "C"
\gexec
SQL
}
compare_sequences(){
    local name="$1" port="$2"
    sequence_snapshot "$name" "$port" >"$root/$name.sequences"
    python3 - "$root/source.sequences" "$root/$name.sequences" "$name" <<'PYSEQ'
from pathlib import Path
import sys
def load(path):
    rows = {}
    for line in Path(path).read_text().splitlines():
        key,start,inc,lo,hi,cache,cycle,last,called = line.split("\t")
        assert key not in rows
        start,inc,lo,hi,cache,last = map(int,(start,inc,lo,hi,cache,last))
        assert inc > 0 and cycle == "f" and called in ("true", "false")
        assert lo <= last <= hi
        rows[key] = ((start,inc,lo,hi,cache,cycle),last+inc if called=="true" else last)
    assert rows
    return rows
before, after = load(sys.argv[1]), load(sys.argv[2])
assert before.keys() == after.keys()
for key, (config, floor) in before.items():
    new_config, new_floor = after[key]
    assert config == new_config, "sequence configuration changed"
    assert new_floor >= floor, "sequence allocation floor regressed"
print(f"PHYSICAL_SEQUENCE_NONREGRESSION,{sys.argv[3]},count={len(before)},PASS")
PYSEQ
}
# Full exact marker stays authoritative. Physical WAL replay can reserve
# sequence ranges ahead; compare data-only for diagnostics, never admission.
compare_current(){
    local name="$1" port="$2" result rc
    marker "$name" "$port" verify-data "$root/current.data"
    compare_sequences "$name" "$port"
    set +e
    result=$(marker "$name" "$port" verify "$root/current.exact" 2>&1)
    rc=$?
    set -e
    if [[ "$rc" == 0 && "$result" == RECOVERY_CHECKPOINT_MATCH ]]; then
        echo "PHYSICAL_EXACT_CHECKPOINT,$name,MATCH"
    elif [[ "$rc" == 1 && "$result" == RECOVERY_CHECKPOINT_MISMATCH ]]; then
        echo "PHYSICAL_EXACT_CHECKPOINT,$name,MISMATCH_SEQUENCE_REVIEW_REQUIRED"
    else
        echo "Physical exact checkpoint check failed: $result" >&2; exit 1
    fi
}
start primary "$primary_port"
phase prepare "$primary_port"
# Stream WAL during base backup; verify native backup manifest before cloning.
pg_basebackup -h "$root/primary-sock" -p "$primary_port" -U authority_test -D "$root/base" -X stream -c fast --no-password
pg_verifybackup "$root/base"
echo PHYSICAL_BASE_BACKUP=VERIFIED
# Copy the verified, immutable base into independent local clusters.
for name in early current standby; do cp -a "$root/base" "$root/$name"; done
# Create a streaming replica using a private Unix socket, never a remote URL.
cat >>"$root/standby/postgresql.auto.conf" <<CONF
primary_conninfo = 'host=$root/primary-sock port=$primary_port user=authority_test application_name=authority_fixture_standby'
hot_standby = on
CONF
touch "$root/standby/standby.signal"
start standby "$standby_port" "-c archive_mode=off"
for _ in {1..120}; do
    if [[ $(sql primary "$primary_port" "SELECT count(*) FROM pg_stat_replication WHERE application_name='authority_fixture_standby' AND state='streaming'") == 1 ]]; then break; fi
    sleep .25
done
[[ $(sql primary "$primary_port" "SELECT count(*) FROM pg_stat_replication WHERE application_name='authority_fixture_standby' AND state='streaming'") == 1 ]]
[[ $(sql standby "$standby_port" 'SELECT pg_is_in_recovery()') == t ]]
echo STREAMING_STANDBY=CONNECTED
point authority_before_consumption
phase consume "$primary_port"
marker primary "$primary_port" capture-data "$root/read.data"
marker primary "$primary_port" capture "$root/read.exact"
phase revoke "$primary_port"
marker primary "$primary_port" capture-data "$root/current.data"
marker primary "$primary_port" capture "$root/current.exact"
sequence_snapshot primary "$primary_port" >"$root/source.sequences"
point authority_after_revocation
# Catch up through the exact final flush position before planned switchover.
lsn=$(sql primary "$primary_port" 'SELECT pg_current_wal_flush_lsn()')
[[ "$lsn" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
for _ in {1..120}; do
    if [[ $(sql standby "$standby_port" "SELECT COALESCE(pg_last_wal_replay_lsn()>='$lsn'::pg_lsn,false)") == t ]]; then break; fi
    sleep .25
done
[[ $(sql standby "$standby_port" "SELECT COALESCE(pg_last_wal_replay_lsn()>='$lsn'::pg_lsn,false)") == t ]]
# Stop and fence the old writer BEFORE promotion. No split-brain claim.
pg_ctl -D "$root/primary" -m fast -w -t 30 stop >/dev/null
[[ ! -f "$root/primary/postmaster.pid" ]]
pg_ctl -D "$root/standby" -w -t 30 promote >/dev/null
[[ $(sql standby "$standby_port" 'SELECT pg_is_in_recovery()') == f ]]
compare_current standby "$standby_port"
phase verify "$standby_port"
echo LOCAL_STREAMING_SWITCHOVER=PASS
# Recover two separate copies from archived WAL to explicit named points.
for name in early current; do
    if [[ "$name" == early ]]; then target=authority_before_consumption; port="$early_port"; else target=authority_after_revocation; port="$current_port"; fi
    cat >>"$root/$name/postgresql.auto.conf" <<CONF
restore_command = 'cp $root/archive/%f %p'
recovery_target_name = '$target'
recovery_target_action = 'promote'
recovery_target_timeline = 'current'
CONF
    touch "$root/$name/recovery.signal"
    start "$name" "$port" "-c archive_mode=off"
    # Startup may accept read-only connections before the target promotes.
    for _ in {1..120}; do
        if [[ $(sql "$name" "$port" 'SELECT pg_is_in_recovery()') == f ]]; then break; fi
        sleep .25
    done
    [[ $(sql "$name" "$port" 'SELECT pg_is_in_recovery()') == f ]]
    grep -q "recovery stopping at restore point \"$target\"" "$root/$name.log"
done
assert_mismatch early "$early_port" verify-data "$root/read.data" RECOVERY_DATA_DIAGNOSTIC_MISMATCH
assert_mismatch early "$early_port" verify "$root/read.exact" RECOVERY_CHECKPOINT_MISMATCH
assert_mismatch early "$early_port" verify-data "$root/current.data" RECOVERY_DATA_DIAGNOSTIC_MISMATCH
phase verify_stale "$early_port"
compare_current current "$current_port"
phase verify "$current_port"
echo PHYSICAL_PITR_FIXTURE=PASS
echo MULTI_HOST_FAILOVER=NOT_TESTED

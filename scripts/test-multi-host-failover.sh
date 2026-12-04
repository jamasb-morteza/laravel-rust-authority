#!/usr/bin/env bash
# Explicitly authorized disposable SSH peer only. No production cluster,
# firewall, global configuration, sudo, host-key bypass or public listener.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
export LC_ALL=C
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGPASSWORD PGPASSFILE PGSERVICE PGSERVICEFILE PGOPTIONS PGSSLMODE
[[ $# == 1 && "$1" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*$ ]] || {
    echo "Usage: $0 trusted-ssh-host (explicitly authorized test peer)" >&2; exit 2
}
host="$1"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -o ControlMaster=no -o ControlPath=none)
if [[ -n ${AUTHORITY_TEST_SSH_CONFIG:-} ]]; then ssh_opts+=(-F "$AUTHORITY_TEST_SSH_CONFIG"); fi
if [[ -n ${AUTHORITY_TEST_SSH_PORT:-} ]]; then ssh_opts+=(-p "$AUTHORITY_TEST_SSH_PORT"); fi
peer(){ timeout --signal=TERM --kill-after=3s 30s ssh "${ssh_opts[@]}" -o ClearAllForwardings=yes "$host" "$@"; }
for t in pg_ctl initdb psql pg_basebackup pg_verifybackup python3 ssh cargo timeout; do command -v "$t" >/dev/null; done
local_boot=$(cat /proc/sys/kernel/random/boot_id)
remote_boot=$(peer 'cat /proc/sys/kernel/random/boot_id')
[[ "$remote_boot" =~ ^[0-9a-f-]{36}$ ]]
mode=multi-host
if [[ "$local_boot" == "$remote_boot" ]]; then
    [[ ${AUTHORITY_TEST_LOCAL_SSH_SMOKE:-0} == 1 ]] || { echo 'Peer is the same running kernel; not multi-host' >&2; exit 2; }
    mode=local-ssh-smoke
fi
# Check binary versions before creating anything. Match full minor by default.
local_version=$(pg_ctl --version)
remote_version=$(peer '"$(pg_config --bindir)/pg_ctl" --version')
local_number=$(grep -oE '[0-9]+\.[0-9]+' <<<"$local_version" | head -1)
remote_number=$(grep -oE '[0-9]+\.[0-9]+' <<<"$remote_version" | head -1)
[[ "$local_number" == "$remote_number" ]] || { echo "PostgreSQL versions differ: $local_number vs $remote_number; use matching binaries" >&2; exit 2; }
peer 'command -v ss >/dev/null && command -v timeout >/dev/null && command -v python3 >/dev/null'
echo "FIXTURE_MODE=$mode POSTGRES=$local_number"
root=$(mktemp -d /tmp/authority-multihost-local.XXXXXXXX)
remote_root=
guardian=
replication=
access=
cleanup(){
    local rc=$? failed=0
    trap - EXIT
    if [[ -n "$remote_root" ]]; then
        # The remote guardian has its own bounded lifetime as a fallback.
        peer "touch '$remote_root/stop'" >/dev/null 2>&1 || failed=1
    fi
    for pid in "$replication" "$access"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    if [[ -n "$guardian" ]]; then
        for _ in {1..20}; do kill -0 "$guardian" 2>/dev/null || break; sleep .5; done
        if kill -0 "$guardian" 2>/dev/null; then kill "$guardian" 2>/dev/null || true; failed=1; fi
        wait "$guardian" || failed=1
    elif [[ -n "$remote_root" ]]; then
        peer "test ! -e '$remote_root/standby/postmaster.pid' && rm -rf -- '$remote_root'" >/dev/null 2>&1 || failed=1
    fi
    if [[ -f "$root/primary/postmaster.pid" ]]; then
        pg_ctl -D "$root/primary" -m fast -w -t 15 stop >/dev/null 2>&1 || failed=1
    fi
    if [[ ! -f "$root/primary/postmaster.pid" ]]; then rm -rf -- "$root"; else failed=1; fi
    if (( failed )); then echo 'FIXTURE_CLEANUP=REVIEW_REQUIRED' >&2; exit 1; fi
    echo FIXTURE_CLEANUP=PASS
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$root/socket"
created_root=$(peer 'umask 077; mktemp -d /tmp/authority-multihost-peer.XXXXXXXX')
[[ "$created_root" =~ ^/tmp/authority-multihost-peer\.[a-zA-Z0-9]+$ ]]
remote_root="$created_root"
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
printf '%s\n' "$password" >"$root/password"
read -r primary_port proxy_port < <(python3 - <<'PY'
import socket
s=[socket.socket() for _ in range(2)]
for a in s: a.bind(('127.0.0.1',0))
print(*(a.getsockname()[1] for a in s))
PY
)
read -r standby_port repl_port < <(peer "python3 -c 'import socket; s=[socket.socket() for _ in range(2)]; [a.bind((\"127.0.0.1\",0)) for a in s]; print(*(a.getsockname()[1] for a in s))'")
for p in "$primary_port" "$proxy_port" "$standby_port" "$repl_port"; do [[ "$p" =~ ^[0-9]{1,5}$ && "$p" -gt 1024 && "$p" -le 65535 ]]; done
if [[ "$mode" == local-ssh-smoke ]]; then
    [[ $(printf '%s\n' "$primary_port" "$proxy_port" "$standby_port" "$repl_port" | sort -u | wc -l) == 4 ]]
fi
initdb -D "$root/primary" -U authority_test --auth-local=trust --auth-host=scram-sha-256 --pwfile="$root/password" --no-locale >/dev/null
cat >>"$root/primary/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
wal_level = replica
max_wal_senders = 4
wal_keep_size = '128MB'
shared_buffers = '32MB'
max_connections = 24
CONF
local_sql(){ psql -X -qAt -v ON_ERROR_STOP=1 -h "$root/socket" -p "$primary_port" -U authority_test -d postgres -c "$1"; }
remote_sql(){ PGPASSWORD="$password" PGCONNECT_TIMEOUT=3 psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$proxy_port" -U authority_test -d postgres -c "$1"; }
phase(){ AUTHORITY_RESTORE_PHASE="$1" AUTHORITY_TEST_DATABASE_URL="postgresql://authority_test:$password@127.0.0.1:$2/postgres" cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact production::backup_restore_security_state --nocapture; }
marker(){ PGPASSWORD="$password" PGHOST=127.0.0.1 PGPORT="$1" PGUSER=authority_test PGDATABASE=postgres PGCONNECT_TIMEOUT=3 scripts/recovery-checkpoint.sh "$2" "$3"; }
wait_for(){
    local limit="$1"; shift
    for ((i=0;i<limit;i++)); do if "$@"; then return 0; fi; sleep .25; done
    echo "Timed out: $*" >&2; return 1
}
start_replication(){
    ssh "${ssh_opts[@]}" -o ExitOnForwardFailure=yes -NT -R "127.0.0.1:$repl_port:127.0.0.1:$primary_port" "$host" >"$root/repl.log" 2>&1 &
    replication=$!
    wait_for 40 peer "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\",$repl_port),2).close()'" >/dev/null
    kill -0 "$replication"
    # GatewayPorts=yes can override the client-requested bind address.
    # Reject anything other than a single loopback TCP listener. The
    # initial check happens before starting the database.
    local listener
    listener=$(peer "ss -H -ltn 'sport = :$repl_port' | awk '{print \$4}'")
    [[ "$listener" == "127.0.0.1:$repl_port" ]] || {
        echo 'Remote forwarding is not exclusively loopback' >&2; return 1
    }
}
start_replication
pg_ctl -D "$root/primary" -l "$root/primary.log" -o "-h 127.0.0.1 -p $primary_port -k $root/socket" -w -t 30 start >/dev/null
phase prepare "$primary_port"
marker "$primary_port" capture-data "$root/stale.data"
# Only a per-fixture password file, sent over SSH stdin, not a command argument.
printf '127.0.0.1:%s:*:authority_test:%s\n' "$repl_port" "$password" | peer "umask 077; cat > '$remote_root/pgpass'"
# Guardian owns the standby, performs a verified physical backup, and
# cleans it on stop/timeout/disconnect. It never uses a system cluster.
peer "umask 077; cat > '$remote_root/guardian.sh'" <<'REMOTE'
#!/usr/bin/env bash
set -euo pipefail
root="$1"; repl="$2"; port="$3"
export PATH="$(pg_config --bindir):$PATH" LC_ALL=C
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGPASSWORD PGSERVICE PGSERVICEFILE PGOPTIONS PGSSLMODE
export PGPASSFILE="$root/pgpass" PGCONNECT_TIMEOUT=5
clean(){
    local rc=$?
    trap - EXIT
    if [[ -f "$root/standby/postmaster.pid" ]]; then pg_ctl -D "$root/standby" -m fast -w -t 15 stop >/dev/null || exit 1; fi
    [[ ! -f "$root/standby/postmaster.pid" ]] || exit 1
    rm -rf -- "$root"
    exit "$rc"
}
trap clean EXIT
trap 'exit 130' HUP INT TERM
mkdir "$root/socket"
timeout --signal=TERM --kill-after=5s 90s pg_basebackup -h 127.0.0.1 -p "$repl" -U authority_test -D "$root/standby" -X stream -c fast --no-password
pg_verifybackup "$root/standby"
cat >>"$root/standby/postgresql.auto.conf" <<CONF
primary_conninfo = 'host=127.0.0.1 port=$repl user=authority_test passfile=$root/pgpass application_name=authority_multihost_fixture connect_timeout=3'
hot_standby = on
wal_retrieve_retry_interval = '500ms'
CONF
touch "$root/standby/standby.signal"
pg_ctl -D "$root/standby" -l "$root/standby.log" -o "-h 127.0.0.1 -p $port -k $root/socket" -w -t 30 start >/dev/null
touch "$root/ready"
for _ in {1..600}; do [[ ! -e "$root/stop" ]] || exit 0; sleep 1; done
echo REMOTE_FIXTURE_LEASE_EXPIRED >&2
exit 1
REMOTE
ssh "${ssh_opts[@]}" -o ClearAllForwardings=yes "$host" "timeout --signal=TERM --kill-after=20s 750s bash '$remote_root/guardian.sh' '$remote_root' '$repl_port' '$standby_port'" >"$root/guardian.log" 2>&1 &
guardian=$!
wait_for 120 peer "test -f '$remote_root/ready'"
echo REMOTE_BASE_BACKUP=VERIFIED
ssh "${ssh_opts[@]}" -o ExitOnForwardFailure=yes -NT -L "127.0.0.1:$proxy_port:127.0.0.1:$standby_port" "$host" >"$root/access.log" 2>&1 &
access=$!
replica_ready(){ [[ $(remote_sql 'SELECT pg_is_in_recovery()' 2>/dev/null) == t && $(local_sql "SELECT count(*) FROM pg_stat_replication WHERE application_name='authority_multihost_fixture' AND state='streaming'") == 1 ]]; }
wait_for 120 replica_ready
marker "$proxy_port" verify-data "$root/stale.data"
echo REPLICATION_CONNECTED=PASS
# Actual replication transport cut (not a replay pause); leave the separate
# read tunnel alive for diagnostic checkpoints. Never admit the stale replica.
kill "$replication"; wait "$replication" || true; replication=
disconnected(){ [[ $(local_sql "SELECT count(*) FROM pg_stat_replication WHERE application_name='authority_multihost_fixture'") == 0 ]]; }
wait_for 120 disconnected
phase consume "$primary_port"
phase revoke "$primary_port"
marker "$primary_port" capture-data "$root/current.data"
marker "$primary_port" capture "$root/current.exact"
lsn=$(local_sql 'SELECT pg_current_wal_flush_lsn()')
[[ "$lsn" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
marker "$proxy_port" verify-data "$root/stale.data"
set +e
result=$(marker "$proxy_port" verify-data "$root/current.data" 2>&1); rc=$?
set -e
[[ "$rc" == 1 && "$result" == RECOVERY_DATA_DIAGNOSTIC_MISMATCH ]]
[[ $(remote_sql "SELECT COALESCE(pg_last_wal_replay_lsn()<'$lsn'::pg_lsn,false)") == t ]]
echo REPLICATION_PARTITION_STALE_REJECTED=PASS
start_replication
wait_for 120 replica_ready
caught_up(){ [[ $(remote_sql "SELECT COALESCE(pg_last_wal_replay_lsn()>='$lsn'::pg_lsn,false)") == t ]]; }
wait_for 120 caught_up
marker "$proxy_port" verify-data "$root/current.data"
echo REPLICATION_RECONNECT_CATCHUP=PASS
# Compare sequence metadata/floors on the actual primary before fencing.
sequence_sql=$(cat <<'SQL'
SELECT format('SELECT %L,%L,%L,%L,%L,%L,%L,last_value::text,is_called::text FROM %I.%I;',
 n.nspname||'.'||c.relname,s.seqstart,s.seqincrement,s.seqmin,s.seqmax,s.seqcache,s.seqcycle,n.nspname,c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_sequence s ON s.seqrelid=c.oid
WHERE n.nspname='public' AND c.relkind='S' AND (left(c.relname,10)='authority_' OR left(c.relname,11)='migrations_')
ORDER BY c.relname COLLATE "C"
\gexec
SQL
)
printf '%s\n' "$sequence_sql" | psql -X -qAt -F $'\t' -v ON_ERROR_STOP=1 -h "$root/socket" -p "$primary_port" -U authority_test -d postgres >"$root/before.seq"
# Fence old primary by stopping this disposable process, before any promotion.
pg_ctl -D "$root/primary" -m fast -w -t 30 stop >/dev/null
[[ ! -f "$root/primary/postmaster.pid" ]]
if PGPASSWORD="$password" PGCONNECT_TIMEOUT=2 psql -X -qAt -h 127.0.0.1 -p "$primary_port" -U authority_test -d postgres -c 'SELECT 1' >/dev/null 2>&1; then
    echo 'Old fixture writer still accepts connections' >&2; exit 1
fi
echo OLD_WRITER_STOPPED=PASS
peer '"$(pg_config --bindir)/pg_ctl"' "-D '$remote_root/standby' -w -t 30 promote" >/dev/null
[[ $(remote_sql 'SELECT pg_is_in_recovery()') == f ]]
marker "$proxy_port" verify-data "$root/current.data"
printf '%s\n' "$sequence_sql" | PGPASSWORD="$password" psql -X -qAt -F $'\t' -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$proxy_port" -U authority_test -d postgres >"$root/after.seq"
python3 - "$root/before.seq" "$root/after.seq" <<'PYSEQ'
from pathlib import Path
import sys
def load(path):
    rows={}
    for line in Path(path).read_text().splitlines():
        key,start,inc,lo,hi,cache,cycle,last,called=line.split("\t")
        assert key not in rows
        start,inc,lo,hi,cache,last=map(int,(start,inc,lo,hi,cache,last))
        assert inc>0 and cycle=="f" and called in ("true","false") and lo<=last<=hi
        rows[key]=((start,inc,lo,hi,cache,cycle),last+inc if called=="true" else last)
    assert rows
    return rows
a,b=load(sys.argv[1]),load(sys.argv[2])
assert a.keys()==b.keys()
for k,(config,floor) in a.items():
    assert b[k][0]==config and b[k][1]>=floor
print(f"SEQUENCE_NONREGRESSION,count={len(a)},PASS")
PYSEQ
set +e
result=$(marker "$proxy_port" verify "$root/current.exact" 2>&1); rc=$?
set -e
if [[ "$rc" == 0 && "$result" == RECOVERY_CHECKPOINT_MATCH ]]; then echo STRICT_CHECKPOINT=MATCH
elif [[ "$rc" == 1 && "$result" == RECOVERY_CHECKPOINT_MISMATCH ]]; then echo STRICT_CHECKPOINT=MISMATCH_SEQUENCE_REVIEW_REQUIRED
else echo "Unexpected checkpoint result: $result" >&2; exit 1
fi
phase verify "$proxy_port"
echo PROMOTED_WRITER_AUTHORIZATION=PASS
if [[ "$mode" == multi-host ]]; then echo MULTI_HOST_CONTROLLED_FAILOVER_FIXTURE=PASS
else echo LOCAL_SSH_TRANSPORT_FIXTURE=PASS; echo MULTI_HOST_FAILOVER=NOT_TESTED
fi
echo PRODUCTION_ADMISSION=NOT_AUTHORIZED

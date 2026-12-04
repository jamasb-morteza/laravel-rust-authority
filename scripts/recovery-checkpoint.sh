#!/usr/bin/env bash
# Offline exact-state checkpoint for a QUIESCED, trusted PostgreSQL database.
# Store the captured digest independently of the database and backups.
# Read-only; no reset, promotion, repair, or application admission side effects.
set -euo pipefail
umask 077
if [[ $# != 2 || ( "$1" != capture && "$1" != verify && "$1" != capture-data && "$1" != verify-data ) ]]; then
    echo "Usage: PGHOST=... PGUSER=... PGDATABASE=... $0 capture|verify|capture-data|verify-data CHECKPOINT_FILE" >&2
    exit 2
fi
: "${PGHOST:?Specify trusted PostgreSQL host}" "${PGUSER:?Specify checkpoint reader}" "${PGDATABASE:?Specify trusted database}"
mode="$1"
file="$2"
prefix=authority-recovery-v1
include_sequences=true
# Diagnostic only: a separate format prevents a data-only fingerprint
# being accepted by the strict data-and-sequence admission check.
if [[ "$mode" == *-data ]]; then
    prefix=authority-recovery-data-v1
    include_sequences=false
    mode="${mode%-data}"
fi
if [[ "$mode" == capture && -e "$file" ]]; then
    echo "Refusing to overwrite an independent checkpoint" >&2; exit 2
fi
if [[ "$mode" == verify ]]; then
    [[ -f "$file" ]] || { echo "Missing independent recovery checkpoint" >&2; exit 2; }
    expected=$(cat -- "$file")
    [[ "$expected" =~ ^$prefix:[0-9a-f]{64}$ ]] || { echo "Invalid recovery checkpoint" >&2; exit 2; }
fi
# All row digests come from one repeatable-read snapshot. Sort by digest,
# not physical order. Never emit raw fact values. Quiesce sequence writers
# too: PostgreSQL sequence state itself is not MVCC transactional.
# Explicitly disable RLS filtering (an insufficiently privileged reader errors).
digest=$(
    psql -X -qAt -v ON_ERROR_STOP=1 -v include_sequences="$include_sequences" -v marker="$prefix" <<'SQL' | sha256sum | cut -d' ' -f1
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, public;
SET LOCAL row_security = off;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL DateStyle TO 'ISO, YMD';
SET LOCAL IntervalStyle TO 'iso_8601';
SET LOCAL extra_float_digits = 3;
DO $$ BEGIN
    IF to_regclass('public.authority_boundaries') IS NULL OR
       to_regclass('public.authority_approvals') IS NULL OR
       to_regclass('public.authority_operator_audit') IS NULL OR
       to_regclass('public.migrations') IS NULL THEN
        RAISE EXCEPTION 'Incomplete Authority recovery state';
    END IF;
END $$;
SELECT :'marker';
SELECT format(
    'SELECT %L; SELECT digest FROM (SELECT encode(sha256(convert_to(to_jsonb(t)::text,''UTF8'')),''hex'') AS digest FROM %I.%I t) hashes ORDER BY digest COLLATE "C";',
    'table:' || n.nspname || '.' || c.relname, n.nspname,c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='public' AND c.relkind IN ('r','p')
  AND (left(c.relname,10)='authority_' OR c.relname='migrations')
ORDER BY c.relname COLLATE "C"
\gexec
\if :include_sequences
SELECT format(
    'SELECT %L; SELECT last_value::text || '':'' || is_called::text FROM %I.%I;',
    'sequence:' || n.nspname || '.' || c.relname,n.nspname,c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='public' AND c.relkind='S'
  AND (left(c.relname,10)='authority_' OR left(c.relname,11)='migrations_')
ORDER BY c.relname COLLATE "C"
\gexec
\endif
COMMIT;
SQL
)
actual="$prefix:$digest"
if [[ "$mode" == capture ]]; then
    ( set -o noclobber; printf '%s\n' "$actual" > "$file" )
    if $include_sequences; then echo RECOVERY_CHECKPOINT_CAPTURED; else echo RECOVERY_DATA_DIAGNOSTIC_CAPTURED; fi
elif [[ "$actual" == "$expected" ]]; then
    if $include_sequences; then echo RECOVERY_CHECKPOINT_MATCH; else echo RECOVERY_DATA_DIAGNOSTIC_MATCH; fi
else
    if $include_sequences; then echo RECOVERY_CHECKPOINT_MISMATCH >&2; else echo RECOVERY_DATA_DIAGNOSTIC_MISMATCH >&2; fi
    exit 1
fi

#!/usr/bin/env bash
# Run only against an ephemeral local cluster; never point tests at a real app database.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
cleanup() {
  pg_ctl -D "$tmp/db" -m fast stop >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
umask 077
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
printf '%s\n' "$password" > "$tmp/password"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
initdb -D "$tmp/db" -U authority_test --auth-local=trust --auth-host=scram-sha-256 --pwfile="$tmp/password" --no-locale >/dev/null
pg_ctl -D "$tmp/db" -l "$tmp/log" -o "-h 127.0.0.1 -p $port -k $tmp" -w start >/dev/null
export AUTHORITY_TEST_PG_SOCKET="$tmp"
export AUTHORITY_TEST_PG_PORT="$port"
export AUTHORITY_TEST_DATABASE_URL="postgresql://authority_test:$password@127.0.0.1:$port/postgres"
# Optional executable workload uses exactly this disposable fixture.
if (( $# )); then
  "$@"
else
  cargo test --locked -p authority-laravel --features "${AUTHORITY_TEST_FEATURES:-dynamic-policy}" --test postgres -- --ignored --exact postgres_single_checks_match_row_scope
fi

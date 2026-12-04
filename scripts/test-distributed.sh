#!/usr/bin/env bash
# Real Redis and PostgreSQL integration, both isolated disposable instances.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
umask 077
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
redis-server --bind 127.0.0.1 --port "$port" --protected-mode yes --save "" --appendonly no --dir "$tmp" --requirepass "$password" >"$tmp/redis.log" 2>&1 &
pid=$!
ready=
for _ in $(seq 1 50); do
  if REDISCLI_AUTH="$password" redis-cli -h 127.0.0.1 -p "$port" ping 2>/dev/null | grep -qx PONG; then ready=yes; break; fi
  sleep .1
done
[[ "$ready" == yes ]] || { echo "Disposable Redis failed to start" >&2; exit 1; }
export AUTHORITY_TEST_REDIS_URL="redis://:$password@127.0.0.1:$port"
export AUTHORITY_TEST_FEATURES="dynamic-policy,distributed-cache,postgres-rls,test-helpers"
scripts/test-postgres.sh "$@"

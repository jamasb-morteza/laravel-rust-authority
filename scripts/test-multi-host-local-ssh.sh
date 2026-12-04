#!/usr/bin/env bash
# Transport smoke test on a single kernel. Never claim true multi-host.
# An unprivileged ephemeral sshd listens only on 127.0.0.1, with disposable keys.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
root=$(mktemp -d /tmp/authority-ssh-smoke.XXXXXXXX)
cleanup(){
    local rc=$?
    trap - EXIT
    if [[ -f "$root/sshd.pid" ]]; then
        local pid
        pid=$(cat "$root/sshd.pid")
        [[ "$pid" =~ ^[0-9]+$ ]]
        kill "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$root"
    exit "$rc"
}
trap cleanup EXIT
sshd=$(command -v sshd)
ssh-keygen -q -t ed25519 -N '' -f "$root/host"
ssh-keygen -q -t ed25519 -N '' -f "$root/client"
cp "$root/client.pub" "$root/authorized_keys"
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
user=$(id -un)
[[ "$user" =~ ^[a-zA-Z0-9_-]+$ && $(id -u) != 0 ]]
cat > "$root/sshd_config" <<CONF
Port $port
ListenAddress 127.0.0.1
HostKey $root/host
PidFile $root/sshd.pid
AuthorizedKeysFile $root/authorized_keys
StrictModes no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
AllowUsers $user
AllowTcpForwarding yes
GatewayPorts no
PermitTTY no
LogLevel ERROR
CONF
printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$root/host.pub")" > "$root/known_hosts"
cat > "$root/ssh_config" <<CONF
Host authority-local-smoke
    HostName 127.0.0.1
    Port $port
    User $user
    IdentityFile $root/client
    IdentitiesOnly yes
    UserKnownHostsFile $root/known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
CONF
if ! "$sshd" -f "$root/sshd_config" -E "$root/sshd.log"; then
    cat "$root/sshd.log" >&2
    exit 1
fi
export AUTHORITY_TEST_SSH_CONFIG="$root/ssh_config"
unset AUTHORITY_TEST_SSH_PORT AUTHORITY_TEST_LOCAL_SSH_SMOKE
set +e
scripts/test-multi-host-failover.sh authority-local-smoke >"$root/same-host.log" 2>&1
rc=$?
set -e
[[ "$rc" == 2 ]]
grep -Fx 'Peer is the same running kernel; not multi-host' "$root/same-host.log"
echo SAME_HOST_REJECTION=PASS
AUTHORITY_TEST_LOCAL_SSH_SMOKE=1 scripts/test-multi-host-failover.sh authority-local-smoke

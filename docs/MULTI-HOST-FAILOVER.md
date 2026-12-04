# Controlled multi-host failover qualification

**Production admission: NO-GO. True multi-host execution: NOT TESTED.**

The harness tests the existing native security-state fixture on a
disposable PostgreSQL writer and a separately authorized SSH peer.
It never uses existing application database URLs or a system cluster.
Use a dedicated non-production SSH account/host, verified host key,
noninteractive public-key authentication, permission to create private
temporary files and run PostgreSQL, and a matching full PostgreSQL
version on both hosts. Both hosts need Linux, Python 3, OpenSSH and
PostgreSQL binaries (peer located through pg_config). The local host
also needs the existing Rust test dependencies. Use a dedicated SSH
alias/config with no unrelated forwards and a server allowing only
loopback reverse forwarding (GatewayPorts no or clientspecified).
No sudo, install, firewall change or public PostgreSQL port is needed.

```sh
# Only after the peer is explicitly authorized and reachable.
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 \
  scripts/test-multi-host-failover.sh trusted-test-peer
# Optional AUTHORITY_TEST_SSH_CONFIG and AUTHORITY_TEST_SSH_PORT.
```

The harness rejects a same-kernel peer unless the explicitly labelled
local smoke mode is set, and rejects mismatched PostgreSQL versions
before creating the fixture. Primary and standby bind to loopback;
independent SSH connections carry WAL and application access.
The remote forwarding listener is checked for an exclusively loopback
address before the initial primary start and again on reconnect.
Use trusted peer configuration and do not change it during the fixture.
The one-off random fixture password is sent through SSH stdin to a
mode-0600 passfile; no existing credentials are used. The remote
guardian has a bounded lease and cleanup trap. Cleanup failure
requires review; never delete an active cluster directory.

## Assertions

1. Native fixture prepares authorization facts, three pending read
   approvals, lifecycle generation and consumer cursor.
2. Verified pg_basebackup and streaming replica; independent data
   checkpoint matches the pre-revocation state.
3. Tear down ONLY the replication SSH connection, prove replication
   disconnect, keep diagnostic access to the read-only standby.
4. Commit ticket consumption/cancellation and revocation on the primary.
   Capture current independent data and strict sequence checkpoints.
   Prove the disconnected replica still matches the stale checkpoint,
   rejects the new checkpoint, and has not replayed the final LSN.
   Do not route requests to or promote this stale replica.
5. Reconnect replication, wait for the exact final flush LSN and match
   current data, stop the old isolated primary, confirm its socket and
   PostgreSQL connection are unavailable, then promote the standby.
6. Verify all eight sequence allocation floors/configuration and
   strict checkpoint. Run existing native promoted-writer assertions:
   revoked access denied, previous generation invalid, consumed/
   cancelled/pending tickets cannot replay, audit/cursor preserved.

This is a **controlled** failover after catch-up and explicit old-writer
stop. It is not unplanned primary loss, distributed consensus,
production fencing, automatic client reconnection, representative
load/long soak or proof that an arbitrary network partition is safe.
Strict data+sequence mismatch requires manual review; the data-only
diagnostic is not an admission bypass. Application routing remains
host-owned. The old primary is never restarted by the fixture.

## Executed on 2026-12-04

Baseline runtime: 61393ded1dd368c348422216a84b1758fdbb3874.
Omarchy PostgreSQL 18.7. Candidate joolio-dev PostgreSQL 18.6.
The direct trusted SSH attempt to the private development host's
existing SSH port timed out (exit 255); no remote cluster or file
was created. PostgreSQL minor versions also differ. No network or
service configuration changes; no production host used.

```sh
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/test-multi-host-local-ssh.sh
```

Actual unprivileged ephemeral loopback SSH daemon with disposable
keys (not the host SSH service). Same-kernel negative preflight
passed. Full local transport fixture passed twice, including after
listener/timeout hardening. The second run completed in 7.63 seconds
with warm builds. Real SSH replication disconnection/reconnection,
catch-up, controlled promotion, native denial/approval checks and
8 sequence allocation floors passed. Strict fingerprint mismatch
remains MISMATCH_SEQUENCE_REVIEW_REQUIRED, not waived. Both fixture
clusters and the disposable SSH daemon/key directory were removed.
No new worktree or production change.

True multi-host, representative soak, independent review and
production admission remain open. Local smoke PASS is not a
multi-host result.

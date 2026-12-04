# Internal administrative hardening review

Base: 97cb2b8. Date: 2026-12-04. Scope: durable approval issuance,
consumption/cancellation, command binding, administrative policy publication,
migration, fuzz harness and release packaging. Maintainer-side review only;
no independent external reviewer or penetration test was available.

## Checked security invariants

- Identity and boundary are typed and revalidated; independent requester/
  approver, current context generation and current policy scopes are
  required. Role approval remains constrained by the exact-role capability
  and effective role. Fact approval rejects direct affected identities,
  held-role permission changes and direct self-grant revocation for both
  actors. Real-person independence, indirect escalation and actual domain
  membership still require the trusted host verifier.
- Exact operation is a length-framed UTF-8 SHA-256 digest calculated by
  PostgreSQL, not a requester-supplied digest substitute. Role/action,
  native resource/anchor identities, permission key or dynamic object/
  ability, subject/relation, grant terms and immutable release inputs are
  included as appropriate. A static artifact's identity is host supplied
  and independently host verified; this is not attestation of deployed code.
- Issuance/cancellation and consuming mutations lock the same boundary.
  Review is fenced to an exact revision; all intervening revisioned changes
  invalidate tickets. The mutation transaction uses an exact conditional
  UPDATE (pending, unexpired, matching context generations, command, scope,
  version and previous revision). Consumption, actual fact mutation and
  recorded approver attribution commit together. The test deliberately
  fails a DB trigger after consumption and retries successfully; concurrent
  use commits only once. Terminal records cannot be changed by normal
  update/delete/truncate. Privileged DB owner/DDL/insertion are trusted.
- Explicit require-approval configuration on existing role/fact services
  blocks ordinary ticketless calls. Existing trusted host-only configurations
  and maintenance stores are not made request-facing. PublicationAdministration
  always requires an exact ticket. Guarded dynamic publication reuses the
  original publisher, including explicit reset/retention and revocation
  of delegated grants. The old scopes are fenced on publication.
- Approval source/contract review is read-only. Diagnostic operator reads
  still use the host's approval/replay contract: they do not bump revision.
  Package-owned read-ticket lifecycle and guarded role-definition changes
  remain open. No implicit approval request queue or UI is implemented.

## Validation

Dedicated disposable PostgreSQL fixture passed: denied issuance, distinct
approval, altered commands/anchor/approver, expiry, cancellation, stale
revision, approval revoke, concurrent use, rollback, immutable history,
role assignment, static artifact substitution and version substitution,
dynamic manifest/mode/grant mismatch, dynamic retention and publication.
Fresh and additive historical migration fixtures passed, as did full native
PostgreSQL/Valkey regression, worker/metrics/operator/generated fixtures,
all five reference app scenarios, strict workspace Clippy and Rustdoc,
and local stress/fault baseline.

LLVM libFuzzer compiled the actual core with SanitizerCoverage using the
installed stable Rust/Clang, with a separate tiny test-only FFI boundary.
100000-run initial campaign and 500000-run expanded campaign completed
without a crash or invariant failure; expanded run reported cov=1567,
ft=4342, 431 final corpus entries and peak RSS 33 MiB. Those counters are
not source line coverage or proof of correctness. No ASan/UBSan, DB fuzz,
long campaign or independent security review claimed.

## Release packaging and unresolved gates

Cargo package file inventory succeeded for all five workspace crates,
including all eight native migrations. Registry package assembly could not
resolve unpublished internal dependencies with publication disabled.
Workspace versions remain 0.1.0; internal dependencies have explicit
version constraints and source paths, metadata is present, publish=false
is retained. Clean source bundle workflow validates extracted source
with locked workspace check/core-only test and writes a SHA-256 checksum.
It is unsigned and does not constitute a registry release.

External security review, complete dependency provenance/license and
supported-version/backup-restore checks, optimized/large/long-soak
multi-host failover, application authentication/approval adapters and
the above open administration features are production/public-release
blockers. Decision remains NO-GO. No release tag or public publication.

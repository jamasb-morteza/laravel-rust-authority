# Final maintainer security and distribution review

Evidence base: immutable candidate
`0f6f535ea106ebfd4179bf62d99b66029ddccaab`.
This is a maintainer-side review, not independent penetration testing,
legal advice, publisher attestation or production sign-off. The workspace
remains frozen at 0.1.0; only packaging corrections, tests and docs change.

## Hosted CI evidence

GitHub Actions run 47338775162 completed successfully on the exact
candidate above on 2026-12-04 at 12:59:34 UTC. All seven jobs succeeded.
Inspected raw log summary, not just status badges:

| Rust | PostgreSQL | Selected security fixtures |
|---|---|---|
| stable | 15.20 | 5/5 PASS |
| stable | 16.16 | 5/5 PASS |
| stable | 17.12 | 5/5 PASS |
| stable | 18.7 | 5/5 PASS |
| 1.99.0 | 18.7 | 5/5 PASS |

Each cell executed generated native SQL equivalence, forward migration,
durable administrative approvals, final guarded workflows, and protected
capability provisioning. The separate main job passed local-style logical
restore, physical PITR and streaming switchover; fuzz ran 100000 cases.
These are five selected fixtures per cell, not a full RLS/backup/stress
matrix on every PostgreSQL major. Full regression and RLS use the native
private socket fixture. No multi-host claim. Re-run hosted checks on
the packaging-corrected candidate.

## Security scope reviewed

Inspected revision mutation/root transaction and writer read fences,
actor generation/expiry checks, exact approval command binding,
transactional ticket consumption, RLS runtime status/privilege checks,
and trust-boundary documentation. Existing protected workflows and
native SQL negative fixtures passed in hosted CI. No new demonstrated
runtime bypass was identified in this targeted inspection. This is not
an exhaustive review of all authorization code or third-party source.
Host identity/verifier trust, separate privileged maintenance paths,
statement-level freshness, real-person aliases and delegated scope,
RLS trusted SQL callbacks, deployment fencing and strict restore
admission remain documented responsibilities. Independent review and
real multi-host testing are still hard release gates.

## Fresh supply-chain evidence

On 2026-12-04 a fresh OSV query for all 407 exact locked registry versions
returned zero matches. Strict cached archive verification: 407/407.
A fresh HTTPS sparse-index query of every version/checksum succeeded
for 403 versions initially; four transient transport errors were
retried successfully. Final: 407 matching checksums, zero yanked
versions, zero unavailable. This is live registry-index consistency
rather than publisher identity, cryptographic provenance, build-script
safety, or future advisory assurance. cargo-audit/cargo-deny were not
installed; no separate RustSec-tool result is asserted.

A cargo tree normal+build graph (locked, target x86_64-unknown-linux-gnu,
dev edges excluded) found:

| Facade feature configuration | Unique external packages | No recognized notice member |
|---|---:|---:|
| no-default-features | 1 | 0 |
| default | 318 | 0 |
| all-features | 328 | 0 |

All 11 unresolved notice-member archives are outside those selected
Linux normal/build graphs. They remain unresolved for the complete
lockfile, target/platform-specific or development distribution.
The all-feature Linux graph has 39 custom-build targets; ring 0.17.14
declares native links. Record these for build-script/native source
review, not as evidence of malicious code or a completed source audit.
Declared license expressions and actual notice texts still require
independent review, including chosen alternatives, redistribution
obligations and platform/native components. 739 notice files were
collected across 407 locked archives. No legal approval.

Public sparse-index lookups for the five proposed names returned 404
at the time of review. The separate crates.io API probe was blocked
(HTTP 403 on curl). A missing index record is not a reservation or
guarantee of name acceptance, ownership or publish permission.

## Distribution findings and corrections

1. **Confirmed package notice omission.** Before correction, cargo package
   --list for each of the five crates omitted the root MIT LICENSE text
   even though SPDX metadata declared MIT. Copy the exact root LICENSE
   into each crate, retain the SPDX declaration, and enforce identical
   notice contents in a packaging CI gate. No change to licensing terms.
2. **Stale repository metadata.** The workspace URL used
   larave-rust-authority; GitHub confirmed the canonical repository is
   laravel-rust-authority. Correct the metadata; no remote access change
   or runtime dependency change required.
3. **Registry assembly.** Real local cargo package verification passed
   for the two leaf crates authority-core and authority-derive. Assembly
   with the real publish=false workspace failed at authority-relational
   (unpublished authority-core). A disposable source extraction with
   publish=true only in its temporary manifest assembled all five crates
   through Cargo's local staging registry using --locked --offline
   --no-verify. A reproducible test checks every archive's actual
   LICENSE, README, lockfile, normalized manifest and native migrations,
   then removes all temporary data. No registry upload, tag or release.
   This is local assembly, not independent compilation/verification of
   all five staged registry archives or a signed distribution.

The original 0f6f535 candidate's runtime source and dependency
lockfiles are unchanged by these fixes. Revalidate packaging, source
bundle and CI for the subsequent immutable candidate. No production
authorization behavior, migration, API or dependency was changed.

## Decision

NO-GO for production and public publication. Independent security
and legal/provenance approval, true multi-host representative failover
and soak, strict production recovery admission, final staged-registry
verification and explicit owner authorization are outstanding.
The full review evidence is retained locally under target/release-bundles,
keyed by candidate SHA; no self-certified sign-off.

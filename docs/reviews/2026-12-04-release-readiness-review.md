# Internal release readiness review — 2026-12-04

Base: 45f0b5f (guarded diagnostic operator workflows).
Scope: AUTH-L automated validation, current public authorization seams,
dependency screening and migration safety. This is a maintainer-side
review, not an independent penetration test or external security audit.

## Invariants and evidence

- The static compiler retains mandatory typed attributes even under
  folding/negation; the generated oracle tests rule order invariance,
  deny monotonicity and rejection of missing/wrong-type fields.
- Native PostgreSQL check_many/count/point/keyset results are compared
  to a separately specified Boolean oracle and core plan over nullable
  tenant/owner/lock rows. The larger real PostgreSQL integration exercises
  typed polymorphic boundaries, RBAC/ReBAC/GBAC, field projection/search,
  protected mutation/CRUD, delegation, lifecycle and RLS.
- Dynamic parser mutation campaign uses bounded valid UTF-8 strings;
  parsing/validation errors must not panic or expose an invalid byte
  offset; accepted plans cannot authorize absent/foreign tenant or
  missing discriminator. This is not coverage-guided fuzzing.
- Versioned checks consult the writer; immutable cache keys include
  context/revision, shared manifests verify writer digest; stress exercises
  actual service stops, pool exhaustion and recovery. No cached final
  Allow, no promise of instantaneous retroactive revocation.
- Guarded operator checks lock exact authorized rows and boundary,
  require separate operator and approval policy, recheck temporal guards,
  and commit append-only audit before disclosure. Raw audit and inspector
  APIs are trusted-only. Host approval evidence/replay/real-person scope
  remain outside the package. Database owner/DDL can bypass triggers.
- Native migration fixture starts with prior six actual registered
  migrations, seeds a live actor/permission and audit history, upgrades
  via current provider, repeats migrate and verifies existing access,
  audit/version/revision and new operator audit. No application DB reset.
- Review new tests for independent expected results, deterministic seeds,
  bounded inputs, and public seams. Strict clippy and rustdoc remain gates.
  No unsafe production code or new third-party Rust dependency was added.

## Dependency inventory

Both tracked lockfiles: 407 registry entries each, 407 unique public
crate/version pairs; all use crates.io and contain checksum metadata.
Live OSV querybatch run returned 0 matching advisory records. This is a
dated lockfile screening, not proof of security. Linux all-features Cargo
metadata identified 342 selected registry packages, all with declared
license metadata, none declaring a minimum Rust above 1.99. This does
not verify actual MSRV, license compatibility/notice obligations,
archive provenance or other platform-specific resolved packages.
cargo-audit/cargo-deny were not installed; no global installation was made.

## Open release blockers

| Concern | Disposition |
|---|---|
| Independent review of core/native/DDL/security assumptions | Required; not performed in this self-review |
| Operation-bound approval evidence and independent actor mapping | Host contract; package-owned replay prevention remains open |
| Protected policy publication, role definition and fact-change approval | Not completed by diagnostic guard |
| Cache/writer failover and restore fencing; large graph limits | Bounded local stress only; test deployment separately |
| Coverage-guided fuzzing and optimized long soak | Missing |
| Minimum Rust / PostgreSQL version matrix and full dependency/license review | Missing |
| Registry packaging and signed provenance | publish=false; no tag/push/publication performed |

Decision: NO-GO for production and registry release. Continue open
security/release gates; no implicit approval based on local tests.

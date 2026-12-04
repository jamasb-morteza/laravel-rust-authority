# Developer experience (AUTH-H02/H03/H07/H08)

The original traits remain the stable underlying interface. This
slice adds optional compile-time descriptors, typed extension traits,
native Laravel commands and assertions over the real authorization
engine. None of these interfaces introduces a second evaluator, grants
access by naming a method, or changes the default-deny contract.

## Optional derive macros

```toml
laravel-authority = { path = "../laravel-authority/crates/laravel-authority", features = ["derive"] }
```

Derives are opt-in. The new authority-derive proc-macro crate uses
syn/quote/proc-macro2 already present in the locked dependency graph.
The default facade does not require the macro crate. Core-only
consumers may set default-features=false and features=["derive"];
AuthorityResource and AuthorityEntity work without Laravel.

```rust
use laravel_authority::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability { Read, Edit }

#[derive(AuthorityEntity)]
#[authority(alias = "user", id = i64)]
struct User;

#[derive(AuthorityResource)]
#[authority(table = "documents", key = "document", ability = Ability)]
struct Document {
    #[authority(id)]
    id: i64,
    #[authority(tenant)]
    tenant_id: Uuid,
    owner_id: i64,
    title: String,
    locked: bool,
}

#[derive(AuthorityAbility)]
#[authority(resource = Document, ability = Ability::Read)]
struct ReadDocument;

let rules = vec![
    Rule::allow(Ability::Read, Document::FIELD_OWNER_ID.eq_principal_of::<User>()),
    Rule::deny(Ability::Read, Document::FIELD_LOCKED.eq(true)),
];
let validated = ValidatedPolicy::new(rules)?;
```

AuthorityResource generates the existing Resource implementation and
public associated constants FIELD_<RUST_FIELD_NAME_IN_UPPERCASE>
for included fields. The table and stable key are explicit; key
defaults to table. Require exactly one explicitly marked id field,
and at most one explicitly marked tenant field. Omission of tenant
means standalone, not a guessed tenant column. id and tenant must be
non-null native i64 or Uuid. Named non-generic structs only.
Default column name is the Rust field name; use
#[authority(column = "physical_name")] to override it.
Supported attribute syntax: i64, bool, Uuid, String, &'static str,
and Option of these for nullable non-identity fields. String maps
to the existing static text operand type; reads return owned text
through native ReadableAttribute, and text mutations use set_text.
Nullable fields keep the ordinary fail-closed SQL NULL semantics.
No automatic mapping of floats, JSON, arbitrary newtypes, vectors
or domain enums. Explicit #[authority(skip)] omits unrelated data
members; it cannot mark an identity or tenant. A skipped field is
not available to the policy compiler. Do not mark security-relevant
columns skipped merely to make compilation succeed.

The derives reject invalid identifiers, duplicate options/columns,
duplicate ID/tenant declarations, unsupported field types, nullable
identity columns and unsupported generic descriptors. Compiler
type-checking still enforces the sealed Identifier/Attribute and
Copy+Eq Ability traits. The existing ValidatedPolicy additionally
validates table names (including forbidden internal tables), field
references, schema, rules and expression complexity. Derives do not
inspect physical PostgreSQL metadata, create tables, infer actual
nullability/constraints, enroll an actor, register a resource or
assign a permission. The host owns the actual schema, immutable
registry and explicit eligibility flags. No new runtime policy
interpretation is introduced.

AuthorityEntity implements EntityModel from a trusted alias/native
ID type. Eligibility remains explicit in IdentityRegistry, not
inferred from a model name. AuthorityAbility generates one
AbilityMarker<Resource> for the explicit enum variant. It requires the
laravel feature because the transaction-branded service interface is
part of the native adapter. This is a marker derive, not an enum-to-
permission catalog macro. Existing manually implemented traits are
fully supported. If Cargo renames the facade dependency, use
#[authority(crate_path = ::renamed_authority, ...)] on each derive.
No automatic dependency-name detection or dynamic-schema derive yet.

The independent reference consumer's basic and SaaS modules use
these derives in real PostgreSQL service calls.

## Native Laravel extension adapters

```rust
use laravel_authority::{Authority, ModelId, ModelIdExt, ResourceId, ResourceIdExt};

let authority = Authority::current().await?;

// Model ID, boundary, method and verifier are supplied by the
// trusted host's actual authentication/membership adapter.
let context = ModelId::<User>::new(authenticated_user_id)
    .verify_with(&authority, verified_boundary, method, 300, verify_actor)
    .await?;

let allowed = ResourceId::<Document>::new(document_id)
    .is_allowed(&document_policy, &context)
    .await?;
```

Authority::current resolves the instance installed by the native
ServiceProvider in the current Laravel application scope. It does
not resolve an actor or tenant from request globals. ModelIdExt
delegates to Authority::verify_model_context, which uses the typed
registry and the existing live lifecycle verifier transaction.
No new identity eligibility or verification path. ResourceIdExt
acquires a fresh VersionedPolicy scope and performs the authoritative
point check. Database errors are errors, never converted into
Allow or silently treated as a successful denial. An Allowed result
is not a mutation permit; use the protected transaction APIs for
actual writes. Native Laravel async policies may delegate to this
interface using their verified host actor. Do not add a generic
builder extension that accepts an unrestricted SQL query, arbitrary
tenant predicate or client-supplied policy; AuthorizedQuery remains
the bounded row scope.

## Native console commands

Explicitly opt in for a trusted host CLI:

```rust
providers.add(
    AuthorityServiceProvider::new(authority).with_console_commands()
);
```

The provider registers native Laravel console commands through
Registrar::commands and the installed framework's command macro.
They are disabled unless explicitly enabled. They resolve the
host's configured Authority, do not accept a connection name,
application/storage override or impersonation identity, and use the
named authoritative writer outside ambient transactions. OS/CLI
access must be restricted to trusted operators. Do not expose these
commands through general request routes or tenant admin shell
execution. Outputs contain internal schema and revision metadata.

| Command | Purpose |
|---|---|
| authority:registry | configured identity aliases, ID kinds, eligibility |
| authority:status | current version and revision |
| authority:audit | page committed event envelopes, minimal metadata |
| authority:roles | page role IDs and keys, no assignments |
| authority:health | check writer, matching audit head and registry contract |
| authority:policies | dynamic-policy feature only; list active logical objects |

For example, invoke the application's native console with:

```text
authority:registry
authority:status --tenant 42
authority:audit --tenant 42 --after -1 --limit 50
authority:roles --tenant 42 --after 0 --limit 50
authority:health --tenant 42
authority:policies --tenant 42 --offset 0 --limit 50
```

Standalone mode forbids --tenant; tenant mode requires the exact
canonical decimal bigint or lowercase hyphenated UUID as configured.
No implicit all-tenant listing. Invalid/missing/unprovisioned boundary
or writer error returns a failing native console status. Registry
configuration listing does not require a database. Status exposes
BoundaryStatus via RevisionStore::status for trusted host use.
Audit and role pages have limits 1..500 and exclusive cursors.
Policies page has a bounded offset 0..100000 and limit 1..500; it
lists only the current release's object identifiers, not source.
Each page is a current observation, not a historical snapshot across
multiple calls. Health checks the current boundary's audit-head
match and compares at most 257 persisted identity entries to the
immutable host registry. It does not validate every authorization
fact, grant chain, SQL privilege, database constraint, policy or
cache configuration, and is not an independent security audit.

Installation/migration uses the existing native Laravel migrate and
migrate:status commands and AuthorityServiceProvider migrations.
Boundary provisioning is an explicit trusted host operation; no
generic CLI grant/role-assignment, destructive installation/reset,
arbitrary policy compilation, cache flush or grant cleanup is added.
Static policies are host-configured typed Rust objects, not a global
persisted catalog; generic CLI list/inspect cannot reconstruct them.
For policy validation, inspection or impact analysis, host-specific
native commands should register the exact typed resource/ability and
call the existing prepare/inspect/simulate interface under its own
trusted operator authorization. Broad CLI policy/cache maintenance,
graph validation and complete security audit remain open.

## Native testing helpers

Enable features=["test-helpers"] for a test consumer. This exposes
laravel_authority::testing; it is not enabled by default.
No additional runtime dependency or testing database abstraction.

```rust
use laravel_authority::{ResourceId, testing};

testing::assert_policy(
    &document_policy, &verified_context,
    &[(ResourceId::new(1), true), (ResourceId::new(2), false)],
).await?;

let scope = document_policy.query(&verified_context).await?;
testing::assert_batch(&scope, &[(ResourceId::new(1), true)]).await?;
testing::assert_page(&scope, None, 100, &[1]).await?;
```

assert_policy obtains a fresh authoritative scope. assert_batch
checks 1..1000 typed IDs in one native statement preserving order
and duplicates; assert_page checks the specified bounded keyset
page, not an unbounded total population. Mismatches panic with
index/decision or page diagnostics; native query errors propagate.
The helpers never create a verified context, reset a database,
mock permissions, bypass policy or regard infrastructure failure
as a passing Deny. Supply real fixture data and verified membership,
and keep tests on disposable databases. A stale scope can correctly
return false after revision changes; use assert_policy to test
fresh effective access. The existing integration and reference
harnesses provide example setup, negative cases and actual
database execution. Broader reusable fixture builders, randomized
matrix generation and property/fuzz tooling remain release work.

## Validation

cargo test -p laravel-authority --no-default-features --features derive
checks standalone and tenant descriptors, generated fields, renamed
facade path and compile-fail diagnostics. Workspace all-features tests
include the ability marker; scripts/test-distributed.sh exercises
the native console commands, boundary validation, lifecycle/model
adapter, batch and page assertions, including propagation of missing
connection errors. scripts/test-references.sh checks real consumer
use of derives, extensions and assertions. No new migration.

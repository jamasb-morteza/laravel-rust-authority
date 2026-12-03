# Laravel Authority

Experimental, embedded Rust-native authorization for Laravel Rust. PostgreSQL-first.
No separate authorization service. Default deny, mandatory tenant boundaries,
one validated policy representation for checks and relational filtering.
Not production-ready. No publication or independent security review yet.

See docs/ROADMAP.md and docs/AUTHORIZATION-SEMANTICS.md.
Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.

## Local installation (experimental)

Add the facade as a path dependency:

```toml
laravel-authority = { path = "../laravel-authority/crates/laravel-authority" }
```

Register the native provider with the application's builder:

```rust
Application::configure().with_providers(|providers| {
    providers.add(laravel_authority::AuthorityServiceProvider);
})
```

Run the application's native Laravel migrate command. Trusted host code must
provision tenant revisions using RevisionStore::initialize_tenant, register
immutable VersionedPolicy instances, and construct Context only from verified
membership. See the compiled async native policy and real database example in
`crates/authority-laravel/tests/postgres.rs`.

```rust
let scoped = policy.query(&verified_context).await?;
let allowed = scoped.contains(ResourceId::new(file_id)).await?;
let count = scoped.count().await?;
let ids = scoped.ids_after(None, 50).await?;
```

For revocation-sensitive resources, use VersionedPolicy rather than unversioned
query. The host must authorize administrative operations and apply all
authorization-state changes through RevisionStore::mutate. See the explicit
consistency and threat model documents. Bigint and UUID identifiers, typed static bigint/boolean/UUID fields,
mandatory constraints and bounded set membership are supported. No full RBAC/ReBAC/grants,
field authorization, distributed cache or production security claim.

## Typed policy example

Each resource declares its own ability, ID, tenant and principal types. They
may use different supported storage representations.

```rust
use laravel_authority::*;

struct Deal;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability { View, Update }

impl Resource for Deal {
    type Ability = Ability;
    type Id = Uuid;
    type Tenant = Uuid;
    type Principal = i64;
    const TABLE: &'static str = "deals";
    const TENANT_FIELD: &'static str = "tenant_id";
    const FIELDS: &'static [Field] = &[
        Field { name: "id", kind: Kind::Uuid },
        Field { name: "tenant_id", kind: Kind::Uuid },
        Field { name: "owner_id", kind: Kind::Integer },
        Field { name: "locked", kind: Kind::Boolean },
        Field { name: "amount", kind: Kind::Integer },
    ];
}

const OWNER: TypedField<Deal, i64> = TypedField::new("owner_id");
const LOCKED: TypedField<Deal, bool> = TypedField::new("locked");
const AMOUNT: TypedField<Deal, i64> = TypedField::new("amount");

let policy = ValidatedPolicy::new(vec![
    Rule::allow(Ability::View, OWNER.eq_principal()),
    Rule::allow(Ability::Update, OWNER.eq_principal()),
    Rule::deny(Ability::Update, LOCKED.eq(true)),
    Rule::require(Ability::Update, AMOUNT.le(100_000)),
])?;
// Continue with policy.bind(&verified_context, Ability::View).
```

A mandatory constraint restricts an existing allow, never creates one.
`ValidatedPolicy` checks the entire rule set once; `bind` produces a
context-specific plan. `VersionedPolicy` validates at construction, then
reuses the validated definition while enforcing authoritative revisions.

See the live UUID and typed DSL fixture in
`crates/authority-laravel/tests/postgres.rs`.

### Upgrade from initial development commit

The second forward migration preserves all tenant revisions and converts the
old BIGINT revision primary key into a type-tagged text key. Stop older
Authority application processes before migration; the old adapter is not
compatible with the new column name. Run the native Laravel migration and
rebuild with the new associated types. No data migration of business tables
is required. Back up persistent application databases before applying schema
changes. This remains an experimental pre-release API.

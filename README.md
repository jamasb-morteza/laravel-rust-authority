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
consistency and threat model documents. Only bigint identifiers and static
bigint/boolean expressions are implemented so far. No full RBAC/ReBAC/grants,
field authorization, distributed cache or production security claim.

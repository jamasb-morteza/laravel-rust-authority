# Laravel capability matrix (0.1.5)
Sources: installed registry laravel-rust-0.1.5/docs and source crates; public
https://laravel.com/rust/docs/{authorization,packages,queries,cache}.
| Requirement | Laravel | Rust | Approach | Verification |
|---|---|---|---|---|
| Policies | auth::policy, async Result<Access> | typed abilities | host policy delegates | installed docs; compile pending |
| Packages | ServiceProvider, Registrar, with_providers | traits | native provider | installed source |
| Queries | db::Builder::filter, col, all, any, Condition negation | enums | native condition lowering | installed builder source |
| Cache | native cache and locks | immutable plans | revision-keyed, no final allow cache | docs; source/test pending |
| Persistence | database-postgres, transactions, migrations | typed results | PostgreSQL authoritative | source/test pending |
| Auth/context | native authentication and Context | explicit trusted context | host adapter | source/test pending |
| Events/queues/workflows | native services | bounded async work | outbox; not critical revocation path | detailed audit pending |

## Initial compiled and live evidence
Provider registration via Registrar::instance; package migrations registered by
db::migrations! and executed by native migrate command; async #[policy] delegates
to VersionedPolicy; writer connection, db::Condition and builder lowering;
db::transaction for revision and business changes. Tested with PostgreSQL 18.7.
Native cache/Redis, context resolver, model/field extensions, events, queue,
scheduler, workflow and richer native configuration remain to be implemented.

Phase B verification: native query Expr::eq/ne/lt/le/gt/ge, col-to-col
comparisons and grouped conditions; native UUID values and Decode in pluck;
native migration transaction preserves existing revision values. No raw
policy SQL. Only the static forward schema migration uses raw PostgreSQL DDL.

# Field-aware search, sorting and aggregates (AUTH-D06/F03)

Initial static and dynamic native PostgreSQL search slice. Reuses the
existing validated row and independent read-field authorization compiler,
live context/lifecycle checks and writer revision fences. No independent
policy evaluator, new persistence, external search index or dependency.

## Public interface

Configure a FieldProjection with a trusted versioned row policy and the
independently readable fields permitted on this interface. A request may
only use the exact configured field names, closed operator set and owned
native values. A loaded DynamicPolicy exposes the same interface using
only its published logical field names, never backing column names.

```rust
use laravel_authority::*;

let request = SearchRequest {
    filters: vec![
        SearchFilter::Contains {
            field: "name".into(),
            text: "alice".into(),
        },
        SearchFilter::Compare {
            field: "balance".into(),
            op: Compare::Ge,
            value: TransitionValue::Integer(100),
        },
    ],
    sort: vec![SearchSort {
        field: "balance".into(),
        direction: SortDirection::Desc,
    }],
};

let search = projection.search(&verified_context, &request).await?;
let count = search.count().await?;
let ids = search.ids_page(0, 50).await?;
let page = search.page_fields(0, 50, &["name", "balance"]).await?;
let totals = search.integer_summary("balance").await?;
```

All query methods execute against the explicitly configured writer.
FieldSearch is an opaque read-only scope; it does not expose a SQL
builder, arbitrary column selection, relation join or raw expression.
The stored scope includes the revision at acquisition. Each statement
checks that revision and version, actor evidence and row lifecycle.
After a supported authorization write or release change, previously
loaded scopes produce empty results (including zero counts and empty
aggregate populations); acquire a fresh scope or load a current policy.
Grant and context expiry also remain effective at statement time.
No permission decision, aggregate or result row is cached.

## Security semantics

For every included row, the authorization population is the intersection
of its row policy and the independent field-read policy of **every**
field referenced by a filter or sort. Then apply all filters with AND.
A hidden field is excluded before considering its value in any returned
result, even for inequality, IS NULL/IS NOT NULL, sorting alone or a
matching literal substring. Hidden is not treated as database NULL.
A field declared without an Allow remains denied unless it has an
independent enabled permission Allow path, subject to Deny/Require.
All operators use native typed bound parameters. There is no client-
selected raw predicate, column expression, cast, regular expression or
subquery. Use this interface rather than accepting client filters into
AuthorizedQuery::narrow (trusted host-only composition).

count returns the number of matching field-authorized rows, not a count
over the original unfiltered row scope. Sort-only field guards are
included even for count, ensuring the same population as the page.
ids_page returns native IDs only, and page_fields reuses the normal
independent field projection implementation: each requested output
field has its own read check in the same writer statement. A projection-
only field does not restrict result membership and may appear as Hidden.
Visible(None) represents a readable SQL NULL. No hidden value is returned
to the adapter. Every sort key influencing page order is readable on
the included row; native ID ASC is the final deterministic tie-breaker.
PostgreSQL default NULL order applies (ASC NULLS LAST, DESC NULLS FIRST).
No rank or cursor derived from a hidden value is returned.

The integer aggregate adds the independent read guard for that specific
field even when it was not used for filtering or sorting. It returns:
- rows: all matching rows where the aggregate field is readable,
  including readable SQL NULL;
- non_null: number of readable non-NULL values;
- sum and average: PostgreSQL numeric results as decimal strings
  (no i64 overflow or float conversion; average uses PostgreSQL's
  numeric division precision);
- min and max: native i64.
Empty or all-NULL populations have absent numeric results, with counts
preserved. There is one aggregate statement, not multiple queries that
could observe different revisions/snapshots. A sum may exceed i64.
Use separate explicit permission and independent field guards for
reporting where application semantics require a narrower read interface.

This is protection against result-based inference from hidden values
through the supported operations. The returned population is allowed
to reveal that a field was readable, as a normal projection does.
Changing a hidden value while keeping row/field visibility and visible
data fixed cannot change filter matches, output order, projected values
or aggregates. If policies themselves depend on the hidden value, their
Allow/Deny decisions can disclose information about it; this is a policy
design concern. The package does not claim statistical privacy, general
noninterference, differential privacy, timing/physical side-channel
resistance, prevention of correlation across independent legitimate
queries, or protection against arbitrary trusted host SQL.

## Bounds and operator contract

- Up to 16 filters and 4 distinct sort columns; AND-only filters.
- Compare Eq/Ne on the exact native field kind; Lt/Le/Gt/Ge on bigint
  only. SQL NULL follows native three-valued comparison semantics.
- Contains on TEXT only, case-insensitive PostgreSQL literal substring.
  Native Laravel 0.1.5 escapes percent, underscore and backslash; not a
  caller-defined LIKE pattern. Text search is 1..256 UTF-8 bytes;
  text equality/inequality up to 1024 bytes. NUL rejected.
- Explicit IS NULL and IS NOT NULL on readable configured fields.
- Native sort for configured bigint, bool, UUID and text; no computed
  expressions, rank, random order, or external indexes.
- Offset 0..100000, limit 1..1000, projection 1..64 distinct names.
  ID tie-breaking is deterministic within a statement, not a stable
  snapshot across requests. Existing ID-only keyset APIs remain separate.
- Combined compiled statement capped at 32000 bindings and 2 MiB.
  Host must impose statement timeout, appropriate indexes, request rate
  and payload limits for its application. No full-table cost guarantee.

## Dynamic integration

```rust
let invoice = registry.load::<CustomObject>(
    boundary, "invoices", "read", 64,
).await?;
let request = SearchRequest {
    filters: vec![SearchFilter::Contains {
        field: "note".into(),
        text: "overdue".into(),
    }],
    sort: vec![],
};
let search = invoice.search(&verified_context, &request).await?;
let page = search.page_fields(0, 50, &["note", "total"]).await?;
```

Manifest-declared Read rules are the field guards. The exact logical
object discriminator, boundary, release, tenant and row policy (including
its enabled RBAC/ReBAC/GBAC paths) remain mandatory. A declared field with
no Read rules is not usable for filtering, sorting or aggregating data
unless independently permitted. Dynamic write rules never imply Read.
Host must keep backing schema and discriminator immutable as documented.
Static field permission catalogs and dynamic field rules use the shared
search executor; dynamic field-specific catalogs are still pending.

## Remaining work

Multi-field OR/global search, full-text/fuzzy/regex/vector search,
grouped/having/distinct aggregates, non-integer numeric types, sorted
keyset cursors, separately modeled search/sort/aggregate abilities,
query planning/cost budgets and statistical/timing defenses are not
implemented. No automatic external search provider, full report engine
or independent security audit. Dedicated query benchmarks and
multi-process stress testing remain open.

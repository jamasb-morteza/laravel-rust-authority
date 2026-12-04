# ADR 0021 — Transaction-branded authorized resource types

Accepted initial AUTH-F09 service/read slice. Use a host AbilityMarker
associated with Resource::Ability and checked at construction of an
AuthorizedPolicy. Issue an opaque, non-cloneable, invariant-lifetime
Authorized only to a higher-ranked async service callback with a fixed
return type. No constructor, serialization, raw builder/transaction or
unrestricted model. Exact principal/boundary/resource/release/revision
remain attached. Keep independent field rules immutable in configuration.

Use the same native PostgreSQL writer, shared boundary revision lock,
native shared domain row lock and live compiled predicate. Root READ
COMMITTED, trusted host verification, post-lock revalidation, statement-
time field reads and final row revalidation before commit. No revision
increment for a read scope. A supported revocation writer serializes
against the shared lock; expiry continues to apply during the scope.
No arbitrary trusted-service write semantics or claims that a borrow
replaces database authorization. Reuse existing protected mutation
and field modules. See AUTHORIZED-RESOURCE-TYPES.md for limitations.

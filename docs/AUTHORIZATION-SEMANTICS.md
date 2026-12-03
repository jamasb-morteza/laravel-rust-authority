# Authorization semantics

Mandatory configured boundary AND required typed attributes/identity shapes
AND at least one Allow AND no matching Deny AND all Require predicates.
Default deny. Missing/malformed referenced attributes fail closed even under
negation or constant folding. Rust evaluation may be Indeterminate; only
Allowed grants access. Database-backed facts are unresolved in row-only
evaluation; PostgreSQL is authoritative. Same validated Plan governs point
checks, row IDs, count, pagination and batch checks.

Standalone boundary has no tenant column. Tenant mode requires the verified
native tenant ID and declared column equality. No missing-tenant fallback.
Entity identity is full boundary + registered alias + native ID; same-ID
User/Contact or different ID kinds are distinct. Actor and principal are
separate concepts, currently only direct verified actor context supported.

Static ABAC may match typed literal/field/tenant comparisons and fixed-model,
morph pair or heterogeneous owner references. Explicit identity reference
must be from the same boundary. Host discriminator columns need exact binary
equality and registered type/ID shape. Fixed model comparison never treats
a different entity's equal scalar ID as ownership.

A mapped ability adds direct and role Allow paths and direct Deny. Missing
provisioned catalog fails closed even when a static Allow matches. Role
inheritance is a bounded DAG; immutable type eligibility must permit the
assigned and inherited roles. No implicit membership-to-role inheritance.
Optional relation key adds direct and transitive userset Allow path.
A userset is explicitly relation-qualified; direct typed entity has no
subject relation. No arbitrary relation expression or relationship Deny yet.

Opt-in grants add object-specific Allow/Deny for direct typed principals
or usersets. Multiple grants independent, explicit Deny overrides every
Allow path for the same resource/ability. Grant active iff revoked_at IS NULL
and starts_at <= statement_timestamp() and expires_at is NULL or greater than
statement_timestamp(). Half-open time window; no implicit grant-admin rights.
Expired Deny may restore another Allow. Revisioned explicit revocation is
irreversible. Entity removal revokes both recipient and resource grants.

VersionedPolicy requires a matching published version and live revision
fence; missing state is an error. Low-level static query refuses mapped
permission plans. Decisions/scopes do not prove later mutation rights.
Host must verify identity, membership, resource ownership/lifecycle and admin
authorization. Custom scope, mutation/transition proofs, delegated grants,
dynamic schemas and field-level policies remain future work.


Delegation is opt-in per ability and direct finite root grant. Descendants
require current valid ancestor grants and no direct or resource-grant Deny
against any ancestor. Principal-independent static Deny/Require apply to
the same resource; unsupported principal-sensitive mandatory restrictions
reject configuration. Revocation cascades; expiration is live and a Deny
may temporarily suspend descendants. See DELEGATION.md for lifecycle rules.

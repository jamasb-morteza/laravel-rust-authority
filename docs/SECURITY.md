# Security and trust boundary

Experimental pre-release, no independent security review. Do not deploy as
production authorization until applicable ROADMAP gates pass.

Host-owned trusted configuration: registry aliases, ID kinds, eligibility,
resource/table/field mappings, policy/catalog release, boundary and named
connection. Host must verify actor credentials, current membership, model
existence/status, tenant/resource ownership and authority to administer facts.
Never derive effective principal, role/permission keys, object references
or connection choice directly from client input. Registry resolution alone
does not authenticate or prove existence. Non-login entities can hold roles;
there is no unchecked impersonation API. No type alias reassignment or ID
reuse without transactional lifecycle cleanup.

Invariants: default deny; explicit deny; mandatory constraints and shape
checks; native bound expressions; no arbitrary policy SQL; boundary-qualified
FKs, complete typed principal keys; immutable type eligibility; bounded graph
cycle/depth checks; writer and same-statement revision fences; no cached
decisions. Use VersionedPolicy for mutable authorization. Low-level static
query has no revision proof. Host schema must enforce exact discriminator
equality and correct SQL field types. No implicit global mode in tenant apps.
No direct SQL writes to authorization facts or derived closure.

Trusted admin stores serialize mutations by boundary revision and transact
facts, graph closure and revision together. remove_entity allows atomic
host deletion and fact cleanup, but the host must prevent concurrent invalid
issuance/recreation and verify entity lifecycle. Grant windows use trusted
database wall clock. Ordinary authorization reads use the named writer
outside ambient transactions, including repeatable-read snapshots. The
revision fence is statement-level, not a mutation proof; writer routing
and pool capacity matter.
No external side effects inside transaction callbacks.

Implemented bounded lifecycle, dynamic schemas, field/mutation/transition
policies, delegation, optional distributed manifest caching, audit and
RLS are documented below. Outstanding: represented actor proof, additional
custom scopes and graph capacity limits, host verification and approval
integration, full provenance/retention, multi-host failure and scale,
coverage-guided fuzzing, independent review and release validation.
See THREAT-MODEL and ROADMAP. Never expose admin store APIs as raw HTTP CRUD.


MutationPolicy is a separate trusted configuration; only its typed patch
UPDATE path performs transaction-bound pre/post checks. It serializes
authorization state, locks the row, rechecks permission in the write
statement and rolls back on postcondition failure. It requires a trusted
current actor verifier on the same root transaction, host lifecycle and
lock discipline, unique resource keys per boundary and trusted triggers.
Grant expiration is evaluated at the write statement, not commit.
FieldReadPolicy intersects validated row and field predicates and projects
only the authorized column. A denied field is not returned as SQL NULL.
Static narrowing cannot widen a scope. Field inference via other host
queries, general transitions, admin proof and broader concurrency remain
unreviewed. See MUTATION-AND-FIELD-POLICIES.


Guarded role administration is available through RoleAdministration only.
It requires a current exact-role capability, current held-role state and
no direct Deny of an inherited permission, matching published policy
version and a same-transaction trusted host verifier. Self-change is
rejected; approval-only actors cannot initiate changes and required
approval must come from a distinct current actor with exact approval
authority. Host verifies actual independence, target lifecycle, contextual
attenuation and replay-resistant approval. The existing maintenance stores
remain privileged and must not be used by untrusted request handlers.
Static role exclusions apply to full effective role sets including closure
and are transactionally enforced on assignment, edge addition and exclusion
creation. No global numeric privilege rank or implicit administrator
override. See ADMINISTRATION.md for scope and outstanding security gates.


FactAdministration is a guarded typed command interface with separate
administrative policy, exact action and same-transaction verifier. Host
must prove actual administrative target scope and contextual attenuation,
indirect self-escalation and approval; this is not a general administrative
authority comparison. Delegation is bounded and explicitly enabled, checks
current issuer access and full active chain including ancestor Deny, and
requires principal-independent mandatory/deny static rules. Host lifecycle
and real identity independence remain trusted contracts. No bearer tokens
or one-time/usage-limited grants. See DELEGATION.md and ADMINISTRATION.md.


Durable audit is transaction-coupled. Only reviewed security-fact columns
are recorded, not host model values, arbitrary contexts or credentials.
Audit records contain sensitive pseudonymous identifiers and access facts;
restrict inspection and native event listeners to trusted internal
administration. Request-local correlation and maintenance attribution are
host-owned; protected actor and approval attribution come from verified
contexts. A failed operation leaves no committed success event. Separate
denial audit, retention and tamper-evident export remain pending. Database
owners and direct DDL/closure writes are trusted, not covered by the audit
trigger guarantee. Native relay is outside transactions with host durable
checkpoint/retry; revision fencing remains independent of event delivery.


Dynamic action SoD checks exact actor/resource history in the same mutation
transaction. Host must correctly bind immutable action semantics and use
the protected route for every relevant operation; unlabelled protected
mutations are rejected while any exclusion exists for that resource.
Tracked history is not automatically erased on deletion. Runtime logical
schemas cannot choose arbitrary SQL identifiers or remove object and
tenant constraints. The host supplies trusted storage mapping and immutable
published schema version; the read-only dynamic adapter deliberately does
not attach backing-table-wide permission catalogs. No claim of arbitrary
runtime DDL, full workflow/field policy or general schema administration.


Organizational relation predicates share authoritative ReBAC and revision
fencing. Target mappings use registered native IDs and type tags; missing
attributes fail closed. Require constraints never create Allow. Source and
destination assignment policies share one root writer transaction and release,
with exact generated patch, row locks, post-state and live target checks.
Host must keep general writable-field allowlists from bypassing assignment
and maintain target existence/status and membership under the same consistency
contract. Audit includes exact destination identity only, not host row values.


Native authorization now requires host-verified context evidence and active
actor generation, checked with PostgreSQL statement time on the writer.
Structural core contexts cannot execute native queries. Generation rotation
invalidates previously issued contexts, suspension disables acting and delegated
descendants, retirement is terminal with fact cleanup and native resource
fencing. Authentication method is a trusted host assertion, not credential
verification; never construct evidence or choose method/actor from request
claims. Host session/membership validity and revision discipline remain
mandatory. See IDENTITY-LIFECYCLE.md.


Runtime manifests are optional and bounded before AST construction.
Physical columns and typed ability slots resolve only through host-owned
Resource/DynamicResource contracts. Publish prepared manifests atomically
under expected-version and existing revision/audit locks; immutable
history cannot be rewritten by package operations. Current writer load
compares exact backing contract and recompiles, and queries are bound
to the exact boundary and release. Source and historical inspection are
privileged host configuration; never put credentials in manifests.


Typed transition constraints cannot create permission. Both proposed and
stored state are checked against the locked source in the authoritative
mutation transaction. Missing/NULL/invalid required attributes fail closed
across all branches. No source state supplied by client or snapshot values
exposed in audit. Host must route protected changes through correctly
configured policies and preserve security invariants in direct SQL and
deferred triggers. See STATE-TRANSITIONS.md.


Dynamic catalogs are release/object/ability-specific, not backing-table
wide. The host fixes the discriminator; catalog binding also adds the
mandatory object condition. Reserved generated permission and relation
names cannot be selected through ordinary static catalogs or relationship
fact operations. Dynamic fact changes enforce current release and target
row identity under writer locks, but caller authorization remains trusted
host maintenance. Explicit reset disables old Allows AND Denies; do not
use it as automatic retry. Plan impact and re-provisioning. No dynamic
delegation or cross-object relation export.


FieldProjection returns only row-authorized IDs and independently
field-authorized values in a common writer statement, with explicit
Hidden versus SQL NULL. No generic model materialization, untrusted
filter/sort or raw column exposure. Optional static field catalogs use
distinct row and field keys; delegation is rejected. Configured write
guards apply to every patched field on source and stored state and
fail the entire transaction. Dynamic fields resolve only published
logical names and retain boundary, release and discriminator checks.
Hosts must prevent alternate unguarded write/serialization paths,
trigger side effects on unrequested fields and inference through policy
visibility. See FIELD-AUTHORIZATION.md.

Transaction-branded Authorized service scopes (AUTH-F09) bind an exact
resource, ability marker, verified actor, boundary, release and revision
to a private non-cloneable borrow. They use shared revision and resource
locks with statement-time predicate/field checks and final row revalidation.
No raw builder or transaction accessor, detached proof or generic writes.
Only trusted read-only callbacks are supported; no irreversible effects or
competing authorization writes within the scope. Revocation writers
serialize under the existing boundary lock; grant/context expiry remains
live. See AUTHORIZED-RESOURCE-TYPES.md for full contract and limits.


Protected CRUD and bounded update/delete use exact native IDs and
tenant mapping, boundary-first revision lock and live compiled row
predicates. Creation requires an authorized anchor, stored-state and
input field policy; fixed anchor binding is optional and host mapping
must be sound. Delete retires identity and clears facts/descendants in
the same transaction. Batch postconditions are rechecked after all
updates. Single-use update proof requires successful consumption and
final postcondition. Host must supply fresh IDs, correct constraints,
safe domain triggers/cascades and current membership verification.
No dynamic CRUD, general cross-record invariant or deferred trigger
security guarantee. See PROTECTED-CRUD.md.


Dynamic permission retention is explicit and exact-source/contract only.
The opaque preview owns its snapshot and binds current revision; all
retained permission keys move atomically while ID, grant terms,
revocations, role/direct effects and terminal relations stay unchanged.
No implicit reset or resurrection of historical omitted/reset facts.
Guarded dynamic fact changes require the separate versioned anchor
policy, exact dynamic target/ability/action and live host verification.
Host owns indirect escalation, approval and scope. No automatic
semantic equivalence or guarded schema publication claim. See
DYNAMIC-PERMISSION-RETENTION.md.


Field-aware search/sort/count and integer aggregation intersect row
authorization with independent read guards for every influencing field.
No hidden-to-NULL filtering or caller-selected SQL. Sort-only guards
apply to count; aggregate guard applies to its own population. Redacted
pages share the same writer statement. Hidden-value result perturbation
is tested with unchanged visibility; no statistical privacy, timing or
arbitrary host-SQL guarantee. See FIELD-AWARE-SEARCH.md.


Distributed cache is optional and non-authoritative. The writer must
supply current version and manifest digest, and cached bytes must match
before local validation. Cache/lock outage falls back to the writer,
never to stale Allows. Ordinary reads bypass ambient transaction
snapshots; protected mutations remain transaction-bound. Durable
outbox lease/checkpoint is at-least-once and not a security dependency.
No exactly-once, stale-primary failover or timing/load guarantee.
See DISTRIBUTED-CONSISTENCY.md.


Authoritative diagnostic inspection and simulation are trusted operator
APIs, not request-facing authorization grants. They expose denial
reasons and permission path evidence only for exact in-boundary native
resources and live context/current release; dynamic object isolation
is mandatory. Reports can disclose denied-resource existence and
security policy details, so host must separately authorize and audit
the caller, never return them as public denials. Candidate rule impact
is same-fact only, not a publication preview or mutation proof.
See AUTHORIZATION-INSPECTOR.md.


Optional postgres-rls provides an explicit tenant/lifecycle/revision
barrier on configured public-schema ordinary tables with a dedicated
restricted runtime login. Bound transaction-local context and full
transaction ID prevent missing/stale context from authorizing rows.
Structural audit rejects unsafe role/table/policy state and fingerprint
drift. Custom settings are mutable by trusted SQL, so do not treat them
as credentials or protection from SQL injection. The raw tenant
transaction is not a row/field/mutation permission. authorized_ids
combines the native policy with RLS in the same transaction. Existing
APIs are not automatically wrapped. See POSTGRESQL-RLS.md.


Native console commands are disabled unless a trusted host opts in.
They are read-only but expose internal registry, role, release and
audit metadata; restrict OS/CLI access independently and do not
proxy commands into HTTP routes. Typed derives and extension traits
do not establish actor eligibility, bypass the existing verification
transaction or confer mutation rights. Native test assertions
propagate infrastructure errors and never fabricate authorization.
See DEVELOPER-EXPERIENCE.md.

GuardedOperator is the explicit request-facing diagnostic service seam.
It requires distinct configured row policies, validates the entire exact
request scope and independent approval where required, and commits the
operator audit before returning reports. Host verification of exact
approval evidence and real-person independence remains mandatory. Raw
inspection and audit readers remain trusted-only. See GUARDED-OPERATORS.md.


Configured role/fact services support exact single-use approval tickets
and PublicationAdministration requires them. Issuance/consumption use
live independent actors, exact typed command digest, same boundary/version/
reviewed revision, bounded database-clock expiry and existing audit locks.
Intervening revision invalidates every prior ticket. Failed mutations
roll consumption back; terminal state cannot be rewritten by ordinary
SQL. Host verifies real-person independence, exact scope and deployed
static artifact identity. Raw privileged maintenance and database owner
remain trusted. Durable diagnostic-read approvals and protected role definitions
are available through configured guarded services; see FINAL-WORKFLOWS.md.
Host evidence remains mandatory. Independent security review remains a
release gate.


Protected administrative capability provisioning uses separate row
policies and durable approval for exact role mode grant/revoke.
The package cannot detect arbitrary database rollback from its restored
state alone. Keep traffic fenced during recovery, compare an independent
latest-known-good checkpoint and reconcile host/WAL/authorization facts
and external effects before promotion; see RECOVERY.md.

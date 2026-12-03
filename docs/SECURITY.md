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
database wall clock. READ COMMITTED stale-scope fence is statement-level,
not a mutation proof; transaction isolation and pool routing matter.
No external side effects inside transaction callbacks.

Outstanding: host lifecycle and represented actor proof, custom scopes,
dynamic schemas, field/mutation/transition policies, delegation, relation
schema and graph capacity controls, distributed cache, audit, RLS,
property/fuzz/stress/benchmark, independent review and release validation.
See THREAT-MODEL and ROADMAP. Never expose admin store APIs as raw HTTP CRUD.

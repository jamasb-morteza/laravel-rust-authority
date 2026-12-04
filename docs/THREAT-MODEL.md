# Threat model
Untrusted HTTP data, tenant IDs, resource IDs, policies, cached state and queued
messages are adversarial. Trusted application constructs context from verified
membership. Cross-tenant access: mandatory predicate. SQL injection: identifier
validation and bound values. Missing attributes: fail closed. Future gates:
revocation races, stale cache, graph explosion, confused deputy, field inference,
policy injection, self-escalation, delegated token replay, TOCTOU, pool context leak.


RBAC-specific threats: cross-tenant role attachment, forged principal keys,
privilege escalation through role administration, stale role caches, direct
Deny bypass, permission-key semantic reuse, and N+1/post-filter mistakes.
Mitigations implemented: type-tagged tenant/principal keys, tenant-qualified
composite foreign keys, tenant/principal/resource/permission predicates in
correlated EXISTS queries, immutable validated permission catalogs, Deny
precedence, and transactional revision fencing. The host must still validate
administrator privileges and target membership. Permission keys are static
trusted configuration, never request-controlled. Role hierarchy uses
tenant-serialized graph mutations, cycle detection, a 16-edge depth limit,
composite tenant foreign keys and a closure table rebuilt transactionally on
edge/role removal. The authorization hot path does not recursively traverse
the graph. Direct SQL writes outside RbacStore remain a privileged threat;
the rebuild detects cycles/depth violations and fails closed. Bounded delegation, expiration and optional digest-verified manifest caching are implemented; independent and multi-host review remains required.

ReBAC-specific threats include forged endpoint ownership, relation confusion,
stale ID reuse, cross-tenant graph edges and corrupted derived closure.
Mitigations include tenant-bound references, tenant-scoped SQL predicates,
native typed IDs, static ability-to-relation mapping, DAG cycle/depth checks,
revision-serialized mutations and atomic closure rebuilding. Actual domain
existence, membership and relation semantics remain host responsibilities.
Large-graph write amplification and graph capacity limits require further
testing and design.

GBAC threats include overbroad issuance, stale or foreign IDs, grant-specific
Deny bypass, application-clock skew, stale decision caching, expiry-boundary
errors, and resurrection of revoked grants. Mitigations: typed target IDs,
tenant-qualified permission FK, native object correlation, explicit Deny
precedence, statement-time validity, one-way revisioned revocation and no
decision caching. Host administration checks and lifecycle cleanup are
mandatory; database clock correctness is trusted. Bounded delegation provenance, revision audit and transactional lifecycle
cleanup are implemented; scale and independent review remain outstanding.


Polymorphic identity threats (AUTH-B09): equal-ID collisions across model
types, alias reassignment, forged effective principal, implicit team-role
inheritance, role eligibility bypass via parent roles, stale entity IDs,
cache cross-type leakage, and incorrect legacy namespace mapping. Required
mitigations are full typed tenant identity, stable registered aliases,
verified actor/subject binding, explicit eligibility and graph semantics,
revisioned lifecycle, versioned migration and cross-model tests. The current implementation uses these boundaries and has regression tests;
they are not independent security guarantees.


Optional tenancy threats (AUTH-B10): missing context interpreted as global,
dummy tenant collisions, ambiguous scope inheritance, mode confusion,
cross-application cache leakage, unverified tenant selection and wrong
connection routing. Required mitigations: explicit trusted mode/boundary,
no fallback, validated ownership mappings, complete boundary-aware keys,
verified connection/transaction routing and coordinated forward migration.
Standalone resources need no tenant column. The current implementation uses explicit boundary modes and registered
connection routing; actual host membership and storage correctness remain
trusted requirements.


## Operator and release threats

GuardedOperator uses separate scoped administrative row policies and
independent approval for candidate diagnostics. Locks serialize with
revisioned changes; audit commits before disclosure and explicit denials
omit target identities. Raw inspectors/audit readers and DB owner remain
trusted; approval evidence, replay prevention and cross-alias independence
are host responsibilities. No global impersonation or policy publication
authority is implied.

Generated policy/SQL tests, bounded parser mutation fuzzing, disposable
fault/stress and a forward migration fixture provide regression evidence.
They do not prove security. Dependency advisory matching is a dated
screening; independent review, optimized/large/soak workloads, multi-host
failover, actual MSRV/platform matrix and full license/provenance checks
remain release gates. See RELEASE-GATES.md.

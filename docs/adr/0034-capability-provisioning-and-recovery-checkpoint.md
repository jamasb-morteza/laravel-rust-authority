# ADR 0034 — Capability provisioning and restore checkpoint

Extend the existing exact-role administration fact with a protected
CapabilityAdministration service (fixed grant-mode replacement or
revoke) backed by two separately configured row policies and the existing
durable approval contract. Share the effective-role/no-direct-Deny
eligibility predicate with RoleAdministration and the existing native
capability executor with trusted bootstrap. Both provisioning participants
must be unaffected by effective membership of the role and distinct
from the recipient. Grant requires active enrolled recipient and current
eligible role; revocation also works after suspension/role loss. Audit
target and approver, fact, revision and ticket commit together. Do not
infer provisioning capability from ordinary role administration.

A stale database can resurrect authorization state, including terminal
read approvals that did not bump revision. Add an offline exact
data/sequence checkpoint independent of the backup and require explicit
host admission/reconciliation. Capture only with quiesced trusted
writers, keep latest authenticated checkpoint off-DB, verify isolated
restore and reject mismatch/errors. No automatic promotion, repair,
distributed fencing or schema/host-state attestation. Validate real
custom-format dump/restore and same-revision rollback detection on a
disposable PostgreSQL cluster. See CAPABILITY-ADMINISTRATION.md and
RECOVERY.md.

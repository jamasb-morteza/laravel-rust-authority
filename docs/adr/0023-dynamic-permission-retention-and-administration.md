# ADR 0023 — Explicit dynamic permission retention and administration

Accept conservative release-to-release retention. Prepare a complete
snapshot, require all current permission-bearing manifests to have
byte-identical source and backing contract, take a shared revision lock
for the inventory, and consume the exact opaque preview under the root
writer revision transaction. Reject any intervening revision and
incomplete mapping. New definitions get new IDs; retained definitions
are re-keyed in place to the new version. Preserve all fact row and
grant IDs, Allows and Denies, original validity and revocation, terminal
relation names and closure. Old manifests stay immutable; audit records
the permission key transition. Explicit reset continues to deactivate
both effects; removed/reset facts cannot be revived by same-name
republication. No automatic remapping or semantic equivalence claim.

Guard dynamic administrative commands with separately configured
versioned administrative policy, one loaded logical ability, exact
action and verified boundary. Lock anchor and record-specific target,
revalidate live scope, require trusted host verifier and reject direct
self changes/effective role edits/self grant revocation. Reuse shared
fact executor and exact permission/target checks. Host still owns
scope, indirect escalation, approval and lifecycle verification.
No new migration/table/dependency. See DYNAMIC-PERMISSION-RETENTION.md.

# ADR 0031 — Guarded operator diagnostics

Keep the existing native inspector and manifest compiler as the only
diagnostic implementation. Add an explicit fixed workflow configuration
for one action, resource policy, separate operator policy and optional
approval policy. Simulation and impact require independent approval;
verify the exact subject, candidate and IDs through trusted host code.
Guard every requested row with current writer policies, and enforce
distinct approval identity from operator and subject. Impact exposes
only counts. Do not create impersonation or reusable permits.

Use a root READ COMMITTED transaction, lock the active boundary revision
and authorized domain rows, run the same inspector in that transaction,
and recheck live guards before disclosure. No separate authorization
engine, cached authorization decision or read-triggered revision update.
Insert a separate bounded append-only audit record in the same transaction
and disclose only after commit. Denied records omit target/subject/
approver identities. Audit storage failure fails closed. Keep host
approval evidence, real-person independence and authorization of audit
readers explicit; the package does not implement approval tickets or
change existing administrative mutation contracts. See GUARDED-OPERATORS.md.

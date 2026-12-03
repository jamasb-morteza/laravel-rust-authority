# Record-level dynamic separation of duties

Initial AUTH-E10 action-history slice, in addition to static role exclusions
and role-administration approval modes. Two configured workflow actions
cannot both be successfully performed by the same actor on the same record.

~~~rust
let duties = authority.duties::<Invoice>()?;
let prepare = DutyAction::new("prepare")?;
let approve = DutyAction::new("approve")?;
duties.exclude(boundary, &prepare, &approve).await?;

// Host chooses the label and appropriate ability/pre/post rules, not client.
let prepare_policy = prepare_policy.with_duty(prepare);
let approve_policy = approve_policy.with_duty(approve);
~~~

DutyAction is an owned validated stable action label. The trusted host binds
it immutably to MutationPolicy; the patch cannot select it. Labels are
semantic workflow actions, not inferred from a field name or numeric role
rank. Policies must enforce the actual operation and transition. Exclusion
pairs are symmetric, boundary/resource-type qualified and persisted in
authority_duty_conflicts. A self pair is invalid. All mutation policies for
a resource with any active exclusion must have a host-configured duty label;
an unlabelled protected mutation fails closed. With no exclusions, the
existing unlabeled mutation contract remains valid.

## Enforcement and history

In the same root writer transaction and serialized boundary revision
discipline as MutationPolicy, after authorized row locking, check any
conflicting committed actor action for the exact resource ID. Only after
the successful UPDATE and postcondition write the duty fact. A failed
verification, precondition, conflict, postcondition or audit write rolls
back everything. Concurrent conflicting actions serialize; the second
cannot succeed if the first commits. The ordinary authorization and
post-state policy still applies; a duty label is not an Allow.

History key is full boundary + resource alias + native typed ID + actor
alias + native typed ID + action. History records first and last successful
revision with FK to durable audit; repeated actions update last_revision
and audit snapshots. History does not depend on continued role membership.
User and Contact with the same ID are distinct, as are tenant-local IDs.
Identity and resource deletion do not erase history: reusing an ID retains
its duty restrictions conservatively. The host must not reuse stable
identity/resource keys across unrelated lifetimes or action semantics.

Trusted DutyStore::exclude checks already tracked history and rejects a
new rule if a conflicting pair already occurred. remove_exclusion removes
the restriction, not history. performed reads the writer and reports
historical execution only, not authorization. These are privileged
configuration/inspection methods; do not expose directly to requests.

## Trust boundary and limitations

Configure tracked actions before using them in the host workflow. Only
labelled successful protected MutationPolicy updates are recorded. The
package cannot reconstruct untracked historical actions, detect an
incorrectly labelled trusted policy, or constrain direct host SQL and other
unintegrated business operations. Host must not switch off tracking for an
established workflow. Both actors must be independently verified by the
host; aliases controlled by one real person are not automatically linked.
This is lifetime record-level pairwise SoD, not a workflow instance/time
window reset, arbitrary role/action cardinality, per-operation approval
engine, or a full transition language. No general create/delete/bulk
operation support yet. Audit retention must preserve security-relevant
duty history. Large-history performance and independent review remain open.

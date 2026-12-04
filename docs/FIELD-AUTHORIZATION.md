# Independent field authorization (AUTH-F03 / D08)

The package separates row access from read and write access to individual
fields. A row Allow never automatically authorizes a field. All guards
compile through the existing validated authorization IR and native
PostgreSQL builder. No second evaluator, dependency, or schema.

## Static projection

~~~rust
let projection = FieldProjection::new(
    contact_read_policy,
    vec![
        FieldRule::new(name, vec![
            Rule::allow(Ability::View, TypedExpr::always()),
        ])?,
        FieldRule::new(phone, vec![
            Rule::allow(Ability::View, owner.eq_principal_of::<User>()),
        ])?,
    ],
)?;

let row = projection.read(&context, contact_id).await?;
let page = projection.page(&context, after_id, 100).await?;
~~~

The example assumes host-defined Contact resource, User EntityModel and
typed fields/ability. Each result contains native ID and a map of exactly
the configured field names. Missing/row-denied returns None or omits the
row. FieldVisibility::Hidden is distinct from Visible(None) (authorized
SQL NULL) and Visible(Some(TransitionValue)) (native bigint, UUID,
boolean or owned text). This owned scalar is shared with state
transition snapshots. The single-field typed FieldReadPolicy remains
available and uses the same field guard implementation.

The outer keyset page contains only authorized IDs. For each field,
native correlated scalar subqueries select a presence flag and the
value only where both row and independent field conditions hold.
They share the same writer statement, snapshot, context/expiry and
revision fences; forbidden values are not returned to the adapter.
There is one query to load the authoritative policy revision and one
projection statement, not an N+1 query loop. Up to 64 fields and 1000
rows; compiled projection statement capped at 32,000 bindings and
2 MiB SQL. Actual query cost depends on policy and indexes; profile
large pages. Host owns unique native IDs per boundary, column types,
text equality and domain value size limits. Use bounded pages.

Explicit field Deny and Require still constrain Allow; absence of an
Allow denies. Hidden is a redaction marker, not a null database value.
Host serialization must preserve the distinction or omit hidden keys.
Do not expose a generic row model serializer, arbitrary filtering,
sorting or aggregation of hidden fields through another route. Visibility
itself may reveal that a policy condition is true, so the host must
consider inference when defining row and field rules.

## Independent static permission catalogs

~~~rust
let phone_read = PermissionCatalog::<Contact>::new(vec![
    Permission::new(Ability::View, "contacts.field.phone.read"),
])?;

authority.rbac(phone_read.clone()).provision(boundary).await?;

let rule = FieldRule::new(phone, vec![])?
    .with_permissions(phone_read)?;
~~~

The same role/direct permission stores provision and administer these
stable keys. Optional relationships and grants use the existing shared
compiler; this slice exercises direct field permission allow/deny and
relies on the same supported permission paths. Delegated field catalogs
and dynamic catalogs are rejected. The catalog must map the owning row
policy's ability and must not reuse its permission key. Use separate
stable keys (and relation names when needed) for different fields/modes
unless sharing is an explicitly trusted policy decision. An empty
static rule set with a permission catalog permits only a valid catalog
Allow path. Missing provisioned catalog, direct Deny and enabled grant
Deny fail closed. Field permissions alone never authorize the row.
Static host provisioning and administration rules still apply.

## Protected writes

~~~rust
let mutation = MutationPolicy::new(
    contact_update_policy,
    &["name", "phone"],
    TypedExpr::always(),
)?.with_field_rules(vec![
    FieldRule::new(name, vec![
        Rule::allow(Ability::Update, TypedExpr::always()),
    ])?,
    FieldRule::new(phone, vec![
        Rule::allow(Ability::Update, locked.eq(false)),
    ])?,
])?;
~~~

with_field_rules is opt-in for existing static MutationPolicy usage.
Once configured, every allowlisted writable column must have exactly
one guard and the configuration cannot be overwritten. Guards may
include independent static permission catalogs. All fields actually
present in the patch must satisfy their guards on the locked pre-state
and again in the actual stored post-state. The guards participate in
the existing SELECT FOR UPDATE, UPDATE predicate and post-state
check, including live context, revision, row authorization, postcondition,
transition, target and duty checks as applicable. A rejected field rejects
the entire patch; no partial success, raw column names or SQL values.
If an intended state transition would make a guard false in the final
state, it is deliberately rejected; choose an appropriate guard/transition
rather than weakening the checks. The host must configure every sensitive
write route consistently and trust database triggers not to mutate
unrequested security-relevant fields. Audit contains existing metadata,
not field values.

## Dynamic fields

Use the optional dynamic-policy feature and immutable manifest registry.
Read/write rules are declared independently for a logical ability and
logical field. All rules are validated at preparation, including other
abilities and modes, using the existing DynamicSchema compiler. The
parser's rule count includes row and field rules (max 256 total) and
its existing byte/node/depth limits still apply. Read and Write use
allow, deny and require with the existing expressions.

~~~text
object invoices discriminator object_kind;
field total integer number_slot;
field note text text_slot;
field closed boolean locked;

ability read view;
ability edit update;
permission read;
permission edit;

read_field read total allow when true;
read_field read note allow when closed == false;
read_field read note deny when total >= 500;

write_field edit note allow when closed == false;
write_field edit total allow when closed == false;
write_field edit total require when total <= 400;
~~~

These rules are additional to the row ability, including its enabled
RBAC/ReBAC/GBAC paths and ABAC restrictions. A declared field without
Read rules is hidden. No write rule means the field cannot be selected
as writable. Read and Write declarations do not imply each other.

~~~rust
let invoice = registry.load::<CustomObject>(
    boundary, "invoices", "read", 128,
).await?;
let row = invoice.read_fields(
    &context, invoice_id, &["total", "note", "closed"],
).await?;

let edit = registry.load::<CustomObject>(
    boundary, "invoices", "edit", 128,
).await?.into_mutation(&["total", "note"])?;

edit.update(
    &context,
    invoice_id,
    vec![("note".to_owned(), DynamicValue::Text("updated".into()))],
    verify_current_actor,
).await?;
~~~

read_fields/page_fields accept only declared logical names and reject
duplicates or unknown fields. into_mutation consumes a loaded policy
and selects a bounded trusted set of writable logical fields; the
result owns the boundary and release. A caller submits logical names
and native typed DynamicValue, not physical column names. Unknown,
unconfigured, duplicated or type-invalid patch keys fail before UPDATE.
ID, tenant and object discriminator cannot be mapped as fields. The
compiler adds mandatory object discrimination to the field rules, so
the post-state write check also rejects a trigger that changes object
type. DynamicFieldMutation can attach a trusted DutyAction and uses
the same MutationPolicy writer transaction and host actor verifier.
No native inner policy, unprotected builder or detached token is exposed.

## Limits

This is bounded static and dynamic projection/redaction and single-row
guarded UPDATE. Static field-level catalogs exist; dynamic field-specific
RBAC/ReBAC/GBAC catalogs, delegated field grants, masks beyond Hidden,
nullable writes, field-specific audit events and advanced dynamic
create/delete/bulk remain open. Bounded field-aware search, sorting,
count and integer aggregates use the same read guards; see
FIELD-AWARE-SEARCH.md. Static guarded CRUD is in PROTECTED-CRUD.md.
Row ability or host maintenance is never itself a field access proof.
No full domain-record serialization or universal field registration
requirement. Hosts still own safe configuration, field and object
semantics, session/membership verification, trusted trigger discipline
and publication. Dedicated projection benchmarks and independent
security review remain pending.

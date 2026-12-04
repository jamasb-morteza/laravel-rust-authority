# ADR 0019 — Dynamic object permission namespaces

Accepted initial execution slice. Reuse PermissionCatalog, PermissionCheck,
RelationshipCheck and existing role/direct permission, relationship and
resource grant repositories. Runtime keys are owned; reserve dynamic.
permission and dynamic- terminal relation prefixes. Namespace dynamic
facts by boundary, backing resource, release, object and logical ability.
Manifest publication provisions explicitly declared permissions in the
same audited transaction. Generated relation IDs are tied to the exact
permission entry; they are not ordinary graph source usersets. No
dynamic delegation.

DynamicResource fixes a single immutable discriminator; every manifest
and catalog enforces it. The exact backing contract includes the
discriminator (manifest2). Native static policy and maintenance routes
reject dynamic catalogs. Dynamic policy binding independently intersects
the discriminator. Trusted dynamic fact changes require the active
release and, for record-specific facts, lock the exact native object
row and boundary; existing subject checks, role hierarchy, closure,
grant validity, Deny and revision fences remain authoritative.

Use release-local facts rather than silently reusing permissions on
changed or recreated logical definitions. Replacement of a permission-
enabled release requires explicit publish_reset_permissions; old Allows
AND Denies become inert. Host authorizes and assesses that policy change.
Atomic fact migration and impact preview remain future work; no claim
of preservation across releases. Historical fact compaction, guarded
dynamic administration, dynamic field/mutation policies and independent
review remain pending. No extra dependency or new persistence table.


Superseded in part by ADR 0023: conservative explicit retention for
byte-identical permission-bearing manifests and guarded dynamic fact
administration are now available. Reset remains explicit; no automatic
semantic remapping.

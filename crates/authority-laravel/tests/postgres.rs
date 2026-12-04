use authority_core::*;
use authority_laravel::{
    Authority, AuthorityServiceProvider, FieldReadPolicy, GrantStore, GrantTerms, MutationPatch,
    MutationPolicy, RbacStore, RelationshipStore, RelationshipSubject, RoleId, VersionedPolicy,
};
use laravel::testing::MakesConsoleRequests;
use laravel::{
    Application,
    auth::{Access, Authenticatable, Authorizable, RememberToken, policy},
    config::{Env, database::ConnectionConfig},
    db,
    hash::PasswordHash,
};

struct UuidUserModel;
impl EntityModel for UuidUserModel {
    type Id = Uuid;
    const ALIAS: &'static str = "uuid_user";
}

fn boundary(id: impl Into<SecurityId>) -> AuthorizationBoundary {
    let id = id.into();
    BoundaryConfig::new("default_app", "primary", BoundaryMode::Tenant(id.kind()))
        .unwrap()
        .resolve(Some(id))
        .unwrap()
}
fn fixture_registry(b: AuthorizationBoundary) -> IdentityRegistry {
    let mode = b
        .tenant()
        .map(|id| BoundaryMode::Tenant(id.kind()))
        .unwrap_or(BoundaryMode::Standalone);
    let config = BoundaryConfig::new(b.application(), b.storage(), mode).unwrap();
    let mut entries = vec![
        EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
        EntityType {
            alias: "contact",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
        EntityType {
            alias: "uuid_user",
            id_kind: IdKind::Uuid,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
    ];
    for (alias, id_kind) in [
        ("authority_test_files", IdKind::BigInt),
        ("authority_test_composite_files", IdKind::BigInt),
        ("authority_test_workflow", IdKind::BigInt),
        ("authority_test_assignments", IdKind::BigInt),
        ("standalone_assignment", IdKind::Uuid),
        ("authority_test_custom_objects", IdKind::BigInt),
        ("authority_test_custom_standalone", IdKind::Uuid),
        ("authority_test_deals", IdKind::Uuid),
        ("documents", IdKind::BigInt),
        ("team", IdKind::BigInt),
        ("workspace", IdKind::Uuid),
        ("folder", IdKind::BigInt),
        ("depth_node", IdKind::BigInt),
        ("race_node", IdKind::BigInt),
        ("group", IdKind::BigInt),
        ("grant_team", IdKind::BigInt),
        ("grant_group", IdKind::Uuid),
    ] {
        entries.push(EntityType {
            alias,
            id_kind,
            eligibility: EntityEligibility {
                resource: true,
                relationship_node: true,
                ..Default::default()
            },
        });
    }
    IdentityRegistry::new(config, entries).unwrap()
}
fn entity(b: AuthorizationBoundary, alias: &str, id: impl Into<SecurityId>) -> EntityIdentity {
    fixture_registry(b).resolve(b, alias, id.into()).unwrap()
}
fn principal(b: AuthorizationBoundary, id: impl Into<SecurityId>) -> EntityIdentity {
    let id = id.into();
    let alias = match id.kind() {
        IdKind::BigInt => "user",
        IdKind::Uuid => "uuid_user",
    };
    entity(b, alias, id)
}
fn resource<R: Resource>(b: AuthorizationBoundary, id: ResourceId<R>) -> EntityIdentity {
    entity(
        b,
        R::AUTHORITY_KEY,
        SecurityId::from_identifier(id.value()).unwrap(),
    )
}
async fn fixture_context(
    authority: &Authority,
    identity: EntityIdentity,
) -> laravel::Result<AuthorizationContext> {
    let store = authority.identities();
    let verify = async |_: &mut db::AnyTransaction<'_>, _: EntityIdentity| Ok(true);
    // Disposable fixture only: explicit bootstrap of newly encountered
    // actors. Never use this helper as a production authentication adapter.
    if let Ok(context) = store
        .verify_context(identity, AuthenticationMethod::Mfa, 900, verify)
        .await
    {
        return Ok(context);
    }
    store.enroll_actor(identity, verify).await?;
    store
        .verify_context(identity, AuthenticationMethod::Mfa, 900, verify)
        .await
}
async fn verified_context(
    b: AuthorizationBoundary,
    identity: EntityIdentity,
) -> laravel::Result<AuthorizationContext> {
    assert_eq!(b, identity.boundary());
    fixture_context(&authority_for(b), identity).await
}
fn authority_for(b: AuthorizationBoundary) -> Authority {
    Authority::new(fixture_registry(b), "authority_test").unwrap()
}
fn bigint_authority() -> Authority {
    authority_for(boundary(1_i64))
}
fn uuid_authority() -> Authority {
    authority_for(boundary(Uuid::from_u128(1)))
}
async fn initialize(b: AuthorizationBoundary, version: i64) -> laravel::Result<()> {
    authority_for(b).revisions().initialize(b, version).await
}

#[derive(Clone, Debug, Authenticatable)]
struct Member {
    id: u64,
    tenant_id: i64,
    password: Option<PasswordHash>,
    remember_token: Option<RememberToken>,
}
struct File {
    id: i64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
    Update,
}
impl Resource for File {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_files";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

fn rules() -> Vec<Rule<File>> {
    vec![
        Rule {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Eq("owner_id", Operand::PrincipalOf("user", Kind::Integer)),
        },
        Rule {
            ability: Ability::View,
            effect: Effect::Deny,
            when: Expr::Eq("locked", Operand::Literal(Value::Boolean(true))),
        },
    ]
}
struct StandaloneDocument;
impl Resource for StandaloneDocument {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_documents";
    const AUTHORITY_KEY: &'static str = "documents";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_type",
            kind: Kind::Text,
        },
        Field {
            name: "owner_id_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id_uuid",
            kind: Kind::Uuid,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
const DOCUMENT_OWNER: TypedIdentityField<StandaloneDocument> =
    TypedIdentityField::new("owner_type", "owner_id_bigint", "owner_id_uuid");

async fn standalone_identity_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "CREATE TABLE authority_test_documents (
            id BIGINT PRIMARY KEY,
            owner_type TEXT NOT NULL,
            owner_id_bigint BIGINT NULL,
            owner_id_uuid UUID NULL,
            locked BOOLEAN NOT NULL,
            CHECK (
                (owner_id_bigint IS NOT NULL AND owner_id_uuid IS NULL)
                OR (owner_id_bigint IS NULL AND owner_id_uuid IS NOT NULL)
            )
        )",
    )
    .statement()
    .await?;
    conn.query(
        "INSERT INTO authority_test_documents
            (id, owner_type, owner_id_bigint, owner_id_uuid, locked)
         VALUES
            (1, 'user', 42, NULL, false),
            (2, 'contact', 42, NULL, false),
            (3, 'user', 43, NULL, false),
            (4, 'user', 42, NULL, true),
            (5, 'service_account', NULL, '00000000-0000-0000-0000-00000000002a', false),
            (6, 'user', NULL, '00000000-0000-0000-0000-00000000002a', false)",
    )
    .statement()
    .await?;

    let config = BoundaryConfig::new("authority_demo", "primary", BoundaryMode::Standalone)
        .map_err(|_| laravel::abort_with(500, "Invalid standalone boundary fixture"))?;
    let registry = IdentityRegistry::new(
        config,
        vec![
            EntityType {
                alias: "user",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    actor: true,
                    principal: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "contact",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    actor: true,
                    principal: true,
                    resource: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "service_account",
                id_kind: IdKind::Uuid,
                eligibility: EntityEligibility {
                    actor: true,
                    principal: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "documents",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    resource: true,
                    relationship_node: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "team",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    principal: true,
                    relationship_node: true,
                    ..Default::default()
                },
            },
        ],
    )
    .map_err(|_| laravel::abort_with(500, "Invalid identity registry fixture"))?;
    let boundary = config
        .resolve(None)
        .map_err(|_| laravel::abort_with(500, "Invalid standalone boundary"))?;
    let authority = Authority::new(registry.clone(), "authority_test")?;
    let actor = registry
        .resolve(boundary, "user", 42_i64.into())
        .map_err(|_| laravel::abort_with(500, "Invalid actor identity"))?;
    authority.revisions().initialize(boundary, 1).await?;
    let context = fixture_context(&authority, actor).await?;

    let policy = ValidatedPolicy::new(vec![
        Rule::allow(Ability::View, DOCUMENT_OWNER.eq_principal()),
        Rule::deny(
            Ability::View,
            TypedField::<StandaloneDocument, bool>::new("locked").eq(true),
        ),
    ])
    .map_err(|_| laravel::abort_with(500, "Invalid standalone policy"))?;
    let plan = policy
        .bind_authorization(&context, Ability::View)
        .map_err(|_| laravel::abort_with(500, "Unable to bind standalone policy"))?;
    let scope = authority.query(&plan)?;
    assert_eq!(scope.ids_after(None, 100).await?, vec![1]);
    assert_eq!(scope.count().await?, 1);

    // A UUID-backed principal can use the same resource schema and compiler.
    let service_actor = registry
        .resolve(boundary, "service_account", Uuid::from_u128(42).into())
        .map_err(|_| laravel::abort_with(500, "Invalid UUID actor identity"))?;
    let service_context = fixture_context(&authority, service_actor).await?;
    let service_plan = policy
        .bind_authorization(&service_context, Ability::View)
        .map_err(|_| laravel::abort_with(500, "Unable to bind UUID principal"))?;
    let service_scope = authority.query(&service_plan)?;
    assert_eq!(service_scope.ids_after(None, 100).await?, vec![5]);

    // Same scalar ID, different registered model: Contact:42 is not User:42.
    let contact = registry
        .resolve(boundary, "contact", 42_i64.into())
        .map_err(|_| laravel::abort_with(500, "Invalid contact identity"))?;
    let contact_policy = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        DOCUMENT_OWNER.eq_identity(contact),
    )])
    .map_err(|_| laravel::abort_with(500, "Invalid contact policy"))?;
    let contact_plan = contact_policy
        .bind_authorization(&context, Ability::View)
        .map_err(|_| laravel::abort_with(500, "Unable to bind contact policy"))?;
    let contact_scope = authority.query(&contact_plan)?;
    assert_eq!(contact_scope.ids_after(None, 100).await?, vec![2]);

    for (id, expected) in [
        (1_i64, true),
        (2, false),
        (3, false),
        (4, false),
        (5, false),
        (6, false),
    ] {
        assert_eq!(
            scope.contains(ResourceId::new(id)).await?,
            expected,
            "unexpected authorization result for document {id}"
        );
    }

    let tenant_column: bool = db::query!(
        conn,
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = 'authority_test_documents'
              AND column_name = 'tenant_id'
        )"
    )
    .scalar::<bool>()
    .await?
    .unwrap_or(true);
    assert!(
        !tenant_column,
        "standalone resource must not require tenant_id"
    );

    let mut row = Row::from([
        ("id", Value::Integer(1)),
        ("owner_type", Value::Text("user")),
        ("owner_id_bigint", Value::Integer(42)),
        ("locked", Value::Boolean(false)),
    ]);
    assert!(plan.check(&row).allowed());
    row.insert("owner_type", Value::Text("contact"));
    assert!(!plan.check(&row).allowed());
    // The same standalone resource uses every persisted model and the revision fence.
    let catalog = PermissionCatalog::<StandaloneDocument>::new(vec![
        Permission::new(Ability::View, "documents.view")
            .with_grants()
            .with_relation("viewer"),
    ])
    .unwrap();
    let rbac = RbacStore::new(authority.clone(), catalog.clone());
    rbac.provision(boundary).await?;
    let policy = VersionedPolicy::with_permissions(
        authority.clone(),
        1,
        Ability::View,
        vec![
            Rule::allow(Ability::View, DOCUMENT_OWNER.eq_principal()),
            Rule::deny(
                Ability::View,
                TypedField::<StandaloneDocument, bool>::new("locked").eq(true),
            ),
        ],
        catalog.clone(),
        8,
    )?;
    let contact_context = fixture_context(&authority, contact).await?;
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    assert_eq!(
        policy
            .query(&contact_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![2]
    );
    let restricted = rbac
        .create_role_for_types(boundary, "contacts_only", &["contact"])
        .await?;
    let role = rbac.create_role(boundary, "reader").await?;
    assert!(rbac.assign_role(boundary, actor, restricted).await.is_err());
    assert!(rbac.inherit_role(boundary, role, restricted).await.is_err());
    rbac.inherit_role(boundary, restricted, role).await?;
    rbac.assign_role(boundary, contact, restricted).await?;
    rbac.revoke_role(boundary, contact, restricted).await?;
    assert!(
        rbac.create_role_for_types(boundary, "invalid_type", &["documents"])
            .await
            .is_err()
    );
    rbac.grant_role_permission(boundary, role, Ability::View)
        .await?;
    rbac.assign_role(boundary, contact, role).await?;
    let cached = policy.query(&contact_context).await?;
    assert_eq!(cached.ids_after(None, 100).await?, vec![1, 2, 3, 5, 6]);
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    // Non-login entities may hold roles without becoming actors.
    let team = registry.resolve(boundary, "team", 42_i64.into()).unwrap();
    assert!(registry.from_verified_direct_actor(team).is_err());
    rbac.assign_role(boundary, team, role).await?;
    rbac.deny_direct_permission(boundary, contact, Ability::View)
        .await?;
    assert_eq!(cached.count().await?, 0);
    assert_eq!(policy.query(&contact_context).await?.count().await?, 0);
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    rbac.revoke_direct_permission(boundary, contact, Ability::View)
        .await?;
    rbac.revoke_role(boundary, contact, role).await?;
    // RBAC and direct permissions stay separate for identical IDs.
    rbac.grant_direct_permission(boundary, service_actor, Ability::View)
        .await?;
    assert_eq!(
        policy
            .query(&service_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1, 2, 3, 5, 6]
    );
    rbac.revoke_direct_permission(boundary, service_actor, Ability::View)
        .await?;
    let rel = RelationshipStore::new(authority.clone());
    let document = registry
        .resolve(boundary, "documents", 3_i64.into())
        .unwrap();
    rel.grant(
        boundary,
        RelationshipSubject::principal(contact),
        "viewer",
        document,
    )
    .await?;
    assert_eq!(
        policy
            .query(&contact_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![2, 3]
    );
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    let grants = GrantStore::new(authority.clone(), catalog);
    let g = grants
        .issue(
            boundary,
            ResourceId::new(3),
            Ability::View,
            RelationshipSubject::principal(actor),
            GrantTerms::allow(),
        )
        .await?;
    let denied = grants
        .issue(
            boundary,
            ResourceId::new(3),
            Ability::View,
            RelationshipSubject::principal(contact),
            GrantTerms::deny(),
        )
        .await?;
    let actor_scope = policy.query(&context).await?;
    assert_eq!(
        actor_scope
            .check_many(&[
                ResourceId::new(3),
                ResourceId::new(99),
                ResourceId::new(1),
                ResourceId::new(3)
            ])
            .await?,
        vec![(3, true), (99, false), (1, true), (3, true)]
    );
    assert!(actor_scope.check_many(&[]).await?.is_empty());
    let oversized: Vec<_> = (0..1001).map(ResourceId::new).collect();
    assert!(actor_scope.check_many(&oversized).await.is_err());
    // An ambient connection override must never affect configured Authority.
    db::using_connection("not_registered", async {
        assert!(db::default_connection().is_err());
        assert_eq!(
            policy.query(&context).await?.ids_after(None, 100).await?,
            vec![1, 3]
        );
        authority
            .revisions()
            .mutate(boundary, async |_| Ok(()))
            .await?;
        assert_eq!(actor_scope.count().await?, 0);
        Ok::<(), laravel::Error>(())
    })
    .await?;
    let actor_scope = policy.query(&context).await?;
    assert_eq!(actor_scope.ids_after(None, 100).await?, vec![1, 3]);
    assert_eq!(
        policy
            .query(&contact_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![2]
    );
    grants.revoke(boundary, g).await?;
    assert_eq!(actor_scope.count().await?, 0);
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    grants.revoke(boundary, denied).await?;
    assert_eq!(
        policy
            .query(&contact_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![2, 3]
    );
    // Removing a resource atomically clears its tuples and active grants.
    // Failed host deletion rolls back facts and revision together.
    let live = grants
        .issue(
            boundary,
            ResourceId::new(3),
            Ability::View,
            RelationshipSubject::principal(actor),
            GrantTerms::allow(),
        )
        .await?;
    let before = policy.query(&context).await?;
    let failed: laravel::Result<()> = authority
        .revisions()
        .remove_entity(document, async |_| {
            Err(laravel::abort_with(409, "Rollback fixture"))
        })
        .await;
    assert!(failed.is_err());
    assert_eq!(before.ids_after(None, 100).await?, vec![1, 3]);
    authority
        .revisions()
        .remove_entity(document, async |tx| {
            tx.query("DELETE FROM authority_test_documents WHERE id=3")
                .statement()
                .await?;
            Ok(())
        })
        .await?;
    assert_eq!(before.count().await?, 0);
    conn.query("INSERT INTO authority_test_documents VALUES (3,'user',43,NULL,false)")
        .statement()
        .await?;
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 100).await?,
        vec![1]
    );
    assert_eq!(
        policy
            .query(&contact_context)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![2]
    );
    assert!(grants.revoke(boundary, live).await.is_err());
    // Cross-boundary admin calls reject even a valid registered entity.
    assert!(
        rbac.assign_role(boundary, principal(self::boundary(1_i64), 42_i64), role)
            .await
            .is_err()
    );
    Ok(())
}

struct UuidDeal;
impl Resource for UuidDeal {
    type Ability = Ability;
    type Id = Uuid;
    const TABLE: &'static str = "authority_test_deals";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Uuid);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "owner_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "amount",
            kind: Kind::Integer,
        },
        Field {
            name: "approval_limit",
            kind: Kind::Integer,
        },
        Field {
            name: "stage",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

const OWNER: TypedField<UuidDeal, Uuid> = TypedField::new("owner_id");
const AMOUNT: TypedField<UuidDeal, i64> = TypedField::new("amount");
const LIMIT: TypedField<UuidDeal, i64> = TypedField::new("approval_limit");
const STAGE: TypedField<UuidDeal, i64> = TypedField::new("stage");
const LOCKED: TypedField<UuidDeal, bool> = TypedField::new("locked");
fn uuid_rbac_rules() -> Vec<Rule<UuidDeal>> {
    vec![
        Rule::deny(Ability::View, LOCKED.eq(true).or(STAGE.eq(9))),
        Rule::require(
            Ability::View,
            AMOUNT.ge(0).and(AMOUNT.le_field(LIMIT)).and(!STAGE.eq(8)),
        ),
    ]
}
fn deal_rules() -> Vec<Rule<UuidDeal>> {
    vec![
        Rule::allow(
            Ability::View,
            OWNER
                .eq_principal_of::<UuidUserModel>()
                .or(STAGE.one_of([2, 3])),
        ),
        Rule::deny(Ability::View, LOCKED.eq(true).or(STAGE.eq(9))),
        Rule::require(
            Ability::View,
            AMOUNT.ge(0).and(AMOUNT.le_field(LIMIT)).and(!STAGE.eq(8)),
        ),
    ]
}
async fn uuid_equivalence() -> laravel::Result<()> {
    use laravel::db::values;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_deals (id UUID PRIMARY KEY, tenant_id UUID, owner_id UUID, amount BIGINT, approval_limit BIGINT, stage BIGINT, locked BOOLEAN)").statement().await?;
    let tenant = Uuid::from_u128(1);
    let other_tenant = Uuid::from_u128(2);
    let principal_id = Uuid::from_u128(7);
    initialize(boundary(tenant), 1).await?;
    initialize(boundary(other_tenant), 1).await?;
    let context =
        verified_context(boundary(tenant), principal(boundary(tenant), principal_id)).await?;
    let validated = ValidatedPolicy::new(deal_rules()).unwrap();
    let plan = validated
        .bind_authorization(&context, Ability::View)
        .unwrap();
    let policy =
        VersionedPolicy::<UuidDeal>::new(uuid_authority(), 1, Ability::View, deal_rules(), 4)?;
    let mut expected = Vec::new();
    let mut all = Vec::new();
    // 3 tenant cases × 3 owner cases × 3 amounts × 3 stages × 3 lock states.
    let mut idx = 0_u128;
    for t in [Some(tenant), Some(other_tenant), None] {
        for owner in [Some(principal_id), Some(Uuid::from_u128(99)), None] {
            for amount in [Some(-1_i64), Some(15_i64), None] {
                for stage in [Some(1_i64), Some(2_i64), Some(9_i64)] {
                    for locked in [Some(false), Some(true), None] {
                        idx += 1;
                        let id = Uuid::from_u128(idx);
                        let limit = 20_i64;
                        all.push(values!{ id:id, tenant_id:t, owner_id:owner, amount:amount, approval_limit:limit, stage:stage, locked:locked });
                        let mut row = Row::from([
                            ("id", Value::Uuid(id)),
                            ("approval_limit", Value::Integer(limit)),
                        ]);
                        if let Some(t) = t {
                            row.insert("tenant_id", Value::Uuid(t));
                        }
                        if let Some(owner) = owner {
                            row.insert("owner_id", Value::Uuid(owner));
                        }
                        if let Some(amount) = amount {
                            row.insert("amount", Value::Integer(amount));
                        }
                        if let Some(stage) = stage {
                            row.insert("stage", Value::Integer(stage));
                        }
                        if let Some(locked) = locked {
                            row.insert("locked", Value::Boolean(locked));
                        }
                        if plan.check(&row).allowed() {
                            expected.push(id);
                        }
                    }
                }
            }
        }
    }
    conn.table(UuidDeal::TABLE).insert(all).await?;
    let scope = policy.query(&context).await?;
    assert!(!expected.is_empty());
    assert_eq!(scope.count().await?, expected.len() as u64);
    assert_eq!(scope.ids_after(None, 1000).await?, expected);
    for i in 1..=idx {
        let id = Uuid::from_u128(i);
        assert_eq!(
            scope.contains(ResourceId::new(id)).await?,
            expected.contains(&id)
        );
    }
    // UUID-native inspector agrees with independently computed core
    // decisions, preserving request order and hiding other boundaries.
    for group in (1..=idx)
        .map(|i| ResourceId::new(Uuid::from_u128(i)))
        .collect::<Vec<_>>()
        .chunks(128)
    {
        let reports = policy.inspect_many(&context, group).await?;
        for (id, row) in group.iter().zip(reports) {
            assert_eq!(row.id, id.value());
            assert_eq!(
                row.report.is_some_and(|r| r.explanation.decision.allowed()),
                expected.contains(&id.value())
            );
        }
    }
    let first = scope.ids_after(None, 2).await?;
    assert_eq!(first, expected[..2]);
    assert_eq!(
        scope
            .ids_after(Some(ResourceId::new(first[1])), 1000)
            .await?,
        expected[2..]
    );
    struct ViewDeal;
    impl authority_laravel::AbilityMarker<UuidDeal> for ViewDeal {
        const ABILITY: Ability = Ability::View;
    }
    let proof = authority_laravel::AuthorizedPolicy::<UuidDeal, ViewDeal>::new(
        uuid_authority().policy(1, Ability::View, deal_rules(), 4)?,
        vec![authority_laravel::FieldRule::new(
            AMOUNT,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
        )?],
    )?;
    assert_eq!(
        proof
            .run(
                &context,
                ResourceId::new(expected[0]),
                async |_, _| Ok(true),
                async |mut access| access.read(AMOUNT).await
            )
            .await?,
        Some(15)
    );
    let denied = (1..=idx)
        .map(Uuid::from_u128)
        .find(|id| !expected.contains(id))
        .unwrap();
    assert!(
        proof
            .run(
                &context,
                ResourceId::new(denied),
                async |_, _| Ok(true),
                async |_| -> laravel::Result<()> { panic!("denied UUID proof entered service") }
            )
            .await
            .is_err()
    );
    uuid_authority()
        .revisions()
        .mutate(boundary(tenant), async |_| Ok(()))
        .await?;
    assert_eq!(scope.count().await?, 0);
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 1000).await?,
        expected
    );
    // The integer tenant 1 and UUID tenant ...0001 never share a revision key.
    let bigint_revision: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("policy_version")
        .await?;
    assert_eq!(bigint_revision, Some(2));
    Ok(())
}
async fn guarded_fact_administration() -> laravel::Result<()> {
    use authority_laravel::{FactAdminAction, FactAdministration, FactChange, FactChangeResult};
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let actor = principal(b, 9931_i64);
    let target = principal(b, 9932_i64);
    let ctx = verified_context(b, actor).await?;
    let target_ctx = verified_context(b, target).await?;
    let cat = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view")
            .with_grants()
            .with_relation("viewer"),
    ])
    .unwrap();
    authority.rbac(cat.clone()).provision(b).await?;
    let make_admin = |action| {
        // Deliberately separate application-owned administrative policy.
        let guard = authority.policy::<File>(
            2,
            Ability::Update,
            vec![Rule::allow(
                Ability::Update,
                TypedField::<File, i64>::new("id")
                    .eq(8)
                    .and(!TypedField::<File, bool>::new("locked").eq(true)),
            )],
            4,
        )?;
        FactAdministration::new(guard, cat.clone(), action)
    };
    let read = authority.policy_with_permissions(2, Ability::View, rules(), cat.clone(), 4)?;
    let allowed = async |_: &mut db::AnyTransaction<'_>,
                         _: &AuthorizationContext,
                         _: ResourceId<File>,
                         _: &FactChange<File>| Ok(true);
    let direct = FactChange::DirectPermission {
        principal: target,
        ability: Ability::View,
        effect: Some(PermissionEffect::Allow),
    };
    let admin = make_admin(FactAdminAction::DirectAllow)?;
    assert!(
        admin
            .change(&ctx, ResourceId::new(2), direct, allowed)
            .await
            .is_err()
    );
    let old = read.query(&target_ctx).await?;
    assert!(
        admin
            .change(&ctx, ResourceId::new(8), direct, async |_, _, _, _| Ok(
                false
            ))
            .await
            .is_err()
    );
    assert_eq!(old.count().await?, 0);
    assert!(
        admin
            .change(
                &ctx,
                ResourceId::new(8),
                FactChange::DirectPermission {
                    principal: actor,
                    ability: Ability::View,
                    effect: Some(PermissionEffect::Allow)
                },
                allowed
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change(
                &ctx,
                ResourceId::new(8),
                FactChange::DirectPermission {
                    principal: target,
                    ability: Ability::View,
                    effect: Some(PermissionEffect::Deny)
                },
                allowed
            )
            .await
            .is_err()
    );
    admin
        .change(&ctx, ResourceId::new(8), direct, allowed)
        .await?;
    assert!(
        read.query(&target_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    make_admin(FactAdminAction::DirectRevoke)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::DirectPermission {
                principal: target,
                ability: Ability::View,
                effect: None,
            },
            allowed,
        )
        .await?;
    assert_eq!(read.query(&target_ctx).await?.count().await?, 0);
    let tuple = FactChange::Relationship {
        subject: RelationshipSubject::principal(target),
        relation: "viewer",
        object: resource::<File>(b, ResourceId::new(9)),
        grant: true,
    };
    make_admin(FactAdminAction::RelationshipGrant)?
        .change(&ctx, ResourceId::new(8), tuple, allowed)
        .await?;
    assert_eq!(
        read.query(&target_ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    make_admin(FactAdminAction::RelationshipRevoke)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::Relationship {
                subject: RelationshipSubject::principal(target),
                relation: "viewer",
                object: resource::<File>(b, ResourceId::new(9)),
                grant: false,
            },
            allowed,
        )
        .await?;
    assert_eq!(read.query(&target_ctx).await?.count().await?, 0);
    let grant = make_admin(FactAdminAction::GrantAllow)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::IssueGrant {
                target: ResourceId::new(9),
                ability: Ability::View,
                subject: RelationshipSubject::principal(target),
                terms: GrantTerms::allow(),
            },
            allowed,
        )
        .await?;
    let FactChangeResult::Issued(id) = grant else {
        panic!("expected issued grant")
    };
    assert_eq!(
        read.query(&target_ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    make_admin(FactAdminAction::GrantRevoke)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::RevokeGrant { id },
            allowed,
        )
        .await?;
    assert_eq!(read.query(&target_ctx).await?.count().await?, 0);
    let role = authority
        .rbac(cat.clone())
        .create_role(b, "fact_admin_test")
        .await?;
    authority
        .rbac(cat.clone())
        .assign_role(b, target, role)
        .await?;
    make_admin(FactAdminAction::RolePermissionGrant)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::RolePermission {
                role,
                ability: Ability::View,
                grant: true,
            },
            allowed,
        )
        .await?;
    assert!(
        read.query(&target_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    make_admin(FactAdminAction::RolePermissionRevoke)?
        .change(
            &ctx,
            ResourceId::new(8),
            FactChange::RolePermission {
                role,
                ability: Ability::View,
                grant: false,
            },
            allowed,
        )
        .await?;
    assert_eq!(read.query(&target_ctx).await?.count().await?, 0);
    Ok(())
}

async fn delegation_equivalence() -> laravel::Result<()> {
    use authority_laravel::{DelegationDepth, DelegationRequest, GrantId};
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let actor = principal(b, 9921_i64);
    let recipient = entity(b, "contact", 9921_i64);
    let third = principal(b, 9923_i64);
    let ctx = verified_context(b, actor).await?;
    let recipient_ctx = verified_context(b, recipient).await?;
    let third_ctx = verified_context(b, third).await?;
    let cat = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_delegation(),
    ])
    .unwrap();
    authority.rbac(cat.clone()).provision(b).await?;
    let store = authority.grants(cat.clone());
    let policy = authority.policy_with_permissions(2, Ability::View, rules(), cat.clone(), 8)?;
    let end = db::default_connection()?
        .query("SELECT statement_timestamp()+interval '10 minutes'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let later = db::default_connection()?
        .query("SELECT statement_timestamp()+interval '20 minutes'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let depth = DelegationDepth::new(2).unwrap();
    let leaf = DelegationDepth::new(0).unwrap();
    let terms = GrantTerms {
        expires_at: Some(end),
        ..GrantTerms::allow()
    };
    let normal = store
        .issue(
            b,
            ResourceId::new(9),
            Ability::View,
            RelationshipSubject::principal(actor),
            terms,
        )
        .await?;
    let request = |parent: GrantId, recipient, depth| DelegationRequest {
        parent,
        target: ResourceId::new(9),
        recipient,
        expires_at: end,
        remaining: depth,
    };
    assert!(
        policy
            .delegate_grant(&ctx, request(normal, recipient, leaf), async |_, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    let root = store
        .issue_delegable(b, ResourceId::new(9), Ability::View, actor, terms, depth)
        .await?;
    assert!(
        policy
            .delegate_grant(&ctx, request(root, actor, leaf), async |_, _, _| Ok(true))
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(
                &ctx,
                request(root, principal(boundary(2_i64), 9923_i64), leaf),
                async |_, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(&ctx, request(root, recipient, depth), async |_, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(
                &ctx,
                DelegationRequest {
                    expires_at: later,
                    ..request(root, recipient, leaf)
                },
                async |_, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(
                &ctx,
                DelegationRequest {
                    target: ResourceId::new(1),
                    ..request(root, recipient, leaf)
                },
                async |_, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(&ctx, request(root, recipient, leaf), async |_, _, _| Ok(
                false
            ))
            .await
            .is_err()
    );
    assert!(
        policy
            .delegate_grant(
                &third_ctx,
                request(root, recipient, leaf),
                async |_, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let child = policy
        .delegate_grant(
            &ctx,
            request(root, recipient, DelegationDepth::new(1).unwrap()),
            async |_, _, _| Ok(true),
        )
        .await?;
    assert!(
        policy
            .query(&recipient_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    assert!(
        policy
            .delegate_grant(
                &recipient_ctx,
                request(child, actor, leaf),
                async |_, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let grandchild = policy
        .delegate_grant(
            &recipient_ctx,
            request(child, third, leaf),
            async |_, _, _| Ok(true),
        )
        .await?;
    assert!(
        policy
            .query(&third_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    // Delegation opt-in is explicit. A principal-dependent mandatory
    // restriction cannot safely be re-evaluated for all ancestors in the
    // current shared IR; fail closed at policy construction.
    let restricted = Rule::<File> {
        ability: Ability::View,
        effect: Effect::Deny,
        when: Expr::Eq("owner_id", Operand::PrincipalOf("user", Kind::Integer)),
    };
    assert!(
        authority
            .policy_with_permissions(2, Ability::View, vec![restricted], cat.clone(), 4)
            .is_err()
    );
    let ordinary = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_grants(),
    ])
    .unwrap();
    let no_delegation =
        authority.policy_with_permissions(2, Ability::View, rules(), ordinary, 4)?;
    assert_eq!(no_delegation.query(&third_ctx).await?.count().await?, 0);
    // Deny the root issuer: both descendants must stop authorizing reads.
    let rbac = authority.rbac(cat.clone());
    rbac.deny_direct_permission(b, actor, Ability::View).await?;
    assert_eq!(policy.query(&recipient_ctx).await?.count().await?, 0);
    assert_eq!(policy.query(&third_ctx).await?.count().await?, 0);
    rbac.revoke_direct_permission(b, actor, Ability::View)
        .await?;
    assert!(
        policy
            .query(&third_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    // Active userset Deny against an ancestor, through an inherited userset.
    let rel = authority.relationships();
    let group = entity(b, "grant_team", 9921_i64);
    let outer = entity(b, "grant_group", Uuid::from_u128(9921));
    rel.grant(b, RelationshipSubject::principal(actor), "member", group)
        .await?;
    rel.grant(
        b,
        RelationshipSubject::userset(group, "member"),
        "member",
        outer,
    )
    .await?;
    let deny = store
        .issue(
            b,
            ResourceId::new(9),
            Ability::View,
            RelationshipSubject::userset(outer, "member"),
            GrantTerms::deny(),
        )
        .await?;
    assert_eq!(policy.query(&recipient_ctx).await?.count().await?, 0);
    assert_eq!(policy.query(&third_ctx).await?.count().await?, 0);
    store.revoke(b, deny).await?;
    assert!(
        policy
            .query(&third_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );

    authority.identities().suspend_actor(actor).await?;
    assert_eq!(policy.query(&recipient_ctx).await?.count().await?, 0);
    assert_eq!(policy.query(&third_ctx).await?.count().await?, 0);
    authority
        .identities()
        .resume_actor(actor, async |_, _| Ok(true))
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let ctx = verified_context(b, actor).await?;
    assert!(
        policy
            .query(&third_ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    let old = policy.query(&third_ctx).await?;
    store.revoke(b, root).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(policy.query(&recipient_ctx).await?.count().await?, 0);
    assert_eq!(policy.query(&third_ctx).await?.count().await?, 0);
    assert!(store.revoke(b, grandchild).await.is_err());
    assert!(
        policy
            .query(&ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    assert!(DelegationDepth::new(5).is_none());
    // A different root remains independent, but deletion of an intermediate
    // principal revokes its whole subtree, even if the ID is later reused.
    let independent = store
        .issue_delegable(b, ResourceId::new(9), Ability::View, actor, terms, depth)
        .await?;
    let intermediate = policy
        .delegate_grant(
            &ctx,
            request(independent, recipient, DelegationDepth::new(1).unwrap()),
            async |_, _, _| Ok(true),
        )
        .await?;
    let descendant = policy
        .delegate_grant(
            &recipient_ctx,
            request(intermediate, third, leaf),
            async |_, _, _| Ok(true),
        )
        .await?;
    authority
        .revisions()
        .remove_entity(recipient, async |_| Ok(()))
        .await?;
    assert_eq!(policy.query(&recipient_ctx).await?.count().await?, 0);
    assert_eq!(policy.query(&third_ctx).await?.count().await?, 0);
    assert!(store.revoke(b, descendant).await.is_err());
    assert!(
        policy
            .query(&ctx)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    store.revoke(b, independent).await?;
    store.revoke(b, normal).await?;
    Ok(())
}

async fn standalone_delegation_lifecycle() -> laravel::Result<()> {
    use authority_laravel::{DelegationDepth, DelegationRequest};
    let boundary =
        BoundaryConfig::new("delegation_standalone", "primary", BoundaryMode::Standalone)
            .unwrap()
            .resolve(None)
            .unwrap();
    let authority = authority_for(boundary);
    authority.revisions().initialize(boundary, 1).await?;
    let catalog = PermissionCatalog::<StandaloneDocument>::new(vec![
        Permission::new(Ability::View, "documents.view").with_delegation(),
        Permission::new(Ability::Update, "documents.update").with_delegation(),
    ])
    .unwrap();
    authority.rbac(catalog.clone()).provision(boundary).await?;
    let root_actor = principal(boundary, Uuid::from_u128(12345));
    let target = entity(boundary, "contact", 12345_i64);
    let ctx = verified_context(boundary, root_actor).await?;
    let target_ctx = verified_context(boundary, target).await?;
    let store = authority.grants(catalog.clone());
    let make_policy = |version, ability| {
        authority.policy_with_permissions(
            version,
            ability,
            vec![Rule::deny(
                ability,
                TypedField::<StandaloneDocument, bool>::new("locked").eq(true),
            )],
            catalog.clone(),
            4,
        )
    };
    let policy = make_policy(1, Ability::View)?;
    let conn = db::default_connection()?;
    let end = conn
        .query("SELECT statement_timestamp()+interval '10 minutes'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let root = store
        .issue_delegable(
            boundary,
            ResourceId::new(1),
            Ability::View,
            root_actor,
            GrantTerms {
                expires_at: Some(end),
                ..GrantTerms::allow()
            },
            DelegationDepth::new(1).unwrap(),
        )
        .await?;
    let request = || DelegationRequest {
        parent: root,
        target: ResourceId::new(1),
        recipient: target,
        expires_at: end,
        remaining: DelegationDepth::new(0).unwrap(),
    };
    assert!(
        make_policy(1, Ability::Update)?
            .delegate_grant(&ctx, request(), async |_, _, _| Ok(true))
            .await
            .is_err()
    );
    let short = conn
        .query("SELECT statement_timestamp()+interval '3 seconds'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    policy
        .delegate_grant(
            &ctx,
            DelegationRequest {
                expires_at: short,
                ..request()
            },
            async |_, _, _| Ok(true),
        )
        .await?;
    let scope = policy.query(&target_ctx).await?;
    assert!(scope.contains(ResourceId::new(1)).await?);
    conn.query("SELECT pg_sleep(3.1)").select().await?;
    assert_eq!(scope.count().await?, 0);
    let child = policy
        .delegate_grant(&ctx, request(), async |_, _, _| Ok(true))
        .await?;
    assert!(
        policy
            .query(&target_ctx)
            .await?
            .contains(ResourceId::new(1))
            .await?
    );
    authority.revisions().publish(boundary, 2).await?;
    assert!(policy.query(&target_ctx).await.is_err());
    let next = make_policy(2, Ability::View)?;
    assert_eq!(next.query(&target_ctx).await?.count().await?, 0);
    assert!(next.query(&ctx).await?.contains(ResourceId::new(1)).await?);
    assert!(store.revoke(boundary, child).await.is_err());
    // New publication requires re-issuing delegated children, not roots.
    next.delegate_grant(&ctx, request(), async |_, _, _| Ok(true))
        .await?;
    assert!(
        next.query(&target_ctx)
            .await?
            .contains(ResourceId::new(1))
            .await?
    );
    Ok(())
}

async fn grant_equivalence() -> laravel::Result<()> {
    use laravel::time::Timestamp;
    let conn = db::default_connection()?;
    let tenant = boundary(1_i64);
    let other = boundary(2_i64);
    let actor = principal(tenant, 971_i64);
    let ctx = verified_context(tenant, actor).await?;
    let cat = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view")
            .with_grants()
            .with_relation("viewer"),
    ])
    .unwrap();
    let store = GrantStore::new(bigint_authority(), cat.clone());
    let rbac = RbacStore::new(bigint_authority(), cat.clone());
    rbac.provision(tenant).await?;
    let policy =
        VersionedPolicy::with_permissions(bigint_authority(), 2, Ability::View, rules(), cat, 8)?;
    let user = RelationshipSubject::principal(actor);
    let file = ResourceId::<File>::new;
    let disabled = GrantStore::new(
        bigint_authority(),
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.view")]).unwrap(),
    );
    assert!(
        disabled
            .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
            .await
            .is_err()
    );
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let allow = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    let second = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    for id in [2, 3, 5, 7] {
        store
            .issue(tenant, file(id), Ability::View, user, GrantTerms::allow())
            .await?;
    }
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    let report = policy.inspect_many(&ctx, &[file(9)]).await?;
    assert_eq!(
        report[0].report.as_ref().unwrap().explanation.decision,
        Decision::Allowed
    );
    let denied = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::deny())
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let report = policy.inspect_many(&ctx, &[file(9)]).await?;
    let report = report[0].report.as_ref().unwrap();
    assert_eq!(report.explanation.reason, Reason::ExplicitDeny);
    assert!(report.conflict());
    let paths = report.permission_paths.as_ref().unwrap();
    assert!(paths.catalog_present && paths.grant_allow && paths.grant_deny);
    assert!(
        !paths.direct_allow && !paths.direct_deny && !paths.role_allow && !paths.relationship_allow
    );

    assert!(store.revoke(other, denied).await.is_err());
    store.revoke(tenant, denied).await?;
    assert!(store.revoke(tenant, denied).await.is_err());
    let old = policy.query(&ctx).await?;
    store.revoke(tenant, allow).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    store.revoke(tenant, second).await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);

    // Direct and inherited userset membership grants, including deny.
    let rel = RelationshipStore::new(bigint_authority());
    let team = entity(tenant, "grant_team", 1_i64);
    let group = entity(tenant, "grant_group", Uuid::from_u128(77));
    let members = RelationshipSubject::userset(team, "member");
    let group_members = RelationshipSubject::userset(group, "member");
    rel.grant(tenant, user, "member", team).await?;
    rel.grant(tenant, members, "member", group).await?;
    let group_allow = store
        .issue(
            tenant,
            file(9),
            Ability::View,
            group_members,
            GrantTerms::allow(),
        )
        .await?;
    let team_allow = store
        .issue(tenant, file(1), Ability::View, members, GrantTerms::allow())
        .await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 9]
    );
    let group_deny = store
        .issue(
            tenant,
            file(1),
            Ability::View,
            group_members,
            GrantTerms::deny(),
        )
        .await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    store.revoke(tenant, group_deny).await?;
    let stale = policy.query(&ctx).await?;
    rel.revoke(tenant, members, "member", group).await?;
    assert_eq!(stale.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    store.revoke(tenant, group_allow).await?;
    store.revoke(tenant, team_allow).await?;
    let foreign = RelationshipSubject::userset(entity(other, "grant_team", 1_i64), "member");
    assert!(
        store
            .issue(tenant, file(9), Ability::View, foreign, GrantTerms::allow())
            .await
            .is_err()
    );
    // Resource Deny overrides RBAC, direct permission and ReBAC Allow
    // without suppressing unrelated rows, and overrides static ownership.
    let reader = rbac.create_role(tenant, "grant_test_reader").await?;
    rbac.grant_role_permission(tenant, reader, Ability::View)
        .await?;
    rbac.assign_role(tenant, actor, reader).await?;
    rbac.grant_direct_permission(tenant, actor, Ability::View)
        .await?;
    rel.grant(tenant, user, "viewer", resource(tenant, file(9)))
        .await?;
    let owner = principal(tenant, 8_i64);
    let owner_ctx = verified_context(tenant, owner).await?;
    let owner_deny = store
        .issue(
            tenant,
            file(1),
            Ability::View,
            RelationshipSubject::principal(owner),
            GrantTerms::deny(),
        )
        .await?;
    assert!(!policy.query(&owner_ctx).await?.contains(file(1)).await?);
    store.revoke(tenant, owner_deny).await?;
    assert!(policy.query(&owner_ctx).await?.contains(file(1)).await?);
    let combined_deny = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::deny())
        .await?;
    let combined = policy.query(&ctx).await?;
    assert!(!combined.contains(file(9)).await?);
    assert!(combined.contains(file(1)).await?);
    store.revoke(tenant, combined_deny).await?;
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    rbac.revoke_role(tenant, actor, reader).await?;
    rel.revoke(tenant, user, "viewer", resource(tenant, file(9)))
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Global direct Deny overrides an object-specific Allow.
    let test_allow = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    rbac.deny_direct_permission(tenant, actor, Ability::View)
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    store.revoke(tenant, test_allow).await?;

    // Clock is evaluated per SQL statement, not bound when the plan is cached.
    let permanent = store
        .issue(tenant, file(1), Ability::View, user, GrantTerms::allow())
        .await?;
    let start: Timestamp = conn
        .query("SELECT statement_timestamp() + interval '2 seconds'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    let end: Timestamp = conn
        .query("SELECT statement_timestamp() + interval '4 seconds'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    let past: Timestamp = conn
        .query("SELECT statement_timestamp() - interval '1 second'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    assert!(
        store
            .issue(
                tenant,
                file(9),
                Ability::View,
                user,
                GrantTerms {
                    expires_at: Some(past),
                    ..GrantTerms::allow()
                }
            )
            .await
            .is_err()
    );
    store
        .issue(
            tenant,
            file(9),
            Ability::View,
            user,
            GrantTerms {
                starts_at: Some(start),
                expires_at: Some(end),
                ..GrantTerms::allow()
            },
        )
        .await?;
    store
        .issue(
            tenant,
            file(1),
            Ability::View,
            user,
            GrantTerms {
                starts_at: Some(start),
                expires_at: Some(end),
                ..GrantTerms::deny()
            },
        )
        .await?;
    let timed = policy.query(&ctx).await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![1]);
    conn.query("SELECT pg_sleep(2.1)").statement().await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![9]);
    conn.query("SELECT pg_sleep(2)").statement().await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![1]);
    store.revoke(tenant, permanent).await?;
    // UUID target + required constraints.
    let ut = boundary(Uuid::from_u128(1));
    let up = principal(ut, Uuid::from_u128(971));
    let uc = verified_context(ut, up).await?;
    let cat = PermissionCatalog::<UuidDeal>::new(vec![
        Permission::new(Ability::View, "deals.view").with_grants(),
    ])
    .unwrap();
    RbacStore::new(uuid_authority(), cat.clone())
        .provision(ut)
        .await?;
    let u_store = GrantStore::new(uuid_authority(), cat.clone());
    let u_policy = VersionedPolicy::with_permissions(
        uuid_authority(),
        1,
        Ability::View,
        uuid_rbac_rules(),
        cat,
        8,
    )?;
    for id in [1, 10] {
        u_store
            .issue(
                ut,
                ResourceId::<UuidDeal>::new(Uuid::from_u128(id)),
                Ability::View,
                RelationshipSubject::principal(up),
                GrantTerms::allow(),
            )
            .await?;
    }
    assert_eq!(
        u_policy.query(&uc).await?.ids_after(None, 100).await?,
        vec![Uuid::from_u128(10)]
    );
    Ok(())
}

async fn rebac_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    let tenant = boundary(1_i64);
    let other = boundary(2_i64);
    let actor = principal(tenant, 901_i64);
    let ctx = verified_context(tenant, actor).await?;
    let catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_relation("viewer"),
    ])
    .unwrap();
    let rbac = RbacStore::new(bigint_authority(), catalog.clone());
    rbac.provision(tenant).await?;
    let policy = VersionedPolicy::with_permissions(
        bigint_authority(),
        2,
        Ability::View,
        rules(),
        catalog,
        8,
    )?;
    let store = RelationshipStore::new(bigint_authority());
    let user = RelationshipSubject::principal(actor);
    let file = |id| resource(tenant, ResourceId::<File>::new(id));
    let team = entity(tenant, "team", 1_i64);
    let workspace = entity(tenant, "workspace", Uuid::from_u128(22));
    let folder = entity(tenant, "folder", 3_i64);
    let alternate = entity(tenant, "folder", 4_i64);
    let member = RelationshipSubject::userset(team, "member");
    let editor = RelationshipSubject::userset(workspace, "editor");
    let viewer = RelationshipSubject::userset(folder, "viewer");
    let alternate_viewer = RelationshipSubject::userset(alternate, "viewer");
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Direct relationship, wrong relation, static deny, missing attribute.
    store.grant(tenant, user, "viewer", file(1)).await?;
    store.grant(tenant, user, "owner", file(4)).await?;
    store.grant(tenant, user, "viewer", file(3)).await?;
    store.grant(tenant, user, "viewer", file(5)).await?;
    store.grant(tenant, user, "viewer", file(7)).await?;
    store.grant(tenant, user, "viewer", file(2)).await?; // deliberately stale target reference
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    // Team -> Workspace -> Folder -> File. Mixed ID representations.
    store.grant(tenant, user, "member", team).await?;
    store.grant(tenant, member, "editor", workspace).await?;
    store.grant(tenant, editor, "viewer", folder).await?;
    store.grant(tenant, viewer, "viewer", file(9)).await?;
    let old = policy.query(&ctx).await?;
    assert_eq!(old.ids_after(None, 100).await?, vec![1, 9]);
    assert!(old.contains(ResourceId::new(9)).await?);
    assert_eq!(old.count().await?, 2);
    let inspected = policy
        .inspect_many(&ctx, &[ResourceId::new(1), ResourceId::new(9)])
        .await?;
    for row in inspected {
        let report = row.report.unwrap();
        assert!(report.explanation.decision.allowed());
        assert!(report.permission_paths.unwrap().relationship_allow);
    }
    // Repeat grant is idempotent in the graph.
    store.grant(tenant, viewer, "viewer", file(9)).await?;
    assert_eq!(old.count().await?, 0);
    // Direct Deny overrides relationship grant.
    rbac.deny_direct_permission(tenant, actor, Ability::View)
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    // Cross-tenant object and userset references rejected.
    let foreign = entity(other, "team", 1_i64);
    assert!(store.grant(tenant, user, "member", foreign).await.is_err());
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(foreign, "member"),
                "viewer",
                file(9)
            )
            .await
            .is_err()
    );
    // Same object namespace and IDs in another tenant do not convey access.
    store
        .grant(
            other,
            RelationshipSubject::principal(principal(other, 901_i64)),
            "member",
            foreign,
        )
        .await?;
    let other_ctx = verified_context(other, principal(other, 901_i64)).await?;
    let other_catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_relation("viewer"),
    ])
    .unwrap();
    let other_policy = VersionedPolicy::with_permissions(
        bigint_authority(),
        1,
        Ability::View,
        rules(),
        other_catalog,
        8,
    )?;
    assert_eq!(other_policy.query(&other_ctx).await?.count().await?, 0);
    // An actual same-named userset in tenant 2 must not authorize tenant 1.
    let foreign_file = resource(other, ResourceId::<File>::new(10));
    let tenant_one_scope = policy.query(&ctx).await?;
    store
        .grant(
            other,
            RelationshipSubject::userset(foreign, "member"),
            "viewer",
            foreign_file,
        )
        .await?;
    assert_eq!(
        other_policy
            .query(&other_ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![10]
    );
    assert_eq!(tenant_one_scope.ids_after(None, 100).await?, vec![1, 9]);
    // Diamond preserves alternate path.
    store.grant(tenant, editor, "viewer", alternate).await?;
    store
        .grant(tenant, alternate_viewer, "viewer", file(9))
        .await?;
    let before_cycle: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(file(9), "viewer"),
                "member",
                team
            )
            .await
            .is_err()
    );
    assert!(store.grant(tenant, member, "member", team).await.is_err());
    let after_cycle: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(before_cycle, after_cycle);
    store.revoke(tenant, editor, "viewer", folder).await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 9]
    );
    let before_revoke = policy.query(&ctx).await?;
    store.revoke(tenant, editor, "viewer", alternate).await?;
    assert_eq!(before_revoke.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    store.revoke(tenant, user, "viewer", file(1)).await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Depth limit and concurrent opposite edges.
    for n in 0..16_i64 {
        store
            .grant(
                tenant,
                RelationshipSubject::userset(entity(tenant, "depth_node", n), "member"),
                "member",
                entity(tenant, "depth_node", n + 1),
            )
            .await?;
    }
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(entity(tenant, "depth_node", 16_i64), "member"),
                "member",
                entity(tenant, "depth_node", 17_i64)
            )
            .await
            .is_err()
    );
    let a = entity(tenant, "race_node", 1_i64);
    let b = entity(tenant, "race_node", 2_i64);
    let (ab, ba) = tokio::join!(
        store.grant(
            tenant,
            RelationshipSubject::userset(a, "member"),
            "member",
            b
        ),
        store.grant(
            tenant,
            RelationshipSubject::userset(b, "member"),
            "member",
            a
        ),
    );
    assert_ne!(ab.is_ok(), ba.is_ok());
    // UUID target correlation and mandatory constraints.
    let ut = boundary(Uuid::from_u128(1));
    let up = principal(ut, Uuid::from_u128(900));
    let uc = verified_context(ut, up).await?;
    let cat = PermissionCatalog::<UuidDeal>::new(vec![
        Permission::new(Ability::View, "deals.view").with_relation("viewer"),
    ])
    .unwrap();
    RbacStore::new(uuid_authority(), cat.clone())
        .provision(ut)
        .await?;
    let u_policy = VersionedPolicy::with_permissions(
        uuid_authority(),
        1,
        Ability::View,
        uuid_rbac_rules(),
        cat,
        8,
    )?;
    let u_store = RelationshipStore::new(uuid_authority());
    let group = entity(ut, "group", 9_i64);
    let u_user = RelationshipSubject::principal(up);
    let u_group = RelationshipSubject::userset(group, "member");
    // Fixture id 10: owner present, positive amount, stage 1, unlocked.
    let allowed = Uuid::from_u128(10);
    let denied = Uuid::from_u128(1);
    u_store.grant(ut, u_user, "member", group).await?;
    for id in [allowed, denied] {
        u_store
            .grant(
                ut,
                u_group,
                "viewer",
                resource(ut, ResourceId::<UuidDeal>::new(id)),
            )
            .await?;
    }
    assert_eq!(
        u_policy.query(&uc).await?.ids_after(None, 100).await?,
        vec![allowed]
    );
    let before_membership_revoke = u_policy.query(&uc).await?;
    u_store.revoke(ut, u_user, "member", group).await?;
    assert_eq!(before_membership_revoke.count().await?, 0);
    assert_eq!(u_policy.query(&uc).await?.count().await?, 0);
    Ok(())
}

async fn rbac_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_files VALUES (9,1,100,false),(10,2,100,false),(11,1,10,false)",
    )
    .statement()
    .await?;

    let catalog = PermissionCatalog::new(vec![Permission::new(Ability::View, "files.view")])
        .map_err(|error| laravel::abort_with(500, format!("Invalid test catalog: {error}")))?;
    let store = RbacStore::<File>::new(bigint_authority(), catalog.clone());
    store.provision(boundary(1_i64)).await?;
    store.provision(boundary(2_i64)).await?;

    let before_invalid_role: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .create_role(boundary(1_i64), "Admin;DROP")
            .await
            .is_err()
    );
    let after_invalid_role: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(before_invalid_role, after_invalid_role);

    let reader = store.create_role(boundary(1_i64), "reader").await?;
    let editor = store.create_role(boundary(1_i64), "editor").await?;
    let manager = store.create_role(boundary(1_i64), "manager").await?;
    assert!(store.find_role(boundary(2_i64), "reader").await?.is_none());
    let found_reader = store.find_role(boundary(1_i64), "reader").await?.unwrap();
    assert_eq!(found_reader.id, reader);
    assert_eq!(found_reader.key, "reader");
    assert!(RoleId::from_raw(-1).is_none());
    store
        .grant_role_permission(boundary(1_i64), reader, Ability::View)
        .await?;
    store.inherit_role(boundary(1_i64), editor, reader).await?;
    store.inherit_role(boundary(1_i64), manager, editor).await?;

    // Inheritance is transitive. A reverse edge would close a cycle and must
    // fail without incrementing the tenant revision.
    let before_cycle: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(boundary(1_i64), reader, manager)
            .await
            .is_err()
    );
    let after_cycle: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(before_cycle, after_cycle);

    store
        .assign_role(boundary(1_i64), principal(boundary(1_i64), 9_i64), manager)
        .await?;

    // RBAC is an additional allow path in the same SQL predicate. Static
    // ABAC deny rules still win, and a direct deny overrides inherited grants.
    let policy = VersionedPolicy::<File>::with_permissions(
        bigint_authority(),
        2,
        Ability::View,
        rules(),
        catalog.clone(),
        8,
    )?;
    let context = verified_context(boundary(1_i64), principal(boundary(1_i64), 9_i64)).await?;
    let scope = policy.query(&context).await?;
    assert!(scope.contains(ResourceId::new(9)).await?);
    assert!(!scope.contains(ResourceId::new(3)).await?);
    assert!(!scope.contains(ResourceId::new(2)).await?);
    let inspected = policy.inspect_many(&context, &[ResourceId::new(9)]).await?;
    let paths = inspected[0]
        .report
        .as_ref()
        .unwrap()
        .permission_paths
        .as_ref()
        .unwrap();
    assert!(paths.role_allow);
    assert!(!paths.direct_allow);
    let stale = policy.query(&context).await?;

    store
        .deny_direct_permission(
            boundary(1_i64),
            principal(boundary(1_i64), 9_i64),
            Ability::View,
        )
        .await?;
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    let inspected = policy.inspect_many(&context, &[ResourceId::new(9)]).await?;
    let report = inspected[0].report.as_ref().unwrap();
    assert!(report.conflict());
    assert!(report.permission_paths.as_ref().unwrap().direct_deny);
    assert_eq!(report.explanation.reason, Reason::ExplicitDeny);

    assert_eq!(
        stale.count().await?,
        0,
        "direct deny must invalidate a prior scope"
    );

    store
        .revoke_direct_permission(
            boundary(1_i64),
            principal(boundary(1_i64), 9_i64),
            Ability::View,
        )
        .await?;
    assert!(
        policy
            .query(&context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    // Removing one edge immediately removes inherited permissions and
    // invalidates old scopes; adding it back restores the effective grant.
    let inherited_stale = policy.query(&context).await?;
    store
        .revoke_inherited_role(boundary(1_i64), manager, editor)
        .await?;
    assert_eq!(inherited_stale.count().await?, 0);
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    store.inherit_role(boundary(1_i64), manager, editor).await?;
    assert!(
        policy
            .query(&context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );

    store
        .revoke_role_permission(boundary(1_i64), reader, Ability::View)
        .await?;
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    // Deleting an intermediate role must remove paths that do not directly
    // reference that role in the closure table, then rebuild the closure.
    store.delete_role(boundary(1_i64), editor).await?;
    assert!(store.find_role(boundary(1_i64), "editor").await?.is_none());
    let stale_path_count = conn
        .table("authority_role_closure")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .filter(db::col("ancestor_role_id").eq(manager.get()))
        .filter(db::col("descendant_role_id").eq(reader.get()))
        .count()
        .await?;
    assert_eq!(stale_path_count, 0);

    // Deleting an assigned role cascades its principal assignment.
    store.delete_role(boundary(1_i64), manager).await?;
    let cascaded_assignments = conn
        .table("authority_principal_roles")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .filter(db::col("principal_key").eq("i64:9"))
        .filter(db::col("role_id").eq(manager.get()))
        .count()
        .await?;
    assert_eq!(cascaded_assignments, 0);

    // Concurrent opposite edges must serialize on the tenant revision row:
    // one succeeds, the other observes the committed path and rejects a cycle.
    let race_left = store.create_role(boundary(1_i64), "race_left").await?;
    let race_right = store.create_role(boundary(1_i64), "race_right").await?;
    let revision_before_race: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    let (left_to_right, right_to_left) = tokio::join!(
        store.inherit_role(boundary(1_i64), race_left, race_right),
        store.inherit_role(boundary(1_i64), race_right, race_left),
    );
    assert_ne!(
        left_to_right.is_ok(),
        right_to_left.is_ok(),
        "exactly one concurrent opposite edge may commit"
    );
    let race_edges = conn
        .table("authority_role_inheritance")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .filter(
            (db::col("role_id").eq(race_left.get())
                & db::col("inherited_role_id").eq(race_right.get()))
                | (db::col("role_id").eq(race_right.get())
                    & db::col("inherited_role_id").eq(race_left.get())),
        )
        .count()
        .await?;
    assert_eq!(race_edges, 1);
    let revision_after_race: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(
        revision_after_race,
        revision_before_race.map(|value| value + 1)
    );

    // A diamond is valid: both paths contribute to the closure. Removing
    // one path preserves access through the other; removing the last path
    // revokes it and rebuilds the closure without stale reachability.
    let base = store.create_role(boundary(1_i64), "diamond_base").await?;
    let left = store.create_role(boundary(1_i64), "diamond_left").await?;
    let right = store.create_role(boundary(1_i64), "diamond_right").await?;
    let root = store.create_role(boundary(1_i64), "diamond_root").await?;
    store
        .grant_role_permission(boundary(1_i64), base, Ability::View)
        .await?;
    store.inherit_role(boundary(1_i64), root, left).await?;
    store.inherit_role(boundary(1_i64), root, right).await?;
    store.inherit_role(boundary(1_i64), left, base).await?;
    store.inherit_role(boundary(1_i64), right, base).await?;
    store
        .assign_role(boundary(1_i64), principal(boundary(1_i64), 12_i64), root)
        .await?;
    let diamond_context =
        verified_context(boundary(1_i64), principal(boundary(1_i64), 12_i64)).await?;
    let diamond_policy = VersionedPolicy::<File>::with_permissions(
        bigint_authority(),
        2,
        Ability::View,
        rules(),
        catalog.clone(),
        8,
    )?;
    assert!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    store
        .revoke_inherited_role(boundary(1_i64), left, base)
        .await?;
    assert!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .contains(ResourceId::new(9))
            .await?,
        "the second diamond path must preserve access"
    );
    let diamond_depth: Option<i16> = conn
        .table("authority_role_closure")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .filter(db::col("ancestor_role_id").eq(root.get()))
        .filter(db::col("descendant_role_id").eq(base.get()))
        .value("max_depth")
        .await?;
    assert_eq!(diamond_depth, Some(2));
    store
        .revoke_inherited_role(boundary(1_i64), right, base)
        .await?;
    assert_eq!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .count()
            .await?,
        0
    );

    // Exactly 16 edges are accepted; the 17th is rejected atomically.
    let mut depth_roles = Vec::new();
    for index in 0..18 {
        depth_roles.push(
            store
                .create_role(boundary(1_i64), &format!("depth_{index}"))
                .await?,
        );
    }
    for index in 0..16 {
        store
            .inherit_role(boundary(1_i64), depth_roles[index], depth_roles[index + 1])
            .await?;
    }
    let depth_before_rejection: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(boundary(1_i64), depth_roles[16], depth_roles[17],)
            .await
            .is_err()
    );
    let depth_after_rejection: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(depth_before_rejection, depth_after_rejection);
    let deepest_path: Option<i16> = conn
        .table("authority_role_closure")
        .filter(db::col("boundary_key").eq(boundary(1_i64).key()))
        .filter(db::col("ancestor_role_id").eq(depth_roles[0].get()))
        .filter(db::col("descendant_role_id").eq(depth_roles[16].get()))
        .value("max_depth")
        .await?;
    assert_eq!(deepest_path, Some(16));

    // Direct grants work without a role assignment; changing Allow to Deny
    // updates the same row atomically and invalidates previous query scopes.
    store
        .grant_direct_permission(
            boundary(1_i64),
            principal(boundary(1_i64), 10_i64),
            Ability::View,
        )
        .await?;
    let direct_context =
        verified_context(boundary(1_i64), principal(boundary(1_i64), 10_i64)).await?;
    let direct_policy = policy.query(&direct_context).await?;
    assert!(direct_policy.contains(ResourceId::new(9)).await?);
    assert!(direct_policy.contains(ResourceId::new(11)).await?);
    store
        .deny_direct_permission(
            boundary(1_i64),
            principal(boundary(1_i64), 10_i64),
            Ability::View,
        )
        .await?;
    assert_eq!(direct_policy.count().await?, 0);
    assert_eq!(policy.query(&direct_context).await?.count().await?, 0);

    // Role IDs and permission rows are tenant-qualified by composite FKs.
    // A tenant-1 role cannot be assigned inside tenant 2. The failed
    // operation must roll back its revision increment as well.
    let before_failed_assignment: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(2_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .assign_role(boundary(2_i64), principal(boundary(2_i64), 9_i64), reader)
            .await
            .is_err()
    );
    let after_failed_assignment: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(2_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(before_failed_assignment, after_failed_assignment);
    let tenant_two_reader = store.create_role(boundary(2_i64), "reader").await?;
    let before_cross_tenant_inheritance: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(2_i64).key()))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(boundary(2_i64), tenant_two_reader, reader)
            .await
            .is_err()
    );
    let after_cross_tenant_inheritance: Option<i64> = conn
        .table("authority_boundaries")
        .filter(db::col("boundary_key").eq(boundary(2_i64).key()))
        .value("revision")
        .await?;
    assert_eq!(
        before_cross_tenant_inheritance,
        after_cross_tenant_inheritance
    );
    store
        .grant_role_permission(boundary(2_i64), tenant_two_reader, Ability::View)
        .await?;
    store
        .assign_role(
            boundary(2_i64),
            principal(boundary(2_i64), 9_i64),
            tenant_two_reader,
        )
        .await?;
    let tenant_two_policy = VersionedPolicy::<File>::with_permissions(
        bigint_authority(),
        1,
        Ability::View,
        rules(),
        catalog,
        8,
    )?;
    let tenant_two_context =
        verified_context(boundary(2_i64), principal(boundary(2_i64), 9_i64)).await?;
    let tenant_two_scope = tenant_two_policy.query(&tenant_two_context).await?;
    assert!(tenant_two_scope.contains(ResourceId::new(10)).await?);
    assert!(!tenant_two_scope.contains(ResourceId::new(9)).await?);
    assert!(!tenant_two_scope.contains(ResourceId::new(1)).await?);
    store
        .revoke_role(
            boundary(2_i64),
            principal(boundary(2_i64), 9_i64),
            tenant_two_reader,
        )
        .await?;
    assert_eq!(tenant_two_scope.count().await?, 0);
    assert_eq!(
        tenant_two_policy
            .query(&tenant_two_context)
            .await?
            .count()
            .await?,
        0
    );

    // The generic store also accepts UUID tenant/principal identities.
    let uuid_catalog =
        PermissionCatalog::<UuidDeal>::new(vec![Permission::new(Ability::View, "deals.view")])
            .unwrap();
    let uuid_store = RbacStore::<UuidDeal>::new(uuid_authority(), uuid_catalog.clone());
    let uuid_tenant = Uuid::from_u128(1);
    let uuid_principal = Uuid::from_u128(123456);
    uuid_store.provision(boundary(uuid_tenant)).await?;
    let uuid_role = uuid_store
        .create_role(boundary(uuid_tenant), "reviewer")
        .await?;
    uuid_store
        .grant_role_permission(boundary(uuid_tenant), uuid_role, Ability::View)
        .await?;
    uuid_store
        .assign_role(
            boundary(uuid_tenant),
            principal(boundary(uuid_tenant), uuid_principal),
            uuid_role,
        )
        .await?;
    let uuid_policy = VersionedPolicy::<UuidDeal>::with_permissions(
        uuid_authority(),
        1,
        Ability::View,
        uuid_rbac_rules(),
        uuid_catalog,
        8,
    )?;
    let uuid_context = verified_context(
        boundary(uuid_tenant),
        principal(boundary(uuid_tenant), uuid_principal),
    )
    .await?;
    let uuid_scope = uuid_policy.query(&uuid_context).await?;
    assert!(uuid_scope.count().await? > 0);
    uuid_store
        .revoke_role_permission(boundary(uuid_tenant), uuid_role, Ability::View)
        .await?;
    assert_eq!(
        uuid_scope.count().await?,
        0,
        "UUID RBAC revocation must fence an old scope"
    );
    assert_eq!(uuid_policy.query(&uuid_context).await?.count().await?, 0);
    Ok(())
}

// Public seam: an ability-branded service cannot run without a live,
// transaction-scoped and independently field-guarded authorization.
struct ViewFile;
struct UpdateFile;
impl authority_laravel::AbilityMarker<File> for ViewFile {
    const ABILITY: Ability = Ability::View;
}
impl authority_laravel::AbilityMarker<File> for UpdateFile {
    const ABILITY: Ability = Ability::Update;
}

// Inspection and simulation must match the actual authoritative SQL
// decision, including three-valued NULL handling and live permission facts.
async fn inspector_equivalence() -> laravel::Result<()> {
    use authority_laravel::ImpactKind;
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let policy = authority.policy::<File>(2, Ability::View, rules(), 8)?;
    let ids = [1, 2, 3, 4, 5, 6, 7, 8, 99999].map(ResourceId::new);
    let reports = policy.inspect_many(&ctx, &ids).await?;
    assert_eq!(reports.len(), ids.len());
    for item in &reports {
        let actual = policy
            .query(&ctx)
            .await?
            .contains(ResourceId::new(item.id))
            .await?;
        assert_eq!(
            item.report
                .as_ref()
                .is_some_and(|r| r.explanation.decision.allowed()),
            actual
        );
    }
    let find = |id| {
        reports
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .report
            .as_ref()
    };
    assert!(find(2).is_none());
    assert!(find(6).is_none());
    assert!(find(99999).is_none());
    assert_eq!(find(3).unwrap().explanation.reason, Reason::ExplicitDeny);
    assert!(find(3).unwrap().conflict());
    assert_eq!(
        find(5).unwrap().explanation.reason,
        Reason::MissingOrInvalidAttribute
    );
    assert_eq!(
        find(7).unwrap().explanation.reason,
        Reason::MissingOrInvalidAttribute
    );
    assert_eq!(
        find(4).unwrap().explanation.reason,
        Reason::NoApplicableAllow
    );
    assert_eq!(find(8).unwrap().explanation.decision, Decision::Allowed);
    let candidate = vec![
        Rule::allow(Ability::View, TypedExpr::always()),
        Rule::deny(
            Ability::View,
            TypedField::<File, bool>::new("locked").eq(true),
        ),
        Rule::require(Ability::View, TypedField::<File, i64>::new("id").ne(8)),
    ];
    let impact = policy.simulate(&ctx, &ids, candidate).await?;
    let change = |id| impact.rows.iter().find(|r| r.id == id).unwrap().change;
    assert_eq!(change(1), ImpactKind::NewlyAllowed);
    assert_eq!(change(8), ImpactKind::NewlyDenied);
    assert_eq!(change(2), ImpactKind::Unavailable);
    assert_eq!(impact.newly_allowed, 3);
    assert_eq!(impact.newly_denied, 1);
    assert_eq!(impact.unavailable, 3);
    assert_eq!(
        impact
            .rows
            .iter()
            .find(|r| r.id == 8)
            .unwrap()
            .proposed
            .as_ref()
            .unwrap()
            .explanation
            .reason,
        Reason::RequiredConstraint
    );
    // Simulating a candidate must not publish, write facts or return a
    // usable authorization scope. The original policy stays authoritative.
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![8]
    );
    assert!(
        policy
            .inspect_many(&ctx, &[ResourceId::new(8); 2])
            .await
            .is_err()
    );
    assert!(policy.inspect_many(&ctx, &[]).await.is_err());
    let oversized = (1..=129).map(ResourceId::new).collect::<Vec<_>>();
    assert!(policy.inspect_many(&ctx, &oversized).await.is_err());
    let stale = authority.policy::<File>(1, Ability::View, rules(), 8)?;
    assert!(
        stale.inspect_many(&ctx, &[ResourceId::new(8)]).await?[0]
            .report
            .is_none()
    );
    // Missing provisioned catalog is not an explicit administrative Deny.
    let unprovisioned = authority.policy_with_permissions(
        2,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "inspector.missing")])
            .unwrap(),
        4,
    )?;
    let report = unprovisioned
        .inspect_many(&ctx, &[ResourceId::new(8)])
        .await?;
    let report = report[0].report.as_ref().unwrap();
    assert_eq!(
        report.explanation.reason,
        Reason::ExternalAuthorizationRequired
    );
    assert!(!report.conflict());
    assert!(!report.permission_paths.as_ref().unwrap().catalog_present);
    Ok(())
}

async fn proof_equivalence() -> laravel::Result<()> {
    use authority_laravel::{Authorized, AuthorizedPolicy, FieldRule};
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let owner = TypedField::<File, i64>::new("owner_id");
    let locked = TypedField::<File, bool>::new("locked");
    let policy = || authority.policy(2, Ability::View, rules(), 4);
    assert!(AuthorizedPolicy::<File, UpdateFile>::new(policy()?, vec![]).is_err());
    assert!(
        AuthorizedPolicy::<File, ViewFile>::new(
            policy()?,
            vec![
                FieldRule::new(owner, vec![])?,
                FieldRule::new(owner, vec![])?
            ]
        )
        .is_err()
    );
    let proof = AuthorizedPolicy::<File, ViewFile>::new(
        policy()?,
        vec![
            FieldRule::new(owner, vec![Rule::allow(Ability::View, TypedExpr::always())])?,
            FieldRule::new(locked, vec![])?,
        ],
    )?;
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    async fn sensitive_service(
        mut access: Authorized<'_, '_, File, ViewFile>,
    ) -> laravel::Result<i64> {
        assert_eq!(access.id().value(), 8);
        assert_eq!(access.context().principal().id(), SecurityId::BigInt(7));
        assert_eq!(access.policy_version(), 2);
        assert!(access.revision() > 0);
        access.revalidate().await?;
        assert!(
            access
                .read(TypedField::<File, bool>::new("locked"))
                .await
                .is_err()
        );
        assert!(
            access
                .read(TypedField::<File, i64>::new("tenant_id"))
                .await
                .is_err()
        );
        assert!(
            access
                .read(TypedField::<File, bool>::new("owner_id"))
                .await
                .is_err()
        );
        Ok(access
            .read(TypedField::<File, i64>::new("owner_id"))
            .await?
            .unwrap())
    }
    assert_eq!(
        proof
            .run(&ctx, ResourceId::new(8), verify, sensitive_service)
            .await?,
        7
    );
    for id in [1, 2, 3, 9999] {
        assert!(
            proof
                .run(
                    &ctx,
                    ResourceId::new(id),
                    verify,
                    async |_| -> laravel::Result<()> { panic!("unauthorized service invoked") }
                )
                .await
                .is_err()
        );
    }
    assert!(
        proof
            .run(
                &ctx,
                ResourceId::new(8),
                async |_, _| Ok(false),
                async |_| -> laravel::Result<()> { panic!("unverified service invoked") }
            )
            .await
            .is_err()
    );
    // Grant-backed proof must revalidate at use and before returning,
    // including expiry during a service await.
    let actor = principal(b, 99881_i64);
    let actor_ctx = verified_context(b, actor).await?;
    let cat = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.proof").with_grants(),
    ])
    .unwrap();
    authority.rbac(cat.clone()).provision(b).await?;
    let grants = authority.grants(cat.clone());
    let mapped = AuthorizedPolicy::<File, ViewFile>::new(
        authority.policy_with_permissions(2, Ability::View, rules(), cat, 4)?,
        vec![FieldRule::new(
            owner,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
        )?],
    )?;
    let expiry = db::default_connection()?
        .query("SELECT statement_timestamp()+interval '2 seconds'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let grant = grants
        .issue(
            b,
            ResourceId::new(8),
            Ability::View,
            RelationshipSubject::principal(actor),
            GrantTerms {
                expires_at: Some(expiry),
                ..GrantTerms::allow()
            },
        )
        .await?;
    let entered = std::cell::Cell::new(false);
    assert!(
        mapped
            .run(
                &actor_ctx,
                ResourceId::new(8),
                verify,
                async |mut access| {
                    assert_eq!(access.read(owner).await?, Some(7));
                    entered.set(true);
                    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
                    assert!(access.revalidate().await.is_err());
                    assert!(access.read(owner).await.is_err());
                    Ok(())
                }
            )
            .await
            .is_err()
    );
    assert!(
        entered.get(),
        "expiry test must actually enter the authorized service"
    );
    grants.revoke(b, grant).await?;
    // A concurrent fact writer must wait for the shared boundary lock.
    // Once committed, the same principal cannot obtain another proof.
    let grant = grants
        .issue(
            b,
            ResourceId::new(8),
            Ability::View,
            RelationshipSubject::principal(actor),
            GrantTerms::allow(),
        )
        .await?;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (service, writer) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            mapped.run(
                &actor_ctx,
                ResourceId::new(8),
                verify,
                async |mut access| {
                    ready_tx.send(()).unwrap();
                    release_rx.await.unwrap();
                    assert_eq!(access.read(owner).await?, Some(7));
                    Ok(())
                }
            ),
            async {
                ready_rx.await.unwrap();
                let mut revoke = Box::pin(grants.revoke(b, grant));
                assert!(
                    tokio::time::timeout(std::time::Duration::from_millis(200), &mut revoke)
                        .await
                        .is_err()
                );
                release_tx.send(()).unwrap();
                revoke.await
            }
        )
    })
    .await
    .expect("proof/revocation lock test must finish");
    service?;
    writer?;
    assert!(
        mapped
            .run(
                &actor_ctx,
                ResourceId::new(8),
                verify,
                async |_| -> laravel::Result<()> { panic!("revoked proof entered service") }
            )
            .await
            .is_err()
    );
    // Non-mutating proof operations do not invalidate existing read scopes.
    let previous = authority
        .policy(2, Ability::View, rules(), 4)?
        .query(&ctx)
        .await?;
    proof
        .run(&ctx, ResourceId::new(8), verify, async |mut access| {
            access.revalidate().await
        })
        .await?;
    assert!(previous.contains(ResourceId::new(8)).await?);
    let stale = AuthorizedPolicy::<File, ViewFile>::new(
        authority.policy(1, Ability::View, rules(), 4)?,
        vec![],
    )?;
    assert!(
        stale
            .run(
                &ctx,
                ResourceId::new(8),
                verify,
                async |_| -> laravel::Result<()> { panic!("stale policy entered service") }
            )
            .await
            .is_err()
    );
    Ok(())
}

// Public API seam: narrowing cannot extend an authorized result set;
// updates verify current membership and both state predicates atomically.
async fn mutation_and_scope_equivalence() -> laravel::Result<()> {
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let foreign = verified_context(boundary(2_i64), principal(boundary(2_i64), 7_i64)).await?;
    let owner = TypedField::<File, i64>::new("owner_id");
    let locked = TypedField::<File, bool>::new("locked");
    let id = TypedField::<File, i64>::new("id");
    let access = authority.policy(2, Ability::View, rules(), 4)?;
    let restriction = ValidatedPolicy::new(vec![Rule::allow(Ability::View, id.eq(8))]).unwrap();
    let restriction = restriction.bind_authorization(&ctx, Ability::View).unwrap();
    assert_eq!(
        access
            .query(&ctx)
            .await?
            .narrow(&restriction)?
            .ids_after(None, 100)
            .await?,
        vec![8]
    );
    let wide = ValidatedPolicy::new(vec![Rule::allow(Ability::View, TypedExpr::always())]).unwrap();
    let wrong = wide.bind_authorization(&foreign, Ability::View).unwrap();
    assert!(access.query(&ctx).await?.narrow(&wrong).is_err());
    let wide = wide.bind_authorization(&ctx, Ability::View).unwrap();
    assert_eq!(
        access
            .query(&ctx)
            .await?
            .narrow(&wide)?
            .ids_after(None, 100)
            .await?,
        vec![8]
    );

    // A row-readable ID must not reveal a field without its own policy.
    let fields = FieldReadPolicy::new(
        authority.policy(2, Ability::View, rules(), 4)?,
        owner,
        vec![Rule::allow(Ability::View, id.eq(1))],
    )?;
    assert_eq!(fields.read(&ctx, ResourceId::new(8)).await?, None);
    let allowed_field = FieldReadPolicy::new(
        authority.policy(2, Ability::View, rules(), 4)?,
        owner,
        vec![Rule::allow(Ability::View, id.eq(8))],
    )?;
    assert_eq!(
        allowed_field.read(&ctx, ResourceId::new(8)).await?,
        Some(Some(7))
    );
    assert_eq!(allowed_field.read(&ctx, ResourceId::new(2)).await?, None);
    assert_eq!(allowed_field.read(&ctx, ResourceId::new(1)).await?, None);
    assert_eq!(
        allowed_field.page(&ctx, None, 100).await?,
        vec![(8, Some(7))]
    );
    assert!(
        FieldReadPolicy::new(
            authority.policy(2, Ability::View, rules(), 4)?,
            TypedField::<File, bool>::new("owner_id"),
            vec![Rule::allow(Ability::View, TypedExpr::always())],
        )
        .is_err()
    );
    let mutation = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(
                Ability::Update,
                owner.eq(7).and(!locked.eq(true)),
            )],
            4,
        )?,
        &["owner_id", "locked"],
        owner.eq(7),
    )?;
    assert!(MutationPatch::<File>::new().set(id, 99).is_err());
    assert!(
        MutationPatch::<File>::new()
            .set(TypedField::<File, i64>::new("tenant_id"), 2)
            .is_err()
    );
    assert!(
        MutationPatch::<File>::new()
            .set(TypedField::<File, bool>::new("owner_id"), true)
            .is_err()
    );
    let old = access.query(&ctx).await?;
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(8),
                MutationPatch::new().set(owner, 9)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(old.contains(ResourceId::new(8)).await?);
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(8),
                MutationPatch::new().set(locked, true)?,
                async |_, _| Ok(false)
            )
            .await
            .is_err()
    );
    assert!(old.contains(ResourceId::new(8)).await?);
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(2),
                MutationPatch::new().set(locked, true)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set(locked, true)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(99),
                MutationPatch::new().set(locked, true)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    // Successful update invalidates an old scope and makes the locked row inaccessible.
    mutation
        .update(
            &ctx,
            ResourceId::new(8),
            MutationPatch::new().set(locked, true)?,
            async |_, _| Ok(true),
        )
        .await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(access.query(&ctx).await?.count().await?, 0);
    let unlock = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(
                Ability::Update,
                owner.eq(7).and(locked.eq(true)),
            )],
            4,
        )?,
        &["locked"],
        !locked.eq(true),
    )?;
    assert!(
        unlock
            .update(
                &ctx,
                ResourceId::new(8),
                MutationPatch::new().set(owner, 7)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    unlock
        .update(
            &ctx,
            ResourceId::new(8),
            MutationPatch::new().set(locked, false)?,
            async |_, _| Ok(true),
        )
        .await?;
    assert_eq!(
        access.query(&ctx).await?.ids_after(None, 100).await?,
        vec![8]
    );
    Ok(())
}

struct WorkflowRecord;
impl Resource for WorkflowRecord {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_workflow";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "status",
            kind: Kind::Text,
        },
        Field {
            name: "amount",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
async fn workflow_transition_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "CREATE TABLE authority_test_workflow(id BIGINT,tenant_id BIGINT,status TEXT,
        amount BIGINT,owner_id BIGINT,locked BOOLEAN NOT NULL,PRIMARY KEY(tenant_id,id))",
    )
    .statement()
    .await?;
    conn.query(
        "INSERT INTO authority_test_workflow VALUES
        (1,1,'draft',100,7,false),(1,2,'draft',200,7,false),
        (2,1,'approved',100,7,false),(3,1,'draft',NULL,7,false),
        (4,1,'draft',100,7,true),(5,1,'draft',100,8,false),
        (6,1,'draft',100,7,false),(7,1,'draft',100,7,false),(8,1,'draft',100,7,false)",
    )
    .statement()
    .await?;
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let foreign_b = boundary(2_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let foreign = verified_context(foreign_b, principal(foreign_b, 7_i64)).await?;
    let status = TypedField::<WorkflowRecord, &'static str>::new("status");
    let amount = TypedField::<WorkflowRecord, i64>::new("amount");
    let owner = TypedField::<WorkflowRecord, i64>::new("owner_id");
    let locked = TypedField::<WorkflowRecord, bool>::new("locked");
    let mutation = || {
        MutationPolicy::new(
            authority.policy(
                2,
                Ability::Update,
                vec![
                    Rule::allow(Ability::Update, owner.eq(7)),
                    Rule::deny(Ability::Update, locked.eq(true)),
                ],
                8,
            )?,
            &["status", "amount", "owner_id"],
            TypedExpr::always(),
        )?
        .with_transition(
            TransitionConstraint::new(
                status
                    .before()
                    .eq("draft")
                    .and(status.after().eq("approved"))
                    .and(amount.after().le_field(amount.before()))
                    .and(owner.unchanged()),
            )
            .unwrap(),
        )
    };
    let duties = authority.duties::<WorkflowRecord>()?;
    let prepare_action = authority_laravel::DutyAction::new("prepare")?;
    let approve_action = authority_laravel::DutyAction::new("approve")?;
    duties.exclude(b, &prepare_action, &approve_action).await?;
    let approve = mutation()?.with_duty(approve_action.clone());
    let view = |version| {
        authority.policy::<WorkflowRecord>(
            version,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            8,
        )
    };
    let read = FieldReadPolicy::new(
        view(2)?,
        status,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    let foreign_read = FieldReadPolicy::new(
        view(1)?,
        status,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    let read_amount = FieldReadPolicy::new(
        view(2)?,
        amount,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    let old = view(2)?.query(&ctx).await?;
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    let patch = |v| MutationPatch::new().set(status, "approved")?.set(amount, v);
    for id in [2, 3, 4, 5, 999] {
        assert!(
            approve
                .update(&ctx, ResourceId::new(id), patch(90)?, verify)
                .await
                .is_err()
        );
    }
    assert!(
        approve
            .update(&ctx, ResourceId::new(1), patch(101)?, verify)
            .await
            .is_err()
    );
    assert!(
        approve
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set(status, "archived")?,
                verify
            )
            .await
            .is_err()
    );
    assert!(
        approve
            .update(&ctx, ResourceId::new(1), patch(90)?.set(owner, 8)?, verify)
            .await
            .is_err()
    );
    assert!(
        approve
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set(amount, 90)?,
                verify
            )
            .await
            .is_err()
    );
    assert!(old.contains(ResourceId::new(1)).await?);
    assert_eq!(
        read.read(&ctx, ResourceId::new(1)).await?,
        Some(Some("draft".into()))
    );
    assert_eq!(
        read_amount.read(&ctx, ResourceId::new(1)).await?,
        Some(Some(100))
    );
    approve
        .update(&ctx, ResourceId::new(1), patch(90)?, verify)
        .await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(
        read.read(&ctx, ResourceId::new(1)).await?,
        Some(Some("approved".into()))
    );
    assert_eq!(
        read_amount.read(&ctx, ResourceId::new(1)).await?,
        Some(Some(90))
    );
    assert_eq!(
        foreign_read.read(&foreign, ResourceId::new(1)).await?,
        Some(Some("draft".into()))
    );
    assert!(
        approve
            .update(&ctx, ResourceId::new(1), patch(80)?, verify)
            .await
            .is_err()
    );
    // An allowed proposal is insufficient if a trigger changes the stored row.
    conn.query("CREATE FUNCTION authority_test_rewrite_workflow() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.id=6 AND NEW.tenant_id=1 THEN NEW.amount=OLD.amount+1; END IF; RETURN NEW; END $$").statement().await?;
    conn.query(
        "CREATE TRIGGER authority_test_rewrite_workflow BEFORE UPDATE ON authority_test_workflow
        FOR EACH ROW EXECUTE FUNCTION authority_test_rewrite_workflow()",
    )
    .statement()
    .await?;
    let old = view(2)?.query(&ctx).await?;
    assert!(
        approve
            .update(&ctx, ResourceId::new(6), patch(90)?, verify)
            .await
            .is_err()
    );
    assert!(old.contains(ResourceId::new(6)).await?);
    assert_eq!(
        read.read(&ctx, ResourceId::new(6)).await?,
        Some(Some("draft".into()))
    );
    assert_eq!(
        read_amount.read(&ctx, ResourceId::new(6)).await?,
        Some(Some(100))
    );
    // Two racing attempts from draft: precisely one may commit.
    let (a, c) = tokio::join!(
        approve.update(&ctx, ResourceId::new(7), patch(90)?, verify),
        approve.update(&ctx, ResourceId::new(7), patch(80)?, verify)
    );
    assert_ne!(a.is_ok(), c.is_ok());
    assert_eq!(
        read_amount.read(&ctx, ResourceId::new(7)).await?,
        Some(Some(if a.is_ok() { 90 } else { 80 }))
    );
    let prepare = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, owner.eq(7))],
            4,
        )?,
        &["amount"],
        TypedExpr::always(),
    )?
    .with_transition(TransitionConstraint::new(status.unchanged().and(amount.changed())).unwrap())?
    .with_duty(prepare_action);
    prepare
        .update(
            &ctx,
            ResourceId::new(8),
            MutationPatch::new().set(amount, 95)?,
            verify,
        )
        .await?;
    assert!(
        approve
            .update(&ctx, ResourceId::new(8), patch(90)?, verify)
            .await
            .is_err()
    );
    assert!(
        duties
            .performed(b, ResourceId::new(1), ctx.actor(), &approve_action)
            .await?
    );
    assert!(
        !duties
            .performed(b, ResourceId::new(6), ctx.actor(), &approve_action)
            .await?
    );
    let events = authority.audit().events_after(b, 0, 500).await?;
    assert!(events.iter().any(|e| e.action == "resource_transitioned"
        && e.resource_type.as_deref() == Some(WorkflowRecord::AUTHORITY_KEY)));
    Ok(())
}

struct CompositeFile;
impl Resource for CompositeFile {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_composite_files";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "title",
            kind: Kind::Text,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
        Field {
            name: "parent_id",
            kind: Kind::Integer,
        },
    ];
}

// Public CRUD seam: parent authorization, stored state and immutable
// tenant-local resource identity must survive every mutation atomically.
async fn protected_crud_equivalence() -> laravel::Result<()> {
    use authority_laravel::{
        AbilityMarker, AuthorizedMutationPolicy, CreatePolicy, DeletePolicy, FieldRule,
    };
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let title = TypedField::<CompositeFile, &'static str>::new("title");
    let locked = TypedField::<CompositeFile, bool>::new("locked");
    let anchor = || {
        authority.policy::<File>(
            2,
            Ability::View,
            vec![Rule::allow(
                Ability::View,
                TypedField::<File, i64>::new("id").eq(8),
            )],
            4,
        )
    };
    let conn = db::default_connection()?;
    conn.query("ALTER TABLE authority_test_composite_files ADD COLUMN parent_id BIGINT")
        .statement()
        .await?;
    let create = CreatePolicy::new(
        anchor()?,
        authority.policy::<CompositeFile>(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, !locked.eq(true))],
            4,
        )?,
        vec![
            FieldRule::new(
                title,
                vec![Rule::allow(Ability::Update, TypedExpr::always())],
            )?,
            FieldRule::new(locked, vec![Rule::allow(Ability::Update, !locked.eq(true))])?,
        ],
    )?
    .with_anchor_field(TypedField::<CompositeFile, i64>::new("parent_id"))?;
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    let patch = |text: &str, closed| {
        MutationPatch::new()
            .set_text(title, text)?
            .set(locked, closed)
    };
    let id = ResourceId::new(601);
    assert!(
        create
            .create(
                &ctx,
                ResourceId::new(2),
                id,
                patch("denied", false)?,
                verify
            )
            .await
            .is_err()
    );
    assert!(
        create
            .create(&ctx, ResourceId::new(8), id, patch("denied", true)?, verify)
            .await
            .is_err()
    );
    assert!(
        create
            .create(
                &ctx,
                ResourceId::new(8),
                id,
                MutationPatch::new().set_text(title, "missing")?,
                verify
            )
            .await
            .is_err()
    );
    assert!(
        create
            .create(
                &ctx,
                ResourceId::new(8),
                id,
                patch("denied", false)?,
                async |_, _| Ok(false)
            )
            .await
            .is_err()
    );
    create
        .create(
            &ctx,
            ResourceId::new(8),
            id,
            patch("safe ' text", false)?,
            verify,
        )
        .await?;
    let row = || {
        authority.policy::<CompositeFile>(
            2,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )
    };
    let read = FieldReadPolicy::new(
        row()?,
        title,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    assert_eq!(read.read(&ctx, id).await?, Some(Some("safe ' text".into())));
    let parent = FieldReadPolicy::new(
        row()?,
        TypedField::<CompositeFile, i64>::new("parent_id"),
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    assert_eq!(parent.read(&ctx, id).await?, Some(Some(8)));
    // A trusted database trigger may normalize values but must not redirect
    // the authorized identity or parent. Both cases roll back the insert.
    conn.query("CREATE FUNCTION authority_test_redirect_create() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF NEW.title='wrong parent' THEN NEW.parent_id=2; END IF;
        IF NEW.title='wrong tenant' THEN NEW.tenant_id=2; END IF;
        RETURN NEW; END $$").statement().await?;
    conn.query("CREATE TRIGGER authority_test_redirect BEFORE INSERT ON authority_test_composite_files FOR EACH ROW EXECUTE FUNCTION authority_test_redirect_create()").statement().await?;
    for text in ["wrong parent", "wrong tenant"] {
        assert!(
            create
                .create(
                    &ctx,
                    ResourceId::new(8),
                    ResourceId::new(604),
                    patch(text, false)?,
                    verify
                )
                .await
                .is_err()
        );
    }
    assert_eq!(read.read(&ctx, ResourceId::new(604)).await?, None);
    conn.query("DROP TRIGGER authority_test_redirect ON authority_test_composite_files")
        .statement()
        .await?;
    conn.query("DROP FUNCTION authority_test_redirect_create()")
        .statement()
        .await?;
    conn.query("INSERT INTO authority_test_composite_files (tenant_id,id,title,locked) VALUES(2,601,'foreign',false)")
        .statement()
        .await?;
    let next = ResourceId::new(602);
    create
        .create(
            &ctx,
            ResourceId::new(8),
            next,
            patch("next", false)?,
            verify,
        )
        .await?;
    let blocked = ResourceId::new(603);
    conn.query("INSERT INTO authority_test_composite_files (tenant_id,id,title,locked) VALUES(1,603,'locked',true)")
        .statement()
        .await?;
    let cat = PermissionCatalog::<CompositeFile>::new(vec![
        Permission::new(Ability::View, "composite.crud").with_grants(),
    ])
    .unwrap();
    authority.rbac(cat.clone()).provision(b).await?;
    let grants = authority.grants(cat.clone());
    let grant = grants
        .issue(
            b,
            id,
            Ability::View,
            RelationshipSubject::principal(ctx.principal()),
            GrantTerms::allow(),
        )
        .await?;
    let delete = DeletePolicy::new(authority.policy::<CompositeFile>(
        2,
        Ability::Update,
        vec![Rule::allow(Ability::Update, !locked.eq(true))],
        4,
    )?)?;
    assert!(
        delete
            .delete_many(&ctx, &[id, blocked], verify)
            .await
            .is_err()
    );
    assert_eq!(read.read(&ctx, id).await?, Some(Some("safe ' text".into())));
    assert!(delete.delete_many(&ctx, &[id, id], verify).await.is_err());
    assert!(delete.delete_many(&ctx, &[], verify).await.is_err());
    assert!(
        delete
            .delete(&ctx, id, async |_, _| Ok(false))
            .await
            .is_err()
    );
    let oversized: Vec<_> = (700..765).map(ResourceId::new).collect();
    assert!(delete.delete_many(&ctx, &oversized, verify).await.is_err());
    let mutation = || {
        MutationPolicy::new(
            authority.policy::<CompositeFile>(
                2,
                Ability::Update,
                vec![Rule::allow(Ability::Update, !locked.eq(true))],
                4,
            )?,
            &["title"],
            !locked.eq(true),
        )
    };
    assert!(mutation()?.update_many(&ctx, vec![], verify).await.is_err());
    let edit = |value: &str| MutationPatch::new().set_text(title, value);
    assert!(
        mutation()?
            .update_many(
                &ctx,
                vec![(id, edit("rollback")?), (blocked, edit("denied")?)],
                verify
            )
            .await
            .is_err()
    );
    assert_eq!(read.read(&ctx, id).await?, Some(Some("safe ' text".into())));
    assert!(
        mutation()?
            .update_many(&ctx, vec![(id, edit("a")?), (id, edit("b")?)], verify)
            .await
            .is_err()
    );
    mutation()?
        .update_many(
            &ctx,
            vec![(next, edit("second")?), (id, edit("first")?)],
            verify,
        )
        .await?;
    assert_eq!(read.read(&ctx, id).await?, Some(Some("first".into())));
    assert_eq!(read.read(&ctx, next).await?, Some(Some("second".into())));
    conn.query("CREATE FUNCTION authority_test_cross_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF NEW.title='alter earlier' THEN UPDATE authority_test_composite_files SET locked=true WHERE tenant_id=1 AND id=601; END IF;
        RETURN NEW; END $$").statement().await?;
    conn.query("CREATE TRIGGER authority_test_cross_update BEFORE UPDATE ON authority_test_composite_files FOR EACH ROW EXECUTE FUNCTION authority_test_cross_update()").statement().await?;
    assert!(
        mutation()?
            .update_many(
                &ctx,
                vec![(id, edit("rollback")?), (next, edit("alter earlier")?)],
                verify
            )
            .await
            .is_err()
    );
    assert_eq!(read.read(&ctx, id).await?, Some(Some("first".into())));
    assert_eq!(read.read(&ctx, next).await?, Some(Some("second".into())));
    conn.query("DROP TRIGGER authority_test_cross_update ON authority_test_composite_files")
        .statement()
        .await?;
    conn.query("DROP FUNCTION authority_test_cross_update()")
        .statement()
        .await?;
    let oversized = (700..765)
        .map(|id| Ok((ResourceId::new(id), edit("too many")?)))
        .collect::<laravel::Result<Vec<_>>>()?;
    assert!(
        mutation()?
            .update_many(&ctx, oversized, verify)
            .await
            .is_err()
    );
    struct EditComposite;
    impl AbilityMarker<CompositeFile> for EditComposite {
        const ABILITY: Ability = Ability::Update;
    }
    struct ViewComposite;
    impl AbilityMarker<CompositeFile> for ViewComposite {
        const ABILITY: Ability = Ability::View;
    }
    assert!(AuthorizedMutationPolicy::<CompositeFile, ViewComposite>::new(mutation()?).is_err());
    let proof = AuthorizedMutationPolicy::<CompositeFile, EditComposite>::new(mutation()?)?;
    assert!(proof.run(&ctx, id, verify, async |_| Ok(())).await.is_err());
    assert!(
        proof
            .run(&ctx, blocked, verify, async |_| -> laravel::Result<()> {
                panic!("denied mutation callback")
            })
            .await
            .is_err()
    );
    assert!(
        proof
            .run(&ctx, id, verify, async |permit| {
                assert_eq!(permit.id().value(), 601);
                permit.apply(edit("rolled back")?).await?;
                Err(laravel::abort_with(403, "callback rejected"))
            })
            .await
            .is_err()
    );
    assert_eq!(read.read(&ctx, id).await?, Some(Some("first".into())));
    assert!(
        proof
            .run(&ctx, id, verify, async |permit| {
                assert!(
                    permit
                        .apply(MutationPatch::new().set(locked, true)?)
                        .await
                        .is_err()
                );
                Ok(())
            })
            .await
            .is_err()
    );
    assert_eq!(read.read(&ctx, id).await?, Some(Some("first".into())));
    proof
        .run(&ctx, id, verify, async |permit| {
            permit.apply(edit("proof")?).await
        })
        .await?;
    assert_eq!(read.read(&ctx, id).await?, Some(Some("proof".into())));
    let old = row()?.query(&ctx).await?;
    delete.delete_many(&ctx, &[next, id], verify).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(read.read(&ctx, id).await?, None);
    assert_eq!(read.read(&ctx, next).await?, None);
    assert!(grants.revoke(b, grant).await.is_err());
    assert!(
        create
            .create(&ctx, ResourceId::new(8), id, patch("reuse", false)?, verify)
            .await
            .is_err()
    );
    let foreign = verified_context(boundary(2_i64), principal(boundary(2_i64), 7_i64)).await?;
    let foreign_read = FieldReadPolicy::new(
        authority.policy::<CompositeFile>(
            1,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        title,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    assert_eq!(
        foreign_read.read(&foreign, id).await?,
        Some(Some("foreign".into()))
    );
    let events = authority.audit().events_after(b, 0, 500).await?;
    for action in ["resources_updated", "resources_deleted"] {
        let event = events.iter().find(|e| e.action == action).unwrap();
        assert!(event.affected_resources.contains("i64:601"));
        assert!(event.affected_resources.contains("i64:602"));
        assert!(!event.affected_resources.contains("first"));
    }
    Ok(())
}

// Public search interface: results are invariant under changes of hidden
// values while row/field visibility stays fixed. All queries are live PG.
async fn field_search_equivalence() -> laravel::Result<()> {
    use authority_core::Compare;
    use authority_laravel::{
        FieldProjection, FieldRule, SearchFilter, SearchRequest, SearchSort, SortDirection,
    };
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_composite_files (tenant_id,id,title,locked,parent_id) VALUES
        (1,710,'alpha 100%',false,10),(1,711,'alpha 100_',false,20),
        (1,712,'alpha 100%',true,900),(1,713,NULL,false,NULL),
        (1,714,'ALPHA 100%',false,9223372036854775807),
        (1,715,'alpha 100%',false,9223372036854775807),
        (1,716,'alpha 100%',false,-99),(2,710,'alpha 100%',false,-999)",
    )
    .statement()
    .await?;
    let id = TypedField::<CompositeFile, i64>::new("id");
    let title = TypedField::<CompositeFile, &'static str>::new("title");
    let parent = TypedField::<CompositeFile, i64>::new("parent_id");
    let locked = TypedField::<CompositeFile, bool>::new("locked");
    let row = authority.policy(
        2,
        Ability::View,
        vec![
            Rule::allow(Ability::View, id.ge(710).and(id.le(716))),
            Rule::deny(Ability::View, id.eq(716)),
        ],
        4,
    )?;
    let catalog = PermissionCatalog::<CompositeFile>::new(vec![Permission::new(
        Ability::View,
        "composite.field.search_total",
    )])
    .unwrap();
    let rbac = authority.rbac(catalog.clone());
    rbac.provision(b).await?;
    rbac.grant_direct_permission(b, ctx.actor(), Ability::View)
        .await?;
    let projection = FieldProjection::new(
        row,
        vec![
            FieldRule::new(
                title,
                vec![
                    Rule::allow(Ability::View, TypedExpr::always()),
                    Rule::deny(Ability::View, locked.eq(true)),
                ],
            )?,
            FieldRule::new(parent, vec![Rule::deny(Ability::View, locked.eq(true))])?
                .with_permissions(catalog)?,
            FieldRule::new(locked, vec![])?,
        ],
    )?;
    let contains = |text: &str| SearchRequest {
        filters: vec![SearchFilter::Contains {
            field: "title".into(),
            text: text.into(),
        }],
        sort: vec![],
    };
    let matching = projection.search(&ctx, &contains("100%")).await?;
    assert_eq!(matching.count().await?, 3);
    assert_eq!(matching.ids_page(0, 10).await?, vec![710, 714, 715]);
    assert_eq!(matching.ids_page(1, 1).await?, vec![714]);
    assert_eq!(
        projection
            .search(&ctx, &contains("100_"))
            .await?
            .ids_page(0, 10)
            .await?,
        vec![711]
    );
    assert_eq!(
        projection
            .search(&ctx, &contains("' OR TRUE --"))
            .await?
            .count()
            .await?,
        0
    );
    assert_eq!(
        projection
            .search(&ctx, &contains("\\"))
            .await?
            .count()
            .await?,
        0
    );
    let null = SearchRequest {
        filters: vec![SearchFilter::IsNull {
            field: "title".into(),
            is_null: true,
        }],
        sort: vec![],
    };
    assert_eq!(
        projection
            .search(&ctx, &null)
            .await?
            .ids_page(0, 10)
            .await?,
        vec![713]
    );
    let sorted = SearchRequest {
        filters: vec![],
        sort: vec![SearchSort {
            field: "parent_id".into(),
            direction: SortDirection::Desc,
        }],
    };
    let sorted = projection.search(&ctx, &sorted).await?;
    assert_eq!(sorted.ids_page(0, 10).await?, vec![713, 714, 715, 711, 710]);
    assert_eq!(sorted.count().await?, 5);
    let page = sorted
        .page_fields(1, 2, &["title", "parent_id", "locked"])
        .await?;
    assert_eq!(
        page.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![714, 715]
    );
    assert_eq!(
        page[0].fields["parent_id"],
        authority_laravel::FieldVisibility::Visible(Some(TransitionValue::Integer(i64::MAX)))
    );
    assert_eq!(
        page[0].fields["locked"],
        authority_laravel::FieldVisibility::Hidden
    );
    assert!(
        sorted
            .page_fields(0, 10, &["title", "title"])
            .await
            .is_err()
    );
    assert!(sorted.page_fields(0, 10, &["tenant_id"]).await.is_err());
    assert!(sorted.page_fields(0, 10, &[]).await.is_err());
    let summary = sorted.integer_summary("parent_id").await?;
    assert_eq!(summary.rows, 5);
    assert_eq!(summary.non_null, 4);
    assert_eq!(summary.sum.as_deref(), Some("18446744073709551644"));
    assert_eq!(summary.min, Some(10));
    assert_eq!(summary.max, Some(i64::MAX));
    let multi = SearchRequest {
        filters: vec![
            SearchFilter::Contains {
                field: "title".into(),
                text: "alpha".into(),
            },
            SearchFilter::Compare {
                field: "parent_id".into(),
                op: Compare::Ge,
                value: TransitionValue::Integer(20),
            },
        ],
        sort: vec![SearchSort {
            field: "parent_id".into(),
            direction: SortDirection::Asc,
        }],
    };
    assert_eq!(
        projection
            .search(&ctx, &multi)
            .await?
            .ids_page(0, 10)
            .await?,
        vec![711, 714, 715]
    );
    let unequal = SearchRequest {
        filters: vec![SearchFilter::Compare {
            field: "parent_id".into(),
            op: Compare::Ne,
            value: TransitionValue::Integer(10),
        }],
        sort: vec![],
    };
    assert_eq!(
        projection
            .search(&ctx, &unequal)
            .await?
            .ids_page(0, 10)
            .await?,
        vec![711, 714, 715]
    );
    let null_only = projection
        .search(&ctx, &null)
        .await?
        .integer_summary("parent_id")
        .await?;
    assert_eq!(null_only.rows, 1);
    assert_eq!(null_only.non_null, 0);
    assert_eq!(null_only.sum, None);
    let all = projection.search(&ctx, &SearchRequest::default()).await?;
    assert_eq!(all.count().await?, 6);
    assert_eq!(all.integer_summary("parent_id").await?, summary);
    // Hidden values, including NULL, may change without influencing results.
    conn.query("UPDATE authority_test_composite_files SET parent_id=NULL,title=NULL WHERE tenant_id=1 AND id=712").statement().await?;
    assert_eq!(matching.count().await?, 3);
    assert_eq!(
        projection
            .search(&ctx, &null)
            .await?
            .ids_page(0, 10)
            .await?,
        vec![713]
    );
    assert_eq!(sorted.integer_summary("parent_id").await?, summary);
    assert_eq!(sorted.ids_page(0, 10).await?, vec![713, 714, 715, 711, 710]);
    for name in ["id", "tenant_id", "title; DROP TABLE users", "unknown"] {
        assert!(
            projection
                .search(
                    &ctx,
                    &SearchRequest {
                        filters: vec![SearchFilter::IsNull {
                            field: name.into(),
                            is_null: true
                        }],
                        sort: vec![]
                    }
                )
                .await
                .is_err()
        );
    }
    assert!(projection.search(&ctx, &contains("")).await.is_err());
    assert!(
        projection
            .search(&ctx, &contains(&"x".repeat(257)))
            .await
            .is_err()
    );
    let wrong = SearchRequest {
        filters: vec![SearchFilter::Compare {
            field: "parent_id".into(),
            op: Compare::Eq,
            value: TransitionValue::Text("10".into()),
        }],
        sort: vec![],
    };
    assert!(projection.search(&ctx, &wrong).await.is_err());
    let duplicate = SearchRequest {
        filters: vec![],
        sort: vec![
            SearchSort {
                field: "title".into(),
                direction: SortDirection::Asc
            };
            2
        ],
    };
    assert!(projection.search(&ctx, &duplicate).await.is_err());
    let too_many = SearchRequest {
        filters: vec![
            SearchFilter::IsNull {
                field: "title".into(),
                is_null: true
            };
            17
        ],
        sort: vec![],
    };
    assert!(projection.search(&ctx, &too_many).await.is_err());
    assert!(sorted.ids_page(100001, 1).await.is_err());
    assert!(sorted.ids_page(0, 1001).await.is_err());
    assert!(sorted.ids_page(0, 0).await.is_err());
    // Revocation fences prior scopes and denies aggregate/search on the
    // newly loaded scope without suppressing ordinary row-only results.
    rbac.deny_direct_permission(b, ctx.actor(), Ability::View)
        .await?;
    assert_eq!(sorted.count().await?, 0);
    assert!(sorted.ids_page(0, 10).await?.is_empty());
    assert!(sorted.page_fields(0, 10, &["title"]).await?.is_empty());
    assert_eq!(sorted.integer_summary("parent_id").await?.sum, None);
    let fresh = projection.search(&ctx, &SearchRequest::default()).await?;
    assert_eq!(fresh.count().await?, 6);
    let denied = fresh.integer_summary("parent_id").await?;
    assert_eq!(denied.rows, 0);
    assert_eq!(denied.non_null, 0);
    assert_eq!(denied.sum, None);
    assert_eq!(denied.min, None);
    assert_eq!(denied.average, None);
    assert_eq!(projection.search(&ctx, &multi).await?.count().await?, 0);
    conn.query("DELETE FROM authority_test_composite_files WHERE id BETWEEN 710 AND 716")
        .statement()
        .await?;
    Ok(())
}

async fn tenant_local_ids_mutation_and_fields() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "CREATE TABLE authority_test_composite_files (
        tenant_id BIGINT NOT NULL, id BIGINT NOT NULL, title TEXT, locked BOOLEAN NOT NULL,
        PRIMARY KEY(tenant_id,id))",
    )
    .statement()
    .await?;
    conn.query("INSERT INTO authority_test_composite_files VALUES (1,1,NULL,false),(2,1,'other tenant',false)").statement().await?;
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let foreign_b = boundary(2_i64);
    let foreign = verified_context(foreign_b, principal(foreign_b, 7_i64)).await?;
    let title = TypedField::<CompositeFile, &'static str>::new("title");
    let locked = TypedField::<CompositeFile, bool>::new("locked");
    let fields = FieldReadPolicy::new(
        authority.policy(
            2,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        title,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    let foreign_fields = FieldReadPolicy::new(
        authority.policy(
            1,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        title,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
    )?;
    assert_eq!(fields.read(&ctx, ResourceId::new(1)).await?, Some(None));
    // A row-visible but field-hidden result differs from an authorized NULL.
    use authority_laravel::{FieldProjection, FieldRule, FieldVisibility};
    let projection = FieldProjection::new(
        authority.policy(
            2,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        vec![
            FieldRule::new(title, vec![Rule::allow(Ability::View, TypedExpr::always())])?,
            FieldRule::new(locked, vec![Rule::deny(Ability::View, TypedExpr::always())])?,
        ],
    )?;
    let result = projection.read(&ctx, ResourceId::new(1)).await?.unwrap();
    assert_eq!(
        result.fields.get("title"),
        Some(&FieldVisibility::Visible(None))
    );
    assert_eq!(result.fields.get("locked"), Some(&FieldVisibility::Hidden));
    assert!(projection.read(&ctx, ResourceId::new(99)).await?.is_none());
    assert_eq!(projection.page(&ctx, None, 10).await?.len(), 1);
    let catalog = PermissionCatalog::<CompositeFile>::new(vec![Permission::new(
        Ability::View,
        "composite.field.title",
    )])
    .unwrap();
    let field_rbac = authority.rbac(catalog.clone());
    field_rbac.provision(b).await?;
    let restricted = FieldProjection::new(
        authority.policy(
            2,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        vec![FieldRule::new(title, vec![])?.with_permissions(catalog)?],
    )?;
    assert_eq!(
        restricted
            .read(&ctx, ResourceId::new(1))
            .await?
            .unwrap()
            .fields["title"],
        FieldVisibility::Hidden
    );
    field_rbac
        .grant_direct_permission(b, ctx.actor(), Ability::View)
        .await?;
    assert_eq!(
        restricted
            .read(&ctx, ResourceId::new(1))
            .await?
            .unwrap()
            .fields["title"],
        FieldVisibility::Visible(None)
    );
    field_rbac
        .deny_direct_permission(b, ctx.actor(), Ability::View)
        .await?;
    assert_eq!(
        restricted
            .read(&ctx, ResourceId::new(1))
            .await?
            .unwrap()
            .fields["title"],
        FieldVisibility::Hidden
    );
    let write_catalog = PermissionCatalog::<CompositeFile>::new(vec![Permission::new(
        Ability::Update,
        "composite.field.title_write",
    )])
    .unwrap();
    let write_rbac = authority.rbac(write_catalog.clone());
    write_rbac.provision(b).await?;
    let restricted_edit = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["title"],
        TypedExpr::always(),
    )?
    .with_field_rules(vec![
        FieldRule::new(title, vec![])?.with_permissions(write_catalog)?,
    ])?;
    assert!(
        restricted_edit
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set(title, "forbidden")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    write_rbac
        .grant_direct_permission(b, ctx.actor(), Ability::Update)
        .await?;
    restricted_edit
        .update(
            &ctx,
            ResourceId::new(1),
            MutationPatch::new().set(title, "permitted")?,
            async |_, _| Ok(true),
        )
        .await?;
    write_rbac
        .deny_direct_permission(b, ctx.actor(), Ability::Update)
        .await?;
    assert!(
        restricted_edit
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set(title, "forbidden")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    let guarded = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["title", "locked"],
        TypedExpr::always(),
    )?
    .with_field_rules(vec![
        FieldRule::new(title, vec![Rule::allow(Ability::Update, locked.eq(false))])?,
        FieldRule::new(
            locked,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
        )?,
    ])?;
    let old = projection.read(&ctx, ResourceId::new(1)).await?.unwrap();
    // The title write permission must also hold on the stored state.
    assert!(
        guarded
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new()
                    .set(title, "forbidden")?
                    .set(locked, true)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert_eq!(
        projection.read(&ctx, ResourceId::new(1)).await?.unwrap(),
        old
    );
    let no_guard = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["title", "locked"],
        TypedExpr::always(),
    )?;
    assert!(
        no_guard
            .with_field_rules(vec![FieldRule::new(title, vec![])?])
            .is_err()
    );
    guarded
        .update(
            &ctx,
            ResourceId::new(1),
            MutationPatch::new().set(title, "allowed")?,
            async |_, _| Ok(true),
        )
        .await?;
    assert_eq!(
        projection
            .read(&ctx, ResourceId::new(1))
            .await?
            .unwrap()
            .fields
            .get("title"),
        Some(&FieldVisibility::Visible(Some(TransitionValue::Text(
            "allowed".into()
        ))))
    );
    let edit = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, !locked.eq(true))],
            4,
        )?,
        &["title"],
        !locked.eq(true),
    )?;
    let text = "a quote ' and an SQL-looking string ; --";
    edit.update(
        &ctx,
        ResourceId::new(1),
        MutationPatch::new().set_text(title, text)?,
        async |_, _| Ok(true),
    )
    .await?;
    assert_eq!(
        fields.read(&ctx, ResourceId::new(1)).await?,
        Some(Some(text.to_owned()))
    );
    assert_eq!(
        foreign_fields.read(&foreign, ResourceId::new(1)).await?,
        Some(Some("other tenant".to_owned()))
    );
    // A grant can authorize a mutation, but direct Deny and revocation
    // must override it even when a caller retained an earlier read scope.
    let catalog = PermissionCatalog::<CompositeFile>::new(vec![
        Permission::new(Ability::Update, "composite.update").with_grants(),
    ])
    .unwrap();
    let rbac = authority.rbac(catalog.clone());
    rbac.provision(b).await?;
    let grants = authority.grants(catalog.clone());
    let subject = RelationshipSubject::principal(ctx.principal());
    let grant = grants
        .issue(
            b,
            ResourceId::new(1),
            Ability::Update,
            subject,
            GrantTerms::allow(),
        )
        .await?;
    let grant_edit = MutationPolicy::new(
        authority.policy_with_permissions(2, Ability::Update, vec![], catalog, 4)?,
        &["title"],
        !locked.eq(true),
    )?;
    rbac.deny_direct_permission(b, ctx.principal(), Ability::Update)
        .await?;
    assert!(
        grant_edit
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set_text(title, "denied")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert_eq!(
        fields.read(&ctx, ResourceId::new(1)).await?,
        Some(Some(text.to_owned()))
    );
    rbac.revoke_direct_permission(b, ctx.principal(), Ability::Update)
        .await?;
    grant_edit
        .update(
            &ctx,
            ResourceId::new(1),
            MutationPatch::new().set_text(title, "granted")?,
            async |_, _| Ok(true),
        )
        .await?;
    grants.revoke(b, grant).await?;
    assert!(
        grant_edit
            .update(
                &ctx,
                ResourceId::new(1),
                MutationPatch::new().set_text(title, "revoked")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert_eq!(
        fields.read(&ctx, ResourceId::new(1)).await?,
        Some(Some("granted".to_owned()))
    );

    // Time-based revocation is checked after a row lock wait, not just
    // when the policy is bound or when the transaction begins.
    let end = conn
        .query("SELECT statement_timestamp()+interval '3 seconds'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    grants
        .issue(
            b,
            ResourceId::new(1),
            Ability::Update,
            subject,
            GrantTerms {
                expires_at: Some(end),
                ..GrantTerms::allow()
            },
        )
        .await?;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (verified_tx, verified_rx) = tokio::sync::oneshot::channel();
    let (holder, attempt) = tokio::join!(
        async {
            conn.transaction(async |tx| {
                tx.query("SELECT id FROM authority_test_composite_files WHERE tenant_id=1 AND id=1 FOR UPDATE")
                    .select().await?;
                ready_tx.send(()).unwrap();
                verified_rx.await.unwrap();
                db::query!(tx,"SELECT pg_sleep_until({end})").select().await?;
                Ok(())
            }).await
        },
        async {
            ready_rx.await.unwrap();
            grant_edit
                .update(
                    &ctx,
                    ResourceId::new(1),
                    MutationPatch::new().set_text(title, "expired")?,
                    async |_, _| {
                        verified_tx.send(()).unwrap();
                        Ok(true)
                    },
                )
                .await
        }
    );
    holder?;
    assert!(
        attempt.is_err(),
        "grant expiry during a row lock wait must reject the update"
    );
    assert_eq!(
        fields.read(&ctx, ResourceId::new(1)).await?,
        Some(Some("granted".to_owned()))
    );
    Ok(())
}

// Public seams: role conflicts and guarded administration share the
// existing RBAC store, writer transaction and full polymorphic identity.
async fn administration_and_duties() -> laravel::Result<()> {
    use authority_laravel::{RoleAdminDecision, RoleAdminMode, RoleChange};
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let catalog =
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.view")]).unwrap();
    let rbac = authority.rbac(catalog.clone());
    rbac.provision(b).await?;
    let admin = authority.role_administration(2)?;
    let maker = rbac.create_role(b, "sod_maker").await?;
    let checker = rbac.create_role(b, "sod_checker").await?;
    let parent = rbac.create_role(b, "sod_parent").await?;
    rbac.grant_role_permission(b, maker, Ability::View).await?;
    rbac.exclude_roles(b, maker, checker).await?;
    let actor = principal(b, 8801_i64);
    let target = principal(b, 8802_i64);
    let contact = entity(b, "contact", 8802_i64);
    let ctx = verified_context(b, actor).await?;
    let approve = async |_: &mut db::AnyTransaction<'_>,
                         _: &AuthorizationContext,
                         _: RoleChange| Ok(RoleAdminDecision::Verified);
    let assign = RoleChange::Assign {
        principal: target,
        role: maker,
    };
    assert!(admin.change(&ctx, assign, approve).await.is_err());
    rbac.grant_role_administration(b, actor, maker, RoleAdminMode::Manage)
        .await?;
    // Explicit admin capability alone is not a right to assign an unheld role.
    assert!(admin.change(&ctx, assign, approve).await.is_err());
    rbac.assign_role(b, actor, maker).await?;
    assert!(
        admin
            .change(
                &ctx,
                RoleChange::Assign {
                    principal: actor,
                    role: maker
                },
                approve
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change(
                &ctx,
                RoleChange::Assign {
                    principal: principal(boundary(2_i64), 8802_i64),
                    role: maker
                },
                approve
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change(&ctx, assign, async |_, _, _| Ok(RoleAdminDecision::Denied))
            .await
            .is_err()
    );
    let policy = authority.policy_with_permissions(2, Ability::View, vec![], catalog, 4)?;
    assert_eq!(
        policy
            .query(&verified_context(b, target).await?)
            .await?
            .count()
            .await?,
        0
    );
    admin.change(&ctx, assign, approve).await?;
    assert!(
        policy
            .query(&verified_context(b, target).await?)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    assert_eq!(
        policy
            .query(&verified_context(b, contact).await?)
            .await?
            .count()
            .await?,
        0
    );
    // Holding the requested role through inheritance is sufficient, but
    // administration capability is not inherited to other role IDs.
    let senior = rbac.create_role(b, "sod_senior").await?;
    rbac.inherit_role(b, senior, maker).await?;
    rbac.assign_role(b, actor, senior).await?;
    rbac.revoke_role(b, actor, maker).await?;
    assert!(
        admin
            .change(
                &ctx,
                RoleChange::Assign {
                    principal: target,
                    role: senior
                },
                approve
            )
            .await
            .is_err()
    );
    admin.change(&ctx, assign, approve).await?;
    rbac.revoke_role(b, actor, senior).await?;
    assert!(admin.change(&ctx, assign, approve).await.is_err());
    rbac.assign_role(b, actor, maker).await?;
    // Effective-role conflicts include hierarchy, not just assigned role IDs.
    assert!(rbac.assign_role(b, target, checker).await.is_err());
    rbac.inherit_role(b, parent, checker).await?;
    assert!(rbac.assign_role(b, target, parent).await.is_err());
    rbac.assign_role(b, contact, parent).await?;
    assert!(rbac.inherit_role(b, parent, maker).await.is_err());
    // Inserting a conflict after assignments must also roll back.
    let extra = rbac.create_role(b, "sod_extra").await?;
    rbac.assign_role(b, target, extra).await?;
    assert!(rbac.exclude_roles(b, maker, extra).await.is_err());
    let old = policy.query(&verified_context(b, target).await?).await?;
    rbac.deny_direct_permission(b, actor, Ability::View).await?;
    assert!(
        admin
            .change(
                &ctx,
                RoleChange::Revoke {
                    principal: target,
                    role: maker
                },
                approve
            )
            .await
            .is_err()
    );
    rbac.revoke_direct_permission(b, actor, Ability::View)
        .await?;
    admin
        .change(
            &ctx,
            RoleChange::Revoke {
                principal: target,
                role: maker,
            },
            approve,
        )
        .await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(
        policy
            .query(&verified_context(b, target).await?)
            .await?
            .count()
            .await?,
        0
    );
    rbac.revoke_role_administration(b, actor, maker).await?;
    assert!(admin.change(&ctx, assign, approve).await.is_err());
    let concurrent = principal(b, 8803_i64);
    let (a, c) = tokio::join!(
        rbac.assign_role(b, concurrent, maker),
        rbac.assign_role(b, concurrent, checker)
    );
    assert_ne!(a.is_ok(), c.is_ok());
    // Four-eyes mode: approval must be separate, current and exactly scoped.
    let approver = principal(b, 8804_i64);
    let target_approval_context = verified_context(b, target).await?;
    let approver_ctx = verified_context(b, approver).await?;
    rbac.assign_role(b, approver, maker).await?;
    rbac.grant_role_administration(b, actor, maker, RoleAdminMode::ManageWithApproval)
        .await?;
    rbac.grant_role_administration(b, approver, maker, RoleAdminMode::Approve)
        .await?;
    assert!(admin.change(&ctx, assign, approve).await.is_err());
    assert!(
        admin
            .change(&ctx, assign, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(ctx)
            ))
            .await
            .is_err()
    );
    assert!(admin.change(&approver_ctx, assign, approve).await.is_err());
    assert!(
        admin
            .change(&ctx, assign, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(target_approval_context)
            ))
            .await
            .is_err()
    );
    assert!(
        authority
            .role_administration(1)?
            .change(&ctx, assign, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(approver_ctx)
            ))
            .await
            .is_err()
    );
    // An approved but conflicting assignment must not commit or invalidate scopes.
    let contact_assign = RoleChange::Assign {
        principal: contact,
        role: maker,
    };
    let prior = policy.query(&ctx).await?;
    assert!(prior.contains(ResourceId::new(8)).await?);
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_role_approval (id BIGINT PRIMARY KEY, consumed BOOLEAN NOT NULL)")
        .statement().await?;
    conn.query("INSERT INTO authority_test_role_approval VALUES (1,false)")
        .statement()
        .await?;
    let consume_approval =
        async |tx: &mut db::AnyTransaction<'_>, _: &AuthorizationContext, _: RoleChange| {
            let changed = tx
            .query(
                "UPDATE authority_test_role_approval SET consumed=true WHERE id=1 AND NOT consumed",
            )
            .update()
            .await?;
            Ok(if changed == 1 {
                RoleAdminDecision::ApprovedBy(approver_ctx)
            } else {
                RoleAdminDecision::Denied
            })
        };
    assert!(
        admin
            .change(&ctx, contact_assign, consume_approval)
            .await
            .is_err()
    );
    assert_eq!(
        conn.query("SELECT consumed FROM authority_test_role_approval WHERE id=1")
            .scalar::<bool>()
            .await?,
        Some(false)
    );
    assert!(
        admin
            .change(&ctx, contact_assign, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(approver_ctx)
            ))
            .await
            .is_err()
    );
    assert!(prior.contains(ResourceId::new(8)).await?);
    admin
        .change(&ctx, assign, async |_, _, _| {
            Ok(RoleAdminDecision::ApprovedBy(approver_ctx))
        })
        .await?;
    assert!(
        policy
            .query(&verified_context(b, target).await?)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    let revoke = RoleChange::Revoke {
        principal: target,
        role: maker,
    };
    rbac.revoke_role_administration(b, approver, maker).await?;
    assert!(
        admin
            .change(&ctx, revoke, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(approver_ctx)
            ))
            .await
            .is_err()
    );
    // Removing an actor removes their capability even if the ID is reused.
    authority
        .revisions()
        .remove_entity(actor, async |_| Ok(()))
        .await?;
    assert!(rbac.assign_role(b, actor, maker).await.is_err());
    rbac.grant_role_administration(b, approver, maker, RoleAdminMode::Approve)
        .await?;
    assert!(
        admin
            .change(&ctx, revoke, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(approver_ctx)
            ))
            .await
            .is_err()
    );
    // Exclusions are canonical and removable, including in the other order.
    rbac.remove_role_exclusion(b, checker, maker).await?;
    rbac.assign_role(b, target, checker).await?;
    assert!(rbac.exclude_roles(b, maker, checker).await.is_err());
    rbac.revoke_role(b, target, checker).await?;
    // The failed addition left the previous state intact.
    rbac.exclude_roles(b, checker, maker).await?;
    assert!(rbac.assign_role(b, target, checker).await.is_err());
    assert!(rbac.exclude_roles(b, maker, maker).await.is_err());
    let other_role = rbac.create_role(boundary(2_i64), "sod_foreign").await?;
    assert!(rbac.exclude_roles(b, maker, other_role).await.is_err());

    // Independently configured standalone boundary with UUID administrator
    // and bigint Contact as the target; no tenant columns or tenant model.
    let standalone = BoundaryConfig::new("admin_standalone", "primary", BoundaryMode::Standalone)
        .unwrap()
        .resolve(None)
        .unwrap();
    let service = authority_for(standalone);
    service.revisions().initialize(standalone, 1).await?;
    let docs = PermissionCatalog::<StandaloneDocument>::new(vec![Permission::new(
        Ability::View,
        "documents.view",
    )])
    .unwrap();
    let store = service.rbac(docs.clone());
    store.provision(standalone).await?;
    let reader = store.create_role(standalone, "doc_reader").await?;
    let writer = store.create_role(standalone, "doc_writer").await?;
    store
        .grant_role_permission(standalone, reader, Ability::View)
        .await?;
    store.exclude_roles(standalone, reader, writer).await?;
    let uuid_actor = principal(standalone, Uuid::from_u128(42));
    let contact = entity(standalone, "contact", 42_i64);
    let same_id_user = principal(standalone, 42_i64);
    let service_ctx = verified_context(standalone, uuid_actor).await?;
    store.assign_role(standalone, uuid_actor, reader).await?;
    store
        .grant_role_administration(standalone, uuid_actor, reader, RoleAdminMode::Manage)
        .await?;
    let administration = service.role_administration(1)?;
    let contact_change = RoleChange::Assign {
        principal: contact,
        role: reader,
    };
    assert!(
        administration
            .change(
                &verified_context(standalone, same_id_user).await?,
                contact_change,
                approve
            )
            .await
            .is_err()
    );
    administration
        .change(&service_ctx, contact_change, approve)
        .await?;
    let scope = service.policy_with_permissions(1, Ability::View, vec![], docs, 4)?;
    assert!(
        scope
            .query(&verified_context(standalone, contact).await?)
            .await?
            .contains(ResourceId::new(1))
            .await?
    );
    assert_eq!(
        scope
            .query(&verified_context(standalone, same_id_user).await?)
            .await?
            .count()
            .await?,
        0
    );
    assert!(
        store
            .assign_role(standalone, contact, writer)
            .await
            .is_err()
    );
    store.assign_role(standalone, same_id_user, writer).await?;
    Ok(())
}

static AUDIT_LISTENER_FAIL: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
async fn audit_listener(
    _: laravel::event::Event<authority_laravel::AuthorizationRevisionChanged>,
) -> laravel::Result<()> {
    if AUDIT_LISTENER_FAIL.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(laravel::abort_with(503, "listener failure fixture"));
    }
    Ok(())
}

// Same integration test binary, separate OS process and native application
// context. No inherited PostgreSQL connection or in-memory plan cache.
async fn isolated_worker(mode: &'static str, expected: i32) -> laravel::Result<()> {
    let executable = std::env::current_exe()
        .map_err(|_| laravel::abort_with(503, "Worker executable unavailable"))?;
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new(executable)
            .args([
                "--ignored",
                "--exact",
                "authority_distributed_worker",
                "--nocapture",
            ])
            .env("AUTHORITY_TEST_WORKER_MODE", mode)
            .output()
    })
    .await
    .map_err(|_| laravel::abort_with(503, "Worker join failed"))?
    .map_err(|_| laravel::abort_with(503, "Worker start failed"))?;
    assert_eq!(
        result.status.code(),
        Some(expected),
        "worker {mode} failed: {}",
        String::from_utf8_lossy(&result.stdout)
    );
    Ok(())
}

#[tokio::test]
#[ignore = "spawned only by the disposable PostgreSQL integration parent"]
async fn authority_distributed_worker() -> laravel::Result<()> {
    let mode = std::env::var("AUTHORITY_TEST_WORKER_MODE").expect("isolated worker mode required");
    let url =
        std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL URL required");
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
        })
        .create();
    app.boot().await?;
    app.scope(async || {
        match mode.as_str() {
            "revoke" => {
                let b = boundary(79_i64);
                let catalog = PermissionCatalog::<File>::new(vec![Permission::new(
                    Ability::View,
                    "files.distributed",
                )])
                .unwrap();
                bigint_authority()
                    .rbac(catalog)
                    .deny_direct_permission(b, principal(b, 7_i64), Ability::View)
                    .await?;
            }
            "crash" => {
                let b = BoundaryConfig::new("audit_test", "primary", BoundaryMode::Standalone)
                    .unwrap()
                    .resolve(None)
                    .unwrap();
                let worker = authority_laravel::RevisionConsumer::new(
                    authority_for(b),
                    b,
                    "crash_worker",
                    1,
                )?;
                worker
                    .deliver_next(async |event| {
                        assert_eq!(event.revision, 0);
                        std::process::exit(42);
                    })
                    .await?;
                panic!("worker did not claim");
            }
            _ => panic!("invalid worker mode"),
        }
        Ok(())
    })
    .await
}

async fn cross_process_revocation() -> laravel::Result<()> {
    let b = boundary(79_i64);
    let authority = bigint_authority();
    initialize(b, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let conn = db::default_connection()?;
    conn.query("INSERT INTO authority_test_files VALUES(9001,79,7,false)")
        .statement()
        .await?;
    let catalog =
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.distributed")])
            .unwrap();
    let rbac = authority.rbac(catalog.clone());
    rbac.provision(b).await?;
    rbac.grant_direct_permission(b, ctx.actor(), Ability::View)
        .await?;
    let policy = authority.policy_with_permissions(1, Ability::View, vec![], catalog, 8)?;
    let scope = policy.query(&ctx).await?;
    assert_eq!(scope.count().await?, 1);
    // An ambient repeatable-read snapshot cannot be allowed to mask a
    // revocation committed by another OS process.
    conn.transaction(async |tx| {
        tx.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .statement()
            .await?;
        let key = b.key();
        let old = db::query!(
            tx,
            "SELECT revision FROM authority_boundaries WHERE boundary_key={key}"
        )
        .scalar::<i64>()
        .await?;
        isolated_worker("revoke", 0).await?;
        let same = db::query!(
            tx,
            "SELECT revision FROM authority_boundaries WHERE boundary_key={key}"
        )
        .scalar::<i64>()
        .await?;
        assert_eq!(same, old, "fixture must retain the old DB snapshot");
        assert_eq!(
            scope.count().await?,
            0,
            "revocation must not use ambient snapshot"
        );
        assert_eq!(policy.query(&ctx).await?.count().await?, 0);
        Ok(())
    })
    .await?;
    assert_eq!(scope.count().await?, 0);
    Ok(())
}

async fn durable_audit_and_events() -> laravel::Result<()> {
    use authority_laravel::{
        AuthorizationRevisionChanged, RoleAdminDecision, RoleAdminMode, RoleChange,
    };
    let b = BoundaryConfig::new("audit_test", "primary", BoundaryMode::Standalone)
        .unwrap()
        .resolve(None)
        .unwrap();
    let authority = authority_for(b);
    let audit = authority.audit();
    authority.revisions().initialize(b, 1).await?;
    let init = audit.events_after(b, -1, 10).await?;
    assert_eq!(init.len(), 1);
    assert_eq!(init[0].action, "boundary_initialized");
    assert_eq!(init[0].revision, 0);
    assert!(!audit.changes_after(b, 0, 0, 500).await?.is_empty());
    let cat = PermissionCatalog::<StandaloneDocument>::new(vec![Permission::new(
        Ability::View,
        "documents.view",
    )])
    .unwrap();
    let actor = principal(b, Uuid::from_u128(765));
    let approver = principal(b, 766_i64);
    let recipient = entity(b, "contact", 765_i64);
    let ctx = verified_context(b, actor).await?;
    let approval = verified_context(b, approver).await?;
    let correlation = Uuid::from_u128(4321);
    let attributed = authority
        .clone()
        .with_audit_actor(&ctx)?
        .with_audit_correlation(correlation);
    let rbac = attributed.rbac(cat);
    rbac.provision(b).await?;
    let role = rbac.create_role(b, "audit_reader").await?;
    rbac.assign_role(b, actor, role).await?;
    rbac.assign_role(b, approver, role).await?;
    rbac.grant_role_administration(b, actor, role, RoleAdminMode::ManageWithApproval)
        .await?;
    rbac.grant_role_administration(b, approver, role, RoleAdminMode::Approve)
        .await?;
    let before = audit.events_after(b, -1, 500).await?;
    let cursor = before.last().unwrap().revision;
    let created = before.iter().find(|e| e.action == "role_created").unwrap();
    assert_eq!(created.actor_type.as_deref(), Some(actor.entity_type()));
    assert_eq!(created.correlation_id, Some(correlation));
    let admin = attributed.role_administration(1)?;
    let command = RoleChange::Assign {
        principal: recipient,
        role,
    };
    assert!(
        admin
            .change(&ctx, command, async |_, _, _| Ok(RoleAdminDecision::Denied))
            .await
            .is_err()
    );
    assert!(audit.events_after(b, cursor, 10).await?.is_empty());
    let failed: laravel::Result<()> = attributed
        .revisions()
        .mutate(b, async |_| Err(laravel::abort_with(409, "audit rollback")))
        .await;
    assert!(failed.is_err());
    assert!(audit.events_after(b, cursor, 10).await?.is_empty());
    admin
        .change(&ctx, command, async |_, _, _| {
            Ok(RoleAdminDecision::ApprovedBy(approval))
        })
        .await?;
    let after = audit.events_after(b, cursor, 10).await?;
    assert_eq!(after.len(), 1);
    let event = &after[0];
    assert_eq!(event.revision, cursor + 1);
    assert_eq!(event.action, "role_assigned");
    assert_eq!(event.actor_key.as_deref(), Some(actor.id().key().as_str()));
    assert_eq!(
        event.approver_key.as_deref(),
        Some(approver.id().key().as_str())
    );
    assert_eq!(event.correlation_id, Some(correlation));
    let changes = audit.changes_after(b, event.revision, 0, 10).await?;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].fact_table, "authority_principal_roles");
    assert_eq!(changes[0].operation, "INSERT");
    assert!(changes[0].before_fact.is_none());
    assert!(
        changes[0]
            .after_fact
            .as_deref()
            .unwrap()
            .contains("contact")
    );
    assert!(
        audit
            .changes_after(b, event.revision, changes[0].id, 10)
            .await?
            .is_empty()
    );
    assert!(audit.events_after(boundary(1_i64), -1, 10).await.is_err());
    // Native dispatcher receives only committed envelopes, replay is explicit.
    let events = laravel::event::fake().only::<AuthorizationRevisionChanged>();
    let delivered = audit.dispatch_after(b, cursor, 10).await?;
    assert_eq!(delivered, event.revision);
    let dispatched = events.dispatched::<AuthorizationRevisionChanged>();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].revision, delivered);
    assert_eq!(audit.dispatch_after(b, delivered, 10).await?, delivered);
    assert_eq!(events.dispatched::<AuthorizationRevisionChanged>().len(), 1);
    drop(events);
    // Listener failure must not erase the committed outbox or advance caller
    // checkpoint; an explicit retry of that revision succeeds.
    AUDIT_LISTENER_FAIL.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(audit.dispatch_after(b, cursor, 10).await.is_err());
    assert_eq!(
        audit.events_after(b, cursor, 10).await?[0].revision,
        delivered
    );
    assert_eq!(audit.dispatch_after(b, cursor, 10).await?, delivered);
    // Durable checkpoint: committed outbox, lease ownership, retry and
    // restart. Multiple workers never acknowledge each other's claims.
    use authority_laravel::{Delivery, RevisionConsumer};
    let consumer = RevisionConsumer::new(authority.clone(), b, "cache_invalidation", 2)?;
    consumer.register().await?;
    consumer.register().await?;
    assert_eq!(consumer.checkpoint().await?, -1);
    assert!(
        consumer
            .deliver_next(async |event| {
                assert_eq!(event.revision, 0);
                Err(laravel::abort_with(503, "delivery failure"))
            })
            .await
            .is_err()
    );
    assert_eq!(consumer.checkpoint().await?, -1);
    assert_eq!(
        consumer
            .deliver_next(async |event| {
                assert_eq!(event.revision, 0);
                Ok(())
            })
            .await?,
        Delivery::Delivered(0)
    );
    let restarted = RevisionConsumer::new(authority.clone(), b, "cache_invalidation", 2)?;
    assert_eq!(restarted.checkpoint().await?, 0);
    let (ready, entered) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (first, second) = tokio::join!(
        consumer.deliver_next(async |event| {
            assert_eq!(event.revision, 1);
            ready.send(()).unwrap();
            wait.await.unwrap();
            Ok(())
        }),
        async {
            entered.await.unwrap();
            let result = restarted
                .deliver_next(async |_| panic!("live lease stolen"))
                .await;
            release.send(()).unwrap();
            result
        }
    );
    assert_eq!(first?, Delivery::Delivered(1));
    assert_eq!(second?, Delivery::Busy);
    assert_eq!(restarted.checkpoint().await?, 1);
    let short = RevisionConsumer::new(authority.clone(), b, "cache_invalidation", 1)?;
    let (ready, entered) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (late, recovered) = tokio::join!(
        short.deliver_next(async |event| {
            assert_eq!(event.revision, 2);
            ready.send(()).unwrap();
            wait.await.unwrap();
            Ok(())
        }),
        async {
            entered.await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
            let result = restarted
                .deliver_next(async |event| {
                    assert_eq!(event.revision, 2);
                    Ok(())
                })
                .await;
            release.send(()).unwrap();
            result
        }
    );
    assert!(late.is_err());
    assert_eq!(recovered?, Delivery::Delivered(2));
    assert_eq!(consumer.checkpoint().await?, 2);
    for revision in 3..=delivered {
        assert_eq!(
            consumer
                .deliver_next(async |event| {
                    assert_eq!(event.revision, revision);
                    Ok(())
                })
                .await?,
            Delivery::Delivered(revision)
        );
    }
    assert_eq!(
        consumer
            .deliver_next(async |_| panic!("outbox empty"))
            .await?,
        Delivery::Idle
    );
    let crash = RevisionConsumer::new(authority.clone(), b, "crash_worker", 1)?;
    crash.register().await?;
    isolated_worker("crash", 42).await?;
    assert_eq!(crash.checkpoint().await?, -1);
    tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
    assert_eq!(
        crash
            .deliver_next(async |event| {
                assert_eq!(event.revision, 0);
                Ok(())
            })
            .await?,
        Delivery::Delivered(0)
    );
    let independent = RevisionConsumer::new(authority.clone(), b, "other_consumer", 2)?;
    independent.register().await?;
    assert_eq!(independent.checkpoint().await?, -1);
    assert!(RevisionConsumer::new(authority.clone(), b, "invalid key", 2).is_err());
    assert!(RevisionConsumer::new(authority.clone(), b, "valid", 0).is_err());
    // Revoke and remove entity; old events keep their historical identities.
    rbac.revoke_role(b, recipient, role).await?;
    authority
        .revisions()
        .remove_entity(actor, async |_| Ok(()))
        .await?;
    let history = audit.events_after(b, cursor, 10).await?;
    assert_eq!(history[0].actor_key, event.actor_key);
    assert_eq!(history[1].action, "role_revoked");
    let revoked = audit.changes_after(b, history[1].revision, 0, 10).await?;
    assert_eq!(revoked[0].operation, "DELETE");
    assert!(revoked[0].after_fact.is_none());
    authority.revisions().publish(b, 2).await?;
    let published = audit
        .events_after(b, history.last().unwrap().revision, 10)
        .await?;
    assert_eq!(published[0].policy_version, 2);
    assert_eq!(published[0].action, "policy_published");
    // A conflicting role exclusion writes a fact before it fails. Both
    // fact snapshot and revision envelope must roll back, not just the role.
    let other = rbac.create_role(b, "audit_other").await?;
    rbac.assign_role(b, recipient, role).await?;
    rbac.assign_role(b, recipient, other).await?;
    let last = audit
        .events_after(b, -1, 500)
        .await?
        .last()
        .unwrap()
        .revision;
    assert!(rbac.exclude_roles(b, role, other).await.is_err());
    assert!(audit.events_after(b, last, 10).await?.is_empty());
    assert!(audit.changes_after(b, last + 1, 0, 10).await?.is_empty());
    rbac.revoke_role(b, recipient, other).await?;
    assert_eq!(audit.events_after(b, last, 10).await?[0].revision, last + 1);
    Ok(())
}

// Dynamic SoD seam: same public MutationPolicy, revision and audit store.
async fn dynamic_duties() -> laravel::Result<()> {
    use authority_laravel::DutyAction;
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let b2 = boundary(2_i64);
    let duties = authority.duties::<CompositeFile>()?;
    let make = DutyAction::new("prepare").unwrap();
    let approve = DutyAction::new("approve").unwrap();
    assert!(DutyAction::new("a;drop table").is_err());
    duties.exclude(b, &make, &approve).await?;
    let actor = verified_context(b, principal(b, 123456_i64)).await?;
    let contact = verified_context(b, entity(b, "contact", 123456_i64)).await?;
    let foreign = verified_context(b2, principal(b2, 123456_i64)).await?;
    let title = TypedField::<CompositeFile, &'static str>::new("title");
    let policy = |version| {
        MutationPolicy::new(
            authority.policy(
                version,
                Ability::Update,
                vec![Rule::allow(Ability::Update, TypedExpr::always())],
                4,
            )?,
            &["title"],
            TypedExpr::always(),
        )
    };
    let patch = |v: &str| MutationPatch::new().set_text(title, v);
    // A configured resource cannot use an unlabelled protected mutation.
    assert!(
        policy(2)?
            .update(
                &actor,
                ResourceId::new(1),
                patch("unlabelled")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    let prepare = policy(2)?.with_duty(make.clone());
    let confirm = policy(2)?.with_duty(approve.clone());
    prepare
        .update(
            &actor,
            ResourceId::new(1),
            patch("prepared")?,
            async |_, _| Ok(true),
        )
        .await?;
    assert!(
        confirm
            .update(
                &actor,
                ResourceId::new(1),
                patch("self approved")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    confirm
        .update(
            &contact,
            ResourceId::new(1),
            patch("independent")?,
            async |_, _| Ok(true),
        )
        .await?;
    // Same native ID in a different boundary is not the same resource.
    policy(1)?
        .with_duty(approve.clone())
        .update(
            &foreign,
            ResourceId::new(1),
            patch("foreign approval")?,
            async |_, _| Ok(true),
        )
        .await?;
    assert!(
        duties
            .performed(b, ResourceId::new(1), actor.actor(), &make)
            .await?
    );
    assert!(
        !duties
            .performed(b, ResourceId::new(1), actor.actor(), &approve)
            .await?
    );
    assert!(
        duties
            .performed(b, ResourceId::new(1), contact.actor(), &approve)
            .await?
    );
    // Two conflicting operations submitted concurrently against one row:
    // revision locking and committed history admit exactly one.
    let conn = db::default_connection()?;
    conn.query("INSERT INTO authority_test_composite_files VALUES (1,2,'race',false),(1,3,'rollback',false)").statement().await?;
    let (a, c) = tokio::join!(
        prepare.update(
            &actor,
            ResourceId::new(2),
            patch("prepared")?,
            async |_, _| Ok(true)
        ),
        confirm.update(
            &actor,
            ResourceId::new(2),
            patch("approved")?,
            async |_, _| Ok(true)
        )
    );
    assert_ne!(a.is_ok(), c.is_ok());
    let rejected = MutationPolicy::new(
        authority.policy(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["title"],
        TypedField::<CompositeFile, bool>::new("locked").eq(true),
    )?
    .with_duty(make.clone());
    assert!(
        rejected
            .update(
                &actor,
                ResourceId::new(3),
                patch("should rollback")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        !duties
            .performed(b, ResourceId::new(3), actor.actor(), &make)
            .await?
    );
    confirm
        .update(
            &actor,
            ResourceId::new(3),
            patch("valid approval")?,
            async |_, _| Ok(true),
        )
        .await?;
    assert!(
        prepare
            .update(
                &actor,
                ResourceId::new(3),
                patch("reverse conflict")?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    // Maintenance can remove a rule but must not silently erase the history.
    duties.remove_exclusion(b, &approve, &make).await?;
    confirm
        .update(
            &actor,
            ResourceId::new(1),
            patch("no longer excluded")?,
            async |_, _| Ok(true),
        )
        .await?;
    assert!(duties.exclude(b, &make, &approve).await.is_err());
    assert!(
        duties
            .performed(b, ResourceId::new(1), actor.actor(), &make)
            .await?
    );
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
struct CustomObject;
#[cfg(feature = "dynamic-policy")]
impl Resource for CustomObject {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_custom_objects";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "object_kind",
            kind: Kind::Text,
        },
        Field {
            name: "number_slot",
            kind: Kind::Integer,
        },
        Field {
            name: "text_slot",
            kind: Kind::Text,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

#[cfg(feature = "dynamic-policy")]
impl DynamicResource for CustomObject {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        match name {
            "view" => Some(Ability::View),
            "update" => Some(Ability::Update),
            _ => None,
        }
    }
}
#[cfg(feature = "dynamic-policy")]
struct ChangedCustomObject;
#[cfg(feature = "dynamic-policy")]
impl Resource for ChangedCustomObject {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = CustomObject::TABLE;
    const AUTHORITY_KEY: &'static str = CustomObject::AUTHORITY_KEY;
    const TENANT_FIELD: Option<&'static str> = CustomObject::TENANT_FIELD;
    const TENANT_KIND: Option<Kind> = CustomObject::TENANT_KIND;
    const FIELDS: &'static [Field] = CustomObject::FIELDS;
}
#[cfg(feature = "dynamic-policy")]
impl DynamicResource for ChangedCustomObject {
    const CONTRACT_VERSION: u32 = 2;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        CustomObject::ability_slot(name)
    }
}
#[cfg(feature = "dynamic-policy")]
async fn dynamic_schema_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "CREATE TABLE authority_test_custom_objects(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,
        object_kind TEXT NOT NULL,number_slot BIGINT,text_slot TEXT,locked BOOLEAN,
        PRIMARY KEY(tenant_id,id))",
    )
    .statement()
    .await?;
    conn.query(
        "INSERT INTO authority_test_custom_objects VALUES
        (1,71,'invoices',100,'ready',false),(2,71,'invoices',100,'ready',true),
        (3,71,'tickets',100,'ready',false),(4,71,'invoices',NULL,'ready',false),
        (1,72,'invoices',100,'ready',false),(5,71,'invoices',100,'other',false)",
    )
    .statement()
    .await?;
    let b = boundary(71_i64);
    let foreign_b = boundary(72_i64);
    let authority = bigint_authority();
    initialize(b, 1).await?;
    initialize(foreign_b, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let foreign = verified_context(foreign_b, principal(foreign_b, 7_i64)).await?;
    let registry = authority.dynamic_schemas();
    let source = r#"object invoices discriminator object_kind;
        field total integer number_slot;
        field status text text_slot;
        field closed boolean locked;
        ability read_invoice view;
        allow read_invoice when total >= 100 and status == "ready";
        deny read_invoice when closed == true;"#;
    let manifest = registry.prepare::<CustomObject>(source)?;
    assert!(
        registry
            .load::<CustomObject>(b, "invoices", "read_invoice", 4)
            .await
            .is_err()
    );
    let tickets=registry.prepare::<CustomObject>("object tickets discriminator object_kind; ability read_ticket view; allow read_ticket when true;")?;
    registry.publish(b, 1, 2, &[manifest, tickets]).await?;
    let policy = registry
        .load::<CustomObject>(b, "invoices", "read_invoice", 4)
        .await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    assert_eq!(
        registry
            .load::<CustomObject>(b, "tickets", "read_ticket", 4)
            .await?
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![3]
    );
    assert!(
        registry
            .load::<ChangedCustomObject>(b, "invoices", "read_invoice", 4)
            .await
            .is_err()
    );
    let restarted = authority_for(b).dynamic_schemas();
    assert_eq!(
        restarted
            .load::<CustomObject>(b, "invoices", "read_invoice", 4)
            .await?
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1]
    );
    let key = b.key();
    assert!(
        db::query!(
            conn,
            "UPDATE authority_dynamic_schemas SET source='invalid' WHERE boundary_key={key}"
        )
        .statement()
        .await
        .is_err()
    );
    assert!(
        db::query!(
            conn,
            "DELETE FROM authority_dynamic_schemas WHERE boundary_key={key}"
        )
        .statement()
        .await
        .is_err()
    );
    assert!(policy.query(&foreign).await.is_err());
    assert!(
        registry
            .load::<CustomObject>(foreign_b, "invoices", "read_invoice", 4)
            .await
            .is_err()
    );
    assert_eq!(
        registry
            .source_at::<CustomObject>(b, 2, "invoices")
            .await?
            .as_deref(),
        Some(source)
    );
    let (ability, compiled) = DynamicManifest::parse(source)
        .unwrap()
        .compile::<CustomObject>(2, authority.registry(), "read_invoice")
        .unwrap();
    let plan = compile::<CustomObject>(&ctx, ability, &compiled).unwrap();
    let row = Row::from([
        ("id", Value::Integer(1)),
        ("tenant_id", Value::Integer(71)),
        ("object_kind", Value::Text("invoices")),
        ("number_slot", Value::Integer(100)),
        ("text_slot", Value::Text("ready")),
        ("locked", Value::Boolean(false)),
    ]);
    assert!(plan.check(&row).allowed());
    let mut other = row.clone();
    other.insert("object_kind", Value::Text("tickets"));
    assert!(!plan.check(&other).allowed());
    let mut missing = row.clone();
    missing.remove("number_slot");
    assert!(!plan.check(&missing).allowed());
    assert!(
        registry
            .prepare::<CustomObject>(&format!(
                "{source} allow read_invoice when tenant_id == 71;"
            ))
            .is_err()
    );
    assert!(
        registry
            .prepare::<CustomObject>(&format!("{source} allow unknown when true;"))
            .is_err()
    );
    assert!(registry.prepare::<CustomObject>("object invoices discriminator object_kind; field bad text number_slot; ability read view;").is_err());
    let old = policy.query(&ctx).await?;
    let duplicate = registry.prepare::<CustomObject>(source)?;
    let duplicate2 = registry.prepare::<CustomObject>(source)?;
    assert!(
        registry
            .publish(b, 2, 3, &[duplicate, duplicate2])
            .await
            .is_err()
    );
    assert!(old.contains(ResourceId::new(1)).await?);
    let literal = r#"object invoices discriminator object_kind; field status text text_slot;
        ability read_invoice view; allow read_invoice when status == "ready' OR 1=1 --";"#;
    let changed = registry.prepare::<CustomObject>(literal)?;
    assert!(registry.publish(b, 1, 3, &[changed]).await.is_err());
    assert!(old.contains(ResourceId::new(1)).await?);
    let changed = registry.prepare::<CustomObject>(literal)?;
    registry.publish(b, 2, 3, &[changed]).await?;
    assert_eq!(old.count().await?, 0);
    assert!(policy.query(&ctx).await.is_err());
    assert_eq!(
        registry
            .load::<CustomObject>(b, "invoices", "read_invoice", 4)
            .await?
            .query(&ctx)
            .await?
            .count()
            .await?,
        0
    );
    assert!(
        registry
            .load::<CustomObject>(b, "tickets", "read_ticket", 4)
            .await
            .is_err()
    );
    assert_eq!(
        registry
            .source_at::<CustomObject>(b, 2, "invoices")
            .await?
            .as_deref(),
        Some(source)
    );
    // Roll back by publishing the old source as a NEW release, not reusing version 2.
    let restored = registry.prepare::<CustomObject>(source)?;
    registry.publish(b, 3, 4, &[restored]).await?;
    assert_eq!(
        registry
            .load::<CustomObject>(b, "invoices", "read_invoice", 4)
            .await?
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1]
    );
    assert!(policy.query(&ctx).await.is_err());
    let audit = authority.audit().events_after(b, -1, 100).await?;
    let publication = audit
        .iter()
        .find(|e| e.action == "dynamic_schemas_published" && e.policy_version == 2)
        .unwrap();
    let changes = authority
        .audit()
        .changes_after(b, publication.revision, 0, 100)
        .await?;
    let manifests = changes
        .iter()
        .filter(|c| c.fact_table == "authority_dynamic_schemas")
        .collect::<Vec<_>>();
    assert_eq!(manifests.len(), 2);
    assert!(manifests.iter().all(|c| {
        let snapshot = c.after_fact.as_deref().unwrap();
        !snapshot.contains("\"source\"") && !snapshot.contains("\"storage_contract\"")
    }));
    let allow = registry.prepare::<CustomObject>(source)?;
    let deny = registry.prepare::<CustomObject>(literal)?;
    let allow = [allow];
    let deny = [deny];
    let (a, c) = tokio::join!(
        registry.publish(b, 4, 5, &allow),
        registry.publish(b, 4, 5, &deny)
    );
    assert_ne!(a.is_ok(), c.is_ok());
    let winner = registry
        .load::<CustomObject>(b, "invoices", "read_invoice", 4)
        .await?;
    assert_eq!(
        winner.query(&ctx).await?.ids_after(None, 100).await?,
        if a.is_ok() { vec![1] } else { vec![] }
    );
    let previous = winner.query(&ctx).await?;
    registry.publish(b, 5, 6, &[]).await?;
    assert_eq!(previous.count().await?, 0);
    assert!(
        registry
            .load::<CustomObject>(b, "invoices", "read_invoice", 4)
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
async fn dynamic_permissions_equivalence() -> laravel::Result<()> {
    let b = boundary(73_i64);
    let authority = bigint_authority();
    initialize(b, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let contact = verified_context(b, entity(b, "contact", 7_i64)).await?;
    let outsider = verified_context(b, principal(b, 8_i64)).await?;
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_custom_objects VALUES
        (1,73,'invoices',100,'ready',false),(2,73,'invoices',100,'ready',true),
        (3,73,'tickets',100,'ready',false),(4,73,'invoices',50,'ready',false),
        (5,73,'invoices',100,'ready',false),(6,73,'invoices',100,'ready',false)",
    )
    .statement()
    .await?;
    let registry = authority.dynamic_schemas();
    let source = "object invoices discriminator object_kind; field closed boolean locked;
        field total integer number_slot; ability read view; ability edit update;
        permission read relationships grants; permission edit;
        require read when total >= 100; deny read when closed == true;";
    let tickets = "object tickets discriminator object_kind; ability read view; permission read relationships grants;";
    let prepare = || registry.prepare::<CustomObject>(source);
    let prepare_tickets = || registry.prepare::<CustomObject>(tickets);
    assert!(
        registry
            .prepare::<CustomObject>(
                "object invoices discriminator object_kind; ability read view; permission wrong;"
            )
            .is_err()
    );
    assert!(registry.prepare::<CustomObject>("object invoices discriminator object_kind; ability read view; permission read; permission read grants;").is_err());
    assert!(
        PermissionCatalog::<CustomObject>::new(vec![Permission::new(
            Ability::View,
            "dynamic.v2.invoices.read"
        )])
        .is_err()
    );
    assert!(
        PermissionCatalog::<CustomObject>::new(vec![
            Permission::new(Ability::View, "custom.read").with_relation("dynamic-1")
        ])
        .is_err()
    );
    registry
        .publish(b, 1, 2, &[prepare()?, prepare_tickets()?])
        .await?;
    assert!(
        registry
            .prepare::<CustomObject>(
                "object invoices discriminator text_slot; ability read view; permission read;"
            )
            .is_err()
    );
    let forged = PermissionCatalog::<CustomObject>::for_dynamic_object(
        Ability::View,
        2,
        "invoices",
        "read",
        None,
        true,
    )
    .unwrap();
    assert!(
        authority
            .policy_with_permissions(
                2,
                Ability::View,
                vec![Rule::allow(Ability::View, TypedExpr::always())],
                forged.clone(),
                4
            )
            .is_err()
    );
    assert!(authority.rbac(forged.clone()).provision(b).await.is_err());
    assert!(
        authority
            .grants(forged)
            .issue(
                b,
                ResourceId::new(1),
                Ability::View,
                RelationshipSubject::principal(ctx.actor()),
                GrantTerms::allow()
            )
            .await
            .is_err()
    );
    let invoice = registry
        .load::<CustomObject>(b, "invoices", "read", 8)
        .await?;
    let ticket = registry
        .load::<CustomObject>(b, "tickets", "read", 8)
        .await?;
    let edit = registry
        .load::<CustomObject>(b, "invoices", "edit", 8)
        .await?;
    let rbac = authority.rbac(
        PermissionCatalog::<CustomObject>::new(vec![Permission::new(Ability::View, "custom.read")])
            .unwrap(),
    );
    rbac.provision(b).await?;
    let role = rbac.create_role(b, "dynamic_invoice_reader").await?;
    let child = rbac.create_role(b, "dynamic_invoice_child").await?;
    rbac.inherit_role(b, child, role).await?;
    rbac.assign_role(b, ctx.actor(), child).await?;
    rbac.grant_role_permission(b, role, Ability::View).await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    invoice.change_role_permission(role, true).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    assert_eq!(ticket.query(&ctx).await?.count().await?, 0);
    assert_eq!(edit.query(&ctx).await?.count().await?, 0);
    assert_eq!(invoice.query(&contact).await?.count().await?, 0);
    invoice
        .change_direct_permission(ctx.actor(), Some(PermissionEffect::Deny))
        .await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    invoice.change_direct_permission(ctx.actor(), None).await?;
    let old = invoice.query(&ctx).await?;
    invoice.change_role_permission(role, false).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    invoice
        .change_direct_permission(ctx.actor(), Some(PermissionEffect::Allow))
        .await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    assert_eq!(ticket.query(&ctx).await?.count().await?, 0);
    invoice.change_direct_permission(ctx.actor(), None).await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    let subject = RelationshipSubject::principal(ctx.actor());
    let contact_subject = RelationshipSubject::principal(contact.actor());
    let group = entity(b, "team", 731_i64);
    let graph = authority.relationships();
    graph.grant(b, subject, "member", group).await?;
    let userset = RelationshipSubject::userset(group, "member");
    assert!(
        invoice
            .change_relationship(ResourceId::new(3), subject, true)
            .await
            .is_err()
    );
    assert!(
        invoice
            .change_relationship(ResourceId::new(999), subject, true)
            .await
            .is_err()
    );
    assert!(
        graph
            .grant(
                b,
                subject,
                "dynamic-1",
                resource::<CustomObject>(b, ResourceId::new(1))
            )
            .await
            .is_err()
    );
    invoice
        .change_relationship(ResourceId::new(1), subject, true)
        .await?;
    invoice
        .change_relationship(ResourceId::new(5), userset, true)
        .await?;
    ticket
        .change_relationship(ResourceId::new(3), contact_subject, true)
        .await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 5]
    );
    assert_eq!(ticket.query(&ctx).await?.count().await?, 0);
    assert_eq!(
        ticket.query(&contact).await?.ids_after(None, 100).await?,
        vec![3]
    );
    assert_eq!(invoice.query(&contact).await?.count().await?, 0);
    graph.revoke(b, subject, "member", group).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    assert!(
        invoice
            .issue_grant(ResourceId::new(3), subject, GrantTerms::allow())
            .await
            .is_err()
    );
    let g = invoice
        .issue_grant(ResourceId::new(6), subject, GrantTerms::allow())
        .await?;
    let deny = invoice
        .issue_grant(ResourceId::new(1), subject, GrantTerms::deny())
        .await?;
    let ticket_grant = ticket
        .issue_grant(ResourceId::new(3), subject, GrantTerms::allow())
        .await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![6]
    );
    assert_eq!(
        ticket.query(&ctx).await?.ids_after(None, 100).await?,
        vec![3]
    );
    assert!(ticket.revoke_grant(g).await.is_err());
    assert!(invoice.revoke_grant(ticket_grant).await.is_err());
    invoice.revoke_grant(deny).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 6]
    );
    invoice.revoke_grant(g).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    assert_eq!(invoice.query(&outsider).await?.count().await?, 0);
    invoice
        .change_relationship(ResourceId::new(1), subject, false)
        .await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    graph.grant(b, subject, "member", group).await?;
    let group_grant = invoice
        .issue_grant(ResourceId::new(5), userset, GrantTerms::allow())
        .await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![5]
    );
    assert_eq!(invoice.query(&contact).await?.count().await?, 0);
    graph.revoke(b, subject, "member", group).await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    // The ordinary static grant interface must not revoke a dynamic fact.
    let static_grants = authority.grants(
        PermissionCatalog::<CustomObject>::new(vec![
            Permission::new(Ability::View, "custom.read").with_grants(),
        ])
        .unwrap(),
    );
    assert!(static_grants.revoke(b, group_grant).await.is_err());
    invoice.revoke_grant(group_grant).await?;
    // Explicit retention preserves the exact permission identity, including
    // both Allow and Deny, relation closure and original grant IDs/windows.
    invoice.change_role_permission(role, true).await?;
    invoice
        .change_direct_permission(ctx.actor(), Some(PermissionEffect::Deny))
        .await?;
    invoice
        .change_direct_permission(contact.actor(), Some(PermissionEffect::Allow))
        .await?;
    graph.grant(b, subject, "member", group).await?;
    invoice
        .change_relationship(ResourceId::new(5), userset, true)
        .await?;
    let retained_grant = invoice
        .issue_grant(
            ResourceId::new(6),
            RelationshipSubject::principal(outsider.actor()),
            GrantTerms::allow(),
        )
        .await?;
    let retained_deny = invoice
        .issue_grant(ResourceId::new(1), contact_subject, GrantTerms::deny())
        .await?;
    let revoked = invoice
        .issue_grant(
            ResourceId::new(1),
            RelationshipSubject::principal(outsider.actor()),
            GrantTerms::allow(),
        )
        .await?;
    invoice.revoke_grant(revoked).await?;
    let expiry = conn
        .query("SELECT statement_timestamp()+interval '1 second'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let expired = invoice
        .issue_grant(
            ResourceId::new(5),
            RelationshipSubject::principal(outsider.actor()),
            GrantTerms {
                expires_at: Some(expiry),
                ..GrantTerms::allow()
            },
        )
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        invoice.query(&outsider).await?.ids_after(None, 100).await?,
        vec![6]
    );
    assert!(
        registry
            .preview_retention(b, 2, 3, vec![prepare_tickets()?])
            .await
            .is_err()
    );
    let changed =
        registry.prepare::<CustomObject>(&source.replace("total >= 100", "total >= 50"))?;
    assert!(
        registry
            .preview_retention(b, 2, 3, vec![changed, prepare_tickets()?])
            .await
            .is_err()
    );
    let stale = registry
        .preview_retention(b, 2, 3, vec![prepare()?, prepare_tickets()?])
        .await?;
    assert_eq!(stale.permissions().len(), 3);
    invoice
        .change_direct_permission(contact.actor(), Some(PermissionEffect::Allow))
        .await?;
    assert!(registry.publish_retained(stale).await.is_err());
    let old = invoice.query(&contact).await?;
    let preview = registry
        .preview_retention(b, 2, 3, vec![prepare()?, prepare_tickets()?])
        .await?;
    let read_permission = preview
        .permissions()
        .iter()
        .find(|p| p.permission_key == "dynamic.v2.invoices.read")
        .unwrap();
    assert_eq!(read_permission.role_permissions, 1);
    assert_eq!(read_permission.direct_permissions, 2);
    assert!(read_permission.relationships > 0);
    assert!(read_permission.grants >= 5);
    let retained_id = read_permission.id;
    let preview_revision = preview.revision();
    registry.publish_retained(preview).await?;
    let audit = authority.audit();
    let events = audit.events_after(b, preview_revision, 10).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].policy_version, 3);
    let changes = audit.changes_after(b, events[0].revision, 0, 500).await?;
    assert!(changes.iter().any(|change| {
        change.fact_table == "authority_permissions"
            && change
                .before_fact
                .as_deref()
                .is_some_and(|s| s.contains("dynamic.v2.invoices.read"))
            && change
                .after_fact
                .as_deref()
                .is_some_and(|s| s.contains("dynamic.v3.invoices.read"))
    }));
    let after = registry
        .preview_retention(b, 3, 4, vec![prepare()?, prepare_tickets()?])
        .await?;
    assert!(
        after
            .permissions()
            .iter()
            .any(|p| p.id == retained_id && p.permission_key == "dynamic.v3.invoices.read")
    );
    assert_eq!(old.count().await?, 0);
    assert!(invoice.change_role_permission(role, false).await.is_err());
    let invoice = registry
        .load::<CustomObject>(b, "invoices", "read", 8)
        .await?;
    let ticket = registry
        .load::<CustomObject>(b, "tickets", "read", 8)
        .await?;
    assert_eq!(invoice.query(&ctx).await?.count().await?, 0);
    assert_eq!(
        invoice.query(&contact).await?.ids_after(None, 100).await?,
        vec![5, 6]
    );
    assert_eq!(
        invoice.query(&outsider).await?.ids_after(None, 100).await?,
        vec![6]
    );
    assert_eq!(
        ticket.query(&ctx).await?.ids_after(None, 100).await?,
        vec![3]
    );
    assert!(invoice.revoke_grant(revoked).await.is_err());
    invoice.revoke_grant(expired).await?;
    invoice.revoke_grant(retained_grant).await?;
    assert_eq!(invoice.query(&outsider).await?.count().await?, 0);
    invoice.revoke_grant(retained_deny).await?;
    invoice.change_direct_permission(ctx.actor(), None).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    invoice.change_role_permission(role, false).await?;
    assert_eq!(
        invoice.query(&ctx).await?.ids_after(None, 100).await?,
        vec![5]
    );
    invoice
        .change_direct_permission(contact.actor(), None)
        .await?;
    assert_eq!(invoice.query(&contact).await?.count().await?, 0);
    use authority_laravel::{
        DynamicFactAdministration, DynamicFactChange, FactAdminAction, FactChangeResult,
    };
    let admin_policy = || {
        authority.policy::<CustomObject>(
            3,
            Ability::Update,
            vec![Rule::allow(
                Ability::Update,
                TypedField::<CustomObject, i64>::new("id").eq(6),
            )],
            4,
        )
    };
    let load_invoice = async || {
        registry
            .load::<CustomObject>(b, "invoices", "read", 8)
            .await
    };
    let admin = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::DirectAllow,
    )?;
    assert_eq!(admin.object_key(), "invoices");
    assert_eq!(admin.logical_ability(), "read");
    assert_eq!(admin.version(), 3);
    let verify = async |_: &mut db::AnyTransaction<'_>,
                        _: &AuthorizationContext,
                        _: ResourceId<CustomObject>,
                        _: &DynamicFactChange<CustomObject>| Ok(true);
    let change = || DynamicFactChange::DirectPermission {
        principal: outsider.actor(),
        effect: Some(PermissionEffect::Allow),
    };
    assert!(
        admin
            .change(&ctx, ResourceId::new(1), change(), verify)
            .await
            .is_err()
    );
    assert!(
        admin
            .change(&ctx, ResourceId::new(6), change(), async |_, _, _, _| Ok(
                false
            ))
            .await
            .is_err()
    );
    assert!(
        admin
            .change(
                &ctx,
                ResourceId::new(6),
                DynamicFactChange::DirectPermission {
                    principal: ctx.actor(),
                    effect: Some(PermissionEffect::Allow)
                },
                verify
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change(
                &ctx,
                ResourceId::new(6),
                DynamicFactChange::DirectPermission {
                    principal: outsider.actor(),
                    effect: Some(PermissionEffect::Deny)
                },
                verify
            )
            .await
            .is_err()
    );
    admin
        .change(&ctx, ResourceId::new(6), change(), verify)
        .await?;
    assert_eq!(
        invoice.query(&outsider).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    assert_eq!(ticket.query(&outsider).await?.count().await?, 0);
    let revoke = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::DirectRevoke,
    )?;
    revoke
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::DirectPermission {
                principal: outsider.actor(),
                effect: None,
            },
            verify,
        )
        .await?;
    let role_admin = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::RolePermissionGrant,
    )?;
    assert!(
        role_admin
            .change(
                &ctx,
                ResourceId::new(6),
                DynamicFactChange::RolePermission { role, grant: true },
                verify
            )
            .await
            .is_err()
    );
    let other_role = rbac.create_role(b, "dynamic_guarded_reader").await?;
    rbac.assign_role(b, outsider.actor(), other_role).await?;
    role_admin
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::RolePermission {
                role: other_role,
                grant: true,
            },
            verify,
        )
        .await?;
    assert_eq!(
        invoice.query(&outsider).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    let role_revoke = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::RolePermissionRevoke,
    )?;
    role_revoke
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::RolePermission {
                role: other_role,
                grant: false,
            },
            verify,
        )
        .await?;
    assert_eq!(invoice.query(&outsider).await?.count().await?, 0);
    let rel_admin = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::RelationshipGrant,
    )?;
    let out_subject = RelationshipSubject::principal(outsider.actor());
    assert!(
        rel_admin
            .change(
                &ctx,
                ResourceId::new(6),
                DynamicFactChange::Relationship {
                    target: ResourceId::new(3),
                    subject: out_subject,
                    grant: true
                },
                verify
            )
            .await
            .is_err()
    );
    rel_admin
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::Relationship {
                target: ResourceId::new(1),
                subject: out_subject,
                grant: true,
            },
            verify,
        )
        .await?;
    assert_eq!(
        invoice.query(&outsider).await?.ids_after(None, 100).await?,
        vec![1]
    );
    let rel_revoke = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::RelationshipRevoke,
    )?;
    rel_revoke
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::Relationship {
                target: ResourceId::new(1),
                subject: out_subject,
                grant: false,
            },
            verify,
        )
        .await?;
    let grant_admin = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::GrantAllow,
    )?;
    let FactChangeResult::Issued(grant) = grant_admin
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::IssueGrant {
                target: ResourceId::new(6),
                subject: out_subject,
                terms: GrantTerms::allow(),
            },
            verify,
        )
        .await?
    else {
        panic!("expected grant")
    };
    let grant_revoke = DynamicFactAdministration::new(
        admin_policy()?,
        load_invoice().await?,
        FactAdminAction::GrantRevoke,
    )?;
    assert!(
        grant_revoke
            .change(
                &ctx,
                ResourceId::new(6),
                DynamicFactChange::RevokeGrant { id: ticket_grant },
                verify
            )
            .await
            .is_err()
    );
    grant_revoke
        .change(
            &ctx,
            ResourceId::new(6),
            DynamicFactChange::RevokeGrant { id: grant },
            verify,
        )
        .await?;
    assert_eq!(invoice.query(&outsider).await?.count().await?, 0);
    // Persisted facts must never reappear after an omitted/recreated object.
    invoice.change_role_permission(role, true).await?;
    invoice
        .change_relationship(ResourceId::new(5), subject, true)
        .await?;
    invoice
        .issue_grant(ResourceId::new(6), subject, GrantTerms::allow())
        .await?;
    let old = invoice.query(&ctx).await?;
    assert!(
        registry
            .publish(b, 3, 4, &[prepare_tickets()?])
            .await
            .is_err()
    );
    assert_eq!(old.ids_after(None, 100).await?, vec![1, 5, 6]);
    registry
        .publish_reset_permissions(b, 3, 4, &[prepare_tickets()?])
        .await?;
    assert_eq!(old.count().await?, 0);
    assert!(
        admin
            .change(&ctx, ResourceId::new(6), change(), verify)
            .await
            .is_err()
    );
    assert!(invoice.change_role_permission(role, false).await.is_err());
    assert!(
        invoice
            .issue_grant(ResourceId::new(1), subject, GrantTerms::allow())
            .await
            .is_err()
    );
    registry
        .publish_reset_permissions(b, 4, 5, &[prepare()?, prepare_tickets()?])
        .await?;
    let fresh = registry
        .load::<CustomObject>(b, "invoices", "read", 8)
        .await?;
    assert_eq!(fresh.query(&ctx).await?.count().await?, 0);
    fresh.change_role_permission(role, true).await?;
    assert_eq!(
        fresh.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 5, 6]
    );
    assert_eq!(
        registry
            .load::<CustomObject>(b, "tickets", "read", 8)
            .await?
            .query(&ctx)
            .await?
            .count()
            .await?,
        0
    );
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
async fn dynamic_field_equivalence() -> laravel::Result<()> {
    use authority_laravel::FieldVisibility;
    let b = boundary(74_i64);
    let authority = bigint_authority();
    initialize(b, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let foreign = verified_context(boundary(73_i64), principal(boundary(73_i64), 7_i64)).await?;
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_custom_objects VALUES
        (1,74,'invoices',100,NULL,false),(2,74,'invoices',200,'private',true),
        (3,74,'tickets',100,'ticket',false),(4,74,'invoices',400,'trigger',false),
        (5,74,'invoices',500,'private',false)",
    )
    .statement()
    .await?;
    let registry = authority.dynamic_schemas();
    let source = "object invoices discriminator object_kind;
        field total integer number_slot; field note text text_slot; field closed boolean locked;
        ability read view; ability edit update; permission read; permission edit;
        read_field read total allow when true;
        read_field read note allow when closed == false;
        read_field read note deny when total >= 500;
        write_field edit note allow when closed == false;
        write_field edit total allow when closed == false;
        write_field edit total require when total <= 400;";
    assert!(
        registry
            .prepare::<CustomObject>(&format!(
                "{source} read_field read missing allow when true;"
            ))
            .is_err()
    );
    assert!(
        registry
            .prepare::<CustomObject>(&format!(
                "{source} write_field edit note allow when total == true;"
            ))
            .is_err()
    );
    assert!(
        registry
            .prepare::<CustomObject>(&format!("{source} read_field absent note allow when true;"))
            .is_err()
    );
    let manifest = registry.prepare::<CustomObject>(source)?;
    registry.publish(b, 1, 2, &[manifest]).await?;
    let read = registry
        .load::<CustomObject>(b, "invoices", "read", 8)
        .await?;
    let edit = registry
        .load::<CustomObject>(b, "invoices", "edit", 8)
        .await?;
    assert!(
        read.read_fields(&ctx, ResourceId::new(1), &["total", "note"])
            .await?
            .is_none()
    );
    read.change_direct_permission(ctx.actor(), Some(PermissionEffect::Allow))
        .await?;
    edit.change_direct_permission(ctx.actor(), Some(PermissionEffect::Allow))
        .await?;
    let diagnostics = read
        .inspect_many(&ctx, &[ResourceId::new(1), ResourceId::new(3)])
        .await?;
    assert!(
        diagnostics[0]
            .report
            .as_ref()
            .unwrap()
            .explanation
            .decision
            .allowed()
    );
    assert!(diagnostics[1].report.is_none());
    assert!(
        read.inspect_many(&foreign, &[ResourceId::new(1)])
            .await
            .is_err()
    );
    let candidate = format!("{source} deny read when total >= 400;");
    let impact = read
        .simulate_manifest(
            &ctx,
            &[
                ResourceId::new(1),
                ResourceId::new(3),
                ResourceId::new(4),
                ResourceId::new(5),
            ],
            &candidate,
        )
        .await?;
    assert_eq!(impact.newly_denied, 2);
    assert_eq!(impact.unchanged_allowed, 1);
    assert_eq!(impact.unavailable, 1);
    assert_eq!(impact.proposed_conflicts, 2);
    assert!(
        read.simulate_manifest(
            &ctx,
            &[ResourceId::new(1)],
            &source.replace("permission read;", "")
        )
        .await
        .is_err()
    );
    assert!(
        read.simulate_manifest(
            &ctx,
            &[ResourceId::new(1)],
            &source.replace("object invoices", "object tickets")
        )
        .await
        .is_err()
    );
    assert!(read.query(&ctx).await?.contains(ResourceId::new(5)).await?);
    let paths = diagnostics[0]
        .report
        .as_ref()
        .unwrap()
        .permission_paths
        .as_ref()
        .unwrap();
    assert!(paths.catalog_present && paths.direct_allow);
    use authority_laravel::{SearchFilter, SearchRequest, SearchSort, SortDirection};
    let hidden = SearchRequest {
        filters: vec![SearchFilter::Contains {
            field: "note".into(),
            text: "private".into(),
        }],
        sort: vec![],
    };
    let scope = read.search(&ctx, &hidden).await?;
    assert_eq!(scope.count().await?, 0);
    assert!(scope.ids_page(0, 10).await?.is_empty());
    let visible = SearchRequest {
        filters: vec![SearchFilter::IsNull {
            field: "note".into(),
            is_null: true,
        }],
        sort: vec![],
    };
    assert_eq!(
        read.search(&ctx, &visible).await?.ids_page(0, 10).await?,
        vec![1]
    );
    let sorted = SearchRequest {
        filters: vec![],
        sort: vec![SearchSort {
            field: "note".into(),
            direction: SortDirection::Asc,
        }],
    };
    let scope = read.search(&ctx, &sorted).await?;
    assert_eq!(scope.count().await?, 2);
    assert_eq!(scope.ids_page(0, 10).await?, vec![4, 1]);
    let page = scope
        .page_fields(0, 10, &["note", "total", "closed"])
        .await?;
    assert_eq!(page.iter().map(|r| r.id).collect::<Vec<_>>(), vec![4, 1]);
    assert_eq!(
        page[0].fields["note"],
        FieldVisibility::Visible(Some(TransitionValue::Text("trigger".into())))
    );
    assert_eq!(page[1].fields["note"], FieldVisibility::Visible(None));
    assert_eq!(page[0].fields["closed"], FieldVisibility::Hidden);
    assert!(scope.page_fields(0, 10, &["text_slot"]).await.is_err());
    let summary = scope.integer_summary("total").await?;
    assert_eq!(summary.rows, 2);
    assert_eq!(summary.non_null, 2);
    assert_eq!(summary.sum.as_deref(), Some("500"));
    assert_eq!(summary.min, Some(100));
    assert_eq!(summary.max, Some(400));
    assert_eq!(
        summary.average.as_deref().unwrap().split('.').next(),
        Some("250")
    );
    let all = read.search(&ctx, &SearchRequest::default()).await?;
    assert_eq!(all.count().await?, 4);
    assert_eq!(
        all.integer_summary("total").await?.sum.as_deref(),
        Some("1200")
    );
    assert!(all.integer_summary("note").await.is_err());
    assert!(read.search(&foreign, &hidden).await.is_err());
    let physical = SearchRequest {
        filters: vec![SearchFilter::IsNull {
            field: "text_slot".into(),
            is_null: true,
        }],
        sort: vec![],
    };
    assert!(read.search(&ctx, &physical).await.is_err());
    let unreadable = SearchRequest {
        filters: vec![SearchFilter::Compare {
            field: "closed".into(),
            op: authority_core::Compare::Eq,
            value: TransitionValue::Boolean(true),
        }],
        sort: vec![],
    };
    assert_eq!(read.search(&ctx, &unreadable).await?.count().await?, 0);
    // Mutating hidden values cannot affect matches, sorting or aggregates
    // while visibility and the authorized data are held constant.
    conn.query("UPDATE authority_test_custom_objects SET text_slot='trigger' WHERE tenant_id=74 AND id IN (2,5)").statement().await?;
    assert_eq!(read.search(&ctx, &hidden).await?.count().await?, 0);
    assert_eq!(scope.ids_page(0, 10).await?, vec![4, 1]);
    assert_eq!(scope.integer_summary("total").await?, summary);
    conn.query("UPDATE authority_test_custom_objects SET text_slot='private' WHERE tenant_id=74 AND id IN (2,5)").statement().await?;
    let names = ["total", "note", "closed"];
    let rows = read.page_fields(&ctx, None, 10, &names).await?;
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![1, 2, 4, 5]
    );
    assert_eq!(
        rows[0].fields["total"],
        FieldVisibility::Visible(Some(TransitionValue::Integer(100)))
    );
    assert_eq!(rows[0].fields["note"], FieldVisibility::Visible(None));
    assert_eq!(rows[1].fields["note"], FieldVisibility::Hidden);
    assert_eq!(rows[3].fields["note"], FieldVisibility::Hidden);
    assert_eq!(rows[0].fields["closed"], FieldVisibility::Hidden);
    assert!(
        read.read_fields(&ctx, ResourceId::new(3), &names)
            .await?
            .is_none()
    );
    assert!(
        read.read_fields(&foreign, ResourceId::new(1), &names)
            .await
            .is_err()
    );
    assert!(
        read.read_fields(&ctx, ResourceId::new(1), &["number_slot"])
            .await
            .is_err()
    );
    assert!(
        read.read_fields(&ctx, ResourceId::new(1), &["note", "note"])
            .await
            .is_err()
    );
    assert_eq!(
        read.page_fields(&ctx, Some(ResourceId::new(1)), 1, &names)
            .await?[0]
            .id,
        2
    );
    assert!(
        registry
            .load::<CustomObject>(b, "invoices", "read", 8)
            .await?
            .into_mutation(&["note"])
            .is_err()
    );
    assert!(
        registry
            .load::<CustomObject>(b, "invoices", "edit", 8)
            .await?
            .into_mutation(&["closed"])
            .is_err()
    );
    let edit = edit.into_mutation(&["note", "total"])?;
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    let note = || vec![("note".to_owned(), DynamicValue::Text("edited".into()))];
    for id in [2, 3, 999] {
        assert!(
            edit.update(&ctx, ResourceId::new(id), note(), verify)
                .await
                .is_err()
        );
    }
    assert!(
        edit.update(&foreign, ResourceId::new(1), note(), verify)
            .await
            .is_err()
    );
    assert!(
        edit.update(
            &ctx,
            ResourceId::new(1),
            vec![("number_slot".into(), DynamicValue::Integer(10))],
            verify
        )
        .await
        .is_err()
    );
    assert!(
        edit.update(
            &ctx,
            ResourceId::new(1),
            vec![("note".into(), DynamicValue::Boolean(true))],
            verify
        )
        .await
        .is_err()
    );
    assert!(
        edit.update(
            &ctx,
            ResourceId::new(1),
            vec![
                ("note".into(), DynamicValue::Text("a".into())),
                ("note".into(), DynamicValue::Text("b".into()))
            ],
            verify
        )
        .await
        .is_err()
    );
    assert!(
        edit.update(
            &ctx,
            ResourceId::new(1),
            vec![
                ("note".into(), DynamicValue::Text("rejected".into())),
                ("total".into(), DynamicValue::Integer(401))
            ],
            verify
        )
        .await
        .is_err()
    );
    assert_eq!(
        read.read_fields(&ctx, ResourceId::new(1), &names)
            .await?
            .unwrap()
            .fields,
        rows[0].fields
    );
    edit.update(&ctx, ResourceId::new(1), note(), verify)
        .await?;
    assert_eq!(
        read.read_fields(&ctx, ResourceId::new(1), &names)
            .await?
            .unwrap()
            .fields["note"],
        FieldVisibility::Visible(Some(TransitionValue::Text("edited".into())))
    );
    conn.query("CREATE FUNCTION authority_test_field_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.id=4 AND NEW.tenant_id=74 THEN NEW.object_kind='tickets'; END IF; RETURN NEW; END $$").statement().await?;
    conn.query(
        "CREATE TRIGGER authority_test_field_rewrite BEFORE UPDATE ON authority_test_custom_objects
        FOR EACH ROW EXECUTE FUNCTION authority_test_field_rewrite()",
    )
    .statement()
    .await?;
    assert!(
        edit.update(&ctx, ResourceId::new(4), note(), verify)
            .await
            .is_err()
    );
    assert_eq!(
        read.read_fields(&ctx, ResourceId::new(4), &names)
            .await?
            .unwrap()
            .fields["note"],
        FieldVisibility::Visible(Some(TransitionValue::Text("trigger".into())))
    );
    read.change_direct_permission(ctx.actor(), Some(PermissionEffect::Deny))
        .await?;
    assert!(
        read.read_fields(&ctx, ResourceId::new(1), &names)
            .await?
            .is_none()
    );
    read.change_direct_permission(ctx.actor(), Some(PermissionEffect::Allow))
        .await?;
    let stale_search = read.search(&ctx, &SearchRequest::default()).await?;
    assert!(stale_search.count().await? > 0);
    registry
        .publish_reset_permissions(b, 2, 3, &[registry.prepare::<CustomObject>(source)?])
        .await?;
    assert_eq!(stale_search.count().await?, 0);
    assert!(
        read.inspect_many(&ctx, &[ResourceId::new(1)]).await?[0]
            .report
            .is_none()
    );

    assert_eq!(stale_search.integer_summary("total").await?.sum, None);
    assert!(stale_search.ids_page(0, 10).await?.is_empty());
    assert!(read.search(&ctx, &SearchRequest::default()).await.is_err());

    assert!(
        read.read_fields(&ctx, ResourceId::new(1), &names)
            .await
            .is_err()
    );
    assert!(
        edit.update(&ctx, ResourceId::new(1), note(), verify)
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
struct StandaloneCustomObject;
#[cfg(feature = "dynamic-policy")]
impl Resource for StandaloneCustomObject {
    type Ability = Ability;
    type Id = Uuid;
    const TABLE: &'static str = "authority_test_custom_standalone";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "object_kind",
            kind: Kind::Text,
        },
        Field {
            name: "owner_type",
            kind: Kind::Text,
        },
        Field {
            name: "owner_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_uuid",
            kind: Kind::Uuid,
        },
    ];
}
#[cfg(feature = "dynamic-policy")]
impl DynamicResource for StandaloneCustomObject {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        (name == "view").then_some(Ability::View)
    }
}
#[cfg(feature = "dynamic-policy")]
async fn dynamic_standalone_equivalence() -> laravel::Result<()> {
    let b = BoundaryConfig::new("dynamic_standalone", "primary", BoundaryMode::Standalone)
        .unwrap()
        .resolve(None)
        .unwrap();
    let authority = authority_for(b);
    authority.revisions().initialize(b, 1).await?;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_custom_standalone(
        id UUID PRIMARY KEY,object_kind TEXT NOT NULL,owner_type TEXT NOT NULL,owner_bigint BIGINT,owner_uuid UUID)").statement().await?;
    let a = Uuid::from_u128(1);
    let c = Uuid::from_u128(2);
    let u = Uuid::from_u128(3);
    let other = Uuid::from_u128(4);
    let malformed = Uuid::from_u128(5);
    let native = Uuid::from_u128(42);
    db::query!(
        conn,
        "INSERT INTO authority_test_custom_standalone VALUES
        ({a},'deals','user',42,NULL),({c},'deals','contact',42,NULL),
        ({u},'deals','uuid_user',NULL,{native}),({other},'tasks','uuid_user',NULL,{native}),
        ({malformed},'deals','uuid_user',42,{native})"
    )
    .statement()
    .await?;
    let registry = authority.dynamic_schemas();
    let manifest=registry.prepare::<StandaloneCustomObject>(
        "object deals discriminator object_kind; field owner_kind text owner_type;
         field owner_number integer owner_bigint; field owner_guid uuid owner_uuid;
         ability read_deal view; permission read_deal relationships grants; allow read_deal when identity_principal(owner_kind,owner_number,owner_guid);
         read_field read_deal owner_guid allow when true; read_field read_deal owner_number allow when true;"
    )?;
    registry.publish(b, 1, 2, &[manifest]).await?;
    let policy = registry
        .load::<StandaloneCustomObject>(b, "deals", "read_deal", 4)
        .await?;
    let user = verified_context(b, principal(b, 42_i64)).await?;
    let contact = verified_context(b, entity(b, "contact", 42_i64)).await?;
    let uuid = verified_context(b, principal(b, native)).await?;
    assert_eq!(
        policy.query(&user).await?.ids_after(None, 100).await?,
        vec![a]
    );
    assert_eq!(
        policy.query(&contact).await?.ids_after(None, 100).await?,
        vec![c]
    );
    assert_eq!(
        policy.query(&uuid).await?.ids_after(None, 100).await?,
        vec![u]
    );
    use authority_laravel::{
        FieldVisibility, SearchFilter, SearchRequest, SearchSort, SortDirection,
    };
    let by_uuid = SearchRequest {
        filters: vec![SearchFilter::Compare {
            field: "owner_guid".into(),
            op: authority_core::Compare::Eq,
            value: TransitionValue::Uuid(native),
        }],
        sort: vec![SearchSort {
            field: "owner_guid".into(),
            direction: SortDirection::Asc,
        }],
    };
    let own = policy.search(&uuid, &by_uuid).await?;
    assert_eq!(own.ids_page(0, 10).await?, vec![u]);
    assert_eq!(own.count().await?, 1);
    let page = own
        .page_fields(0, 10, &["owner_guid", "owner_number"])
        .await?;
    assert_eq!(page[0].id, u);
    assert_eq!(
        page[0].fields["owner_guid"],
        FieldVisibility::Visible(Some(TransitionValue::Uuid(native)))
    );
    assert_eq!(
        page[0].fields["owner_number"],
        FieldVisibility::Visible(None)
    );
    let numeric = own.integer_summary("owner_number").await?;
    assert_eq!(numeric.rows, 1);
    assert_eq!(numeric.non_null, 0);
    assert_eq!(numeric.sum, None);
    assert_eq!(numeric.average, None);
    assert_eq!(policy.search(&user, &by_uuid).await?.count().await?, 0);
    policy
        .change_direct_permission(contact.actor(), Some(PermissionEffect::Deny))
        .await?;
    assert_eq!(policy.query(&contact).await?.count().await?, 0);
    policy
        .change_direct_permission(contact.actor(), None)
        .await?;
    assert_eq!(
        policy.query(&contact).await?.ids_after(None, 100).await?,
        vec![c]
    );
    let grant = policy
        .issue_grant(
            ResourceId::new(u),
            RelationshipSubject::principal(user.actor()),
            GrantTerms::allow(),
        )
        .await?;
    assert_eq!(
        policy.query(&user).await?.ids_after(None, 100).await?,
        vec![a, u]
    );
    assert!(
        policy
            .issue_grant(
                ResourceId::new(other),
                RelationshipSubject::principal(user.actor()),
                GrantTerms::allow()
            )
            .await
            .is_err()
    );
    let granted = policy.search(&user, &by_uuid).await?;
    assert_eq!(granted.ids_page(0, 10).await?, vec![u]);
    policy.revoke_grant(grant).await?;
    assert_eq!(granted.count().await?, 0);
    policy
        .change_relationship(
            ResourceId::new(c),
            RelationshipSubject::principal(uuid.actor()),
            true,
        )
        .await?;
    assert_eq!(
        policy.query(&uuid).await?.ids_after(None, 100).await?,
        vec![c, u]
    );
    policy
        .change_relationship(
            ResourceId::new(c),
            RelationshipSubject::principal(uuid.actor()),
            false,
        )
        .await?;
    let old = policy.query(&uuid).await?;
    authority.revisions().publish(b, 3).await?;
    assert_eq!(old.count().await?, 0);
    assert!(policy.query(&uuid).await.is_err());
    Ok(())
}

#[cfg(feature = "distributed-cache")]
async fn distributed_manifest_equivalence() -> laravel::Result<()> {
    use authority_laravel::ManifestCacheConfig;
    use authority_laravel::{AuthorityMetrics, MetricEvent, MetricOperation};
    use sha2::{Digest, Sha256};
    let metrics = AuthorityMetrics::default();
    let authority = bigint_authority().with_metrics(metrics.clone());
    let b = boundary(76_i64);
    initialize(b, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_custom_objects VALUES
        (1001,76,'invoices',100,'visible',false),(1002,76,'invoices',200,'hidden',false)",
    )
    .statement()
    .await?;
    let source = "object invoices discriminator object_kind; field total integer number_slot;
        ability read view; allow read when total == 100;";
    let registry = authority
        .dynamic_schemas()
        .with_manifest_cache(ManifestCacheConfig::new(
            "authority_manifests",
            "integration",
            60,
            100,
        )?);
    registry
        .publish(b, 1, 2, &[registry.prepare::<CustomObject>(source)?])
        .await?;
    let key = format!(
        "authority:manifest:v1:integration:{}:{}:invoices:2:{}",
        b.key(),
        CustomObject::AUTHORITY_KEY,
        Sha256::digest(source.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let cache = laravel::cache::store("authority_manifests")?;
    assert_eq!(cache.get::<String>(&key).await?, None);
    let load = async || {
        registry
            .load::<CustomObject>(b, "invoices", "read", 8)
            .await
    };
    assert_eq!(
        load()
            .await?
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1001]
    );
    assert_eq!(cache.get::<String>(&key).await?.as_deref(), Some(source));
    assert_eq!(metrics.snapshot().event(MetricEvent::ManifestMiss), 1);
    assert_eq!(metrics.snapshot().event(MetricEvent::ManifestWriterLoad), 1);
    // Another registry/worker sees the same shared immutable entry.
    let other = authority
        .dynamic_schemas()
        .with_manifest_cache(ManifestCacheConfig::new(
            "authority_manifests",
            "integration",
            60,
            100,
        )?);
    assert_eq!(
        other
            .load::<CustomObject>(b, "invoices", "read", 8)
            .await?
            .query(&ctx)
            .await?
            .count()
            .await?,
        1
    );
    assert_eq!(metrics.snapshot().event(MetricEvent::ManifestHit), 1);
    assert_eq!(
        metrics
            .snapshot()
            .operation(MetricOperation::ManifestWriterSql)
            .succeeded,
        3
    );
    // A valid but maliciously broadened source cannot substitute for PG.
    let altered = source.replace("total == 100", "true");
    cache
        .put(&key, &altered, std::time::Duration::from_secs(60))
        .await?;
    assert_eq!(
        load()
            .await?
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1001]
    );
    assert_eq!(cache.get::<String>(&key).await?.as_deref(), Some(source));
    assert!(metrics.snapshot().event(MetricEvent::ManifestInvalid) >= 1);
    // An incompatible serialized value is also a cache miss, not a bypass.
    cache
        .put(&key, 42, std::time::Duration::from_secs(60))
        .await?;
    assert_eq!(load().await?.query(&ctx).await?.count().await?, 1);
    cache.forget(&key).await?;
    let lock = cache.lock(&format!("{key}:fill"), std::time::Duration::from_secs(5));
    assert!(lock.acquire().await?);
    // The distributed fill lock is an optimization, never a dependency
    // of access checks. Contention falls back to the authoritative source.
    assert_eq!(load().await?.query(&ctx).await?.count().await?, 1);
    assert!(lock.release().await?);
    assert_eq!(metrics.snapshot().event(MetricEvent::ManifestLockBusy), 1);
    let unavailable = authority
        .dynamic_schemas()
        .with_manifest_cache(ManifestCacheConfig::new(
            "authority_unavailable",
            "integration",
            60,
            50,
        )?);
    assert_eq!(
        unavailable
            .load::<CustomObject>(b, "invoices", "read", 8)
            .await?
            .query(&ctx)
            .await?
            .count()
            .await?,
        1
    );
    let snapshot = metrics.snapshot();
    assert!(snapshot.event(MetricEvent::ManifestReadError) >= 1);
    assert!(snapshot.event(MetricEvent::ManifestLockError) >= 1);
    assert!(snapshot.event(MetricEvent::ManifestWriterLoad) >= 4);
    let old = load().await?;
    let scope = old.query(&ctx).await?;
    let next = source.replace("total == 100", "false");
    registry
        .publish(b, 2, 3, &[registry.prepare::<CustomObject>(&next)?])
        .await?;
    assert_eq!(scope.count().await?, 0);
    assert!(old.query(&ctx).await.is_err());
    assert_eq!(load().await?.query(&ctx).await?.count().await?, 0);
    assert!(ManifestCacheConfig::new("authority_manifests", "invalid namespace", 60, 100).is_err());
    assert!(ManifestCacheConfig::new("authority_manifests", "valid", 0, 100).is_err());
    Ok(())
}

// Organizational scope is a mandatory predicate, not an implicit Allow.
async fn organizational_scope_equivalence() -> laravel::Result<()> {
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let actor = principal(b, 98765_i64);
    let ctx = verified_context(b, actor).await?;
    let contact = verified_context(b, entity(b, "contact", 98765_i64)).await?;
    let rbac = authority.rbac(
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.view")]).unwrap(),
    );
    rbac.provision(b).await?;
    let role = rbac.create_role(b, "org_scope_test").await?;
    rbac.grant_role_permission(b, role, Ability::View).await?;
    rbac.assign_role(b, actor, role).await?;
    rbac.assign_role(b, contact.actor(), role).await?;
    let graph = authority.relationships();
    let team = entity(b, "team", 98765_i64);
    let department = entity(b, "workspace", Uuid::from_u128(98765));
    let file = |id| resource::<File>(b, ResourceId::new(id));
    graph
        .grant(b, RelationshipSubject::principal(actor), "member", team)
        .await?;
    graph
        .grant(
            b,
            RelationshipSubject::userset(team, "member"),
            "member",
            department,
        )
        .await?;
    graph
        .grant(
            b,
            RelationshipSubject::userset(department, "member"),
            "team_records",
            file(8),
        )
        .await?;
    graph
        .grant(
            b,
            RelationshipSubject::principal(actor),
            "assigned",
            file(9),
        )
        .await?;
    let scope = || TypedExpr::<File>::related("team_records").or(TypedExpr::related("assigned"));
    let rules = || {
        vec![
            Rule::require(Ability::View, scope()),
            Rule::deny(
                Ability::View,
                TypedField::<File, bool>::new("locked").eq(true),
            ),
        ]
    };
    let catalog =
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.view")]).unwrap();
    let policy =
        authority.policy_with_permissions(2, Ability::View, rules(), catalog.clone(), 8)?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![8, 9]
    );
    assert_eq!(policy.query(&contact).await?.count().await?, 0);
    let plain = compile(&ctx, Ability::View, &[Rule::allow(Ability::View, scope())]).unwrap();
    assert!(authority.query(&plain).is_err());
    let folded = compile(
        &ctx,
        Ability::View,
        &[Rule::allow(Ability::View, TypedExpr::always().or(scope()))],
    )
    .unwrap();
    assert!(authority.query(&folded).is_err());
    assert!(
        ValidatedPolicy::<File>::new(vec![Rule::require(
            Ability::View,
            TypedExpr::related("bad;sql")
        )])
        .is_err()
    );
    let without_permission = authority.policy(2, Ability::View, rules(), 4)?;
    assert_eq!(without_permission.query(&ctx).await?.count().await?, 0);
    let old = policy.query(&ctx).await?;
    graph
        .revoke(b, RelationshipSubject::principal(actor), "member", team)
        .await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    rbac.deny_direct_permission(b, actor, Ability::View).await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let delegable = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_delegation(),
    ])
    .unwrap();
    assert!(
        authority
            .policy_with_permissions(2, Ability::View, rules(), delegable, 4)
            .is_err()
    );
    Ok(())
}

struct AssignmentRecord;
impl Resource for AssignmentRecord {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_assignments";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "assignee_type",
            kind: Kind::Text,
        },
        Field {
            name: "assignee_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "assignee_uuid",
            kind: Kind::Uuid,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
struct TeamTarget;
impl EntityModel for TeamTarget {
    type Id = i64;
    const ALIAS: &'static str = "team";
}
impl Resource for TeamTarget {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_teams";
    const AUTHORITY_KEY: &'static str = "team";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "active",
            kind: Kind::Boolean,
        },
    ];
}
struct WorkspaceTarget;
impl Resource for WorkspaceTarget {
    type Ability = Ability;
    type Id = Uuid;
    const TABLE: &'static str = "authority_test_workspaces";
    const AUTHORITY_KEY: &'static str = "workspace";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "active",
            kind: Kind::Boolean,
        },
    ];
}
async fn target_assignment_equivalence() -> laravel::Result<()> {
    use authority_laravel::TargetAssignmentPolicy;
    let authority = bigint_authority();
    let b = boundary(1_i64);
    let b2 = boundary(2_i64);
    let actor = principal(b, 98766_i64);
    let ctx = verified_context(b, actor).await?;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_assignments(id BIGINT,tenant_id BIGINT,assignee_type TEXT,
        assignee_bigint BIGINT,assignee_uuid UUID,locked BOOLEAN NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    conn.query("INSERT INTO authority_test_assignments VALUES (1,1,'team',10,NULL,false),(2,1,'team',10,NULL,true),(1,2,'team',20,NULL,false)").statement().await?;
    conn.query("CREATE TABLE authority_test_teams(id BIGINT,tenant_id BIGINT,active BOOLEAN NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    conn.query("INSERT INTO authority_test_teams VALUES (10,1,true),(11,1,true),(12,1,false),(13,2,true),(10,2,true)").statement().await?;
    conn.query("CREATE TABLE authority_test_workspaces(id UUID,tenant_id BIGINT,active BOOLEAN NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    let workspace_id = Uuid::from_u128(345);
    db::query!(
        conn,
        "INSERT INTO authority_test_workspaces VALUES ({workspace_id},1,true)"
    )
    .statement()
    .await?;
    let graph = authority.relationships();
    for id in [10_i64, 12] {
        graph
            .grant(
                b,
                RelationshipSubject::principal(actor),
                "assignable",
                resource::<TeamTarget>(b, ResourceId::new(id)),
            )
            .await?;
    }
    graph
        .grant(
            b2,
            RelationshipSubject::principal(principal(b2, 98766_i64)),
            "assignable",
            resource::<TeamTarget>(b2, ResourceId::new(13)),
        )
        .await?;
    graph
        .grant(
            b,
            RelationshipSubject::principal(actor),
            "assignable",
            resource::<WorkspaceTarget>(b, ResourceId::new(workspace_id)),
        )
        .await?;
    let fields = TypedIdentityField::<AssignmentRecord>::new(
        "assignee_type",
        "assignee_bigint",
        "assignee_uuid",
    );
    let source = || {
        MutationPolicy::new(
            authority.policy(
                2,
                Ability::Update,
                vec![Rule::allow(
                    Ability::Update,
                    !TypedField::<AssignmentRecord, bool>::new("locked").eq(true),
                )],
                4,
            )?,
            &["assignee_type", "assignee_bigint", "assignee_uuid"],
            TypedExpr::always(),
        )
    };
    let team_policy = || {
        authority.policy::<TeamTarget>(
            2,
            Ability::View,
            vec![
                Rule::allow(Ability::View, TypedExpr::related("assignable")),
                Rule::require(
                    Ability::View,
                    TypedField::<TeamTarget, bool>::new("active").eq(true),
                ),
            ],
            4,
        )
    };
    let target = TargetAssignmentPolicy::new(source()?, team_policy()?, fields)?;
    let verify = async |_: &mut db::AnyTransaction<'_>,
                        _: &AuthorizationContext,
                        _: ResourceId<AssignmentRecord>,
                        _: EntityIdentity| Ok(true);
    let id = ResourceId::new(1);
    let read = authority.policy::<AssignmentRecord>(
        2,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        4,
    )?;
    let old = read.query(&ctx).await?;
    let org = authority.policy::<AssignmentRecord>(
        2,
        Ability::View,
        vec![
            Rule::allow(Ability::View, TypedExpr::always()),
            Rule::require(
                Ability::View,
                TypedMorphField::<AssignmentRecord, i64>::new("assignee_type", "assignee_bigint")
                    .related_to::<TeamTarget>("assignable"),
            ),
            Rule::deny(
                Ability::View,
                TypedField::<AssignmentRecord, bool>::new("locked").eq(true),
            ),
        ],
        4,
    )?;
    assert_eq!(org.query(&ctx).await?.ids_after(None, 100).await?, vec![1]);
    let field = FieldReadPolicy::new(
        authority.policy::<AssignmentRecord>(
            2,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        TypedField::<AssignmentRecord, &'static str>::new("assignee_type"),
        vec![Rule::allow(
            Ability::View,
            TypedMorphField::<AssignmentRecord, i64>::new("assignee_type", "assignee_bigint")
                .related_to::<TeamTarget>("assignable"),
        )],
    )?;
    assert_eq!(field.read(&ctx, id).await?, Some(Some("team".into())));

    struct Unknown;
    impl EntityModel for Unknown {
        type Id = i64;
        const ALIAS: &'static str = "not_registered";
    }
    assert!(
        authority
            .policy::<AssignmentRecord>(
                2,
                Ability::View,
                vec![Rule::allow(
                    Ability::View,
                    TypedField::<AssignmentRecord, i64>::new("assignee_bigint")
                        .related_to::<Unknown>("assignable")
                )],
                4
            )
            .is_err()
    );

    let audit = authority.audit();
    let mut audit_cursor = -1;
    loop {
        let page = audit.events_after(b, audit_cursor, 500).await?;
        if let Some(last) = page.last() {
            audit_cursor = last.revision;
        }
        if page.len() < 500 {
            break;
        }
    }
    for denied in [11, 12, 13, 999] {
        assert!(
            target
                .assign(&ctx, id, ResourceId::new(denied), verify)
                .await
                .is_err()
        );
    }
    assert!(
        target
            .assign(&ctx, ResourceId::new(2), ResourceId::new(10), verify)
            .await
            .is_err()
    );
    assert!(
        target
            .assign(&ctx, id, ResourceId::new(10), async |_, _, _, _| Ok(false))
            .await
            .is_err()
    );
    assert!(old.contains(id).await?);
    let workspace = TargetAssignmentPolicy::new(
        source()?,
        authority.policy::<WorkspaceTarget>(
            2,
            Ability::View,
            vec![
                Rule::allow(Ability::View, TypedExpr::related("assignable")),
                Rule::require(
                    Ability::View,
                    TypedField::<WorkspaceTarget, bool>::new("active").eq(true),
                ),
            ],
            4,
        )?,
        fields,
    )?;
    workspace
        .assign(&ctx, id, ResourceId::new(workspace_id), verify)
        .await?;
    let workspace_rows = authority.policy::<AssignmentRecord>(
        2,
        Ability::View,
        vec![Rule::allow(
            Ability::View,
            fields.eq_identity(resource::<WorkspaceTarget>(
                b,
                ResourceId::new(workspace_id),
            )),
        )],
        4,
    )?;
    assert_eq!(
        workspace_rows
            .query(&ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![1]
    );
    assert_eq!(org.query(&ctx).await?.count().await?, 0);
    assert_eq!(field.read(&ctx, id).await?, None);
    assert_eq!(old.count().await?, 0);
    let events = audit.events_after(b, audit_cursor, 500).await?;
    let assignment = events.last().unwrap();
    assert_eq!(assignment.action, "resource_assigned");
    assert_eq!(
        assignment.resource_type.as_deref(),
        Some(AssignmentRecord::AUTHORITY_KEY)
    );
    assert_eq!(assignment.resource_key.as_deref(), Some("i64:1"));
    assert_eq!(assignment.target_type.as_deref(), Some("workspace"));
    assert_eq!(
        assignment.target_key.as_deref(),
        Some(workspace_id.revision_key().as_str())
    );

    target.assign(&ctx, id, ResourceId::new(10), verify).await?;
    let team_rows = authority.policy::<AssignmentRecord>(
        2,
        Ability::View,
        vec![Rule::allow(
            Ability::View,
            fields.eq_identity(resource::<TeamTarget>(b, ResourceId::new(10))),
        )],
        4,
    )?;
    assert_eq!(
        team_rows.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 2]
    );
    assert_eq!(workspace_rows.query(&ctx).await?.count().await?, 0);
    assert_eq!(org.query(&ctx).await?.ids_after(None, 100).await?, vec![1]);
    graph
        .revoke(
            b,
            RelationshipSubject::principal(actor),
            "assignable",
            resource::<TeamTarget>(b, ResourceId::new(10)),
        )
        .await?;
    assert!(
        target
            .assign(&ctx, id, ResourceId::new(10), verify)
            .await
            .is_err()
    );
    let foreign = authority.policy::<TeamTarget>(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        4,
    )?;
    assert!(TargetAssignmentPolicy::new(source()?, foreign, fields).is_err());
    Ok(())
}

struct StandaloneAssignment;
impl Resource for StandaloneAssignment {
    type Ability = Ability;
    type Id = Uuid;
    const TABLE: &'static str = "authority_test_standalone_assignments";
    const AUTHORITY_KEY: &'static str = "standalone_assignment";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "assignee_type",
            kind: Kind::Text,
        },
        Field {
            name: "assignee_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "assignee_uuid",
            kind: Kind::Uuid,
        },
    ];
}
struct StandaloneTeam;
impl Resource for StandaloneTeam {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_standalone_teams";
    const AUTHORITY_KEY: &'static str = "team";
    const FIELDS: &'static [Field] = &[Field {
        name: "id",
        kind: Kind::Integer,
    }];
}
impl EntityModel for StandaloneTeam {
    type Id = i64;
    const ALIAS: &'static str = "team";
}

async fn standalone_scopes_and_targets() -> laravel::Result<()> {
    use authority_laravel::TargetAssignmentPolicy;
    let b = BoundaryConfig::new("standalone_scopes", "primary", BoundaryMode::Standalone)
        .unwrap()
        .resolve(None)
        .unwrap();
    let authority = authority_for(b);
    authority.revisions().initialize(b, 1).await?;
    let conn = db::default_connection()?;
    conn.query(
        "CREATE TABLE authority_test_standalone_assignments(id UUID PRIMARY KEY,assignee_type TEXT,
        assignee_bigint BIGINT,assignee_uuid UUID)",
    )
    .statement()
    .await?;
    conn.query("CREATE TABLE authority_test_standalone_teams(id BIGINT PRIMARY KEY)")
        .statement()
        .await?;
    conn.query("INSERT INTO authority_test_standalone_teams VALUES (1),(2)")
        .statement()
        .await?;
    let id = Uuid::from_u128(121);
    db::query!(
        conn,
        "INSERT INTO authority_test_standalone_assignments VALUES ({id},'team',2,NULL)"
    )
    .statement()
    .await?;
    let actor = principal(b, Uuid::from_u128(3456));
    let ctx = verified_context(b, actor).await?;
    struct ViewAssignment;
    impl authority_laravel::AbilityMarker<StandaloneAssignment> for ViewAssignment {
        const ABILITY: Ability = Ability::View;
    }
    let scoped = authority_laravel::AuthorizedPolicy::<StandaloneAssignment, ViewAssignment>::new(
        authority.policy(
            1,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::always())],
            4,
        )?,
        vec![authority_laravel::FieldRule::new(
            TypedField::<StandaloneAssignment, Uuid>::new("assignee_uuid"),
            vec![Rule::allow(Ability::View, TypedExpr::always())],
        )?],
    )?;
    assert_eq!(
        scoped
            .run(
                &ctx,
                ResourceId::new(id),
                async |_, _| Ok(true),
                async |mut access| access
                    .read(TypedField::<StandaloneAssignment, Uuid>::new(
                        "assignee_uuid"
                    ))
                    .await
            )
            .await?,
        None
    );
    let rel = authority.relationships();
    let team = resource::<StandaloneTeam>(b, ResourceId::new(1));
    rel.grant(b, RelationshipSubject::principal(actor), "member", team)
        .await?;
    let read = authority.policy::<StandaloneAssignment>(
        1,
        Ability::View,
        vec![Rule::allow(
            Ability::View,
            TypedMorphField::<StandaloneAssignment, i64>::new("assignee_type", "assignee_bigint")
                .related_to::<StandaloneTeam>("member"),
        )],
        4,
    )?;
    assert_eq!(read.query(&ctx).await?.count().await?, 0);
    let source = MutationPolicy::new(
        authority.policy::<StandaloneAssignment>(
            1,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["assignee_type", "assignee_bigint", "assignee_uuid"],
        TypedExpr::always(),
    )?
    .with_transition(
        TransitionConstraint::new(
            TypedField::<StandaloneAssignment, i64>::new("assignee_bigint")
                .changed()
                .and(TypedField::<StandaloneAssignment, Uuid>::new("id").unchanged()),
        )
        .unwrap(),
    )?;
    let target = authority.policy::<StandaloneTeam>(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::related("member"))],
        4,
    )?;
    let policy = TargetAssignmentPolicy::new(
        source,
        target,
        TypedIdentityField::new("assignee_type", "assignee_bigint", "assignee_uuid"),
    )?;
    let verify = async |_: &mut db::AnyTransaction<'_>,
                        _: &AuthorizationContext,
                        _: ResourceId<StandaloneAssignment>,
                        _: EntityIdentity| Ok(true);
    assert!(
        policy
            .assign(&ctx, ResourceId::new(id), ResourceId::new(2), verify)
            .await
            .is_err()
    );
    policy
        .assign(&ctx, ResourceId::new(id), ResourceId::new(1), verify)
        .await?;
    assert_eq!(
        read.query(&ctx).await?.ids_after(None, 100).await?,
        vec![id]
    );
    // No-op assignment still has the target permission, but fails the
    // pair constraint requiring a genuine change.
    assert!(
        policy
            .assign(&ctx, ResourceId::new(id), ResourceId::new(1), verify)
            .await
            .is_err()
    );
    // Standalone UUID resource, native bigint anchor.
    let alias = TypedField::<StandaloneAssignment, &'static str>::new("assignee_type");
    let create = authority_laravel::CreatePolicy::new(
        authority.policy::<StandaloneTeam>(
            1,
            Ability::View,
            vec![Rule::allow(Ability::View, TypedExpr::related("member"))],
            4,
        )?,
        authority.policy::<StandaloneAssignment>(
            1,
            Ability::Update,
            vec![Rule::allow(Ability::Update, alias.eq("team"))],
            4,
        )?,
        vec![authority_laravel::FieldRule::new(
            alias,
            vec![Rule::allow(Ability::Update, alias.eq("team"))],
        )?],
    )?
    .with_anchor_field(TypedField::<StandaloneAssignment, i64>::new(
        "assignee_bigint",
    ))?;
    let fresh = ResourceId::new(Uuid::from_u128(122));
    let verify_crud = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    create
        .create(
            &ctx,
            ResourceId::new(1),
            fresh,
            MutationPatch::new().set(alias, "team")?,
            verify_crud,
        )
        .await?;
    assert!(read.query(&ctx).await?.contains(fresh).await?);
    let delete = authority_laravel::DeletePolicy::new(authority.policy::<StandaloneAssignment>(
        1,
        Ability::Update,
        vec![Rule::allow(Ability::Update, alias.eq("team"))],
        4,
    )?)?;
    delete.delete(&ctx, fresh, verify_crud).await?;
    assert!(!read.query(&ctx).await?.contains(fresh).await?);
    assert!(
        create
            .create(
                &ctx,
                ResourceId::new(1),
                fresh,
                MutationPatch::new().set(alias, "team")?,
                verify_crud
            )
            .await
            .is_err()
    );
    let old = read.query(&ctx).await?;
    rel.revoke(b, RelationshipSubject::principal(actor), "member", team)
        .await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(read.query(&ctx).await?.count().await?, 0);
    assert!(
        policy
            .assign(&ctx, ResourceId::new(id), ResourceId::new(1), verify)
            .await
            .is_err()
    );
    Ok(())
}

async fn identity_lifecycle_equivalence() -> laravel::Result<()> {
    use authority_laravel::IdentityLifecycle;
    let b = boundary(1_i64);
    let authority = bigint_authority();
    let actor = principal(b, 876543_i64);
    let lifecycle: IdentityLifecycle = authority.identities();
    let verify = async |_: &mut db::AnyTransaction<'_>, _: EntityIdentity| Ok(true);
    let unverified = authority
        .registry()
        .from_verified_direct_actor(actor)
        .unwrap();
    let policy = authority.policy::<File>(
        2,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        4,
    )?;
    assert!(policy.query(&unverified).await.is_err());
    assert!(
        lifecycle
            .verify_context(actor, AuthenticationMethod::Mfa, 300, verify)
            .await
            .is_err()
    );
    assert!(
        lifecycle
            .enroll_actor(actor, async |_, _| Ok(false))
            .await
            .is_err()
    );
    lifecycle.enroll_actor(actor, verify).await?;
    assert!(
        lifecycle
            .verify_context(actor, AuthenticationMethod::Mfa, 300, async |_, _| Ok(
                false
            ))
            .await
            .is_err()
    );
    let ctx = lifecycle
        .verify_context(actor, AuthenticationMethod::Mfa, 300, verify)
        .await?;
    let mfa_policy = authority.policy::<File>(
        2,
        Ability::View,
        vec![
            Rule::allow(Ability::View, TypedExpr::always()),
            Rule::require(
                Ability::View,
                TypedExpr::authenticated_with(AuthenticationMethod::Mfa),
            ),
        ],
        4,
    )?;
    let password = lifecycle
        .verify_context(actor, AuthenticationMethod::Password, 300, verify)
        .await?;
    assert_eq!(mfa_policy.query(&password).await?.count().await?, 0);
    assert!(
        mfa_policy
            .query(&ctx)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    assert_eq!(mfa_policy.query(&password).await?.count().await?, 0);
    let expired = lifecycle
        .verify_context(actor, AuthenticationMethod::Mfa, 2, verify)
        .await?;
    let expiring = policy.query(&expired).await?;
    assert!(expiring.contains(ResourceId::new(8)).await?);
    db::default_connection()?
        .query("SELECT pg_sleep(2.1)")
        .select()
        .await?;
    assert_eq!(expiring.count().await?, 0);
    assert_eq!(policy.query(&expired).await?.count().await?, 0);
    assert!(
        policy.inspect_many(&expired, &[ResourceId::new(8)]).await?[0]
            .report
            .is_none()
    );
    assert!(
        policy
            .inspect_many(&unverified, &[ResourceId::new(8)])
            .await
            .is_err()
    );

    assert!(
        policy
            .query(&ctx)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    let old = policy.query(&ctx).await?;
    assert!(old.contains(ResourceId::new(8)).await?);
    lifecycle.invalidate_contexts(actor).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let stale_plan = compile::<File>(
        &ctx,
        Ability::View,
        &[Rule::allow(Ability::View, TypedExpr::always())],
    )
    .unwrap();
    assert_eq!(authority.query(&stale_plan)?.count().await?, 0);
    let mutation = MutationPolicy::new(
        authority.policy::<File>(
            2,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            4,
        )?,
        &["locked"],
        TypedExpr::always(),
    )?;
    assert!(
        mutation
            .update(
                &ctx,
                ResourceId::new(8),
                MutationPatch::new().set(TypedField::<File, bool>::new("locked"), true)?,
                async |_, _| Ok(true)
            )
            .await
            .is_err()
    );
    let fresh = lifecycle
        .verify_context(actor, AuthenticationMethod::Mfa, 300, verify)
        .await?;
    assert!(
        policy
            .query(&fresh)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    let contact = entity(b, "contact", 876543_i64);
    let contact_ctx = verified_context(b, contact).await?;
    let other_b = boundary(2_i64);
    let other = verified_context(other_b, principal(other_b, 876543_i64)).await?;
    let other_policy = authority.policy::<File>(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        4,
    )?;
    lifecycle.suspend_actor(actor).await?;
    assert!(
        lifecycle
            .verify_context(actor, AuthenticationMethod::Mfa, 300, verify)
            .await
            .is_err()
    );
    assert_eq!(policy.query(&fresh).await?.count().await?, 0);
    assert!(
        policy
            .query(&contact_ctx)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    assert!(
        other_policy
            .query(&other)
            .await?
            .contains(ResourceId::new(2))
            .await?
    );
    lifecycle.resume_actor(actor, verify).await?;
    assert_eq!(policy.query(&fresh).await?.count().await?, 0);
    let current = lifecycle
        .verify_context(actor, AuthenticationMethod::Mfa, 300, verify)
        .await?;
    assert!(
        policy
            .query(&current)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    let failed: laravel::Result<()> = authority
        .revisions()
        .remove_entity(actor, async |_| {
            Err(laravel::abort_with(409, "deletion rollback"))
        })
        .await;
    assert!(failed.is_err());
    assert!(
        policy
            .query(&current)
            .await?
            .contains(ResourceId::new(8))
            .await?
    );
    authority
        .revisions()
        .remove_entity(actor, async |_| Ok(()))
        .await?;
    assert_eq!(policy.query(&current).await?.count().await?, 0);
    assert!(lifecycle.enroll_actor(actor, verify).await.is_err());
    assert!(lifecycle.resume_actor(actor, verify).await.is_err());
    Ok(())
}

struct FilePolicy;
#[policy]
impl FilePolicy {
    async fn view(user: &Member, file: &File) -> laravel::Result<Access> {
        // Fixture member comes from trusted application-owned membership, not input.
        let Ok(principal_id) = i64::try_from(user.id) else {
            return Ok(Access::deny_as_not_found());
        };
        let context = verified_context(
            boundary(user.tenant_id),
            principal(boundary(user.tenant_id), principal_id),
        )
        .await?;
        let policy = laravel::resolve::<VersionedPolicy<File>>().await?;
        Ok(
            if policy
                .query(&context)
                .await?
                .contains(ResourceId::new(file.id))
                .await?
            {
                Access::allow()
            } else {
                Access::deny_as_not_found()
            },
        )
    }
}

#[tokio::test]
async fn provider_boots() -> laravel::Result<()> {
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(AuthorityServiceProvider::new(bigint_authority()));
        })
        .create();
    app.boot().await?;
    let _authority = app.resolve::<Authority>().await;
    app.scope(async || {
        let resolved = Authority::current().await?;
        assert_eq!(
            resolved.registry().config(),
            bigint_authority().registry().config()
        );
        assert!(
            laravel::console::commands()
                .find_subcommand("authority:status")
                .is_none()
        );
        Ok::<_, laravel::Error>(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn postgres_single_checks_match_row_scope() -> laravel::Result<()> {
    let url =
        std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL URL required");
    let policy = VersionedPolicy::<File>::new(bigint_authority(), 1, Ability::View, rules(), 2)?;
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers
                .add(AuthorityServiceProvider::new(bigint_authority()).with_console_commands());
        })
        .with_events(|events, _| {
            events.listen(audit_listener);
        })
        .with_services(move |app| {
            app.instance(policy);
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
            #[cfg(feature = "postgres-rls")]
            {
                use laravel::db::sqlx::postgres::PgConnectOptions;
                // Only the disposable runner's private Unix socket.
                let socket =
                    std::env::var("AUTHORITY_TEST_PG_SOCKET").expect("disposable socket required");
                let port = std::env::var("AUTHORITY_TEST_PG_PORT")
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                let options = PgConnectOptions::new()
                    .socket(socket)
                    .port(port)
                    .username("authority_rls_runtime")
                    .database("postgres");
                config.database.connections.insert(
                    "authority_rls_runtime".into(),
                    ConnectionConfig::postgres(options).max_connections(1),
                );
            }

            #[cfg(feature = "distributed-cache")]
            if let Ok(redis) = std::env::var("AUTHORITY_TEST_REDIS_URL") {
                use laravel::config::{
                    cache::{RedisStore, StoreConfig},
                    redis::ConnectionConfig as RedisConnection,
                };
                config.redis.add_connection(
                    "authority_test_cache",
                    RedisConnection::new(&redis).database(0),
                );
                config.redis.add_connection(
                    "authority_test_locks",
                    RedisConnection::new(&redis).database(1),
                );
                config.redis.add_connection(
                    "authority_test_unavailable",
                    RedisConnection::new("redis://127.0.0.1:1"),
                );
                config.cache.prefix = "authority_fixture:".into();
                config.cache.add_store(
                    "authority_manifests",
                    StoreConfig::Redis(
                        RedisStore::new()
                            .connection("authority_test_cache")
                            .lock_connection("authority_test_locks"),
                    ),
                );
                config.cache.add_store(
                    "authority_unavailable",
                    StoreConfig::Redis(
                        RedisStore::new()
                            .connection("authority_test_unavailable")
                            .lock_connection("authority_test_unavailable"),
                    ),
                );
            }
        })
        .create();
    app.boot().await?;
    app.command("migrate --force").await.assert_successful();
    app.command("authority:registry")
        .await
        .assert_successful()
        .assert_output_contains("user BigInt");
    app.command("authority:status").await.assert_failed();
    app.command("authority:status --tenant invalid")
        .await
        .assert_failed();
    app.command("authority:status --tenant 99999")
        .await
        .assert_failed();
    app.command("authority:audit --tenant 99999")
        .await
        .assert_failed();
    app.scope(async || {
        initialize(boundary(99998_i64), 1).await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.command("authority:status --tenant 99998")
        .await
        .assert_successful()
        .assert_output_contains("Policy version: 1")
        .assert_output_contains("Revision: 0");
    app.command("authority:audit --tenant 99998 --after -1 --limit 1")
        .await
        .assert_successful()
        .assert_output_contains("revision=0 version=1 action=boundary_initialized")
        .assert_output_contains("Next cursor: 0");
    app.command("authority:audit --tenant 99998 --limit 501")
        .await
        .assert_failed();
    app.command("authority:audit --tenant 99998 --after -2")
        .await
        .assert_failed();

    app.command("authority:health --tenant 99998")
        .await
        .assert_successful()
        .assert_output_contains("Identity registry: OK");
    app.command("authority:health --tenant 99999")
        .await
        .assert_failed();
    app.scope(async || {
        let a = Authority::current().await?;
        let cat = PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "dx.view")])
            .unwrap();
        let rbac = a.rbac(cat);
        rbac.provision(boundary(99998_i64)).await?;
        rbac.create_role(boundary(99998_i64), "dx_reader").await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.command("authority:roles --tenant 99998 --limit 1")
        .await
        .assert_successful()
        .assert_output_contains("role=dx_reader");
    app.command("authority:roles --tenant 99998 --limit 0")
        .await
        .assert_failed();
    #[cfg(feature = "dynamic-policy")]
    {
        app.command("authority:policies --tenant 99998")
            .await
            .assert_successful()
            .assert_output_contains("Next offset: 0");
        app.command("authority:policies --tenant 99998 --offset 100001")
            .await
            .assert_failed();
    }
    app.scope(async || {
        #[cfg(feature="postgres-rls")]
        if std::env::var_os("AUTHORITY_TEST_RLS_ONLY").is_some(){
            return rls::equivalence().await;
        }

        let conn = db::default_connection()?;
        // Never drop or reuse an existing fixture table; the runner starts a fresh DB.
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY, tenant_id BIGINT, owner_id BIGINT, locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,1,7,false),(2,2,7,false),(3,1,7,true),(4,1,8,false),(5,1,7,NULL),(6,NULL,7,false),(7,1,NULL,false)").statement().await?;
        initialize(boundary(1_i64), 1).await?;
        initialize(boundary(2_i64), 1).await?;
        let context = verified_context(boundary(1_i64), principal(boundary(1_i64), 7_i64)).await?;
        let resolved=Authority::current().await?;
        let state=resolved.revisions().status(boundary(1_i64)).await?;
        assert_eq!(state.policy_version,1);
        assert!(resolved.revisions().status(boundary(99999_i64)).await.is_err());
        assert!(resolved.revisions().status(boundary(Uuid::from_u128(1))).await.is_err());
        struct DxUser;
        impl EntityModel for DxUser {type Id=i64;const ALIAS:&'static str="user";}
        let typed=resolved.verify_model_context(boundary(1_i64),ModelId::<DxUser>::new(7),
            AuthenticationMethod::Mfa,900,async |_,actor|Ok(actor==context.actor())).await?;
        assert_eq!(typed.actor(),context.actor());
        assert!(resolved.verify_model_context(boundary(1_i64),ModelId::<DxUser>::new(7),
            AuthenticationMethod::Mfa,900,async |_,_|Ok(false)).await.is_err());
        assert!(resolved.verify_model_context(boundary(Uuid::from_u128(1)),ModelId::<DxUser>::new(7),
            AuthenticationMethod::Mfa,900,async |_,_|panic!("wrong boundary")).await.is_err());
        #[cfg(feature="test-helpers")]
        {
            use authority_laravel::testing::{assert_policy,assert_batch,assert_page};
            let policy=resolved.policy::<File>(1,Ability::View,rules(),4)?;
            let expected=[(ResourceId::new(1),true),(ResourceId::new(2),false),(ResourceId::new(999),false),(ResourceId::new(1),true)];
            assert_policy(&policy,&typed,&expected).await?;
            let scoped=policy.query(&typed).await?;
            assert_batch(&scoped,&expected).await?;
            assert_page(&scoped,None,10,&[1]).await?;
            let missing=Authority::new(resolved.registry().clone(),"unregistered_test_connection")?;
            let missing=missing.policy::<File>(1,Ability::View,rules(),4)?;
            assert!(assert_policy(&missing,&typed,&[(ResourceId::new(1),false)]).await.is_err());
        }

        let plan = compile::<File>(&context, Ability::View, &rules()).unwrap();
        let scoped = bigint_authority().query(&plan)?;
        let user = Member { id: 7, tenant_id: 1, password: None, remember_token: None };
        assert_eq!(scoped.ids_after(None, 100).await?, vec![1]);
        assert_eq!(scoped.count().await?, 1);
        let cases = [
            (1, Some(1), Some(7), Some(false)),
            (2, Some(2), Some(7), Some(false)),
            (3, Some(1), Some(7), Some(true)),
            (4, Some(1), Some(8), Some(false)),
            (5, Some(1), Some(7), None),
            (6, None, Some(7), Some(false)),
            (7, Some(1), None, Some(false)),
        ];
        for (id, tenant, owner, locked) in cases {
            let mut row = Row::from([("id", Value::Integer(id))]);
            if let Some(t) = tenant { row.insert("tenant_id", Value::Integer(t)); }
            if let Some(o) = owner { row.insert("owner_id", Value::Integer(o)); }
            if let Some(l) = locked { row.insert("locked", Value::Boolean(l)); }
            let expected = id == 1;
            assert_eq!(plan.check(&row).allowed(), expected);
            assert_eq!(scoped.contains(ResourceId::new(id)).await?, expected);
            assert_eq!(user.can(FilePolicy::view, &File { id }).await?, expected);
        }
        let no_allow = compile::<File>(&context, Ability::View, &[]).unwrap();
        assert_eq!(bigint_authority().query(&no_allow)?.count().await?, 0);
        // Current-state denial is visible to an existing query plan: no final-decision cache.
        conn.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
        assert!(!scoped.contains(ResourceId::new(1)).await?);
        assert_eq!(scoped.count().await?, 0);

        // Restore ownership access through a revisioned business mutation.
        bigint_authority().revisions().mutate(boundary(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=false WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        let policy = laravel::resolve::<VersionedPolicy<File>>().await?;
        let other_context = verified_context(boundary(2_i64), principal(boundary(2_i64), 7_i64)).await?;
        let other = policy.query(&other_context).await?;
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        let old = policy.query(&context).await?;
        assert!(old.contains(ResourceId::new(1)).await?);
        assert!(policy.query(&context).await?.contains(ResourceId::new(1)).await?);

        // A failed authorization mutation must roll back both revision and data.
        let failed: laravel::Result<()> = bigint_authority().revisions().mutate(boundary(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
            Err(laravel::abort_with(409, "Test rollback"))
        }).await;
        assert!(failed.is_err());
        assert!(old.contains(ResourceId::new(1)).await?);

        // Commit revocation of the previous ownership access. Another resource
        // is not mutated, but even its old scope must fail the revision fence.
        conn.query("INSERT INTO authority_test_files VALUES (8,1,7,false)").statement().await?;
        bigint_authority().revisions().mutate(boundary(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET owner_id=8 WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        assert_eq!(old.count().await?, 0);
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        assert!(!user.can(FilePolicy::view, &File { id: 1 }).await?);
        let fresh = policy.query(&context).await?;
        assert!(!fresh.contains(ResourceId::new(1)).await?);
        assert_eq!(fresh.ids_after(None, 100).await?, vec![8]);
        bigint_authority().revisions().publish(boundary(1_i64), 2).await?;
        assert!(policy.query(&context).await.is_err());
        assert_eq!(fresh.count().await?, 0);
        let next = VersionedPolicy::<File>::new(bigint_authority(), 2, Ability::View, rules(), 2)?;
        assert_eq!(next.query(&context).await?.ids_after(None, 100).await?, vec![8]);
        Box::pin(inspector_equivalence()).await?;
        Box::pin(proof_equivalence()).await?;
        Box::pin(mutation_and_scope_equivalence()).await?;
        Box::pin(workflow_transition_equivalence()).await?;
        Box::pin(tenant_local_ids_mutation_and_fields()).await?;
        Box::pin(protected_crud_equivalence()).await?;
        Box::pin(field_search_equivalence()).await?;
        Box::pin(dynamic_duties()).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_schema_equivalence()).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_permissions_equivalence()).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_field_equivalence()).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_standalone_equivalence()).await?;
        #[cfg(feature="distributed-cache")]
        if std::env::var_os("AUTHORITY_TEST_REDIS_URL").is_some(){
            Box::pin(distributed_manifest_equivalence()).await?;
        }
        Box::pin(uuid_equivalence()).await?;
        Box::pin(standalone_identity_equivalence()).await?;
        // An unprovisioned mapped ability must not silently bypass its Deny
        // path via a matching static owner rule.
        let catalog = PermissionCatalog::<File>::new(vec![
            Permission::new(Ability::View, "files.view"),
        ]).unwrap();
        let mapped = ValidatedPolicy::new(rules()).unwrap()
            .bind_with_permissions(&context, Ability::View, &catalog).unwrap();
        assert!(mapped.requires_permission_state());
        assert!(bigint_authority().query(&mapped).is_err());
        let guarded = VersionedPolicy::with_permissions(bigint_authority(), 2, Ability::View, rules(), catalog.clone(), 4)?;
        assert_eq!(guarded.query(&context).await?.count().await?, 0);
        RbacStore::new(bigint_authority(), catalog).provision(boundary(1_i64)).await?;
        assert_eq!(guarded.query(&context).await?.ids_after(None, 100).await?, vec![8]);
        Box::pin(rbac_equivalence()).await?;
        Box::pin(administration_and_duties()).await?;
        Box::pin(rebac_equivalence()).await?;
        Box::pin(grant_equivalence()).await?;
        Box::pin(delegation_equivalence()).await?;
        Box::pin(standalone_delegation_lifecycle()).await?;
        Box::pin(guarded_fact_administration()).await?;
        Box::pin(organizational_scope_equivalence()).await?;
        Box::pin(target_assignment_equivalence()).await?;
        Box::pin(standalone_scopes_and_targets()).await?;
        Box::pin(identity_lifecycle_equivalence()).await?;
        Box::pin(durable_audit_and_events()).await?;
        Box::pin(cross_process_revocation()).await?;
        #[cfg(feature="postgres-rls")]
        Box::pin(rls::equivalence()).await?;
        Ok(())
    }).await
}

#[cfg(feature = "distributed-cache")]
#[path = "stress/mod.rs"]
mod stress;

#[cfg(feature = "postgres-rls")]
#[path = "rls/mod.rs"]
mod rls;

#[path = "workers/mod.rs"]
mod workers;

#[path = "metrics/mod.rs"]
mod metrics;

#[path = "operator/mod.rs"]
mod operator;

#[path = "release/mod.rs"]
mod release;

#[path = "approvals/mod.rs"]
mod approvals;

#[path = "workflows/mod.rs"]
mod workflows;

#[path = "production/mod.rs"]
mod production;

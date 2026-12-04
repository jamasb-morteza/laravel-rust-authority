//! K03: RoxiFile-inspired metadata service. No Telegram/file-byte transport.
use super::*;
struct Folder;
impl EntityModel for Folder {
    type Id = i64;
    const ALIAS: &'static str = "reference_folders";
}
struct File;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Create,
    Delete,
}
impl Resource for Folder {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_folders";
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
    ];
}
impl Resource for File {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_files";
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
            name: "folder_id",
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
    ];
}
pub async fn run() -> Result<()> {
    let a = authority(
        "reference_files",
        BoundaryMode::Tenant(IdKind::BigInt),
        &[
            (Folder::AUTHORITY_KEY, IdKind::BigInt),
            (File::AUTHORITY_KEY, IdKind::BigInt),
        ],
    )?;
    let b = a.boundary(Some(1_i64.into()))?;
    let foreign = a.boundary(Some(2_i64.into()))?;
    a.revisions().initialize(b, 1).await?;
    a.revisions().initialize(foreign, 1).await?;
    let owner = enroll(&a, b, 1).await?;
    let guest = enroll(&a, b, 2).await?;
    let stranger = enroll(&a, foreign, 2).await?;
    let conn = db::connection(CONNECTION)?;
    conn.query("CREATE TABLE reference_folders(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    conn.query("CREATE TABLE reference_files(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,folder_id BIGINT NOT NULL,title TEXT NOT NULL,locked BOOLEAN NOT NULL,PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,folder_id) REFERENCES reference_folders(tenant_id,id))").statement().await?;
    conn.query("INSERT INTO reference_folders VALUES(1,1),(2,1),(1,2)")
        .statement()
        .await?;
    conn.query("INSERT INTO reference_files VALUES(1,1,1,'Shared',false),(2,1,2,'Private',false),(1,2,1,'Foreign',false),(3,1,1,'Locked',true)").statement().await?;
    let graph = a.relationships();
    let folder = object(&a, b, ResourceId::<Folder>::new(1))?;
    graph
        .grant(
            b,
            RelationshipSubject::principal(owner.actor()),
            "editor",
            folder,
        )
        .await?;
    let catalog = checked(PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::Read, "files.read")
            .with_grants()
            .with_relation("viewer"),
    ]))?;
    a.rbac(catalog.clone()).provision(b).await?;
    a.rbac(catalog.clone()).provision(foreign).await?;
    let grants = a.grants(catalog.clone());
    let read = a.policy_with_permissions(
        1,
        Ability::Read,
        vec![Rule::deny(
            Ability::Read,
            TypedField::<File, bool>::new("locked").eq(true),
        )],
        catalog,
        8,
    )?;
    // Explicit file sharing: a relationship and a separate resource grant.
    // Folder editor permission does not imply all descendant abilities.
    let subject = RelationshipSubject::principal(guest.actor());
    graph
        .grant(
            b,
            subject,
            "viewer",
            object(&a, b, ResourceId::<File>::new(1))?,
        )
        .await?;
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1]
    );
    let shared = grants
        .issue(
            b,
            ResourceId::new(2),
            Ability::Read,
            subject,
            GrantTerms::allow(),
        )
        .await?;
    let locked_grant = grants
        .issue(
            b,
            ResourceId::new(3),
            Ability::Read,
            subject,
            GrantTerms::allow(),
        )
        .await?;
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1, 2]
    );
    assert_eq!(read.query(&stranger).await?.count().await?, 0);
    let stale = read.query(&guest).await?;
    grants.revoke(b, shared).await?;
    assert_eq!(stale.count().await?, 0);
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1]
    );
    grants.revoke(b, locked_grant).await?;

    // Explicit, finite grant to the folder's viewer userset. Membership
    // alone does not grant every file; revoke the relationship to remove
    // access without modifying the individual grant.
    let shared_folder = object(&a, b, ResourceId::<Folder>::new(2))?;
    graph.grant(b, subject, "viewer", shared_folder).await?;
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1]
    );
    let expires = conn
        .query("SELECT statement_timestamp()+interval '60 seconds'")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    let folder_grant = grants
        .issue(
            b,
            ResourceId::new(2),
            Ability::Read,
            RelationshipSubject::userset(shared_folder, "viewer"),
            GrantTerms {
                expires_at: Some(expires),
                ..GrantTerms::allow()
            },
        )
        .await?;
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1, 2]
    );
    graph.revoke(b, subject, "viewer", shared_folder).await?;
    assert_eq!(
        read.query(&guest).await?.ids_after(None, 10).await?,
        vec![1]
    );
    grants.revoke(b, folder_grant).await?;

    let title = TypedField::<File, &'static str>::new("title");
    let locked = TypedField::<File, bool>::new("locked");
    let parent = TypedField::<File, i64>::new("folder_id");
    let create = CreatePolicy::new(
        a.policy::<Folder>(
            1,
            Ability::Create,
            vec![Rule::allow(Ability::Create, TypedExpr::related("editor"))],
            8,
        )?,
        a.policy::<File>(
            1,
            Ability::Create,
            vec![Rule::allow(Ability::Create, locked.eq(false))],
            8,
        )?,
        vec![
            FieldRule::new(
                title,
                vec![Rule::allow(Ability::Create, TypedExpr::always())],
            )?,
            FieldRule::new(locked, vec![Rule::allow(Ability::Create, locked.eq(false))])?,
        ],
    )?
    .with_anchor_field(parent)?;
    let patch = || {
        MutationPatch::new()
            .set_text(title, "New document")?
            .set(locked, false)
    };
    let fresh = ResourceId::new(4);
    assert!(
        create
            .create(&guest, ResourceId::new(1), fresh, patch()?, verify)
            .await
            .is_err()
    );
    assert!(
        create
            .create(&owner, ResourceId::new(2), fresh, patch()?, verify)
            .await
            .is_err()
    );
    create
        .create(&owner, ResourceId::new(1), fresh, patch()?, verify)
        .await?;
    let delete = DeletePolicy::new(a.policy::<File>(
        1,
        Ability::Delete,
        vec![Rule::allow(
                Ability::Delete,
                parent
                    .eq(1)
                    .and(locked.eq(false))
                    .and(parent.related_to::<Folder>("editor")),
            )],
        8,
    )?)?;
    assert!(delete.delete(&guest, fresh, verify).await.is_err());
    delete.delete(&owner, fresh, verify).await?;
    assert!(
        create
            .create(&owner, ResourceId::new(1), fresh, patch()?, verify)
            .await
            .is_err()
    );
    Ok(())
}

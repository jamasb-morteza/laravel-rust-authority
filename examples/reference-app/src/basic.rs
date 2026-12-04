//! K01: a standalone editorial application with no tenant column.
use super::*;

#[derive(AuthorityEntity)]
#[authority(alias="user",id=i64)]
struct User;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Edit,
}

#[derive(AuthorityResource)]
#[authority(table="reference_articles",ability=Ability)]
#[allow(dead_code)]
struct Article {
    #[authority(id)]
    id: i64,
    owner_id: i64,
    title: String,
    published: bool,
}
#[derive(AuthorityAbility)]
#[authority(resource=Article,ability=Ability::Read)]
struct ReadArticle;

pub async fn run() -> Result<()> {
    let a = authority(
        "reference_basic",
        BoundaryMode::Standalone,
        &[(Article::AUTHORITY_KEY, IdKind::BigInt)],
    )?;
    let b = a.boundary(None)?;
    assert!(a.boundary(Some(1_i64.into())).is_err());
    a.revisions().initialize(b, 1).await?;
    let alice = enroll(&a, b, 1).await?;
    let bob = enroll(&a, b, 2).await?;
    assert!(context(&a, actor(&a, b, 99)?).await.is_err());
    db::connection(CONNECTION)?.query("CREATE TABLE reference_articles(
        id BIGINT PRIMARY KEY,owner_id BIGINT NOT NULL,title TEXT NOT NULL,published BOOLEAN NOT NULL)").statement().await?;
    db::connection(CONNECTION)?
        .query(
            "INSERT INTO reference_articles VALUES
        (1,1,'Draft',false),(2,2,'Public article',true),(3,2,'Private draft',false)",
        )
        .statement()
        .await?;
    let owner = Article::FIELD_OWNER_ID;
    let title = Article::FIELD_TITLE;
    let published = Article::FIELD_PUBLISHED;
    let read = || {
        a.policy(
            1,
            Ability::Read,
            vec![Rule::allow(
                Ability::Read,
                owner.eq_principal_of::<User>().or(published.eq(true)),
            )],
            8,
        )
    };
    assert_eq!(
        read()?.query(&alice).await?.ids_after(None, 10).await?,
        vec![1, 2]
    );
    assert_eq!(
        read()?.query(&bob).await?.ids_after(None, 10).await?,
        vec![2, 3]
    );
    let typed = a
        .verify_model_context(
            b,
            ModelId::<User>::new(1),
            AuthenticationMethod::Mfa,
            900,
            member,
        )
        .await?;
    testing::assert_policy(
        &read()?,
        &typed,
        &[
            (ResourceId::new(1), true),
            (ResourceId::new(3), false),
            (ResourceId::new(999), false),
        ],
    )
    .await?;
    assert!(
        ResourceId::<Article>::new(1)
            .is_allowed(&read()?, &typed)
            .await?
    );
    assert!(
        !ResourceId::<Article>::new(3)
            .is_allowed(&read()?, &typed)
            .await?
    );
    let extended = ModelId::<User>::new(1)
        .verify_with(&a, b, AuthenticationMethod::Mfa, 900, member)
        .await?;
    assert_eq!(extended.actor(), typed.actor());
    let read_title =
        || FieldRule::new(title, vec![Rule::allow(Ability::Read, TypedExpr::always())]);
    let service = AuthorizedPolicy::<Article, ReadArticle>::new(read()?, vec![read_title()?])?;
    assert_eq!(
        service
            .run(&alice, ResourceId::new(1), verify, async |mut access| {
                access.read(title).await
            })
            .await?,
        Some("Draft".to_owned())
    );
    assert!(
        service
            .run(&alice, ResourceId::new(3), verify, async |mut access| {
                access.read(title).await
            })
            .await
            .is_err()
    );
    let edit = MutationPolicy::new(
        a.policy(
            1,
            Ability::Edit,
            vec![Rule::allow(
                Ability::Edit,
                owner.eq_principal_of::<User>().and(published.eq(false)),
            )],
            8,
        )?,
        &["title"],
        owner.eq_principal_of::<User>().and(published.eq(false)),
    )?
    .with_field_rules(vec![FieldRule::new(
        title,
        vec![Rule::allow(Ability::Edit, published.eq(false))],
    )?])?;
    let patch = || MutationPatch::new().set_text(title, "Revised draft");
    assert!(
        edit.update(&bob, ResourceId::new(1), patch()?, verify)
            .await
            .is_err()
    );
    edit.update(&alice, ResourceId::new(1), patch()?, verify)
        .await?;
    assert_eq!(
        service
            .run(&alice, ResourceId::new(1), verify, async |mut access| {
                access.read(title).await
            })
            .await?,
        Some("Revised draft".to_owned())
    );
    // Fail closed first: revoke live context before changing the host's
    // membership. If the second maintenance step fails, the actor remains
    // suspended. Production membership updates need a coordinated
    // revision/lifecycle contract, not an unrestricted request update.
    a.identities().suspend_actor(alice.actor()).await?;
    assert_eq!(read()?.query(&alice).await?.count().await?, 0);
    let key = b.key();
    let identity = alice.actor().id().key();
    a.revisions().mutate(b,async |tx|{
        db::query!(tx,"UPDATE reference_members SET active=false WHERE boundary_key={key} AND actor_key={identity}").update().await?;
        Ok(())
    }).await?;
    assert!(
        edit.update(&alice, ResourceId::new(1), patch()?, verify)
            .await
            .is_err()
    );
    assert_eq!(read()?.query(&alice).await?.count().await?, 0);
    Ok(())
}

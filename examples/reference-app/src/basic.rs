//! K01: a standalone editorial application with no tenant column.
use super::*;

struct User;
impl EntityModel for User {
    type Id = i64;
    const ALIAS: &'static str = "user";
}
struct Article;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Edit,
}
impl Resource for Article {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_articles";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "title",
            kind: Kind::Text,
        },
        Field {
            name: "published",
            kind: Kind::Boolean,
        },
    ];
}
struct ReadArticle;
impl AbilityMarker<Article> for ReadArticle {
    const ABILITY: Ability = Ability::Read;
}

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
    let owner = TypedField::<Article, i64>::new("owner_id");
    let title = TypedField::<Article, &'static str>::new("title");
    let published = TypedField::<Article, bool>::new("published");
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

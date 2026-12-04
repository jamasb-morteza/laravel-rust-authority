#![forbid(unsafe_code)]
//! Executable reference host. All identities and domain rows are synthetic.
//! Only run against the disposable runner, never a real application DB.
use laravel::{
    Application,
    config::{
        Env,
        cache::{RedisStore, StoreConfig},
        database::ConnectionConfig,
        redis::ConnectionConfig as RedisConnection,
    },
    db,
    testing::MakesConsoleRequests,
};
use laravel_authority::*;

mod basic;
mod crm;
mod distributed;
mod files;
mod saas;

const CONNECTION: &str = "reference";
type Result<T> = laravel::Result<T>;
fn invalid() -> laravel::Error {
    laravel::abort_with(422, "Invalid reference configuration")
}
fn checked<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| invalid())
}

fn authority(
    app: &'static str,
    mode: BoundaryMode,
    resources: &[(&'static str, IdKind)],
) -> Result<Authority> {
    let config = checked(BoundaryConfig::new(app, "primary", mode))?;
    let mut entries = vec![EntityType {
        alias: "user",
        id_kind: IdKind::BigInt,
        eligibility: EntityEligibility {
            actor: true,
            principal: true,
            delegator: true,
            delegation_recipient: true,
            ..Default::default()
        },
    }];
    for &(alias, id_kind) in resources {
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
    Authority::new(checked(IdentityRegistry::new(config, entries))?, CONNECTION)
}

fn actor(a: &Authority, b: AuthorizationBoundary, id: i64) -> Result<EntityIdentity> {
    checked(a.registry().resolve(b, "user", id.into()))
}
fn object<R: Resource>(
    a: &Authority,
    b: AuthorizationBoundary,
    id: ResourceId<R>,
) -> Result<EntityIdentity> {
    checked(a.registry().resolve(
        b,
        R::AUTHORITY_KEY,
        checked(SecurityId::from_identifier(id.value()))?,
    ))
}

// Fixture identity adapter: verify actual domain membership on the supplied
// transaction. Real HTTP hosts must authenticate the session first and
// serialize membership updates with the same boundary revision contract.
async fn member(tx: &mut db::AnyTransaction<'_>, who: EntityIdentity) -> Result<bool> {
    let boundary = who.boundary().key();
    let identity = who.id().key();
    Ok(db::query!(
        tx,
        "SELECT EXISTS(SELECT 1 FROM reference_members
        WHERE boundary_key={boundary} AND actor_key={identity} AND active)"
    )
    .scalar::<bool>()
    .await?
        == Some(true))
}
async fn verify(tx: &mut db::AnyTransaction<'_>, ctx: &AuthorizationContext) -> Result<bool> {
    member(tx, ctx.actor()).await
}
async fn enroll(a: &Authority, b: AuthorizationBoundary, id: i64) -> Result<AuthorizationContext> {
    let who = actor(a, b, id)?;
    let boundary = b.key();
    let identity = who.id().key();
    let conn = db::connection(CONNECTION)?;
    db::query!(conn,"INSERT INTO reference_members(boundary_key,actor_key,active) VALUES ({boundary},{identity},true)").statement().await?;
    a.identities().enroll_actor(who, member).await?;
    context(a, who).await
}
async fn context(a: &Authority, who: EntityIdentity) -> Result<AuthorizationContext> {
    a.identities()
        .verify_context(who, AuthenticationMethod::Mfa, 900, member)
        .await
}

#[tokio::main]
async fn main() -> Result<()> {
    // Runner always provisions a fresh cluster. Never auto-migrate a URL
    // provided by a user. The private socket marker identifies the fixture.
    let socket = std::env::var("AUTHORITY_TEST_PG_SOCKET").expect("Use scripts/test-references.sh");
    assert!(
        std::path::Path::new(&socket)
            .join("db/PG_VERSION")
            .is_file(),
        "Disposable fixture required"
    );
    let port = std::env::var("AUTHORITY_TEST_PG_PORT")
        .expect("Disposable port")
        .parse::<u16>()
        .expect("valid port");
    let options = laravel::db::sqlx::postgres::PgConnectOptions::new()
        .socket(socket)
        .port(port)
        .username("authority_test")
        .database("postgres");
    let redis = std::env::var("AUTHORITY_TEST_REDIS_URL").expect("Disposable Redis URL");
    let bootstrap = authority("reference_bootstrap", BoundaryMode::Standalone, &[])?;
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(AuthorityServiceProvider::new(bootstrap).with_console_commands());
        })
        .with_config(move |config, _| {
            config.database.default = CONNECTION.into();
            config.database.connections.insert(
                CONNECTION.into(),
                ConnectionConfig::postgres(options.clone()).max_connections(4),
            );
            config.database.connections.insert(
                "reference_rls".into(),
                ConnectionConfig::postgres(options.clone().username("authority_reference_runtime"))
                    .max_connections(1),
            );
            config
                .redis
                .add_connection("reference_values", RedisConnection::new(&redis).database(0));
            config
                .redis
                .add_connection("reference_locks", RedisConnection::new(&redis).database(1));
            config.cache.prefix = "authority_reference:".into();
            config.cache.add_store(
                "reference_manifest",
                StoreConfig::Redis(
                    RedisStore::new()
                        .connection("reference_values")
                        .lock_connection("reference_locks"),
                ),
            );
        })
        .create();
    app.boot().await?;
    // Separate OS process for the distributed example's trusted maintenance
    // command. It never runs migrations or seeds a second copy of the facts.
    if std::env::args().nth(1).as_deref() == Some("revoke-distributed") {
        return app.scope(async || distributed::revoke_worker().await).await;
    }
    assert!(std::env::args().len() == 1, "Unknown reference command");
    app.command("authority:registry")
        .await
        .assert_successful()
        .assert_output_contains("Mode: Standalone");
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        db::connection(CONNECTION)?
            .query(
                "CREATE TABLE reference_members(
            boundary_key TEXT NOT NULL,actor_key TEXT NOT NULL,active BOOLEAN NOT NULL,
            PRIMARY KEY(boundary_key,actor_key))",
            )
            .statement()
            .await?;
        basic::run().await?;
        println!("AUTH-K01 BASIC PASS");
        saas::run().await?;
        println!("AUTH-K02 SAAS PASS");
        files::run().await?;
        println!("AUTH-K03 FILE MANAGEMENT PASS");
        crm::run().await?;
        println!("AUTH-K04 DYNAMIC CRM PASS");
        distributed::run().await?;
        println!("AUTH-K05 DISTRIBUTED PASS");
        Ok(())
    })
    .await
}

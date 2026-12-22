//! An sqlx pool through the library to a real Postgres behind the fake instance.
//!
//! `TEST_POSTGRES` is the address of a Postgres that takes the user `postgres` without a password.
//! Without it, the address is `127.0.0.1:5432`.

use sqlx::{
    ConnectOptions, Connection, Executor,
    postgres::{PgConnectOptions, PgPool},
};

use serde_json::json;

use super::cloud::{Cloud, DNS_NAME, HOUR, INSTANCE, PASSWORD};
use crate::{Dialer, postgres::connect_in};

pub(super) async fn cloud_with_database() -> Cloud {
    let cloud = Cloud::start().await;
    let address = std::env::var("TEST_POSTGRES").unwrap_or("127.0.0.1:5432".to_owned());
    cloud.settings().database = Some(address.parse().unwrap());
    cloud
}

async fn options(cloud: &Cloud) -> PgConnectOptions {
    let url = format!("postgres://postgres@localhost/postgres?sslmode=require&cloudsql={INSTANCE}");
    connect_in(&url, cloud.environment()).await.unwrap()
}

/// Opens a connection and asks for the name of the user.
pub(super) async fn query_user(options: &PgConnectOptions) -> Result<String, sqlx::Error> {
    let mut connection = options.connect().await?;
    let user = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut connection)
        .await?;
    connection.close().await?;
    Ok(user)
}

async fn select(pool: &PgPool) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT 41 + 1").fetch_one(pool).await
}

#[tokio::test]
async fn runs_queries_through_a_pool() {
    let cloud = cloud_with_database().await;
    let pool = PgPool::connect_with(options(&cloud).await).await.unwrap();
    assert_eq!(select(&pool).await.unwrap(), 42);
    // The answer is larger than any buffer on the way.
    let text: String = sqlx::query_scalar("SELECT repeat('x', 3000000)")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(text.len(), 3_000_000);
    pool.close().await;
}

#[tokio::test]
async fn shows_the_error_of_the_api_in_sqlx() {
    let cloud = cloud_with_database().await;
    cloud.settings().admin_failures = (u32::MAX, 403);
    let error = PgPool::connect_with(options(&cloud).await)
        .await
        .unwrap_err();
    assert!(matches!(error, sqlx::Error::Database(_)), "{error:?}");
    assert!(error.to_string().contains("the fake API fails"), "{error}");
}

#[tokio::test]
async fn shows_the_error_of_the_database_in_sqlx() {
    let cloud = cloud_with_database().await;
    let options = options(&cloud).await.database("missing");
    let error = PgPool::connect_with(options).await.unwrap_err().to_string();
    assert!(error.contains("\"missing\" does not exist"), "{error}");
}

#[tokio::test]
async fn tries_once_more_after_a_refusal_before_the_first_byte() {
    let cloud = cloud_with_database().await;
    let options = options(&cloud).await;
    cloud.settings().refusals = 1;
    options.connect().await.unwrap().close().await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));

    cloud.settings().refusals = 2;
    let error = options.connect().await.unwrap_err().to_string();
    assert!(error.contains("the instance"), "{error}");
}

#[tokio::test]
async fn opens_new_connections_after_a_pause() {
    let cloud = cloud_with_database().await;
    let options = options(&cloud).await;
    for login in 0..3 {
        let mut connection = options.connect().await.unwrap();
        connection.execute("SELECT 1").await.unwrap();
        assert_eq!(cloud.last_login(), Some(login));
        cloud.pass(2 * HOUR);
    }
}

#[tokio::test]
async fn hides_the_socket_from_other_users() {
    use std::os::unix::fs::PermissionsExt;

    let options = options(&cloud_with_database().await).await;
    let directory = options.get_socket().unwrap();
    assert_eq!(options.get_port(), 5432);
    assert!(directory.join(".s.PGSQL.5432").exists());
    let mode = directory.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn removes_the_socket_with_the_runtime() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let options = runtime.block_on(async { options(&cloud_with_database().await).await });
    let directory = options.get_socket().unwrap();
    assert!(directory.exists());
    drop(runtime);
    assert!(!directory.exists());
}

#[tokio::test]
async fn leaves_a_url_without_cloudsql_to_sqlx() {
    let url = "postgres://user:secret@db.example.com:5433/name?sslmode=require";
    let ours = crate::connect_options(url).await.unwrap();
    let theirs: PgConnectOptions = url.parse().unwrap();
    assert_eq!(format!("{ours:?}"), format!("{theirs:?}"));
}

/// The instance has only the address of this way, so no other way works. The socket has its own
/// tests.
#[tokio::test]
async fn logs_in_on_every_way() {
    const PSC: &str = "b.project.region.sql-psc.goog";
    let ip = |kind| json!([{"type": kind, "ipAddress": "127.0.0.1"}]);
    for (instance, way, addresses) in [
        (INSTANCE, "", ip("PRIMARY")),
        (INSTANCE, "&cloudsql_private_ip=true", ip("PRIVATE")),
        (INSTANCE, "&cloudsql_psc=true", json!([])),
        (DNS_NAME, "", ip("PRIMARY")),
    ] {
        let cloud = cloud_with_database().await;
        {
            let mut settings = cloud.settings();
            settings.instance["ipAddresses"] = addresses;
            if way.contains("psc") {
                settings.instance["pscEnabled"] = json!(true);
                settings.instance["dnsName"] = json!(PSC);
                settings.server_names.1 = vec![PSC.to_owned()];
                settings.hosts = [(PSC.to_owned(), cloud.server())].into();
            }
        }
        let connect = async |user: &str| {
            let url = format!("postgres://{user}@localhost/postgres?cloudsql={instance}{way}");
            query_user(&connect_in(&url, cloud.environment()).await.unwrap()).await
        };
        // The database asks for a password, and the certificate has no token.
        connect(&format!("postgres:{PASSWORD}")).await.unwrap();
        assert_eq!(cloud.last_login(), None);
        assert_eq!(cloud.calls("login"), 0);
        assert_eq!(cloud.calls("tokeninfo"), 0);
        let error = connect("postgres:wrong").await.unwrap_err().to_string();
        assert!(error.contains("refuses the password"), "{error}");
        assert_eq!(cloud.calls("login"), 0);

        assert_eq!(connect("postgres").await.unwrap(), "postgres");
        assert_eq!(cloud.last_login(), Some(0));
    }
}

#[tokio::test]
async fn renews_a_certificate_without_a_token_before_its_end() {
    let minute = std::time::Duration::from_mins(1);
    let cloud = Cloud::start().await;
    let dialer = cloud.dialer_from(Dialer::builder(INSTANCE).password_login());
    dialer.refresher().finished(1).await;
    cloud.pass(HOUR - 5 * minute);
    dialer.refresher().tick();
    assert_eq!(dialer.refresher().started(), 1);
    cloud.pass(minute);
    dialer.refresher().tick();
    assert_eq!(dialer.refresher().started(), 2);
}

#[cfg(feature = "dns")]
#[tokio::test]
async fn a_pool_follows_the_dns_name() {
    use super::cloud::Record;
    use crate::postgres::{Upstream, listen};

    let name = "db.example.com";
    let cloud = cloud_with_database().await;
    {
        let mut settings = cloud.settings();
        settings.dns.insert(name.to_owned(), Record::Text(INSTANCE));
        settings.instance["customSubjectAlternativeNames"] = json!([name]);
        settings.server_names.1 = vec![name.to_owned()];
    }
    let dialer = cloud.dialer_from(Dialer::builder(name));
    let socket = listen(Upstream::Dialer(dialer.clone())).await.unwrap();
    let options = PgConnectOptions::new_without_pgpass()
        .username("postgres")
        .socket(socket);
    let pool = PgPool::connect_with(options).await.unwrap();
    assert_eq!(select(&pool).await.unwrap(), 42);
    assert_eq!(cloud.last_instance(), "instance");

    let other = Record::Text("project:region:other");
    cloud.settings().dns.insert(name.to_owned(), other);
    dialer.named().tick();
    dialer.named().finished(2).await;
    assert_eq!(select(&pool).await.unwrap(), 42);
    assert_eq!(cloud.last_instance(), "other");
}

//! An sqlx pool through the library to a real Postgres behind the fake instance.
//!
//! `TEST_POSTGRES` is the address of a Postgres that takes the user `postgres` without a password.
//! Without it, the address is `127.0.0.1:5432`.

use sqlx::{
    ConnectOptions, Connection, Executor,
    postgres::{PgConnectOptions, PgPool},
};

use super::cloud::{Cloud, HOUR};
use crate::postgres::connect_through;

async fn cloud_with_database() -> Cloud {
    let cloud = Cloud::start().await;
    let address = std::env::var("TEST_POSTGRES").unwrap_or("127.0.0.1:5432".to_owned());
    cloud.settings().database = Some(address.parse().unwrap());
    cloud
}

async fn options(cloud: &Cloud) -> PgConnectOptions {
    let url = "postgres://postgres@localhost/postgres?sslmode=require";
    connect_through(cloud.dialer(), url.parse().unwrap())
        .await
        .unwrap()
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

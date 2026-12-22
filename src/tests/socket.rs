//! The socket of Cloud Run.

use sqlx::{Connection, postgres::PgConnectOptions};

use super::{
    cloud::{Cloud, HOUR, INSTANCE, PASSWORD},
    postgres::{cloud_with_database, query_user},
};
use crate::postgres::connect_in;

async fn options(cloud: &Cloud, user: &str) -> Result<PgConnectOptions, crate::Error> {
    let url =
        format!("postgres://{user}@localhost/postgres?cloudsql={INSTANCE}&cloudsql_socket=true");
    connect_in(&url, cloud.environment()).await
}

#[tokio::test]
async fn gets_a_new_token_for_every_connection() {
    let cloud = cloud_with_database().await;
    cloud.open_socket();
    let options = options(&cloud, "postgres").await.unwrap();
    for login in 0..3 {
        assert_eq!(query_user(&options).await.unwrap(), "postgres");
        assert_eq!(cloud.last_login(), Some(login));
        cloud.pass(2 * HOUR);
    }
    for call in ["admin", "settings", "certificate", "tokeninfo"] {
        assert_eq!(cloud.calls(call), 0, "{call}");
    }
}

#[tokio::test]
async fn tries_once_more_with_a_new_token() {
    let cloud = cloud_with_database().await;
    cloud.open_socket();
    let options = options(&cloud, "postgres").await.unwrap();
    cloud.settings().refusals = 1;
    query_user(&options).await.unwrap();
    assert_eq!(cloud.last_login(), Some(1));

    cloud.settings().refusals = 2;
    let error = query_user(&options).await.unwrap_err().to_string();
    assert!(error.contains("the socket of"), "{error}");
    assert_eq!(cloud.calls("login"), 4);
}

#[tokio::test]
async fn shows_the_refusal_of_the_database() {
    let cloud = cloud_with_database().await;
    cloud.open_socket();
    cloud.settings().token_life = std::time::Duration::ZERO;
    let options = options(&cloud, "postgres").await.unwrap();
    let error = query_user(&options).await.unwrap_err();
    let error = error.as_database_error().unwrap();
    assert_eq!(error.code().as_deref(), Some("28P01"));
    assert_eq!(cloud.calls("login"), 2);
}

#[tokio::test]
async fn gives_the_password_to_the_database() {
    let cloud = cloud_with_database().await;
    cloud.open_socket();
    let right = options(&cloud, &format!("postgres:{PASSWORD}")).await;
    query_user(&right.unwrap()).await.unwrap();
    let wrong = options(&cloud, "postgres:wrong").await.unwrap();
    let error = query_user(&wrong).await.unwrap_err().to_string();
    assert!(error.contains("refuses the password"), "{error}");
    assert_eq!(cloud.calls("login"), 0);
}

#[tokio::test]
async fn names_the_command_when_there_is_no_socket() {
    let cloud = Cloud::start().await;
    let error = options(&cloud, "user").await.unwrap_err().to_string();
    let command = format!("gcloud run services update SERVICE --add-cloudsql-instances={INSTANCE}");
    assert!(error.contains(&command), "{error}");
}

#[tokio::test]
async fn needs_a_connection_name() {
    let cloud = Cloud::start().await;
    let url = "postgres://user@localhost/db?cloudsql=db.example.com&cloudsql_socket=true";
    let error = connect_in(url, cloud.environment()).await.unwrap_err();
    let error = error.to_string();
    assert!(error.contains("`db.example.com`"), "{error}");
    assert!(error.contains("`project:region:instance`"), "{error}");
}

/// Postgres asks a user of its own for SCRAM, and a token is no answer to that.
#[tokio::test]
async fn explains_a_user_without_iam() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cloud = Cloud::start().await;
    let directory = cloud.environment().sockets.join(INSTANCE);
    std::fs::create_dir(&directory).unwrap();
    let listener = tokio::net::UnixListener::bind(directory.join(".s.PGSQL.5432")).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.read(&mut [0; 1024]).await;
            let scram = b"R\0\0\0\x17\0\0\0\x0aSCRAM-SHA-256\0\0";
            let _ = stream.write_all(scram).await;
        }
    });
    let options = options(&cloud, "postgres").await.unwrap();
    let error = sqlx::PgConnection::connect_with(&options)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("IAM user"), "{error}");
}

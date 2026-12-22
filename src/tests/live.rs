//! A real instance. The names come only from the environment:
//!
//! - `LIVE_INSTANCE`: the connection name.
//! - `LIVE_USER`: the IAM user, as the database writes it.
//! - `LIVE_DATABASE`: the database, `postgres` when it is empty.
//!
//! `cargo test live -- --ignored --nocapture`

use std::{
    env,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use reqwest::Url;
use sqlx::{
    ConnectOptions,
    postgres::{PgConnectOptions, PgPool},
};

use crate::{
    Dialer,
    dialer::Environment,
    postgres::{Upstream, listen},
};

fn url() -> Url {
    let mut url = Url::parse("postgres://localhost/postgres").unwrap();
    url.set_username(&env::var("LIVE_USER").unwrap()).unwrap();
    if let Ok(database) = env::var("LIVE_DATABASE") {
        url.set_path(&database);
    }
    url
}

#[tokio::test]
#[ignore = "needs a real instance"]
async fn live_login() {
    let mut url = url();
    url.query_pairs_mut()
        .append_pair("cloudsql", &env::var("LIVE_INSTANCE").unwrap());
    let options = crate::connect_options(url.as_str()).await.unwrap();
    let pool = PgPool::connect_with(options).await.unwrap();
    let user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(user, env::var("LIVE_USER").unwrap());
}

/// The database itself refuses a wrong password, so its question and the answer came through.
#[tokio::test]
#[ignore = "needs a real instance"]
async fn live_wrong_password() {
    let instance = env::var("LIVE_INSTANCE").unwrap();
    let url = format!("postgres://postgres:wrong@localhost/postgres?cloudsql={instance}");
    let options = crate::connect_options(&url).await.unwrap();
    let error = options.connect().await.unwrap_err();
    println!("{error}");
    let error = error.as_database_error().unwrap();
    assert_eq!(error.code().as_deref(), Some("28P01"));
}

/// Prints the time of a new connection with one query. The clock of the library runs ahead, and the
/// certificate itself stays valid.
#[tokio::test]
#[ignore = "needs a real instance"]
async fn live_latency() {
    let ahead = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&ahead);
    let environment = Environment {
        clock: Arc::new(move || {
            SystemTime::now() + Duration::from_secs(clock.load(Ordering::SeqCst))
        }),
        ..Environment::default()
    };
    let options: PgConnectOptions = url().as_str().parse().unwrap();
    let mut start = Instant::now();
    let dialer = Dialer::builder(env::var("LIVE_INSTANCE").unwrap())
        .build_in(environment)
        .unwrap();
    let socket = listen(Upstream::Dialer(dialer.clone())).await.unwrap();
    let options = options.password("").socket(socket);
    for (name, minutes) in [
        ("cold start", 0),
        ("fresh", 0),
        ("near the end", 57),
        ("expired", 120),
    ] {
        ahead.store(minutes * 60, Ordering::SeqCst);
        let mut connection = options.connect().await.unwrap();
        let one: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&mut connection)
            .await
            .unwrap();
        println!("{name:<12} {:>7.1?}", start.elapsed());
        assert_eq!(one, 1);
        let refresher = dialer.refresher();
        refresher.finished(refresher.started()).await;
        start = Instant::now();
    }
}

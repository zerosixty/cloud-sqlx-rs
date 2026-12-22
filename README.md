# cloud-sqlx

A Cloud SQL connector for Rust with automatic IAM login, built for [sqlx].

[![Crates.io](https://img.shields.io/crates/v/cloud-sqlx.svg)](https://crates.io/crates/cloud-sqlx)
[![Documentation](https://docs.rs/cloud-sqlx/badge.svg)](https://docs.rs/cloud-sqlx)
[![CI](https://github.com/zerosixty/cloud-sqlx-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/zerosixty/cloud-sqlx-rs/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.94-blue)](https://blog.rust-lang.org/2026/03/05/Rust-1.94.0/)
[![License](https://img.shields.io/crates/l/cloud-sqlx.svg)](https://github.com/zerosixty/cloud-sqlx-rs/blob/master/LICENSE)

Add `cloudsql` to a Postgres URL, and sqlx connects to that Cloud SQL instance over TLS 1.3 as an IAM user. The application needs no database password and no Cloud SQL Auth Proxy.

```rust,no_run
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = "postgres://my-app%40my-project.iam@localhost/my-db?cloudsql=my-project:europe-west1:my-instance";
    let options = cloud_sqlx::connect_options(url).await?;
    let pool = PgPoolOptions::new().connect_with(options).await?;

    let one: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&pool).await?;
    assert_eq!(one, 1);
    Ok(())
}
```

A URL without `cloudsql` goes to sqlx unchanged, so the same code works with a local Postgres.

## Features

- **IAM login**: tokens and client certificates are requested and renewed for you.
- **Every network path**: public IP, private IP, Private Service Connect and the Cloud Run socket.
- **DNS names**: when a name moves to another instance, the pool moves with it.
- **Serverless**: an expired certificate is renewed on connect, also after a pause without CPU.
- **Any driver**: `Dialer` returns a plain `AsyncRead + AsyncWrite` stream.

## Installation

```toml
[dependencies]
cloud-sqlx = "0.2"
sqlx = { version = "0.9", default-features = false, features = ["postgres", "runtime-tokio"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The `postgres` feature is on by default. The `dns` feature adds [custom DNS names](#dns-names).

## Comparison

Google publishes [connectors][languages] for Go, Java, Python and Node.js. For Rust and PostgreSQL, crates.io has these:

| | cloud-sqlx | [sqlx-cloud-sql-proxy] | [cloud-sql-connector] | [cloudsqlconn] |
|---|:---:|:---:|:---:|:---:|
| sqlx pool | ✅ | ✅ | ❌ | ❌ |
| Stream for other drivers | ✅ | ✅ | ✅ | ❌ |
| IAM login | ✅ | ✅ | token only | ✅ |
| Public IP | ✅ | ✅ | ✅ | ✅ |
| Private IP | ✅ | ✅ | ❌ | ✅ |
| Private Service Connect | ✅ | ❌ | ❌ | ❌ |
| Cloud Run socket | ✅ | ❌ | ❌ | ❌ |
| DNS names and failover | ✅ | ❌ | ❌ | ❌ |
| Server identity check | ✅ | CA only | CA only | ✅ |
| Token and certificate renewal on connect | ✅ | certificate only | ✅ | token only |
| Retry with a new address and certificate | ✅ | ✅ | ✅ | ❌ |

Versions compared: sqlx-cloud-sql-proxy 0.2.1, cloud-sql-connector 0.8.0, cloudsqlconn 0.2.1.

## Connection paths

| Path | URL parameter | When to use it |
|---|---|---|
| Direct | none | The default, on Cloud Run too. Takes the public IP, then the private IP, then Private Service Connect. |
| Private IP | `cloudsql_private_ip=true` | The instance also has a public IP, and traffic must stay in the VPC. |
| Private Service Connect | `cloudsql_psc=true` | The instance also has an IP address, and you connect through an endpoint. |
| Cloud Run socket | `cloudsql_socket=true` | The service can't reach port 3307. Needs `--add-cloudsql-instances` [on the service][run]. |

IAM login works on every path. A direct connection carries the token in its client certificate, and the socket takes it as the password. To use a database password instead, put it in the URL.

## Google Cloud setup

1. Enable the [Cloud SQL Admin API].
2. Set the flag `cloudsql.iam_authentication` [on the instance][flag].
3. Grant the application's account `roles/cloudsql.client` and `roles/cloudsql.instanceUser`.
4. [Add the account][users] to the instance as an IAM user, and `GRANT` it access to the tables.

Credentials come from [Application Default Credentials].

The user in the URL is the IAM user in lower case, with `%40` for `@`. A service account drops `.gserviceaccount.com`: `my-app%40my-project.iam`. sqlx requires a host, so write `localhost`. The library ignores the host, the port and `sslmode`.

## DNS names

`cloudsql` also takes a DNS name:

- A name that Cloud SQL created for the instance, such as `….europe-west1.sql.goog`.
- With the `dns` feature, a [write endpoint] or your own name. Your name needs a TXT record with `project:region:instance`, or a CNAME to a name that resolves. Add it to the custom subject alternative names of the instance, unless its CA mode is `GOOGLE_MANAGED_INTERNAL_CA`.

Custom names are checked every 30 seconds and after a failed connection. When a name points to another instance, open connections are closed and the pool reconnects.

## Other drivers

```rust,no_run
# async fn example() -> Result<(), cloud_sqlx::Error> {
let dialer = cloud_sqlx::Dialer::builder("my-project:europe-west1:my-instance")
    .private_ip()
    .build()?;
let connection = dialer.dial().await?;
# Ok(())
# }
```

The driver speaks the Postgres protocol over `connection`, without TLS of its own.

## Requirements

- tokio, and a C compiler for [aws-lc-rs].
- Unix and a writable temporary directory for `connect_options`. sqlx connects through a private socket there.
- On a direct path, access to port 3307 of the instance, `sqladmin.googleapis.com` and `oauth2.googleapis.com`.

## Status

The tests cover every path against a fake Google Cloud. On a live instance, only the public IP has been verified so far.

Planned: [MySQL](https://github.com/zerosixty/cloud-sqlx-rs/issues/3) and [SQL Data](https://github.com/zerosixty/cloud-sqlx-rs/issues/4), a path through the Google API for instances without network access.

## License

MIT

[sqlx]: https://docs.rs/sqlx
[languages]: https://docs.cloud.google.com/sql/docs/postgres/language-connectors
[sqlx-cloud-sql-proxy]: https://crates.io/crates/sqlx-cloud-sql-proxy
[cloud-sql-connector]: https://crates.io/crates/cloud-sql-connector
[cloudsqlconn]: https://crates.io/crates/cloudsqlconn
[aws-lc-rs]: https://docs.rs/aws-lc-rs
[Cloud SQL Admin API]: https://console.cloud.google.com/apis/library/sqladmin.googleapis.com
[flag]: https://docs.cloud.google.com/sql/docs/postgres/create-edit-iam-instances
[users]: https://docs.cloud.google.com/sql/docs/postgres/add-manage-iam-users
[run]: https://docs.cloud.google.com/sql/docs/postgres/connect-run
[write endpoint]: https://docs.cloud.google.com/sql/docs/postgres/connect-to-instance-using-write-endpoint
[Application Default Credentials]: https://docs.cloud.google.com/docs/authentication/application-default-credentials

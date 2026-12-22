# cloud-sqlx

A Cloud SQL connector for Rust. Your application opens an [sqlx] pool to a Cloud SQL for PostgreSQL instance and logs in with IAM. There is no password in the driver and no Cloud SQL Auth Proxy next to the application.

```toml
[dependencies]
cloud-sqlx = "0.1"
sqlx = { version = "0.9", default-features = false, features = ["postgres", "runtime-tokio"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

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

A URL without `cloudsql` means the same as in sqlx. So the same code connects to a local Postgres in development and to Cloud SQL in production.

Call `connect_options` once for each pool. The connector behind it runs until the tokio runtime ends.

## Set up Google Cloud

1. Turn on the [Cloud SQL Admin API] in the project.
2. Turn on the database flag `cloudsql.iam_authentication` [on the instance][flag].
3. Give the account of the application two roles: `roles/cloudsql.client` to connect and `roles/cloudsql.instanceUser` to log in.
4. [Add the account to the instance][users] as an IAM user, and grant it rights on the tables with `GRANT`.

The library finds the account with [Application Default Credentials]: the service account of Cloud Run, GKE or a VM, workload identity, or the account of `gcloud auth application-default login` on a laptop.

## The database URL

| Part | Value |
|---|---|
| user | The IAM user in lower case, with `%40` for `@`. A person is the full email: `me%40example.com`. A service account is its email without `.gserviceaccount.com`: `my-app%40my-project.iam`. |
| password | A URL with `cloudsql` and a password is an error. |
| host, port, `sslmode` | sqlx needs a host in the URL, so write `localhost`. The library doesn't use these values, because the Admin API gives the address of the instance and the connection always has TLS 1.3. |
| `cloudsql` | The connection name of the instance: `project:region:instance`. |
| `cloudsql_ip` | `public` or `private`. Without it, the library takes the public address, or the private one when the instance has no public one. |

Every other parameter goes to sqlx.

## Other drivers

`Dialer` returns a TLS stream for any driver that takes one. The driver sends its own startup message over the stream, without a password and without TLS of its own.

```rust,no_run
# async fn example() -> Result<(), cloud_sqlx::Error> {
let dialer = cloud_sqlx::Dialer::builder("my-project:europe-west1:my-instance").build()?;
let stream = dialer.dial().await?;
# Ok(())
# }
```

## How the login stays fresh

The library asks the Admin API for a client certificate with an IAM token inside. The certificate lives for up to an hour, and an open connection stays open after that.

- A timer renews the certificate in the background, 4 minutes before its end.
- A new connection waits for a new certificate only when the old one has less than 30 seconds left. This happens after a pause without CPU, for example on Cloud Run between requests.
- When a connection fails, the library renews the certificate, the address and the CA of the instance, and tries once more. It renews them at most once in 30 seconds.

The text of an error from Google Cloud reaches your code in `sqlx::Error`.

## Requirements

- Rust 1.94 and tokio.
- A C compiler for the build. The cryptography is [aws-lc-rs], the default of rustls.
- `connect_options` needs Unix and a directory for temporary files where the process can write (`TMPDIR`, or `/tmp`). sqlx connects to the library through a socket there, and only the user of the process can open it.
- The CA certificates of the system, for the HTTPS to Google Cloud.
- A network path to the port 3307 of the instance, and HTTPS to `sqladmin.googleapis.com` and `oauth2.googleapis.com`.

## License

MIT

[sqlx]: https://docs.rs/sqlx
[aws-lc-rs]: https://docs.rs/aws-lc-rs
[Cloud SQL Admin API]: https://console.cloud.google.com/apis/library/sqladmin.googleapis.com
[flag]: https://docs.cloud.google.com/sql/docs/postgres/create-edit-iam-instances
[users]: https://docs.cloud.google.com/sql/docs/postgres/add-manage-iam-users
[Application Default Credentials]: https://docs.cloud.google.com/docs/authentication/application-default-credentials

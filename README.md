# cloud-sqlx

A Cloud SQL connector for Rust. Your application opens an [sqlx] pool to a Cloud SQL for PostgreSQL instance and logs in with IAM. There is no password in the code or in the URL, and no Cloud SQL Auth Proxy next to the application.

```toml
[dependencies]
cloud-sqlx = "0.2"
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

## Compare with other crates

Google has [connectors][languages] for Go, Java, Python and Node.js, and none for Rust. `cloud-sqlx` follows the [Go connector]. These crates on crates.io connect to Cloud SQL too:

| With PostgreSQL | cloud-sqlx 0.2 | [sqlx-cloud-sql-proxy] 0.2.1 | [cloud-sql-connector] 0.8.0 | [cloudsqlconn] 0.2.1 |
|---|---|---|---|---|
| Pool of sqlx | ✅ | ✅ | ❌ you connect sqlx to its local proxy | ❌ its own pool for tokio-postgres |
| Stream for any other driver | ✅ | ✅ | ✅ | ❌ |
| Login by IAM | ✅ | ✅ | ❌ gives you the token, and you pass it to the driver | ✅ |
| Public IP address | ✅ | ✅ | ✅ | ✅ |
| Private IP address | ✅ | ✅ | ❌ | ✅ |
| Private Service Connect | ✅ | ❌ | ❌ | ❌ |
| Socket of Cloud Run | ✅ | ❌ | ❌ | ❌ |
| DNS names, with a move to the new instance | ✅ | ❌ | ❌ | ❌ |
| Checks that the server certificate belongs to the instance | ✅ | ❌ only the CA | ❌ only the CA | ✅ |
| Renews the login on connect too, not only by a timer | ✅ | ❌ the token only by a timer | ✅ | ❌ the certificate only by a timer |
| Renews the address and tries again after a failed connection | ✅ | ✅ | ✅ | ❌ |

- **The check of the certificate** matters when instances share a CA. With only the CA, the certificate of another instance passes too.
- **The renewal on connect** matters where a timer stops, for example on Cloud Run between requests. After such a pause, the first connection needs a new token or certificate.

The table comes from the source code of these versions, read on 2026-12-22. If something in it is wrong, please [open an issue]. Two more projects are only on GitHub: [cloud-sql-rust-connector] and [sqlx-cloudsql].

## Choose the way to the instance

Start with only `cloudsql` in the URL. Add one of the other parameters when your network needs it.

| Way | Add to the URL | When to use it |
|---|---|---|
| Direct | nothing | The usual case, on Cloud Run too. The library takes the public IP address. An instance without it gets the private one, and then Private Service Connect. |
| Private IP | `cloudsql_private_ip=true` | The instance has both addresses, and the connection must stay in the VPC network. |
| Private Service Connect | `cloudsql_psc=true` | The network reaches the instance through a Private Service Connect endpoint, and the instance has an IP address too. |
| Socket of Cloud Run | `cloudsql_socket=true` | The service can't open connections to the port 3307. |

The login by IAM works on every way, and there is nothing to configure. On a direct way the token is inside the client certificate, which Google calls [automatic IAM authentication][iam]. Through the socket of Cloud Run the library gives the database a new token as the password of every connection, because [the socket doesn't support the automatic one][run].

For the socket, add the instance to the service:

```sh
gcloud run services update SERVICE --add-cloudsql-instances=my-project:europe-west1:my-instance
```

The library never changes to another way by itself. If the chosen way doesn't work, you get an error.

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
| password | None for the login by IAM. With a password, the database checks it as usual. The library doesn't read `PGPASSWORD` and `.pgpass`. |
| host, port, `sslmode` | sqlx needs a host in the URL, so write `localhost`. The library doesn't use these values. A direct connection always has TLS 1.3. |
| `cloudsql` | The instance: its connection name `project:region:instance`, or [its DNS name](#dns-names). |
| `cloudsql_private_ip`, `cloudsql_psc`, `cloudsql_socket` | `true` or `false`. At most one of them is `true`. |

Every other parameter goes to sqlx.

## DNS names

`cloudsql` takes a DNS name instead of the connection name, except with `cloudsql_socket`:

- **A name that Cloud SQL made for the instance.** It looks like `….europe-west1.sql.goog`, and it needs no feature.
- **Any other name**, for example a [write endpoint] or a name in your own domain. Turn on the feature `dns`. The name needs a TXT record with the connection name, or a CNAME record that leads to a name with one or to a name from Cloud SQL.

When a name of the second kind points to another instance, the library closes the old connections. The pool then opens new ones to the new instance. The library looks the name up every 30 seconds and after a failed connection. An error of DNS closes nothing.

The certificate of the instance must have the DNS name. Add your own name to the custom subject alternative names of the instance. Only an instance with the old CA mode, `GOOGLE_MANAGED_INTERNAL_CA`, works without it.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `postgres` | on | `connect_options` for sqlx |
| `dns` | off | DNS names that Cloud SQL didn't make |

## Other drivers

`Dialer` returns a TLS stream for any driver that takes one. `Dialer::builder` takes the same names as `cloudsql`, and it has the methods `private_ip` and `psc`. The driver sends its own startup message over the stream, without a password and without TLS of its own.

```rust,no_run
# async fn example() -> Result<(), cloud_sqlx::Error> {
let dialer = cloud_sqlx::Dialer::builder("my-project:europe-west1:my-instance").build()?;
let connection = dialer.dial().await?;
# Ok(())
# }
```

## How the login stays fresh

On a direct way, the library asks the Admin API for a client certificate with an IAM token inside. The certificate lives for up to an hour, and an open connection stays open after that.

- A timer renews the certificate in the background, 4 minutes before its end.
- A new connection waits for a new certificate only when the old one has less than 30 seconds left. This happens after a pause without CPU, for example on Cloud Run between requests.
- When a connection fails, the library renews the certificate, the address and the CA of the instance, and tries once more. It renews them at most once in 30 seconds.

The text of an error from Google Cloud reaches your code in `sqlx::Error`.

## What is tested

Every way runs in the tests against a fake Google Cloud, with IAM and with a password. On a real instance, these were tested: the public IP address with the login by IAM, and the refusal of a wrong password. The private IP address, Private Service Connect, the socket of Cloud Run and DNS names were not tested on a real instance yet.

## Roadmap

The crate works only with PostgreSQL today. These parts come later:

- MySQL ([#3])
- SQL Data, a way through the Google API that needs no network path to the instance ([#4])

## Upgrade from 0.1

A URL with only `cloudsql` works as before. These parts changed:

- `cloudsql_ip=private` is now `cloudsql_private_ip=true`. Remove `cloudsql_ip=public`.
- `DialerBuilder::ip_type(IpType::Private)` is now `DialerBuilder::private_ip()`. `IpType` is gone.
- `Dialer::dial` returns `Connection`, which implements `AsyncRead` and `AsyncWrite`.

## Requirements

- Rust 1.94 and tokio.
- A C compiler for the build. The cryptography is [aws-lc-rs], the default of rustls.
- `connect_options` needs Unix and a directory for temporary files where the process can write (`TMPDIR`, or `/tmp`). sqlx connects to the library through a socket there, and only the user of the process can open it.
- The CA certificates of the system, for the HTTPS to Google Cloud.
- On a direct way, a network path to the port 3307 of the instance, and HTTPS to `sqladmin.googleapis.com` and `oauth2.googleapis.com`.

## License

MIT

[sqlx]: https://docs.rs/sqlx
[languages]: https://docs.cloud.google.com/sql/docs/postgres/language-connectors
[Go connector]: https://github.com/GoogleCloudPlatform/cloud-sql-go-connector
[sqlx-cloud-sql-proxy]: https://crates.io/crates/sqlx-cloud-sql-proxy
[cloud-sql-connector]: https://crates.io/crates/cloud-sql-connector
[cloudsqlconn]: https://crates.io/crates/cloudsqlconn
[cloud-sql-rust-connector]: https://github.com/aBITnav/cloud-sql-rust-connector
[sqlx-cloudsql]: https://github.com/valkum/sqlx-cloudsql
[open an issue]: https://github.com/zerosixty/cloud-sqlx-rs/issues
[#3]: https://github.com/zerosixty/cloud-sqlx-rs/issues/3
[#4]: https://github.com/zerosixty/cloud-sqlx-rs/issues/4
[aws-lc-rs]: https://docs.rs/aws-lc-rs
[Cloud SQL Admin API]: https://console.cloud.google.com/apis/library/sqladmin.googleapis.com
[flag]: https://docs.cloud.google.com/sql/docs/postgres/create-edit-iam-instances
[users]: https://docs.cloud.google.com/sql/docs/postgres/add-manage-iam-users
[iam]: https://docs.cloud.google.com/sql/docs/postgres/iam-authentication
[run]: https://docs.cloud.google.com/sql/docs/postgres/connect-run
[write endpoint]: https://docs.cloud.google.com/sql/docs/postgres/connect-to-instance-using-write-endpoint
[Application Default Credentials]: https://docs.cloud.google.com/docs/authentication/application-default-credentials

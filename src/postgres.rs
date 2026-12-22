//! Postgres with sqlx.
//!
//! sqlx can't take a stream from outside. So the library listens on a Unix socket in a private
//! directory, and sqlx connects to that socket.

use std::{fs::Permissions, os::unix::fs::PermissionsExt, time::Duration};

use reqwest::Url;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{UnixListener, UnixStream},
};

use crate::{Dialer, Error, IpType};

/// The port is only a part of the name of the socket.
const PORT: u16 = 5432;
/// The longest startup message that Postgres takes.
const STARTUP_LIMIT: usize = 10_000;

/// Reads a Postgres URL and returns the options for an sqlx pool.
///
/// A URL with `cloudsql=project:region:instance` connects to that instance with an IAM login. The
/// library doesn't use its host, port and `sslmode`. The parameter `cloudsql_ip=public` or
/// `cloudsql_ip=private` chooses the IP address. A URL without `cloudsql` means the same as in sqlx.
///
/// Call it once for each pool. Every call with `cloudsql` starts a connector, which runs until the
/// tokio runtime ends.
///
/// # Errors
///
/// When the URL is wrong or has a password next to `cloudsql`, or when the library can't create its
/// socket in the directory for temporary files.
pub async fn connect_options(url: &str) -> Result<PgConnectOptions, Error> {
    let target = Target::parse(url)?;
    let options: PgConnectOptions = target
        .url
        .parse()
        .map_err(|error| Error::caused("wrong database URL", &error))?;
    let Some(instance) = target.instance else {
        return Ok(options);
    };
    let mut builder = Dialer::builder(instance);
    if let Some(ip_type) = target.ip_type {
        builder = builder.ip_type(ip_type);
    }
    connect_through(builder.build()?, options).await
}

/// The same options, but for a connection through the dialer.
pub(crate) async fn connect_through(
    dialer: Dialer,
    options: PgConnectOptions,
) -> Result<PgConnectOptions, Error> {
    let directory = tokio::task::spawn_blocking(create_directory)
        .await
        .map_err(|error| Error::caused("can't create the directory of the socket", &error))?
        .map_err(|error| Error::caused("can't create the directory of the socket", &error))?;
    let path = directory.path().to_owned();
    let listener = UnixListener::bind(path.join(format!(".s.PGSQL.{PORT}"))).map_err(|error| {
        let path = path.display();
        Error::caused(format!("can't create the socket in `{path}`"), &error)
    })?;
    tokio::spawn(listen(listener, directory, dialer));
    Ok(options
        .socket(path)
        .port(PORT)
        // sqlx also takes a password from `PGPASSWORD` and `.pgpass`.
        .password("")
        // The library itself encrypts the connection to the instance.
        .ssl_mode(PgSslMode::Disable))
}

/// Only the user of the process can open the directory, so only this user can connect.
fn create_directory() -> std::io::Result<TempDir> {
    tempfile::Builder::new()
        .prefix("cloud-sqlx-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

/// The parts of the URL that are for the library, and the URL without them.
#[derive(Debug)]
struct Target {
    url: String,
    instance: Option<String>,
    ip_type: Option<IpType>,
}

impl Target {
    fn parse(text: &str) -> Result<Self, Error> {
        let plain = || Self {
            url: text.to_owned(),
            instance: None,
            ip_type: None,
        };
        // sqlx gives the error for a text that isn't a URL.
        let Ok(mut url) = Url::parse(text) else {
            return Ok(plain());
        };
        let mut instance = None;
        let mut ip_type = None;
        let mut has_password = url.password().is_some();
        let mut rest = Vec::new();
        for (name, value) in url.query_pairs().into_owned() {
            match name.as_str() {
                "cloudsql" => instance = Some(value),
                "cloudsql_ip" => {
                    ip_type = Some(match value.as_str() {
                        "public" => IpType::Public,
                        "private" => IpType::Private,
                        _ => {
                            return Err(Error::new(format!(
                                "`cloudsql_ip` is `public` or `private`, and not `{value}`"
                            )));
                        }
                    });
                }
                _ => {
                    has_password |= name == "password";
                    rest.push((name, value));
                }
            }
        }
        if instance.is_none() {
            return Ok(plain());
        }
        if has_password {
            return Err(Error::new(
                "a database URL with `cloudsql` can't have a password, because the login is by IAM",
            ));
        }
        url.set_query(None);
        if !rest.is_empty() {
            url.query_pairs_mut().extend_pairs(rest);
        }
        Ok(Self {
            url: url.into(),
            instance,
            ip_type,
        })
    }
}

/// Accepts the connections of sqlx until the runtime ends. The directory lives as long as the task.
async fn listen(listener: UnixListener, _directory: TempDir, dialer: Dialer) {
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let dialer = dialer.clone();
                tokio::spawn(async move {
                    // Nobody reads this error. sqlx sees that its socket is closed.
                    let _ = serve(client, &dialer).await;
                });
            }
            // For example, the process has too many open files.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn serve(mut client: UnixStream, dialer: &Dialer) -> std::io::Result<()> {
    let startup = read_startup(&mut client).await?;
    let (mut server, answer) = match dialer.dial_with(&startup).await {
        Ok(connection) => connection,
        Err(error) => return client.write_all(&error_response(&error.to_string())).await,
    };
    client.write_all(&answer).await?;
    copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/// Reads the startup message: its length with these four bytes, and its content.
async fn read_startup(client: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let length = client.read_u32().await?;
    let size = usize::try_from(length).unwrap_or(usize::MAX);
    if !(8..=STARTUP_LIMIT).contains(&size) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut message = vec![0; size];
    message[..4].copy_from_slice(&length.to_be_bytes());
    client.read_exact(&mut message[4..]).await?;
    Ok(message)
}

/// The `ErrorResponse` of Postgres. sqlx turns it into an error with this text.
fn error_response(text: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    // 08001: the client can't establish the connection.
    for (kind, value) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', "08001"),
        (b'M', text),
    ] {
        fields.push(kind);
        fields.extend(value.bytes().filter(|byte| *byte != 0));
        fields.push(0);
    }
    fields.push(0);
    let length = u32::try_from(fields.len() + 4).unwrap_or(u32::MAX);
    let mut message = vec![b'E'];
    message.extend(length.to_be_bytes());
    message.extend(fields);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_its_parameters_out_of_the_url() {
        let target = Target::parse(
            "postgres://me%40example.com@localhost/db?application_name=a%20b&cloudsql=p:r:i&cloudsql_ip=private",
        )
        .unwrap();
        assert_eq!(target.instance.as_deref(), Some("p:r:i"));
        assert_eq!(target.ip_type, Some(IpType::Private));
        assert_eq!(
            target.url,
            "postgres://me%40example.com@localhost/db?application_name=a+b"
        );
    }

    #[test]
    fn keeps_a_url_without_cloudsql() {
        for url in [
            "postgres://user:secret@localhost:5433/db?sslmode=require",
            "postgres://user@localhost/db?host=/cloudsql/p:r:i",
        ] {
            let target = Target::parse(url).unwrap();
            assert_eq!(target.url, url);
            assert!(target.instance.is_none());
        }
    }

    #[test]
    fn refuses_a_password() {
        for url in [
            "postgres://user:secret@localhost/db?cloudsql=p:r:i",
            "postgres://user@localhost/db?cloudsql=p:r:i&password=secret",
        ] {
            let error = Target::parse(url).unwrap_err().to_string();
            assert!(error.contains("can't have a password"), "{error}");
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn refuses_another_kind_of_address() {
        let url = "postgres://user@localhost/db?cloudsql=p:r:i&cloudsql_ip=psc";
        let error = Target::parse(url).unwrap_err().to_string();
        assert!(error.contains("`psc`"), "{error}");
    }
}

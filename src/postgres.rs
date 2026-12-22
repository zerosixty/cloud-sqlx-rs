//! Postgres with sqlx.
//!
//! sqlx can't take a stream from outside. So the library listens on a Unix socket in a private
//! directory, and sqlx connects to that socket.

use std::{fs::Permissions, os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

use reqwest::Url;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{UnixListener, UnixStream},
};

use crate::{
    Dialer, Error,
    dialer::Environment,
    socket::{Refusal, Socket},
};

/// The port is only a part of the name of the socket.
const PORT: u16 = 5432;
/// The longest startup message that Postgres takes.
const STARTUP_LIMIT: usize = 10_000;

/// Reads a Postgres URL and returns the options for an sqlx pool.
///
/// A URL with `cloudsql` connects to that Cloud SQL instance. The value is a connection name, which
/// looks like `project:region:instance`, or a DNS name (see [`Dialer::builder`]). The library doesn't
/// use the host, the port and `sslmode` of the URL. A URL without `cloudsql` means the same as in
/// sqlx.
///
/// Without a password in the URL, the login is by IAM. With one, the database checks the password.
///
/// One of these parameters chooses the way to the instance:
///
/// - `cloudsql_private_ip=true`: the private IP address.
/// - `cloudsql_psc=true`: Private Service Connect.
/// - `cloudsql_socket=true`: the socket that Cloud Run opens in `/cloudsql`.
///
/// Without them, it is the public IP address, or the private one, or Private Service Connect: the
/// first one that the instance has.
///
/// Call it once for each pool. Every call with `cloudsql` starts a connector, which runs until the
/// tokio runtime ends.
///
/// # Errors
///
/// When the URL is wrong, when Cloud Run opened no socket for the instance, or when the library can't
/// create its own socket in the directory for temporary files.
pub async fn connect_options(url: &str) -> Result<PgConnectOptions, Error> {
    connect_in(url, Environment::default()).await
}

pub(crate) async fn connect_in(
    url: &str,
    environment: Environment,
) -> Result<PgConnectOptions, Error> {
    let (url, target) = Target::parse(url)?;
    let options: PgConnectOptions = url
        .parse()
        .map_err(|error| Error::caused("wrong database URL", &error))?;
    let Some(target) = target else {
        return Ok(options);
    };
    // The library itself encrypts the connection to the instance.
    let mut options = options.port(PORT).ssl_mode(PgSslMode::Disable);
    if !target.has_password {
        // sqlx also takes a password from `PGPASSWORD` and `.pgpass`.
        options = options.password("");
    }
    let mut builder = Dialer::builder(&target.instance);
    match target.way {
        Some(Way::Socket) => {
            let socket = Socket::find(&target.instance, &environment)?;
            return if target.has_password {
                Ok(options.socket(socket.directory()))
            } else {
                Ok(options.socket(listen(Upstream::Socket(socket)).await?))
            };
        }
        Some(Way::PrivateIp) => builder = builder.private_ip(),
        Some(Way::Psc) => builder = builder.psc(),
        None => {}
    }
    if target.has_password {
        builder = builder.password_login();
    }
    let dialer = builder.build_in(environment)?;
    Ok(options.socket(listen(Upstream::Dialer(dialer)).await?))
}

/// What is behind the socket of the library.
#[derive(Clone)]
pub(crate) enum Upstream {
    Dialer(Dialer),
    Socket(Socket),
}

/// Listens on a new socket and returns its directory.
pub(crate) async fn listen(upstream: Upstream) -> Result<PathBuf, Error> {
    let directory = tokio::task::spawn_blocking(create_directory)
        .await
        .map_err(|error| Error::caused("can't create the directory of the socket", &error))?
        .map_err(|error| Error::caused("can't create the directory of the socket", &error))?;
    let path = directory.path().to_owned();
    let listener = UnixListener::bind(path.join(format!(".s.PGSQL.{PORT}"))).map_err(|error| {
        let path = path.display();
        Error::caused(format!("can't create the socket in `{path}`"), &error)
    })?;
    tokio::spawn(accept(listener, directory, upstream));
    Ok(path)
}

/// Only the user of the process can open the directory, so only this user can connect.
fn create_directory() -> std::io::Result<TempDir> {
    tempfile::Builder::new()
        .prefix("cloud-sqlx-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

/// The parts of the URL that are for the library.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    /// A connection name or a DNS name.
    instance: String,
    way: Option<Way>,
    has_password: bool,
}

/// The way to the instance that the URL chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    PrivateIp,
    Psc,
    Socket,
}

impl Way {
    const ALL: [Self; 3] = [Self::PrivateIp, Self::Psc, Self::Socket];

    fn parameter(self) -> &'static str {
        match self {
            Self::PrivateIp => "cloudsql_private_ip",
            Self::Psc => "cloudsql_psc",
            Self::Socket => "cloudsql_socket",
        }
    }
}

impl Target {
    /// Returns the URL for sqlx too. Without `cloudsql` it is the same URL.
    fn parse(text: &str) -> Result<(String, Option<Self>), Error> {
        // sqlx gives the error for a text that isn't a URL.
        let Ok(mut url) = Url::parse(text) else {
            return Ok((text.to_owned(), None));
        };
        let mut instance = None;
        let mut ways = Vec::new();
        let mut parameter = None;
        let mut has_password = url.password().is_some();
        let mut rest = Vec::new();
        for (name, value) in url.query_pairs().into_owned() {
            if name == "cloudsql" {
                instance = Some(value);
            } else if name.starts_with("cloudsql_") {
                let way = way_of(&name)?;
                ways.retain(|other| *other != way);
                match value.as_str() {
                    "true" => ways.push(way),
                    "false" => {}
                    _ => {
                        return Err(Error::new(format!(
                            "`{name}` is `true` or `false`, and not `{value}`"
                        )));
                    }
                }
                parameter = Some(name);
            } else {
                has_password |= name == "password";
                rest.push((name, value));
            }
        }
        let Some(instance) = instance else {
            return match parameter {
                None => Ok((text.to_owned(), None)),
                Some(name) => Err(Error::new(format!(
                    "`{name}` needs the instance too: `cloudsql=project:region:instance`"
                ))),
            };
        };
        if let [one, other, ..] = ways[..] {
            return Err(Error::new(format!(
                "`{}` and `{}` are two ways to the instance. Choose one of them",
                one.parameter(),
                other.parameter()
            )));
        }
        url.set_query(None);
        if !rest.is_empty() {
            url.query_pairs_mut().extend_pairs(rest);
        }
        let target = Self {
            instance,
            way: ways.pop(),
            has_password,
        };
        Ok((url.into(), Some(target)))
    }
}

/// A wrong parameter is an error, because sqlx would skip it and connect in another way.
fn way_of(parameter: &str) -> Result<Way, Error> {
    let mut ways = Way::ALL.into_iter();
    if let Some(way) = ways.find(|way| way.parameter() == parameter) {
        return Ok(way);
    }
    Err(Error::new(if parameter == "cloudsql_ip" {
        "`cloudsql_ip` is gone. For the private address write `cloudsql_private_ip=true`. The public address needs no parameter".to_owned()
    } else {
        let known = Way::ALL.map(|way| format!("`{}`", way.parameter()));
        format!(
            "there is no parameter `{parameter}`, only {}",
            known.join(", ")
        )
    }))
}

/// Accepts the connections of sqlx until the runtime ends. The directory lives as long as the task.
async fn accept(listener: UnixListener, _directory: TempDir, upstream: Upstream) {
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let upstream = upstream.clone();
                tokio::spawn(async move {
                    // Nobody reads this error. sqlx sees that its socket is closed.
                    let _ = serve(client, &upstream).await;
                });
            }
            // For example, the process has too many open files.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn serve(mut client: UnixStream, upstream: &Upstream) -> std::io::Result<()> {
    let startup = read_startup(&mut client).await?;
    let refusal = match upstream {
        Upstream::Dialer(dialer) => match dialer.dial_with(&startup).await {
            Ok((server, answer)) => return relay(client, server, &answer).await,
            Err(error) => Refusal::Library(error),
        },
        Upstream::Socket(socket) => match socket.open(&startup).await {
            Ok((server, answer)) => return relay(client, server, &answer).await,
            Err(refusal) => refusal,
        },
    };
    let response = match refusal {
        Refusal::Database(response) => response,
        Refusal::Library(error) => error_response(&error.to_string()),
    };
    client.write_all(&response).await
}

/// Copies the bytes in both directions until one side closes the connection.
async fn relay(
    mut client: UnixStream,
    mut server: impl AsyncRead + AsyncWrite + Unpin,
    answer: &[u8],
) -> std::io::Result<()> {
    client.write_all(answer).await?;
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

    const URL: &str = "postgres://user@localhost/db";

    #[test]
    fn takes_its_parameters_out_of_the_url() {
        let (url, target) = Target::parse(
            "postgres://me%40example.com@localhost/db?application_name=a%20b&cloudsql=p:r:i&cloudsql_private_ip=true",
        )
        .unwrap();
        let expected = Target {
            instance: "p:r:i".to_owned(),
            way: Some(Way::PrivateIp),
            has_password: false,
        };
        assert_eq!(target, Some(expected));
        assert_eq!(
            url,
            "postgres://me%40example.com@localhost/db?application_name=a+b"
        );
    }

    #[test]
    fn chooses_the_way() {
        for (query, way) in [
            ("", None),
            ("&cloudsql_private_ip=false&cloudsql_psc=false", None),
            ("&cloudsql_private_ip=true", Some(Way::PrivateIp)),
            ("&cloudsql_psc=true&cloudsql_socket=false", Some(Way::Psc)),
            ("&cloudsql_socket=true", Some(Way::Socket)),
        ] {
            let (url, target) = Target::parse(&format!("{URL}?cloudsql=p:r:i{query}")).unwrap();
            assert_eq!(url, URL);
            assert_eq!(target.unwrap().way, way, "{query}");
        }
    }

    #[test]
    fn keeps_a_url_without_cloudsql() {
        for url in [
            "postgres://user:secret@localhost:5433/db?sslmode=require",
            "postgres://user@localhost/db?host=/cloudsql/p:r:i",
        ] {
            assert_eq!(Target::parse(url).unwrap(), (url.to_owned(), None));
        }
    }

    #[test]
    fn leaves_the_password_to_sqlx() {
        for url in [
            "postgres://user:secret@localhost/db?cloudsql=p:r:i",
            "postgres://user@localhost/db?cloudsql=p:r:i&password=secret",
        ] {
            let (url, target) = Target::parse(url).unwrap();
            assert!(target.unwrap().has_password);
            assert!(url.contains("secret"), "{url}");
        }
    }

    #[test]
    fn explains_a_wrong_url() {
        for (query, words) in [
            (
                "cloudsql=p:r:i&cloudsql_psc=true&cloudsql_socket=true",
                ["`cloudsql_psc`", "`cloudsql_socket`"],
            ),
            ("cloudsql_socket=true", ["`cloudsql_socket`", "`cloudsql="]),
            ("cloudsql_psc=false", ["`cloudsql_psc`", "`cloudsql="]),
            (
                "cloudsql=p:r:i&cloudsql_psc=yes",
                ["`cloudsql_psc`", "`yes`"],
            ),
            (
                "cloudsql=p:r:i&cloudsql_ip=private",
                ["`cloudsql_ip`", "`cloudsql_private_ip=true`"],
            ),
            ("cloudsql_ip=public", ["`cloudsql_ip`", "gone"]),
            (
                "cloudsql=p:r:i&cloudsql_sokcet=true",
                ["`cloudsql_sokcet`", "`cloudsql_socket`"],
            ),
        ] {
            let error = Target::parse(&format!("{URL}?{query}")).unwrap_err();
            for word in words {
                assert!(error.to_string().contains(word), "{query}: {error}");
            }
        }
    }
}

//! The socket that Cloud Run opens for an instance. There is no client certificate on this way, so the
//! login token goes to the database as the password.

use std::path::{Path, PathBuf};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

use crate::{
    Error,
    auth::Tokens,
    dialer::{CONNECT_LIMIT, Environment},
    instance::InstanceName,
    resolve::Address,
};

/// The name of the socket is the one that every Postgres client looks for.
const FILE: &str = ".s.PGSQL.5432";
/// The longest message of the database before the login is over.
const MESSAGE_LIMIT: usize = 65_536;
/// The codes inside the authentication message of Postgres.
const LOGGED_IN: u32 = 0;
const CLEARTEXT_PASSWORD: u32 = 3;

#[derive(Clone)]
pub(crate) struct Socket {
    name: InstanceName,
    directory: PathBuf,
    tokens: Tokens,
}

/// Why a login failed.
pub(crate) enum Refusal {
    /// The `ErrorResponse` of the database.
    Database(Vec<u8>),
    Library(Error),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Library(error)
    }
}

impl Socket {
    /// Checks that Cloud Run opened the socket.
    pub(crate) fn find(instance: &str, environment: &Environment) -> Result<Self, Error> {
        let name = match instance.parse()? {
            Address::Instance(name) => name,
            Address::Name(name) => {
                return Err(Error::new(format!(
                    "`cloudsql_socket` needs the connection name `project:region:instance` and not the DNS name `{}`, because Cloud Run names the socket after the instance",
                    name.as_str()
                )));
            }
        };
        let directory = environment.sockets.join(name.to_string());
        let path = directory.join(FILE);
        if !path.exists() {
            return Err(Error::new(format!(
                "there is no socket `{}`. Add the instance to the Cloud Run service: `gcloud run services update SERVICE --add-cloudsql-instances={name}`",
                path.display()
            )));
        }
        Ok(Self {
            name,
            directory,
            tokens: environment.tokens()?,
        })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    /// Opens a connection and logs in with a new token. Returns what the database answered to the
    /// startup message, without its question for the password. After a failure it tries once more.
    pub(crate) async fn open(&self, startup: &[u8]) -> Result<(UnixStream, Vec<u8>), Refusal> {
        match self.try_once(startup).await {
            Ok(connection) => Ok(connection),
            Err(_) => self.try_once(startup).await,
        }
    }

    async fn try_once(&self, startup: &[u8]) -> Result<(UnixStream, Vec<u8>), Refusal> {
        let token = self.tokens.login_token().await?;
        timeout(CONNECT_LIMIT, self.login(startup, &token))
            .await
            .map_err(|_| Error::new(format!("the socket of `{}` doesn't answer", self.name)))?
    }

    async fn login(&self, startup: &[u8], token: &str) -> Result<(UnixStream, Vec<u8>), Refusal> {
        let failed = |error| {
            Error::caused(
                format!(
                    "the connection through the socket of `{}` failed",
                    self.name
                ),
                &error,
            )
        };
        let path = self.directory.join(FILE);
        let mut stream = UnixStream::connect(path).await.map_err(failed)?;
        stream.write_all(startup).await.map_err(failed)?;
        let mut answer = Vec::new();
        loop {
            let message = read_message(&mut stream).await.map_err(failed)?;
            match (message[0], code_of(&message)) {
                (b'E', _) => return Err(Refusal::Database(message)),
                (b'R', Some(CLEARTEXT_PASSWORD)) => {
                    let password = password_message(token);
                    stream.write_all(&password).await.map_err(failed)?;
                }
                (b'R', Some(LOGGED_IN)) => {
                    answer.extend(message);
                    return Ok((stream, answer));
                }
                (b'R', _) => {
                    return Err(Refusal::Library(Error::new(format!(
                        "the instance `{}` doesn't take an IAM token from this user. Check that it is an IAM user of the instance, or put its password into the URL",
                        self.name
                    ))));
                }
                _ => answer.extend(message),
            }
        }
    }
}

/// Reads one message: its type, its length without the type, and its content.
async fn read_message(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut message = vec![0; 5];
    stream.read_exact(&mut message).await?;
    let length = u32::from_be_bytes([message[1], message[2], message[3], message[4]]);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if !(4..=MESSAGE_LIMIT).contains(&length) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    message.resize(length + 1, 0);
    stream.read_exact(&mut message[5..]).await?;
    Ok(message)
}

/// The number at the start of the content.
fn code_of(message: &[u8]) -> Option<u32> {
    let code = message.get(5..9)?;
    code.try_into().ok().map(u32::from_be_bytes)
}

fn password_message(password: &str) -> Vec<u8> {
    let length = u32::try_from(password.len() + 5).unwrap_or(u32::MAX);
    let mut message = vec![b'p'];
    message.extend(length.to_be_bytes());
    message.extend(password.bytes());
    message.push(0);
    message
}

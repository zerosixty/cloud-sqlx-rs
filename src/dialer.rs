//! The dialer: a TLS stream to the instance for any driver.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use reqwest::Client;
use socket2::{SockRef, TcpKeepalive};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    runtime::Handle,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{
    Error, IpType,
    admin::Admin,
    auth::Tokens,
    instance::InstanceName,
    key::ClientKey,
    refresh::{Access, Clock, Refresher, Source, TICK},
};

/// The port of the proxy that runs next to the database and checks the client certificate.
const PORT: u16 = 3307;
const KEEPALIVE: Duration = Duration::from_secs(30);
/// The longest time for the TCP connection, for the TLS handshake and for the first answer.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The longest time for one HTTP request.
const REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// The stream to the instance.
pub(crate) type Stream = TlsStream<TcpStream>;

/// The addresses of the services and the clock. The tests put their own ones here.
pub(crate) struct Environment {
    pub(crate) admin: String,
    pub(crate) tokeninfo: String,
    pub(crate) metadata: Option<String>,
    pub(crate) port: u16,
    pub(crate) clock: Clock,
    pub(crate) tick: Duration,
    pub(crate) backoff: Duration,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            admin: "https://sqladmin.googleapis.com".to_owned(),
            tokeninfo: "https://oauth2.googleapis.com/tokeninfo".to_owned(),
            metadata: None,
            port: PORT,
            clock: Arc::new(std::time::SystemTime::now),
            tick: TICK,
            backoff: Duration::from_millis(300),
        }
    }
}

/// Opens connections to one Cloud SQL instance and keeps the client certificate for them fresh.
///
/// The certificate has an IAM token inside, so the database asks for no password. A clone shares the
/// certificate with the original.
#[derive(Clone)]
pub struct Dialer(Arc<Inner>);

struct Inner {
    name: InstanceName,
    port: u16,
    refresher: Refresher,
}

impl Dialer {
    /// Starts a dialer for the instance with this connection name: `project:region:instance`.
    pub fn builder(instance: impl Into<String>) -> DialerBuilder {
        DialerBuilder {
            instance: instance.into(),
            ip_type: None,
        }
    }

    /// Opens a connection. The TLS handshake is done, and the driver starts with its own first
    /// message.
    ///
    /// When it fails, the dialer renews the certificate and the address of the instance and tries
    /// once more. It renews them at most once in 30 seconds.
    ///
    /// In TLS 1.3 the server refuses a client certificate only after the handshake. The driver then
    /// sees a closed connection at its first read.
    ///
    /// # Errors
    ///
    /// When there are no Google Cloud credentials, the Admin API refuses the request, or the
    /// instance doesn't answer.
    pub async fn dial(&self) -> Result<TlsStream<TcpStream>, Error> {
        Ok(self.dial_with(&[]).await?.0)
    }

    /// Opens a connection, sends the first message of the client and waits for the first bytes of
    /// the answer. So a refused certificate counts as a failed connection here. Without a message
    /// it doesn't wait.
    pub(crate) async fn dial_with(&self, message: &[u8]) -> Result<(Stream, Vec<u8>), Error> {
        let refresher = &self.0.refresher;
        let access = refresher.access().await?;
        let first = match self.start(&access, message).await {
            Ok(connection) => return Ok(connection),
            Err(error) => error,
        };
        match refresher.renew(&access).await {
            None => self.start(&access, message).await,
            Some(Ok(access)) => self.start(&access, message).await,
            Some(Err(error)) => Err(Error::new(format!("{first}; then {error}"))),
        }
    }

    #[cfg(test)]
    pub(crate) fn refresher(&self) -> &Refresher {
        &self.0.refresher
    }

    async fn start(&self, access: &Access, message: &[u8]) -> Result<(Stream, Vec<u8>), Error> {
        let stream = self.open(access).await?;
        if message.is_empty() {
            return Ok((stream, Vec::new()));
        }
        timeout(CONNECT_LIMIT, exchange(stream, message))
            .await
            .map_err(|_| Error::new(format!("`{}` doesn't answer the driver", self.0.name)))?
    }

    async fn open(&self, access: &Access) -> Result<Stream, Error> {
        let name = &self.0.name;
        let address = SocketAddr::new(access.server.address, self.0.port);
        let config = access
            .server
            .client_config(self.0.refresher.key(), &access.certificate)?;
        let connect = async {
            let tcp = TcpStream::connect(address).await?;
            tcp.set_nodelay(true)?;
            SockRef::from(&tcp).set_tcp_keepalive(
                &TcpKeepalive::new()
                    .with_time(KEEPALIVE)
                    .with_interval(KEEPALIVE),
            )?;
            Ok::<_, std::io::Error>(tcp)
        };
        let tcp = timeout(CONNECT_LIMIT, connect)
            .await
            .map_err(|_| Error::new(format!("`{name}` doesn't answer at {address}")))?
            .map_err(|error| Error::caused(format!("can't reach `{name}` at {address}"), &error))?;
        let handshake = TlsConnector::from(Arc::new(config)).connect(access.server.name(), tcp);
        timeout(CONNECT_LIMIT, handshake)
            .await
            .map_err(|_| Error::new(format!("`{name}` doesn't finish the TLS handshake")))?
            .map_err(|error| {
                Error::caused(format!("the TLS handshake with `{name}` failed"), &error)
            })
    }
}

async fn exchange(mut stream: Stream, message: &[u8]) -> Result<(Stream, Vec<u8>), Error> {
    let refused = |error| Error::caused("the instance refused the connection", &error);
    stream.write_all(message).await.map_err(refused)?;
    stream.flush().await.map_err(refused)?;
    let mut answer = Vec::with_capacity(1024);
    if stream.read_buf(&mut answer).await.map_err(refused)? == 0 {
        return Err(Error::new("the instance closed the connection"));
    }
    Ok((stream, answer))
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("instance", &self.0.name)
            .finish_non_exhaustive()
    }
}

/// The settings of a [`Dialer`].
#[derive(Clone, Debug)]
#[must_use]
pub struct DialerBuilder {
    instance: String,
    ip_type: Option<IpType>,
}

impl DialerBuilder {
    /// Sets the IP address to connect to. Without it, the dialer takes the public address, or the
    /// private one when the instance has no public one.
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_type = Some(ip_type);
        self
    }

    /// Creates the dialer and starts to get the first certificate in the background.
    ///
    /// # Errors
    ///
    /// When the connection name of the instance is wrong, or when no tokio runtime is running.
    pub fn build(self) -> Result<Dialer, Error> {
        self.build_in(Environment::default())
    }

    pub(crate) fn build_in(self, environment: Environment) -> Result<Dialer, Error> {
        let name: InstanceName = self.instance.parse()?;
        let runtime = Handle::try_current()
            .map_err(|error| Error::caused("the dialer needs a tokio runtime", &error))?;
        let http = Client::builder()
            .timeout(REQUEST_LIMIT)
            // An hour passes between two refreshes, so an old connection only costs time.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|error| Error::caused("can't set up the HTTP client", &error))?;
        let source = Source {
            tokens: Tokens {
                http: http.clone(),
                tokeninfo: environment.tokeninfo,
                metadata: environment.metadata,
            },
            admin: Admin {
                http,
                url: environment.admin,
                name: name.clone(),
                ip_type: self.ip_type,
                backoff: environment.backoff,
            },
            key: ClientKey::generate()?,
            clock: environment.clock,
        };
        Ok(Dialer(Arc::new(Inner {
            name,
            port: environment.port,
            refresher: Refresher::new(source, environment.tick, runtime),
        })))
    }
}

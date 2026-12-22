//! The dialer: a TLS stream to the instance for any driver.

use std::{collections::HashMap, fmt, net::SocketAddr, sync::Arc, time::Duration};

use reqwest::Client;
use socket2::{SockRef, TcpKeepalive};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    runtime::Handle,
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{
    Connection, Error,
    admin::{Admin, Api, Route},
    auth::Tokens,
    instance::InstanceName,
    key::ClientKey,
    refresh::{Access, Clock, Refresher, Source, TICK},
    resolve::{Address, DnsName, Named},
    tls::Host,
};

/// The port of the proxy that runs next to the database and checks the client certificate.
const PORT: u16 = 3307;
const KEEPALIVE: Duration = Duration::from_secs(30);
/// The longest time for the TCP connection, for the TLS handshake and for the first answer.
pub(crate) const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The longest time for one HTTP request.
const REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// The addresses of the services and the clock. The tests put their own ones here.
#[derive(Clone)]
pub(crate) struct Environment {
    pub(crate) admin: String,
    pub(crate) tokeninfo: String,
    pub(crate) metadata: Option<String>,
    pub(crate) port: u16,
    /// Names that the DNS of the system doesn't know.
    pub(crate) hosts: HashMap<String, SocketAddr>,
    /// The directory where Cloud Run puts the sockets of the instances.
    #[cfg(all(unix, feature = "postgres"))]
    pub(crate) sockets: std::path::PathBuf,
    /// The DNS server. Without it, the library uses the ones of the system.
    #[cfg(feature = "dns")]
    pub(crate) dns: Option<SocketAddr>,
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
            hosts: HashMap::new(),
            #[cfg(all(unix, feature = "postgres"))]
            sockets: "/cloudsql".into(),
            #[cfg(feature = "dns")]
            dns: None,
            clock: Arc::new(std::time::SystemTime::now),
            tick: TICK,
            backoff: Duration::from_millis(300),
        }
    }
}

impl Environment {
    pub(crate) fn tokens(&self) -> Result<Tokens, Error> {
        Ok(Tokens {
            http: http_client()?,
            tokeninfo: self.tokeninfo.clone(),
            metadata: self.metadata.clone(),
        })
    }
}

fn http_client() -> Result<Client, Error> {
    Client::builder()
        .timeout(REQUEST_LIMIT)
        // An hour passes between two refreshes, so an old connection only costs time.
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|error| Error::caused("can't set up the HTTP client", &error))
}

/// Opens connections to one Cloud SQL instance and keeps the client certificate for them fresh.
///
/// The certificate has an IAM token inside, so the database asks for no password. A clone shares the
/// certificate with the original.
#[derive(Clone)]
pub struct Dialer(Arc<Target>);

enum Target {
    Instance(Arc<Link>),
    Name(Named),
}

impl Dialer {
    /// Starts a dialer for an instance. The instance is a connection name, which looks like
    /// `project:region:instance`, or a DNS name.
    ///
    /// A DNS name that Cloud SQL made for the instance always works. Any other name needs the feature
    /// `dns`. When such a name points to another instance, the dialer closes the old connections, and
    /// new ones go to the new instance.
    pub fn builder(instance: impl Into<String>) -> DialerBuilder {
        DialerBuilder {
            instance: instance.into(),
            private_ip: false,
            psc: false,
            iam: true,
        }
    }

    /// Opens a connection. The TLS handshake is done, and the driver starts with its own first
    /// message.
    ///
    /// When it fails, the dialer renews the certificate and the address of the instance and tries
    /// once more. It renews them at most once in 30 seconds. If the dialer has a DNS name, it first
    /// looks up whether the name points to another instance.
    ///
    /// In TLS 1.3 the server refuses a client certificate only after the handshake. The driver then
    /// sees a closed connection at its first read.
    ///
    /// # Errors
    ///
    /// When there are no Google Cloud credentials, the Admin API refuses the request, the DNS name
    /// leads to no instance, or the instance doesn't answer.
    pub async fn dial(&self) -> Result<Connection, Error> {
        Ok(self.dial_with(&[]).await?.0)
    }

    /// Opens a connection, sends the first message of the client and waits for the first bytes of
    /// the answer. So a refused certificate counts as a failed connection here. Without a message
    /// it doesn't wait.
    pub(crate) async fn dial_with(&self, message: &[u8]) -> Result<(Connection, Vec<u8>), Error> {
        let name = match &*self.0 {
            Target::Instance(link) => return link.dial(message).await,
            Target::Name(name) => name,
        };
        let link = name.link().await?;
        let failed = match link.try_once(message).await {
            Ok(connection) => return Ok(connection),
            Err(failed) => failed,
        };
        match name.moved_from(&link).await {
            Some(link) => link.dial(message).await,
            None => link.try_again(failed, message).await,
        }
    }

    #[cfg(test)]
    pub(crate) fn refresher(&self) -> &Refresher {
        match &*self.0 {
            Target::Instance(link) => &link.refresher,
            Target::Name(_) => panic!("the instance of a DNS name can change"),
        }
    }

    #[cfg(test)]
    pub(crate) fn named(&self) -> &Named {
        match &*self.0 {
            Target::Instance(_) => panic!("the dialer has no DNS name"),
            Target::Name(name) => name,
        }
    }
}

/// How to reach one instance, and the certificate for it.
pub(crate) struct Link {
    name: InstanceName,
    port: u16,
    hosts: HashMap<String, SocketAddr>,
    refresher: Refresher,
    /// Whether the DNS name has left this instance. An instance without a DNS name has no channel.
    is_over: Option<watch::Sender<bool>>,
}

/// A failed connection, and the access that it had.
pub(crate) struct Failed {
    error: Error,
    access: Option<Access>,
}

impl Link {
    pub(crate) fn name(&self) -> &InstanceName {
        &self.name
    }

    /// Closes the connections of a DNS name that points to another instance now.
    pub(crate) fn close(&self) {
        if let Some(is_over) = &self.is_over {
            is_over.send_replace(true);
        }
    }

    async fn dial(&self, message: &[u8]) -> Result<(Connection, Vec<u8>), Error> {
        match self.try_once(message).await {
            Ok(connection) => Ok(connection),
            Err(failed) => self.try_again(failed, message).await,
        }
    }

    async fn try_once(&self, message: &[u8]) -> Result<(Connection, Vec<u8>), Failed> {
        let access = match self.refresher.access().await {
            Ok(access) => access,
            Err(error) => {
                return Err(Failed {
                    error,
                    access: None,
                });
            }
        };
        self.start(&access, message).await.map_err(|error| Failed {
            error,
            access: Some(access),
        })
    }

    async fn try_again(
        &self,
        failed: Failed,
        message: &[u8],
    ) -> Result<(Connection, Vec<u8>), Error> {
        let Failed { error, access } = failed;
        let Some(access) = access else {
            return Err(error);
        };
        match self.refresher.renew(&access).await {
            None => self.start(&access, message).await,
            Some(Ok(access)) => self.start(&access, message).await,
            Some(Err(next)) => Err(Error::new(format!("{error}; then {next}"))),
        }
    }

    async fn start(&self, access: &Access, message: &[u8]) -> Result<(Connection, Vec<u8>), Error> {
        let connection = self.open(access).await?;
        if message.is_empty() {
            return Ok((connection, Vec::new()));
        }
        timeout(CONNECT_LIMIT, exchange(connection, message))
            .await
            .map_err(|_| Error::new(format!("`{}` doesn't answer the driver", self.name)))?
    }

    async fn open(&self, access: &Access) -> Result<Connection, Error> {
        let name = &self.name;
        let config = access
            .server
            .client_config(self.refresher.key(), &access.certificate)?;
        let (tcp, host) = self.reach(&access.server.hosts).await?;
        let handshake = TlsConnector::from(Arc::new(config)).connect(access.server.name(host), tcp);
        let stream = timeout(CONNECT_LIMIT, handshake)
            .await
            .map_err(|_| Error::new(format!("`{name}` doesn't finish the TLS handshake")))?
            .map_err(|error| {
                Error::caused(format!("the TLS handshake with `{name}` failed"), &error)
            })?;
        let is_over = self.is_over.as_ref().map(watch::Sender::subscribe);
        Ok(Connection::new(stream, is_over))
    }

    /// Connects to the first host that answers. All of them together have the time of one.
    async fn reach<'a>(&self, hosts: &'a [Host]) -> Result<(TcpStream, &'a Host), Error> {
        let limit = CONNECT_LIMIT / u32::try_from(hosts.len()).unwrap_or(u32::MAX).max(1);
        let mut failures = Vec::new();
        for host in hosts {
            failures.push(match timeout(limit, self.connect(host)).await {
                Ok(Ok(tcp)) => return Ok((tcp, host)),
                Ok(Err(error)) => {
                    Error::caused(format!("{host}:{}", self.port), &error).to_string()
                }
                Err(_) => format!("{host}:{}: no answer", self.port),
            });
        }
        Err(Error::new(format!(
            "can't reach `{}` at {}",
            self.name,
            failures.join("; at ")
        )))
    }

    async fn connect(&self, host: &Host) -> std::io::Result<TcpStream> {
        let tcp = match host {
            Host::Ip(ip) => TcpStream::connect((*ip, self.port)).await?,
            Host::Name(name) => match self.hosts.get(name) {
                Some(address) => TcpStream::connect(address).await?,
                None => TcpStream::connect((name.as_str(), self.port)).await?,
            },
        };
        tcp.set_nodelay(true)?;
        SockRef::from(&tcp).set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(KEEPALIVE)
                .with_interval(KEEPALIVE),
        )?;
        Ok(tcp)
    }
}

async fn exchange(
    mut connection: Connection,
    message: &[u8],
) -> Result<(Connection, Vec<u8>), Error> {
    let refused = |error| Error::caused("the instance refused the connection", &error);
    connection.write_all(message).await.map_err(refused)?;
    connection.flush().await.map_err(refused)?;
    let mut answer = Vec::with_capacity(1024);
    if connection.read_buf(&mut answer).await.map_err(refused)? == 0 {
        return Err(Error::new("the instance closed the connection"));
    }
    Ok((connection, answer))
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dialer = f.debug_struct("Dialer");
        match &*self.0 {
            Target::Instance(link) => dialer.field("instance", &link.name),
            Target::Name(name) => dialer.field("name", name.name()),
        };
        dialer.finish_non_exhaustive()
    }
}

/// The settings of a [`Dialer`].
///
/// Without a method that chooses the address, the dialer takes the public IP address. An instance
/// without it gets the private IP address, and then Private Service Connect.
#[derive(Clone, Debug)]
#[must_use]
pub struct DialerBuilder {
    instance: String,
    private_ip: bool,
    psc: bool,
    iam: bool,
}

impl DialerBuilder {
    /// Connects to the private IP address, also when the instance has a public one.
    pub fn private_ip(mut self) -> Self {
        self.private_ip = true;
        self
    }

    /// Connects through Private Service Connect.
    pub fn psc(mut self) -> Self {
        self.psc = true;
        self
    }

    /// Leaves the login to the driver, so the database asks it for a password.
    #[cfg(all(unix, feature = "postgres"))]
    pub(crate) fn password_login(mut self) -> Self {
        self.iam = false;
        self
    }

    /// Creates the dialer and starts to get the first certificate in the background.
    ///
    /// # Errors
    ///
    /// When the name of the instance is wrong or needs the feature `dns`, when both
    /// [`private_ip`](Self::private_ip) and [`psc`](Self::psc) are set, or when no tokio runtime is
    /// running.
    pub fn build(self) -> Result<Dialer, Error> {
        self.build_in(Environment::default())
    }

    pub(crate) fn build_in(self, environment: Environment) -> Result<Dialer, Error> {
        let address = self.instance.parse()?;
        let route = match (self.private_ip, self.psc) {
            (false, false) => Route::Auto,
            (true, false) => Route::PrivateIp,
            (false, true) => Route::Psc,
            (true, true) => {
                return Err(Error::new(
                    "choose the private IP address or Private Service Connect, and not both",
                ));
            }
        };
        let runtime = Handle::try_current()
            .map_err(|error| Error::caused("the dialer needs a tokio runtime", &error))?;
        let setup = Setup {
            tokens: environment.tokens()?,
            environment,
            route,
            iam: self.iam,
            runtime,
        };
        Ok(Dialer(Arc::new(match address {
            Address::Instance(name) => Target::Instance(setup.link(name, None)?),
            Address::Name(name) => {
                name.check_feature()?;
                Target::Name(Named::new(name, setup))
            }
        })))
    }
}

/// Everything about a dialer except the instance.
pub(crate) struct Setup {
    pub(crate) environment: Environment,
    pub(crate) runtime: Handle,
    pub(crate) tokens: Tokens,
    route: Route,
    iam: bool,
}

impl Setup {
    pub(crate) fn api(&self) -> Api {
        Api {
            http: self.tokens.http.clone(),
            url: self.environment.admin.clone(),
            backoff: self.environment.backoff,
        }
    }

    /// Starts to get the certificate for this instance.
    pub(crate) fn link(
        &self,
        name: InstanceName,
        dns_name: Option<DnsName>,
    ) -> Result<Arc<Link>, Error> {
        let is_over = dns_name.is_some().then(|| watch::Sender::new(false));
        let source = Source {
            iam: self.iam,
            tokens: self.tokens.clone(),
            admin: Admin {
                api: self.api(),
                name: name.clone(),
                route: self.route,
                dns_name,
            },
            key: ClientKey::generate()?,
            clock: Arc::clone(&self.environment.clock),
        };
        Ok(Arc::new(Link {
            name,
            port: self.environment.port,
            hosts: self.environment.hosts.clone(),
            refresher: Refresher::new(source, self.environment.tick, self.runtime.clone()),
            is_over,
        }))
    }
}

//! The fake cloud: the metadata server, tokeninfo, the Admin API, DNS, the server of the instance and
//! the socket of Cloud Run.
//!
//! The clock stands still until a test moves it, and an answer waits until the test lets it go. So no
//! test sleeps or depends on the speed of the machine.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    SubjectPublicKeyInfo,
};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::WebPkiClientVerifier,
    time_provider::TimeProvider,
    version::TLS13,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Dialer, DialerBuilder, dialer::Environment, refresh::Clock, tls::provider};

pub(super) const INSTANCE: &str = "project:region:instance";
pub(super) const HOUR: Duration = Duration::from_hours(1);
pub(super) const DNS_NAME: &str = "abc.project.region.sql.goog";
/// The password of every user of the database.
pub(super) const PASSWORD: &str = "secret";

/// The first time of the clock: the year 2030.
const START: u64 = 1_893_456_000;

type Ca = CertifiedIssuer<'static, KeyPair>;

/// What the fake services do. A test changes it at any time.
pub(super) struct Settings {
    /// How long a new token lives.
    pub(super) token_life: Duration,
    /// The metadata server gives the token that it gave before.
    pub(super) same_token: bool,
    pub(super) tokeninfo_works: bool,
    /// The number of the next calls of the Admin API that fail, and their status.
    pub(super) admin_failures: (u32, u16),
    /// The settings of the instance in the Admin API, without the CA.
    pub(super) instance: Value,
    /// The instance closes the next connections before its first byte.
    pub(super) refusals: u32,
    /// The common name and the DNS names of the server certificate.
    pub(super) server_names: (String, Vec<String>),
    /// The CA that signs the server certificate, and the one that the Admin API shows.
    pub(super) server_ca: Arc<Ca>,
    pub(super) shown_ca: Arc<Ca>,
    /// The addresses of the names for Private Service Connect.
    pub(super) hosts: HashMap<String, SocketAddr>,
    /// The connection name that the Admin API gives for a DNS name.
    pub(super) resolved: String,
    /// The TXT and CNAME records.
    #[cfg(feature = "dns")]
    pub(super) dns: HashMap<String, Record>,
    #[cfg(feature = "dns")]
    pub(super) dns_works: bool,
    /// The database behind the instance. Without it, the instance sends back what it gets.
    pub(super) database: Option<SocketAddr>,
    /// The ends of the login tokens.
    tokens: Vec<SystemTime>,
    /// The login token of the last connection that the instance accepted.
    last_login: Option<usize>,
    /// The instance of the last connection.
    last_instance: String,
    /// The name in the SNI of the last connection.
    last_server_name: Option<String>,
}

#[derive(Clone, Debug)]
#[cfg(feature = "dns")]
pub(super) enum Record {
    Text(&'static str),
    Texts(&'static [&'static str]),
    Alias(&'static str),
}

#[derive(Clone)]
pub(super) struct Cloud(Arc<Inner>);

struct Inner {
    settings: Mutex<Settings>,
    /// How often the library made each call.
    calls: watch::Sender<HashMap<&'static str, usize>>,
    /// The calls that get no answer now.
    held: watch::Sender<HashSet<&'static str>>,
    client_ca: Ca,
    /// The clock, in seconds since 1970.
    clock: Arc<AtomicU64>,
    http: SocketAddr,
    server: SocketAddr,
    #[cfg(feature = "dns")]
    dns: SocketAddr,
    /// Where Cloud Run opens the sockets.
    #[cfg(all(unix, feature = "postgres"))]
    sockets: tempfile::TempDir,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cloud")
    }
}

pub(super) fn new_ca(name: &str) -> Arc<Ca> {
    Arc::new(issuer(name))
}

fn issuer(name: &str) -> Ca {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn time_of(clock: &AtomicU64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::SeqCst))
}

impl Cloud {
    pub(super) async fn start() -> Self {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_ca = new_ca("server CA");
        let settings = Settings {
            token_life: HOUR,
            same_token: false,
            tokeninfo_works: true,
            admin_failures: (0, 503),
            instance: json!({
                "region": "region",
                "backendType": "SECOND_GEN",
                "ipAddresses": [{"type": "PRIMARY", "ipAddress": "127.0.0.1"}],
                "dnsName": format!("{DNS_NAME}."),
            }),
            refusals: 0,
            server_names: ("other".to_owned(), vec![DNS_NAME.to_owned()]),
            shown_ca: Arc::clone(&server_ca),
            server_ca,
            hosts: HashMap::new(),
            resolved: INSTANCE.to_owned(),
            #[cfg(feature = "dns")]
            dns: HashMap::new(),
            #[cfg(feature = "dns")]
            dns_works: true,
            database: None,
            tokens: Vec::new(),
            last_login: None,
            last_instance: String::new(),
            last_server_name: None,
        };
        #[cfg(feature = "dns")]
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cloud = Self(Arc::new(Inner {
            settings: Mutex::new(settings),
            calls: watch::Sender::default(),
            held: watch::Sender::default(),
            client_ca: issuer("client CA"),
            clock: Arc::new(AtomicU64::new(START)),
            http: http.local_addr().unwrap(),
            server: server.local_addr().unwrap(),
            #[cfg(feature = "dns")]
            dns: dns.local_addr().unwrap(),
            #[cfg(all(unix, feature = "postgres"))]
            sockets: tempfile::tempdir().unwrap(),
        }));
        #[cfg(feature = "dns")]
        tokio::spawn(cloud.clone().serve_dns(Arc::new(dns)));
        let this = cloud.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = http.accept().await {
                let this = this.clone();
                tokio::spawn(async move { this.serve_http(stream).await });
            }
        });
        let this = cloud.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = server.accept().await {
                let this = this.clone();
                tokio::spawn(async move { this.serve_instance(stream).await });
            }
        });
        cloud
    }

    pub(super) fn settings(&self) -> MutexGuard<'_, Settings> {
        self.0.settings.lock().unwrap()
    }

    pub(super) fn environment(&self) -> Environment {
        let clock = Arc::clone(&self.0.clock);
        let clock: Clock = Arc::new(move || time_of(&clock));
        let http = format!("http://{}", self.0.http);
        Environment {
            admin: http.clone(),
            tokeninfo: format!("{http}/tokeninfo"),
            metadata: Some(http),
            port: self.0.server.port(),
            hosts: self.settings().hosts.clone(),
            #[cfg(all(unix, feature = "postgres"))]
            sockets: self.0.sockets.path().to_owned(),
            #[cfg(feature = "dns")]
            dns: Some(self.0.dns),
            clock,
            // The timer starts the first refresh and then does nothing. A test calls `tick`.
            tick: HOUR,
            backoff: Duration::ZERO,
        }
    }

    pub(super) fn dialer(&self) -> Dialer {
        self.dialer_from(Dialer::builder(INSTANCE))
    }

    pub(super) fn dialer_from(&self, builder: DialerBuilder) -> Dialer {
        builder.build_in(self.environment()).unwrap()
    }

    pub(super) fn now(&self) -> SystemTime {
        time_of(&self.0.clock)
    }

    /// Moves the clock of the library and of the instance.
    pub(super) fn pass(&self, time: Duration) {
        self.0.clock.fetch_add(time.as_secs(), Ordering::SeqCst);
    }

    pub(super) fn set_back(&self, time: Duration) {
        self.0.clock.fetch_sub(time.as_secs(), Ordering::SeqCst);
    }

    pub(super) fn server(&self) -> SocketAddr {
        self.0.server
    }

    /// How often the library called `admin`, `login`, `tokeninfo`, `settings`, `certificate`,
    /// `resolve` or `dns`.
    pub(super) fn calls(&self, call: &str) -> usize {
        self.0.calls.borrow().get(call).copied().unwrap_or(0)
    }

    /// Waits until the library has made this call so many times.
    pub(super) async fn called(&self, call: &str, times: usize) {
        let mut calls = self.0.calls.subscribe();
        let enough = |calls: &HashMap<_, _>| calls.get(call).is_some_and(|made| *made >= times);
        calls.wait_for(enough).await.unwrap();
    }

    /// Gives no answer to this call until [`Cloud::release`].
    pub(super) fn hold(&self, call: &'static str) {
        self.0.held.send_modify(|held| {
            held.insert(call);
        });
    }

    pub(super) fn release(&self, call: &'static str) {
        self.0.held.send_modify(|held| {
            held.remove(call);
        });
    }

    /// The number of the login token of the last connection. The first token is 0.
    pub(super) fn last_login(&self) -> Option<usize> {
        self.settings().last_login
    }

    pub(super) fn last_instance(&self) -> String {
        self.settings().last_instance.clone()
    }

    pub(super) fn last_server_name(&self) -> Option<String> {
        self.settings().last_server_name.clone()
    }

    async fn count(&self, call: &'static str) {
        self.0
            .calls
            .send_modify(|calls| *calls.entry(call).or_default() += 1);
        let mut holds = self.0.held.subscribe();
        let _ = holds.wait_for(|held| !held.contains(call)).await;
    }

    async fn serve_http(&self, mut stream: TcpStream) -> Option<()> {
        let mut request = Vec::new();
        let head = loop {
            if stream.read_buf(&mut request).await.ok()? == 0 {
                return None;
            }
            if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let text = String::from_utf8(request[..head].to_vec()).ok()?;
        let length = text
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());
        let received = request.len();
        if received < head + length {
            request.resize(head + length, 0);
            stream.read_exact(&mut request[received..]).await.ok()?;
        }
        let path = text.split(' ').nth(1)?.to_owned();
        let (status, body) = match call_of(&path) {
            None => (404, json!({})),
            Some((call, instance)) => {
                self.count(call).await;
                self.answer(call, instance, &request[head..])
            }
        };
        let body = body.to_string();
        let answer = format!(
            "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\nmetadata-flavor: Google\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(answer.as_bytes()).await.ok()
    }

    fn answer(&self, call: &str, instance: &str, body: &[u8]) -> (u16, Value) {
        let now = self.now();
        let mut settings = self.settings();
        if call == "admin" || call == "login" {
            if call == "login" && (!settings.same_token || settings.tokens.is_empty()) {
                let end = now + settings.token_life;
                settings.tokens.push(end);
            }
            let number = settings.tokens.len().saturating_sub(1);
            let token = format!("{call}-{number}");
            let answer = json!({"access_token": token, "expires_in": 3599, "token_type": "Bearer"});
            return (200, answer);
        }
        if call == "tokeninfo" {
            let token = String::from_utf8_lossy(body).replace("access_token=login-", "");
            if !settings.tokeninfo_works {
                return (400, json!({"error": "invalid_token"}));
            }
            let end = settings.tokens[token.parse::<usize>().unwrap()];
            let left = end.duration_since(now).unwrap_or_default().as_secs();
            return (200, json!({"expires_in": left.to_string()}));
        }
        let (failures, status) = settings.admin_failures;
        if failures > 0 {
            settings.admin_failures.0 -= 1;
            return (status, json!({"error": {"message": "the fake API fails"}}));
        }
        if call == "resolve" {
            return (200, json!({"connectionName": settings.resolved}));
        }
        if call == "settings" {
            let mut answer = settings.instance.clone();
            answer["serverCaCert"] = json!({"cert": settings.shown_ca.pem()});
            return (200, answer);
        }
        let request: Value = serde_json::from_slice(body).unwrap();
        let certificate = self.client_certificate(
            request["public_key"].as_str().unwrap(),
            request["access_token"].as_str(),
            instance,
            now,
        );
        (200, json!({"ephemeralCert": {"cert": certificate}}))
    }

    /// The certificate has the login token as its common name, so the instance can check it. Its
    /// organization is the instance.
    fn client_certificate(
        &self,
        public_key: &str,
        token: Option<&str>,
        instance: &str,
        now: SystemTime,
    ) -> String {
        let key = SubjectPublicKeyInfo::from_pem(public_key).unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, token.unwrap_or("no token"));
        params
            .distinguished_name
            .push(DnType::OrganizationName, instance);
        params.not_before = (now - HOUR).into();
        params.not_after = (now + HOUR).into();
        params.signed_by(&key, &self.0.client_ca).unwrap().pem()
    }

    async fn serve_instance(&self, stream: TcpStream) -> Option<()> {
        let acceptor = TlsAcceptor::from(Arc::new(self.server_config()));
        let mut stream = acceptor.accept(stream).await.ok()?;
        let (login, instance) = {
            let certificate = &stream.get_ref().1.peer_certificates()?[0];
            let (_, certificate) = X509Certificate::from_der(certificate).ok()?;
            let subject = certificate.subject();
            let name = subject.iter_common_name().next()?.as_str().ok()?;
            let instance = subject.iter_organization().next()?.as_str().ok()?;
            (token_number(name), instance.to_owned())
        };
        {
            let mut settings = self.settings();
            if settings.refusals > 0 {
                settings.refusals -= 1;
                return None;
            }
            settings.last_instance = instance;
            settings.last_server_name = stream.get_ref().1.server_name().map(str::to_owned);
        }
        let startup = match login {
            Some(login) => self.accept_login(login).then(Vec::new)?,
            None => self.ask_password(&mut stream).await?,
        };
        let database = self.settings().database;
        if let Some(database) = database {
            let mut database = TcpStream::connect(database).await.unwrap();
            database.write_all(&startup).await.ok()?;
            copy_bidirectional(&mut stream, &mut database).await.ok()?;
        } else {
            let (mut read, mut write) = tokio::io::split(stream);
            tokio::io::copy(&mut read, &mut write).await.ok()?;
        }
        Some(())
    }

    /// Whether the token is still good.
    fn accept_login(&self, login: usize) -> bool {
        let now = self.now();
        let mut settings = self.settings();
        let is_good = settings.tokens[login] > now;
        if is_good {
            settings.last_login = Some(login);
        }
        is_good
    }

    /// Asks for the password like Postgres, and takes [`PASSWORD`] or a login token. Returns the
    /// startup message.
    async fn ask_password<S>(&self, stream: &mut S) -> Option<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut startup = stream.read_u32().await.ok()?.to_be_bytes().to_vec();
        let length = usize::try_from(u32::from_be_bytes(startup[..].try_into().unwrap())).unwrap();
        startup.resize(length, 0);
        stream.read_exact(&mut startup[4..]).await.ok()?;
        stream.write_all(b"R\0\0\0\x08\0\0\0\x03").await.ok()?;
        assert_eq!(stream.read_u8().await.ok()?, b'p');
        let length = usize::try_from(stream.read_u32().await.ok()?).unwrap();
        let mut password = vec![0; length - 4];
        stream.read_exact(&mut password).await.ok()?;
        let password = std::str::from_utf8(password.strip_suffix(b"\0")?).ok()?;
        let is_good = match token_number(password) {
            Some(login) => self.accept_login(login),
            None => password == PASSWORD,
        };
        if !is_good {
            let fields = b"SFATAL\0VFATAL\0C28P01\0Mthe fake database refuses the password\0\0";
            let length = u32::try_from(fields.len() + 4).unwrap();
            stream.write_u8(b'E').await.ok()?;
            stream.write_u32(length).await.ok()?;
            stream.write_all(fields).await.ok()?;
            stream.shutdown().await.ok()?;
            return None;
        }
        Some(startup)
    }

    /// Opens the socket of the instance like Cloud Run.
    #[cfg(all(unix, feature = "postgres"))]
    pub(super) fn open_socket(&self) {
        let directory = self.0.sockets.path().join(INSTANCE);
        std::fs::create_dir(&directory).unwrap();
        let listener = tokio::net::UnixListener::bind(directory.join(".s.PGSQL.5432")).unwrap();
        let this = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let this = this.clone();
                tokio::spawn(async move { this.serve_socket(stream).await });
            }
        });
    }

    #[cfg(all(unix, feature = "postgres"))]
    async fn serve_socket(&self, mut stream: tokio::net::UnixStream) -> Option<()> {
        {
            let mut settings = self.settings();
            if settings.refusals > 0 {
                settings.refusals -= 1;
                return None;
            }
        }
        let startup = self.ask_password(&mut stream).await?;
        let database = self.settings().database.unwrap();
        let mut database = TcpStream::connect(database).await.unwrap();
        database.write_all(&startup).await.ok()?;
        copy_bidirectional(&mut stream, &mut database).await.ok()?;
        Some(())
    }

    #[cfg(feature = "dns")]
    async fn serve_dns(self, socket: Arc<tokio::net::UdpSocket>) {
        let mut buffer = [0; 512];
        while let Ok((length, client)) = socket.recv_from(&mut buffer).await {
            let query = buffer[..length].to_vec();
            let (this, socket) = (self.clone(), Arc::clone(&socket));
            tokio::spawn(async move {
                this.count("dns").await;
                let answer = this.dns_answer(&query);
                socket.send_to(&answer, client).await.unwrap();
            });
        }
    }

    #[cfg(feature = "dns")]
    fn dns_answer(&self, query: &[u8]) -> Vec<u8> {
        use hickory_resolver::proto::{
            op::{Message, ResponseCode},
            rr::{Name, RData, Record as DnsRecord, RecordType, rdata},
        };

        let settings = self.settings();
        let mut message = Message::from_vec(query).unwrap().into_response();
        let question = message.queries[0].clone();
        let name = question.name().to_ascii().to_lowercase();
        let record = settings.dns.get(name.trim_end_matches('.'));
        let text = |text: &&str| RData::TXT((*text).to_owned().try_into().unwrap());
        let data = match (question.query_type(), record) {
            (RecordType::TXT, Some(Record::Text(one))) => vec![text(one)],
            (RecordType::TXT, Some(Record::Texts(texts))) => texts.iter().map(text).collect(),
            (RecordType::CNAME, Some(Record::Alias(alias))) => {
                let alias = Name::from_ascii(format!("{alias}.")).unwrap();
                vec![RData::CNAME(rdata::CNAME(alias))]
            }
            _ => Vec::new(),
        };
        if settings.dns_works {
            // An hour: the library must not keep the answer that long.
            let record = |data| DnsRecord::from_rdata(question.name().clone(), 3600, data);
            message.add_answers(data.into_iter().map(record));
        } else {
            message.metadata.response_code = ResponseCode::ServFail;
        }
        message.to_vec().unwrap()
    }

    fn server_config(&self) -> ServerConfig {
        #[derive(Debug)]
        struct Now(Arc<AtomicU64>);
        impl TimeProvider for Now {
            fn current_time(&self) -> Option<UnixTime> {
                let since = time_of(&self.0).duration_since(SystemTime::UNIX_EPOCH);
                since.ok().map(UnixTime::since_unix_epoch)
            }
        }
        let settings = self.settings();
        let (common_name, dns_names) = settings.server_names.clone();
        let mut params = CertificateParams::new(dns_names).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &settings.server_ca).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(self.0.client_ca.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        let time = Arc::new(Now(Arc::clone(&self.0.clock)));
        ServerConfig::builder_with_details(provider(), time)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap()
    }
}

/// Opens a connection and checks that the instance sends the message back.
pub(super) async fn echo(dialer: &Dialer) -> Result<(), crate::Error> {
    let (_, answer) = dialer.dial_with(b"hello").await?;
    assert_eq!(answer, b"hello");
    Ok(())
}

/// The number inside `login-0`.
fn token_number(token: &str) -> Option<usize> {
    token.strip_prefix("login-")?.parse().ok()
}

/// The name of the call with this path, and the instance that it is about.
fn call_of(path: &str) -> Option<(&'static str, &str)> {
    if let Some(call) = path.strip_prefix("/sql/v1beta4/projects/project/instances/") {
        let end = call.find(['/', ':'])?;
        return match call.split_at(end) {
            (instance, "/connectSettings") => Some(("settings", instance)),
            (instance, ":generateEphemeralCert") => Some(("certificate", instance)),
            _ => None,
        };
    }
    if let Some(name) = path.strip_prefix("/sql/v1beta4/locations/region/dns/") {
        let name = name.strip_suffix(".:resolveConnectSettings")?;
        return (name == DNS_NAME).then_some(("resolve", ""));
    }
    if path == "/tokeninfo" {
        return Some(("tokeninfo", ""));
    }
    if !path.contains("/service-accounts/default/token") {
        return None;
    }
    let is_login = path.contains("sqlservice.login");
    Some((if is_login { "login" } else { "admin" }, ""))
}

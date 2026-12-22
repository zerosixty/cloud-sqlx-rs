//! The fake cloud: the metadata server, tokeninfo, the Admin API and the server of the instance.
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
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Dialer, DialerBuilder, dialer::Environment, refresh::Clock, tls::provider};

pub(super) const INSTANCE: &str = "project:region:instance";
pub(super) const HOUR: Duration = Duration::from_hours(1);
pub(super) const DNS_NAME: &str = "abc.region.sql.goog";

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
    /// The database behind the instance. Without it, the instance sends back what it gets.
    pub(super) database: Option<SocketAddr>,
    /// The ends of the login tokens.
    tokens: Vec<SystemTime>,
    /// The login token of the last connection that the instance accepted.
    last_login: Option<usize>,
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
            database: None,
            tokens: Vec::new(),
            last_login: None,
        };
        let cloud = Self(Arc::new(Inner {
            settings: Mutex::new(settings),
            calls: watch::Sender::default(),
            held: watch::Sender::default(),
            client_ca: issuer("client CA"),
            clock: Arc::new(AtomicU64::new(START)),
            http: http.local_addr().unwrap(),
            server: server.local_addr().unwrap(),
        }));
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

    /// How often the library called `login`, `tokeninfo`, `settings` or `certificate`.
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
            Some(call) => {
                self.0
                    .calls
                    .send_modify(|calls| *calls.entry(call).or_default() += 1);
                let mut holds = self.0.held.subscribe();
                holds.wait_for(|held| !held.contains(call)).await.ok()?;
                self.answer(call, &request[head..])
            }
        };
        let body = body.to_string();
        let answer = format!(
            "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\nmetadata-flavor: Google\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(answer.as_bytes()).await.ok()
    }

    fn answer(&self, call: &str, body: &[u8]) -> (u16, Value) {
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
        if call == "settings" {
            let mut answer = settings.instance.clone();
            answer["serverCaCert"] = json!({"cert": settings.shown_ca.pem()});
            return (200, answer);
        }
        let request: Value = serde_json::from_slice(body).unwrap();
        let certificate = self.client_certificate(
            request["public_key"].as_str().unwrap(),
            request["access_token"].as_str().unwrap(),
            now,
        );
        (200, json!({"ephemeralCert": {"cert": certificate}}))
    }

    /// The certificate has the login token as its common name, so the instance can check it.
    fn client_certificate(&self, public_key: &str, token: &str, now: SystemTime) -> String {
        let key = SubjectPublicKeyInfo::from_pem(public_key).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, token);
        params.not_before = (now - HOUR).into();
        params.not_after = (now + HOUR).into();
        params.signed_by(&key, &self.0.client_ca).unwrap().pem()
    }

    async fn serve_instance(&self, stream: TcpStream) -> Option<()> {
        let acceptor = TlsAcceptor::from(Arc::new(self.server_config()));
        let mut stream = acceptor.accept(stream).await.ok()?;
        let login = {
            let certificate = &stream.get_ref().1.peer_certificates()?[0];
            let (_, certificate) = X509Certificate::from_der(certificate).ok()?;
            let name = certificate.subject().iter_common_name().next()?.as_str();
            let token = name.ok()?.strip_prefix("login-")?;
            token.parse::<usize>().ok()?
        };
        let database = {
            let now = self.now();
            let mut settings = self.settings();
            if settings.refusals > 0 {
                settings.refusals -= 1;
                return None;
            }
            if settings.tokens[login] <= now {
                return None;
            }
            settings.last_login = Some(login);
            settings.database
        };
        if let Some(database) = database {
            let mut database = TcpStream::connect(database).await.unwrap();
            copy_bidirectional(&mut stream, &mut database).await.ok()?;
        } else {
            let (mut read, mut write) = tokio::io::split(stream);
            tokio::io::copy(&mut read, &mut write).await.ok()?;
        }
        Some(())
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

/// The name of the call with this path.
fn call_of(path: &str) -> Option<&'static str> {
    match path.strip_prefix("/sql/v1beta4/projects/project/instances/instance") {
        Some("/connectSettings") => Some("settings"),
        Some(":generateEphemeralCert") => Some("certificate"),
        Some(_) => None,
        None if path == "/tokeninfo" => Some("tokeninfo"),
        None if !path.contains("/service-accounts/default/token") => None,
        None if path.contains("sqlservice.login") => Some("login"),
        None => Some("admin"),
    }
}

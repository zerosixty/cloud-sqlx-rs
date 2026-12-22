//! The calls to the Cloud SQL Admin API.

use std::time::{Duration, Instant};

use http::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    Error,
    instance::InstanceName,
    resolve::DnsName,
    tls::{self, Host, Server},
};

const TRIES: u32 = 5;
/// No new try starts after this time. The pool of sqlx gives up after 30 seconds, and the real error
/// must come earlier.
const LAST_TRY: Duration = Duration::from_secs(15);

/// Which address of the instance the library connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// The public IP address, then the private one, then Private Service Connect.
    Auto,
    PrivateIp,
    Psc,
}

/// The address of the API and how to call it.
#[derive(Clone)]
pub(crate) struct Api {
    pub(crate) http: Client,
    /// Without a slash at the end.
    pub(crate) url: String,
    /// The wait after the first failed try. Every next wait is twice as long.
    pub(crate) backoff: Duration,
}

/// The calls about one instance.
pub(crate) struct Admin {
    pub(crate) api: Api,
    pub(crate) name: InstanceName,
    pub(crate) route: Route,
    /// The DNS name that the application connects to, if it doesn't use the connection name.
    pub(crate) dns_name: Option<DnsName>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectSettings {
    region: String,
    #[serde(default)]
    backend_type: String,
    #[serde(default)]
    ip_addresses: Vec<IpMapping>,
    server_ca_cert: Option<SslCert>,
    #[serde(default)]
    server_ca_mode: String,
    #[serde(default)]
    dns_name: String,
    #[serde(default)]
    dns_names: Vec<NameMapping>,
    #[serde(default)]
    custom_subject_alternative_names: Vec<String>,
    #[serde(default)]
    psc_enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpMapping {
    #[serde(rename = "type", default)]
    kind: String,
    ip_address: String,
}

#[derive(Deserialize)]
struct SslCert {
    cert: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NameMapping {
    #[serde(default)]
    name: String,
    #[serde(default)]
    connection_type: String,
    #[serde(default)]
    dns_scope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Resolved {
    connection_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EphemeralCert {
    ephemeral_cert: SslCert,
}

impl ConnectSettings {
    /// The hosts to try, in this order.
    fn hosts(&self, route: Route) -> Result<Vec<Host>, Error> {
        let ip = |kind| {
            let found = self
                .ip_addresses
                .iter()
                .find(|address| address.kind == kind);
            found.map(|address| Host::from_ip(&address.ip_address).map(|host| vec![host]))
        };
        let psc = || Some(self.psc_names()).filter(|names| !names.is_empty());
        let (found, missing) = match route {
            Route::Auto => (
                ip("PRIMARY")
                    .or_else(|| ip("PRIVATE"))
                    .or_else(|| psc().map(Ok)),
                "address",
            ),
            Route::PrivateIp => (ip("PRIVATE"), "private IP address"),
            Route::Psc => (psc().map(Ok), "name for Private Service Connect"),
        };
        found.unwrap_or_else(|| Err(Error::new(format!("the instance has no {missing}"))))
    }

    /// The names for Private Service Connect, with the own names of Cloud SQL first.
    fn psc_names(&self) -> Vec<Host> {
        // An instance without Private Service Connect can have `dnsName` too.
        if !self.psc_enabled {
            return Vec::new();
        }
        let mut names: Vec<_> = self
            .dns_names
            .iter()
            .filter(|name| {
                name.connection_type == "PRIVATE_SERVICE_CONNECT" && name.dns_scope == "INSTANCE"
            })
            .map(|name| tls::normalize(&name.name))
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() && !self.dns_name.is_empty() {
            names.push(tls::normalize(&self.dns_name));
        }
        names.sort_by_key(|name| (!name.ends_with(".sql-psc.goog"), name.clone()));
        names.into_iter().map(Host::Name).collect()
    }

    /// Every DNS name of the instance.
    fn names(&self) -> Vec<String> {
        let names = self.dns_names.iter().map(|name| &name.name);
        names
            .chain([&self.dns_name])
            .map(|name| tls::normalize(name))
            .filter(|name| !name.is_empty())
            .collect()
    }

    fn has_custom_name(&self, wanted: &str) -> bool {
        let mut names = self.custom_subject_alternative_names.iter();
        names.any(|name| tls::normalize(name) == wanted)
    }
}

impl Admin {
    /// The address of the instance and what its server certificate must show.
    pub(crate) async fn server(&self, headers: &HeaderMap) -> Result<Server, Error> {
        let name = &self.name;
        let settings: ConnectSettings = self
            .api
            .call(Method::GET, &self.path("/connectSettings"), headers, None)
            .await?;
        if settings.region != name.region() {
            return Err(Error::new(format!(
                "the instance `{name}` is in the region `{}`",
                settings.region
            )));
        }
        if settings.backend_type != "SECOND_GEN" {
            return Err(Error::new(format!(
                "the instance `{name}` has the unsupported type `{}`",
                settings.backend_type
            )));
        }
        let hosts = settings
            .hosts(self.route)
            .map_err(|error| Error::new(format!("can't connect to `{name}`: {error}")))?;
        // Every mode except the old one shares a CA between instances.
        let ca_is_shared = !matches!(
            settings.server_ca_mode.as_str(),
            "" | "CA_MODE_UNSPECIFIED" | "GOOGLE_MANAGED_INTERNAL_CA"
        );
        let mut names = settings.names();
        if let Some(dns_name) = &self.dns_name {
            let wanted = dns_name.as_str();
            let is_known =
                names.iter().any(|name| name == wanted) || settings.has_custom_name(wanted);
            if !is_known && ca_is_shared {
                return Err(Error::new(format!(
                    "the instance `{name}` doesn't have the DNS name `{wanted}`. Add it to the custom subject alternative names of the instance"
                )));
            }
            // The certificate must show the name that the application asked for, and no other one.
            names = is_known.then(|| wanted.to_owned()).into_iter().collect();
        }
        let ca = settings
            .server_ca_cert
            .ok_or_else(|| Error::new(format!("the instance `{name}` has no CA")))?;
        Server::new(
            hosts,
            &ca.cert,
            ca_is_shared,
            names,
            self.dns_name.as_ref().map(|name| name.as_str().to_owned()),
            format!("{}:{}", name.project(), name.instance()),
        )
    }

    /// A client certificate for the key. With a login token inside it, the database asks for no
    /// password.
    pub(crate) async fn certificate(
        &self,
        headers: &HeaderMap,
        public_pem: &str,
        login_token: Option<&str>,
    ) -> Result<tls::Certificate, Error> {
        let mut body = json!({"public_key": public_pem});
        if let Some(token) = login_token {
            body["access_token"] = token.into();
        }
        let path = self.path(":generateEphemeralCert");
        let response: EphemeralCert = self
            .api
            .call(Method::POST, &path, headers, Some(&body))
            .await?;
        tls::Certificate::from_pem(&response.ephemeral_cert.cert)
    }

    fn path(&self, call: &str) -> String {
        let (project, instance) = (self.name.project(), self.name.instance());
        format!("projects/{project}/instances/{instance}{call}")
    }
}

impl Api {
    /// The instance behind a DNS name that Cloud SQL made.
    pub(crate) async fn resolve(
        &self,
        headers: &HeaderMap,
        region: &str,
        name: &DnsName,
    ) -> Result<InstanceName, Error> {
        let path = format!(
            "locations/{region}/dns/{}.:resolveConnectSettings",
            name.as_str()
        );
        let resolved: Resolved = self.call(Method::GET, &path, headers, None).await?;
        resolved.connection_name.parse()
    }

    /// Calls the API. Tries again after an error of the server or of the network.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        headers: &HeaderMap,
        body: Option<&Value>,
    ) -> Result<T, Error> {
        let url = format!("{}/sql/v1beta4/{path}", self.url);
        let start = Instant::now();
        let mut wait = self.backoff;
        let mut tries = 1;
        loop {
            let mut request = self.http.request(method.clone(), &url);
            request = request.headers(headers.clone());
            if let Some(body) = body {
                request = request.json(body);
            }
            let (error, retry) = match request.send().await {
                Ok(response) if response.status().is_success() => {
                    return response.json().await.map_err(|error| {
                        Error::caused("can't read the answer of the Admin API", &error)
                    });
                }
                Ok(response) => {
                    let status = response.status();
                    let text = response.text().await.unwrap_or_default();
                    (refused(status, &text), status.is_server_error())
                }
                Err(error) => (Error::caused("can't call the Admin API", &error), true),
            };
            if !retry || tries == TRIES || start.elapsed() > LAST_TRY {
                return Err(error);
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
            tries += 1;
        }
    }
}

/// The error with the message from the answer of the API.
fn refused(status: StatusCode, body: &str) -> Error {
    let answer: Value = serde_json::from_str(body).unwrap_or_default();
    let message = answer["error"]["message"].as_str().unwrap_or("no message");
    Error::new(format!("the Admin API answered {status}: {message}"))
}

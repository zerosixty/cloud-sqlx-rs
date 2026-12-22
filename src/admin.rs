//! The two calls to the Cloud SQL Admin API.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use http::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    Error,
    instance::InstanceName,
    tls::{self, Server},
};

const TRIES: u32 = 5;
/// No new try starts after this time. The pool of sqlx gives up after 30 seconds, and the real error
/// must come earlier.
const LAST_TRY: Duration = Duration::from_secs(15);

/// Which IP address of the instance the library connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpType {
    /// The public address.
    Public,
    /// The private address, inside a VPC network.
    Private,
}

pub(crate) struct Admin {
    pub(crate) http: Client,
    /// The address of the API, without a slash at the end.
    pub(crate) url: String,
    pub(crate) name: InstanceName,
    /// `None` takes the public address, or the private one when there is no public one.
    pub(crate) ip_type: Option<IpType>,
    /// The wait after the first failed try. Every next wait is twice as long.
    pub(crate) backoff: Duration,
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
    dns_names: Vec<DnsName>,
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
struct DnsName {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EphemeralCert {
    ephemeral_cert: SslCert,
}

impl Admin {
    /// The address of the instance and what its server certificate must show.
    pub(crate) async fn server(&self, headers: &HeaderMap) -> Result<Server, Error> {
        let settings: ConnectSettings = self
            .call(Method::GET, "/connectSettings", headers, None)
            .await?;
        if settings.region != self.name.region() {
            return Err(Error::new(format!(
                "the instance `{}` is in the region `{}`",
                self.name, settings.region
            )));
        }
        if settings.backend_type != "SECOND_GEN" {
            return Err(Error::new(format!(
                "the instance `{}` has the unsupported type `{}`",
                self.name, settings.backend_type
            )));
        }
        let ca = settings
            .server_ca_cert
            .ok_or_else(|| Error::new(format!("the instance `{}` has no CA", self.name)))?;
        let names = settings.dns_names.into_iter().map(|name| name.name);
        Server::new(
            self.address(&settings.ip_addresses)?,
            &ca.cert,
            // Every mode except the old one shares a CA between instances.
            !matches!(
                settings.server_ca_mode.as_str(),
                "" | "CA_MODE_UNSPECIFIED" | "GOOGLE_MANAGED_INTERNAL_CA"
            ),
            names.chain([settings.dns_name]),
            format!("{}:{}", self.name.project(), self.name.instance()),
        )
    }

    fn address(&self, addresses: &[IpMapping]) -> Result<IpAddr, Error> {
        let find = |kind| addresses.iter().find(|address| address.kind == kind);
        let (found, kind) = match self.ip_type {
            None => (find("PRIMARY").or_else(|| find("PRIVATE")), "supported"),
            Some(IpType::Public) => (find("PRIMARY"), "public"),
            Some(IpType::Private) => (find("PRIVATE"), "private"),
        };
        let found = found.ok_or_else(|| {
            Error::new(format!(
                "the instance `{}` has no {kind} IP address",
                self.name
            ))
        })?;
        found.ip_address.parse().map_err(|error| {
            Error::caused(
                format!("the instance has the wrong address `{}`", found.ip_address),
                &error,
            )
        })
    }

    /// A client certificate for the key, with the login token inside.
    pub(crate) async fn certificate(
        &self,
        headers: &HeaderMap,
        public_pem: &str,
        login_token: &str,
    ) -> Result<tls::Certificate, Error> {
        let body = json!({"public_key": public_pem, "access_token": login_token});
        let response: EphemeralCert = self
            .call(Method::POST, ":generateEphemeralCert", headers, Some(&body))
            .await?;
        tls::Certificate::from_pem(&response.ephemeral_cert.cert)
    }

    /// Calls the API. Tries again after an error of the server or of the network.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        headers: &HeaderMap,
        body: Option<&Value>,
    ) -> Result<T, Error> {
        let url = format!(
            "{}/sql/v1beta4/projects/{}/instances/{}{path}",
            self.url,
            self.name.project(),
            self.name.instance()
        );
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

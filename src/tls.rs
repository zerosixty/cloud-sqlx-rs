//! The TLS to the instance: the client certificate and the check of the server certificate.

use std::{
    fmt,
    net::IpAddr,
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime},
};

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor,
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
    version::TLS13,
};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::{Error, key::ClientKey};

static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(aws_lc_rs::default_provider()));

/// The crypto provider for the TLS to the database. It doesn't depend on the global one, which
/// belongs to the application.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// The client certificate that the Admin API made for the key of the dialer.
#[derive(Clone)]
pub(crate) struct Certificate {
    der: CertificateDer<'static>,
    /// The end of the certificate itself. The token inside it can end earlier.
    pub(crate) not_after: SystemTime,
}

impl Certificate {
    pub(crate) fn from_pem(pem: &str) -> Result<Self, Error> {
        let der = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|error| Error::caused("can't read the client certificate", &error))?;
        let (_, certificate) = X509Certificate::from_der(&der)
            .map_err(|error| Error::caused("can't read the client certificate", &error))?;
        let seconds = u64::try_from(certificate.validity().not_after.timestamp())
            .map_err(|error| Error::caused("the client certificate has a wrong end", &error))?;
        Ok(Self {
            not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            der,
        })
    }
}

/// Where the instance listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    Ip(IpAddr),
    /// A name for the DNS of the system, in lower case and without a dot at the end.
    Name(String),
}

impl Host {
    pub(crate) fn from_ip(text: &str) -> Result<Self, Error> {
        let ip = text.parse().map_err(|error| {
            Error::caused(
                format!("the instance has the wrong address `{text}`"),
                &error,
            )
        })?;
        Ok(Self::Ip(ip))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// The instance as the Admin API describes it.
pub(crate) struct Server {
    /// The connection goes to the first one that answers.
    pub(crate) hosts: Vec<Host>,
    /// The DNS name that the application connects to.
    dns_name: Option<String>,
    verifier: Arc<Verifier>,
}

impl Server {
    /// The names are in lower case and without a dot at the end.
    pub(crate) fn new(
        hosts: Vec<Host>,
        ca_pem: &str,
        ca_is_shared: bool,
        dns_names: Vec<String>,
        dns_name: Option<String>,
        common_name: String,
    ) -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            let certificate = certificate
                .map_err(|error| Error::caused("can't read the CA of the instance", &error))?;
            roots
                .add(certificate)
                .map_err(|error| Error::caused("can't use the CA of the instance", &error))?;
        }
        if roots.is_empty() {
            return Err(Error::new("the instance has an empty CA"));
        }
        Ok(Self {
            hosts,
            dns_name,
            verifier: Arc::new(Verifier {
                roots,
                ca_is_shared,
                dns_names,
                common_name,
                provider: provider(),
            }),
        })
    }

    /// The name for the SNI. An instance without a DNS name gets no SNI.
    pub(crate) fn name(&self, host: &Host) -> ServerName<'static> {
        let host_name = match host {
            Host::Ip(_) => None,
            Host::Name(name) => Some(name),
        };
        let names = self.dns_name.iter().chain(host_name);
        names
            .chain(&self.verifier.dns_names)
            .find_map(|name| ServerName::try_from(name.clone()).ok())
            // rustls sends no SNI for an IP address, and the verifier doesn't look at it.
            .unwrap_or_else(|| ServerName::from(IpAddr::from([0, 0, 0, 0])))
    }

    pub(crate) fn client_config(
        &self,
        key: &ClientKey,
        certificate: &Certificate,
    ) -> Result<ClientConfig, Error> {
        let failed = |error| Error::caused("can't set up the TLS", &error);
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .map_err(failed)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&self.verifier) as _)
            .with_client_auth_cert(vec![certificate.der.clone()], key.private())
            .map_err(failed)?;
        // The config lives for one connection, so there is no session to resume.
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

/// Checks the server like the Go connector does: first the chain up to the CA of the instance, then
/// the DNS name. Old certificates have no DNS name and show `project:instance` as their common name.
#[derive(Debug)]
struct Verifier {
    roots: RootCertStore,
    /// Other instances have certificates of the same CA, so only the DNS name counts.
    ca_is_shared: bool,
    /// In lower case and without a dot at the end.
    dns_names: Vec<String>,
    common_name: String,
    provider: Arc<CryptoProvider>,
}

impl Verifier {
    fn is_named(&self, certificate: &X509Certificate<'_>) -> bool {
        let names = certificate.subject_alternative_name().ok().flatten();
        let has_dns_name = names.is_some_and(|names| {
            names.value.general_names.iter().any(|name| match name {
                GeneralName::DNSName(name) => self.dns_names.contains(&normalize(name)),
                _ => false,
            })
        });
        if has_dns_name || self.ca_is_shared {
            return has_dns_name;
        }
        let mut names = certificate.subject().iter_common_name();
        match (names.next(), names.next()) {
            (Some(name), None) => name.as_str() == Ok(self.common_name.as_str()),
            _ => false,
        }
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(end_entity)?,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        let (_, certificate) =
            X509Certificate::from_der(end_entity).map_err(|_| CertificateError::BadEncoding)?;
        if self.is_named(&certificate) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::NotValidForName.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is off".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// In lower case and without a dot at the end.
pub(crate) fn normalize(dns_name: &str) -> String {
    dns_name
        .strip_suffix('.')
        .unwrap_or(dns_name)
        .to_ascii_lowercase()
}

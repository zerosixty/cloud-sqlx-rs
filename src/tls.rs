//! The TLS to the instance: the client certificate and the check of the server certificate.

use std::{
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

/// The instance as the Admin API describes it.
pub(crate) struct Server {
    pub(crate) address: IpAddr,
    verifier: Arc<Verifier>,
}

impl Server {
    pub(crate) fn new(
        address: IpAddr,
        ca_pem: &str,
        ca_is_shared: bool,
        dns_names: impl Iterator<Item = String>,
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
            address,
            verifier: Arc::new(Verifier {
                roots,
                ca_is_shared,
                dns_names: dns_names
                    .map(|name| normalize(&name))
                    .filter(|name| !name.is_empty())
                    .collect(),
                common_name,
                provider: provider(),
            }),
        })
    }

    /// The name for the SNI. An instance without a DNS name gets no SNI.
    pub(crate) fn name(&self) -> ServerName<'static> {
        self.verifier
            .dns_names
            .iter()
            .find_map(|name| ServerName::try_from(name.clone()).ok())
            .unwrap_or_else(|| ServerName::from(self.address))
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

fn normalize(dns_name: &str) -> String {
    dns_name
        .strip_suffix('.')
        .unwrap_or(dns_name)
        .to_ascii_lowercase()
}

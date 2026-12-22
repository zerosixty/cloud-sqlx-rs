//! The key of the client certificate. A dialer has one key, and every certificate is for it.

use std::fmt::Write;

use aws_lc_rs::{
    encoding::AsDer,
    error::Unspecified,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::Error;

pub(crate) struct ClientKey {
    private: PrivatePkcs8KeyDer<'static>,
    public_pem: String,
}

impl ClientKey {
    /// A new P-256 key.
    pub(crate) fn generate() -> Result<Self, Error> {
        let failed = |_: Unspecified| Error::new("can't generate a P-256 key");
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(failed)?;
        let private = pair.to_pkcs8v1().map_err(failed)?;
        let public = pair.public_key().as_der().map_err(failed)?;
        Ok(Self {
            private: private.as_ref().to_vec().into(),
            public_pem: public_pem(public.as_ref()),
        })
    }

    pub(crate) fn private(&self) -> PrivateKeyDer<'static> {
        self.private.clone_key().into()
    }

    pub(crate) fn public_pem(&self) -> &str {
        &self.public_pem
    }
}

fn public_pem(der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        let _ = writeln!(pem, "{line}");
        rest = tail;
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use rcgen::{PublicKeyData, SubjectPublicKeyInfo};

    use super::*;

    #[test]
    fn writes_the_public_key_as_pem() {
        let key = ClientKey::generate().unwrap();
        let read = SubjectPublicKeyInfo::from_pem(key.public_pem()).unwrap();
        assert_eq!(read.der_bytes().len(), 65);
        assert_eq!(read.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
    }
}

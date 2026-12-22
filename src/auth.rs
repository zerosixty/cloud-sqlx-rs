//! The two access tokens of a refresh: one for the Admin API and one for the login to the database.

use std::time::{Duration, SystemTime};

use google_cloud_auth::credentials::{AccessTokenCredentials, Builder, CacheableResource};
use http::{Extensions, HeaderMap};
use reqwest::Client;
use serde::Deserialize;

use crate::Error;

const ADMIN_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const LOGIN_SCOPE: &str = "https://www.googleapis.com/auth/sqlservice.login";

/// Where the tokens come from. Every token gets new credentials. The cache inside the credentials
/// counts the time with a clock that stops while a laptop sleeps, and it never tries again after a
/// permanent error.
#[derive(Clone)]
pub(crate) struct Tokens {
    pub(crate) http: Client,
    /// The address of tokeninfo, which tells when a token ends. The credentials don't tell it.
    pub(crate) tokeninfo: String,
    /// The address of a fake metadata server in the tests. Without it, the library uses the
    /// Application Default Credentials.
    pub(crate) metadata: Option<String>,
}

impl Tokens {
    /// The headers for the Admin API: the token, and the project that pays for the quota when the
    /// credentials name one.
    pub(crate) async fn admin_headers(&self) -> Result<HeaderMap, Error> {
        let credentials = match &self.metadata {
            None => Builder::default().with_scopes([ADMIN_SCOPE]).build(),
            Some(metadata) => google_cloud_auth::credentials::mds::Builder::default()
                .with_endpoint(metadata)
                .with_scopes([ADMIN_SCOPE])
                .build(),
        }
        .map_err(|error| Error::caused("can't find Google Cloud credentials", &error))?;
        let headers = credentials
            .headers(Extensions::new())
            .await
            .map_err(|error| Error::caused("can't get a token for the Admin API", &error))?;
        match headers {
            CacheableResource::New { data, .. } => Ok(data),
            CacheableResource::NotModified => Err(Error::new("got no token for the Admin API")),
        }
    }

    /// The token that logs in to the database, inside the client certificate or as the password.
    pub(crate) async fn login_token(&self) -> Result<String, Error> {
        let credentials: AccessTokenCredentials = match &self.metadata {
            None => Builder::default()
                .with_scopes([LOGIN_SCOPE])
                .build_access_token_credentials(),
            Some(metadata) => google_cloud_auth::credentials::mds::Builder::default()
                .with_endpoint(metadata)
                .with_scopes([LOGIN_SCOPE])
                .build_access_token_credentials(),
        }
        .map_err(|error| Error::caused("can't find Google Cloud credentials", &error))?;
        let token = credentials
            .access_token()
            .await
            .map_err(|error| Error::caused("can't get a token for the login", &error))?;
        Ok(token.token)
    }

    /// When the token ends, or `None` when tokeninfo doesn't tell.
    pub(crate) async fn end_of(&self, token: &str, now: SystemTime) -> Option<SystemTime> {
        #[derive(Deserialize)]
        struct TokenInfo {
            /// The seconds until the end, as a string.
            expires_in: String,
        }
        // The token goes into the body, because a URL can end up in a log.
        let response = self
            .http
            .post(&self.tokeninfo)
            .form(&[("access_token", token)])
            .send()
            .await
            .ok()?;
        let info: TokenInfo = response.error_for_status().ok()?.json().await.ok()?;
        now.checked_add(Duration::from_secs(info.expires_in.parse().ok()?))
    }
}

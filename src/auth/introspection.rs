//! RFC 7662 token introspection for servers that need instant revocation.

use std::{fmt, time::Duration};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{
    AuthContext, AuthError, TokenVerifier, invalid, issuer_endpoint, normalize_issuer, unix_now,
};
use crate::BoxFuture;

/// Settings for [`IntrospectionVerifier`].
#[derive(Clone)]
pub struct IntrospectionConfig {
    endpoint: String,
    issuer: String,
    audience: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    timeout: Duration,
}

impl IntrospectionConfig {
    /// Asks `<issuer>/introspect` about each token, authenticating as
    /// `client_id` with HTTP Basic auth (`client_secret_basic`).
    ///
    /// Active tokens must name `audience` in `aud` and, when they carry `iss`,
    /// name `issuer`.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        let issuer = normalize_issuer(issuer.into());

        Self {
            endpoint: issuer_endpoint(&issuer, "introspect"),
            issuer,
            audience: audience.into(),
            client_id: client_id.into(),
            client_secret: Zeroizing::new(client_secret.into()),
            timeout: Duration::from_secs(5),
        }
    }

    /// Posts to `endpoint` instead of `<issuer>/introspect`.
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Sets the introspection request timeout. Defaults to 5 seconds.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for IntrospectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionConfig")
            .field("endpoint", &self.endpoint)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Verifies each token with the issuer's RFC 7662 introspection endpoint.
///
/// An inactive, expired, or foreign token is [`AuthError::InvalidToken`]. A
/// transport failure or non-success status is [`AuthError::Unavailable`].
#[derive(Debug)]
pub struct IntrospectionVerifier {
    client: reqwest::Client,
    config: IntrospectionConfig,
}

impl IntrospectionVerifier {
    /// Builds the verifier.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot be built.
    pub fn new(config: IntrospectionConfig) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder().timeout(config.timeout).build()?;

        Ok(Self { client, config })
    }
}

#[derive(Deserialize)]
struct Introspection {
    active: bool,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    aud: Option<super::Audience>,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    jti: Option<String>,
    #[serde(default)]
    grant_id: serde_json::Value,
    #[serde(default)]
    exp: Option<u64>,
}

impl TokenVerifier for IntrospectionVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        Box::pin(async move {
            let config = &self.config;
            let unavailable = |error: reqwest::Error| {
                AuthError::Unavailable(format!("introspection failed: {error}"))
            };

            let response = self
                .client
                .post(&config.endpoint)
                .basic_auth(&config.client_id, Some(config.client_secret.as_str()))
                .form(&[("token", token), ("token_type_hint", "access_token")])
                .send()
                .await
                .map_err(unavailable)?;

            if !response.status().is_success() {
                return Err(AuthError::Unavailable(format!(
                    "introspection answered {}",
                    response.status()
                )));
            }

            let body: Introspection = response.json().await.map_err(unavailable)?;

            if !body.active {
                return Err(invalid("token is not active"));
            }
            if body.iss.as_ref().is_some_and(|iss| *iss != config.issuer) {
                return Err(invalid("token is from another issuer"));
            }
            if body.exp.is_some_and(|exp| exp <= unix_now()) {
                return Err(invalid("token expired"));
            }

            let audience = body.aud.map(super::Audience::into_vec).unwrap_or_default();

            if !audience.contains(&config.audience) {
                return Err(invalid("token is for another resource"));
            }

            Ok(AuthContext {
                subject: body.sub.ok_or_else(|| invalid("token has no subject"))?,
                client_id: body.client_id,
                scopes: super::split_scopes(body.scope.as_deref()),
                audience,
                token_id: body.jti,
                grant_id: super::grant_id(body.grant_id),
                expires_at: body.exp,
            })
        })
    }
}

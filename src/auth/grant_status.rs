//! Check issuer grants independently of the access tokens they produced.

use std::{fmt, time::Duration};

use reqwest::{Client, StatusCode, Url, redirect};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::issuer_endpoint;

/// Settings for a single resource's [`GrantStatusClient`].
#[derive(Clone)]
pub struct GrantStatusConfig {
    endpoint: String,
    resource: String,
    secret: Zeroizing<String>,
    timeout: Duration,
}

impl GrantStatusConfig {
    /// Use the issuer's dedicated status secret for this exact resource URI.
    /// The issuer must use HTTPS except on `127.0.0.1` or `[::1]`.
    pub fn new(
        issuer: impl AsRef<str>,
        resource: impl Into<String>,
        secret: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: issuer_endpoint(issuer.as_ref(), "grants/status"),
            resource: resource.into(),
            secret: Zeroizing::new(secret.into()),
            timeout: Duration::from_secs(5),
        }
    }

    /// Set the total request timeout. Defaults to five seconds.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for GrantStatusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantStatusConfig")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// A definitive issuer response for the configured resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    /// The grant is active for this resource.
    Active,
    /// The grant is unknown, expired, revoked or for another resource.
    Inactive,
}

/// The status is unknown. An error never establishes grant inactivity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GrantStatusError {
    /// Invalid issuer, resource or status credential.
    #[error("invalid grant status configuration")]
    Configuration,
    /// A check needs an opaque grant identifier.
    #[error("missing grant identifier")]
    MissingGrantId,
    /// Client construction, a timeout or transport failure prevented a check.
    #[error("grant status unavailable")]
    Unavailable,
    /// Only HTTP 200 carries a decision. Check credentials and binding on
    /// 401/403. Rate limits and server errors can be temporary.
    #[error("grant status endpoint answered {0}")]
    Http(StatusCode),
    /// The issuer response lacked an unambiguous boolean decision.
    #[error("invalid grant status response")]
    InvalidResponse,
}

/// Checks a previously verified [`super::AuthContext::grant_id`] without
/// retaining a user's access token. Each check contacts the issuer.
#[derive(Clone)]
pub struct GrantStatusClient {
    client: Client,
    endpoint: Url,
    resource: String,
    secret: Zeroizing<String>,
}

impl GrantStatusClient {
    /// Builds a client bound to one issuer and resource.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration or HTTP client setup failure.
    pub fn new(config: GrantStatusConfig) -> Result<Self, GrantStatusError> {
        let endpoint = Url::parse(&config.endpoint).map_err(|_| GrantStatusError::Configuration)?;
        let local = endpoint.scheme() == "http"
            && matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]"));

        if (endpoint.scheme() != "https" && !local)
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || config.resource.trim().is_empty()
            || config.secret.is_empty()
            || !config.secret.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(GrantStatusError::Configuration);
        }

        let mut builder = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(config.timeout);
        if local {
            builder = builder.no_proxy();
        }

        Ok(Self {
            client: builder.build().map_err(|_| GrantStatusError::Unavailable)?,
            endpoint,
            resource: config.resource,
            secret: config.secret,
        })
    }

    /// Posts the grant ID and exact resource to `<issuer>/grants/status`.
    ///
    /// # Errors
    ///
    /// Every error leaves the grant's status unknown. Only an explicit
    /// [`GrantStatus::Inactive`] confirms that it cannot serve this resource.
    pub async fn check(&self, grant_id: &str) -> Result<GrantStatus, GrantStatusError> {
        if grant_id.trim().is_empty() {
            return Err(GrantStatusError::MissingGrantId);
        }

        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(self.secret.as_str())
            .form(&[("grant_id", grant_id), ("resource", self.resource.as_str())])
            .send()
            .await
            .map_err(|_| GrantStatusError::Unavailable)?;

        if response.status() != StatusCode::OK {
            return Err(GrantStatusError::Http(response.status()));
        }

        #[derive(Deserialize)]
        struct Decision {
            active: bool,
        }

        let body = response
            .bytes()
            .await
            .map_err(|_| GrantStatusError::Unavailable)?;
        // Serde also accepts positional arrays for structs. Require an object.
        if !body.trim_ascii_start().starts_with(b"{") {
            return Err(GrantStatusError::InvalidResponse);
        }

        let decision: Decision =
            serde_json::from_slice(&body).map_err(|_| GrantStatusError::InvalidResponse)?;
        Ok(if decision.active {
            GrantStatus::Active
        } else {
            GrantStatus::Inactive
        })
    }
}

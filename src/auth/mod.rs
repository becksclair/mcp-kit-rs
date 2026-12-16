//! Stateless OAuth 2.1 resource-server auth for `/mcp`.
//!
//! An external issuer such as [sky-auth](https://auth.heliasar.com) mints the
//! access tokens. This module only verifies them: it serves RFC 9728 protected
//! resource metadata, answers RFC 6750 bearer challenges, and attaches an
//! [`AuthContext`] to each admitted request. It never issues tokens.
//!
//! A bare origin such as `https://auth.example.com/` uses sky-auth's
//! slashless issuer spelling. An issuer with a path is kept exactly as configured.
//!
//! A [`ResourceServer`] maps verifier outcomes to HTTP statuses:
//!
//! - `401` for a missing token, [`AuthError::InvalidToken`], or a subject other than
//!   [`ResourceServer::with_subject`]
//! - `403` with `insufficient_scope` for a missing required scope
//! - `503` for [`AuthError::Unavailable`], so an issuer outage never looks like a bad token
//! - `500` for [`AuthError::Internal`]

mod grant_status;
mod introspection;
mod jwt;
mod static_token;

use std::{fmt, sync::Arc};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};

pub use grant_status::{GrantStatus, GrantStatusClient, GrantStatusConfig, GrantStatusError};
pub use introspection::{IntrospectionConfig, IntrospectionVerifier};
pub use jwt::{DevProfileError, JwtConfig, JwtVerifier};
pub use static_token::StaticTokenVerifier;

use crate::BoxFuture;

/// The verified caller, inserted into the request extensions of each admitted
/// `/mcp` request. rmcp forwards it to tools through
/// `Extension<http::request::Parts>`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthContext {
    /// The resource owner (`sub`).
    pub subject: String,
    /// The OAuth client that obtained the token (`client_id`).
    pub client_id: Option<String>,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Audiences the token was issued for (`aud`).
    pub audience: Vec<String>,
    /// The token's unique ID (`jti`).
    pub token_id: Option<String>,
    /// Opaque issuer grant identity across access-token rotations. Absent for
    /// static credentials and tokens without a usable `grant_id` claim.
    pub grant_id: Option<String>,
    /// Expiry as seconds since the Unix epoch (`exp`).
    pub expires_at: Option<u64>,
}

impl fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthContext")
            .field("subject", &self.subject)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("audience", &self.audience)
            .field("token_id", &self.token_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl AuthContext {
    /// Returns whether the token grants `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|granted| granted == scope)
    }
}

/// Why a token was not admitted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The token is malformed, expired, revoked, or meant for someone else.
    #[error("invalid token: {0}")]
    InvalidToken(String),
    /// The verifier could not reach what it needs, such as the issuer's JWKS.
    #[error("verification unavailable: {0}")]
    Unavailable(String),
    /// The verifier failed in a way that is not the caller's fault.
    #[error("verification failed: {0}")]
    Internal(String),
}

/// Checks a bearer token. Implementations return [`AuthError::InvalidToken`]
/// only when the token itself is at fault.
pub trait TokenVerifier: Send + Sync + 'static {
    /// Verifies `token` and describes its caller.
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>>;
}

impl<T: TokenVerifier + ?Sized> TokenVerifier for Arc<T> {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        (**self).verify(token)
    }
}

/// Tries verifiers in order. It moves to the next verifier only when one
/// answers [`AuthError::InvalidToken`]; any other error stops the chain, so an
/// issuer outage is never retried as a static-key miss.
#[derive(Clone)]
pub struct CompositeVerifier {
    verifiers: Vec<Arc<dyn TokenVerifier>>,
}

impl CompositeVerifier {
    /// Starts the chain with `first`.
    pub fn new(first: impl TokenVerifier) -> Self {
        Self {
            verifiers: vec![Arc::new(first)],
        }
    }

    /// Adds `next`, consulted when every earlier verifier rejects the token as
    /// invalid.
    #[must_use]
    pub fn or(mut self, next: impl TokenVerifier) -> Self {
        self.verifiers.push(Arc::new(next));
        self
    }
}

impl TokenVerifier for CompositeVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        Box::pin(async move {
            let mut rejection = AuthError::InvalidToken("no verifier accepted the token".into());

            for verifier in &self.verifiers {
                match verifier.verify(token).await {
                    Err(error @ AuthError::InvalidToken(_)) => rejection = error,
                    outcome => return outcome,
                }
            }

            Err(rejection)
        })
    }
}

/// Bearer protection for `/mcp`, passed to
/// [`HttpConfig::with_auth`](crate::http::HttpConfig::with_auth).
///
/// The protected resource is `<public_base_url>/mcp`, and its RFC 9728
/// metadata names `issuer` as the only authorization server.
#[derive(Clone)]
pub struct ResourceServer {
    issuer: String,
    verifier: Arc<dyn TokenVerifier>,
    subject: Option<String>,
    scopes_supported: Vec<String>,
    required_scopes: Vec<String>,
    resource_name: Option<String>,
}

impl ResourceServer {
    /// Protects `/mcp` with tokens from `issuer`, such as
    /// `https://auth.heliasar.com`, checked by `verifier`.
    pub fn new(issuer: impl Into<String>, verifier: impl TokenVerifier) -> Self {
        Self {
            issuer: normalize_issuer(issuer.into()),
            verifier: Arc::new(verifier),
            subject: None,
            scopes_supported: Vec::new(),
            required_scopes: Vec::new(),
            resource_name: None,
        }
    }

    /// Admits only tokens whose [`AuthContext::subject`] is exactly `subject`,
    /// whichever verifier admitted them. Other tokens receive the same `401` as
    /// an invalid token.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Requires every token to grant all of `scopes`, whichever verifier
    /// admitted it. Missing scopes receive `403 insufficient_scope`.
    #[must_use]
    pub fn with_required_scopes(
        mut self,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.required_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Lists `scopes_supported` in the metadata. It defaults to the required
    /// scopes.
    #[must_use]
    pub fn with_scopes_supported(
        mut self,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.scopes_supported = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `resource_name` in the metadata.
    #[must_use]
    pub fn with_resource_name(mut self, name: impl Into<String>) -> Self {
        self.resource_name = Some(name.into());
        self
    }

    /// Wraps the routes in `router` with the bearer check, then adds both
    /// public metadata routes.
    pub(crate) fn protect(self, router: Router, origin: &str) -> Router {
        let resource = format!("{origin}/mcp");
        let metadata_url = format!("{origin}/.well-known/oauth-protected-resource/mcp");
        let scopes_supported = if self.scopes_supported.is_empty() {
            &self.required_scopes
        } else {
            &self.scopes_supported
        };

        let mut metadata = json!({
            "resource": resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
        });

        if !scopes_supported.is_empty() {
            metadata["scopes_supported"] = json!(scopes_supported);
        }

        if let Some(name) = &self.resource_name {
            metadata["resource_name"] = json!(name);
        }

        let gate = Arc::new(Gate {
            verifier: self.verifier,
            subject: self.subject,
            required_scopes: self.required_scopes,
            metadata_url,
        });
        let metadata = Arc::new(metadata);

        router
            .route_layer(middleware::from_fn_with_state(gate, require_bearer))
            .route(
                "/.well-known/oauth-protected-resource",
                get({
                    let metadata = metadata.clone();
                    move || metadata_response(metadata)
                }),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(move || metadata_response(metadata)),
            )
    }
}

fn normalize_issuer(mut issuer: String) -> String {
    if let Some(origin) = issuer.strip_suffix('/')
        && let Some((_, authority)) = origin.split_once("://")
        && !authority.contains(['/', '?', '#'])
    {
        issuer.pop();
    }

    issuer
}

fn issuer_endpoint(issuer: &str, path: &str) -> String {
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    format!("{base}/{path}")
}

async fn metadata_response(metadata: Arc<Value>) -> Response {
    ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(metadata)).into_response()
}

struct Gate {
    verifier: Arc<dyn TokenVerifier>,
    subject: Option<String>,
    required_scopes: Vec<String>,
    metadata_url: String,
}

impl Gate {
    async fn verify(&self, token: &str) -> Result<AuthContext, AuthError> {
        let context = self.verifier.verify(token).await?;
        if self
            .subject
            .as_ref()
            .is_some_and(|subject| *subject != context.subject)
        {
            return Err(invalid("subject mismatch"));
        }

        Ok(context)
    }

    fn challenge(&self, status: StatusCode, error: Option<&str>, scope: Option<&str>) -> Response {
        let mut value = format!("Bearer resource_metadata=\"{}\"", self.metadata_url);

        if let Some(error) = error {
            value.push_str(&format!(", error=\"{error}\""));
        }

        if let Some(scope) = scope {
            value.push_str(&format!(", scope=\"{scope}\""));
        }

        let mut response = (
            status,
            Json(json!({"error": error.unwrap_or("unauthorized")})),
        )
            .into_response();

        if let Ok(value) = HeaderValue::from_str(&value) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }

        response
    }
}

/// Admits requests carrying a token that the verifier accepts, that belongs to
/// the expected subject, and that grants every required scope.
async fn require_bearer(
    State(gate): State<Arc<Gate>>,
    mut request: Request,
    next: Next,
) -> Response {
    let verified = match bearer_token(request.headers()) {
        Bearer::Missing => return gate.challenge(StatusCode::UNAUTHORIZED, None, None),
        Bearer::Malformed => {
            return gate.challenge(StatusCode::UNAUTHORIZED, Some("invalid_token"), None);
        }
        Bearer::Token(token) => gate.verify(token).await,
    };

    let context = match verified {
        Ok(context) => context,
        Err(AuthError::InvalidToken(reason)) => {
            tracing::debug!(%reason, "rejected bearer token");
            return gate.challenge(StatusCode::UNAUTHORIZED, Some("invalid_token"), None);
        }
        Err(AuthError::Unavailable(reason)) => {
            tracing::warn!(%reason, "bearer verification unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "5")],
                Json(json!({"error": "temporarily_unavailable"})),
            )
                .into_response();
        }
        Err(AuthError::Internal(reason)) => {
            tracing::error!(%reason, "bearer verification failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "server_error"})),
            )
                .into_response();
        }
    };

    if !gate
        .required_scopes
        .iter()
        .all(|scope| context.has_scope(scope))
    {
        return gate.challenge(
            StatusCode::FORBIDDEN,
            Some("insufficient_scope"),
            Some(&gate.required_scopes.join(" ")),
        );
    }

    request.extensions_mut().insert(context);
    next.run(request).await
}

enum Bearer<'a> {
    Missing,
    Malformed,
    Token(&'a str),
}

/// Reads a single `Authorization: Bearer <b64token>` header (RFC 6750 §2.1).
fn bearer_token(headers: &HeaderMap) -> Bearer<'_> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();

    let Some(value) = values.next() else {
        return Bearer::Missing;
    };
    if values.next().is_some() {
        return Bearer::Malformed;
    }

    let Some((scheme, token)) = value.to_str().ok().and_then(|value| value.split_once(' ')) else {
        return Bearer::Malformed;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Bearer::Missing;
    }

    let b64token = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte);
    if token.is_empty() || !token.bytes().all(b64token) {
        return Bearer::Malformed;
    }

    Bearer::Token(token)
}

fn invalid(reason: impl Into<String>) -> AuthError {
    AuthError::InvalidToken(reason.into())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// An `aud` claim, which RFC 7519 allows as one string or an array.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(audience) => vec![audience],
            Self::Many(audiences) => audiences,
        }
    }
}

fn split_scopes(scope: Option<&str>) -> Vec<String> {
    scope
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect()
}

// An issuer-specific extension must not change token admission.
fn grant_id(value: Value) -> Option<String> {
    match value {
        Value::String(id) if !id.trim().is_empty() => Some(id),
        _ => None,
    }
}

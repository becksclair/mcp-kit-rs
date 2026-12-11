//! JWT access tokens checked against the issuer's cached JWKS.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse},
};
use serde::Deserialize;
use serde_json::Value;
use tokio::{sync::Mutex, time::Instant};

use super::{AuthContext, AuthError, TokenVerifier, invalid, issuer_endpoint, normalize_issuer};
use crate::BoxFuture;

/// Settings for [`JwtVerifier`].
#[derive(Clone, Debug)]
pub struct JwtConfig {
    issuer: String,
    audience: String,
    jwks_uri: String,
    leeway: Duration,
    cache_ttl: Duration,
    min_refresh_interval: Duration,
    fetch_timeout: Duration,
}

impl JwtConfig {
    /// Accepts tokens whose `iss` is `issuer` and whose `aud` includes
    /// `audience`, the protected resource such as
    /// `https://tidal.example.com/mcp`.
    ///
    /// The JWKS defaults to `<issuer>/.well-known/jwks.json`. Only a bare
    /// origin drops its root slash to match sky-auth's `iss` claim.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        let issuer = normalize_issuer(issuer.into());

        Self {
            jwks_uri: issuer_endpoint(&issuer, ".well-known/jwks.json"),
            issuer,
            audience: audience.into(),
            leeway: Duration::from_secs(30),
            cache_ttl: Duration::from_secs(600),
            min_refresh_interval: Duration::from_secs(30),
            fetch_timeout: Duration::from_secs(5),
        }
    }

    /// Fetches keys from `uri` instead of the issuer's default JWKS path.
    #[must_use]
    pub fn with_jwks_uri(mut self, uri: impl Into<String>) -> Self {
        self.jwks_uri = uri.into();
        self
    }

    /// Sets the clock skew allowed on `exp` and `nbf`. Defaults to 30 seconds.
    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Sets how long fetched keys stay fresh. Defaults to 10 minutes.
    #[must_use]
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Sets the shortest gap between JWKS fetches. Tokens naming an unknown
    /// `kid` inside the gap are rejected without contacting the issuer, so
    /// forged key IDs cannot flood it. Defaults to 30 seconds.
    #[must_use]
    pub fn with_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    /// Sets the JWKS request timeout. Defaults to 5 seconds.
    #[must_use]
    pub fn with_fetch_timeout(mut self, timeout: Duration) -> Self {
        self.fetch_timeout = timeout;
        self
    }
}

/// Verifies `EdDSA` (Ed25519) and `RS256` JWT access tokens against the
/// issuer's JWKS.
///
/// Each token must carry a `kid`, a `sub`, the configured `iss`, an `aud`
/// containing the configured audience, and an unexpired `exp`. A token with
/// `nbf` must be valid already. The algorithm comes from the key, never from
/// the token header alone.
///
/// Concurrent misses share one JWKS fetch. A failed fetch keeps serving the
/// last good keys; with no keys at all, verification answers
/// [`AuthError::Unavailable`].
pub struct JwtVerifier {
    issuer: String,
    audience: String,
    leeway: Duration,
    keys: JwksCache,
}

impl JwtVerifier {
    /// Builds the verifier. No request is made until the first token arrives.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot be built.
    pub fn new(config: JwtConfig) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .timeout(config.fetch_timeout)
            .build()?;

        Ok(Self {
            issuer: config.issuer,
            audience: config.audience,
            leeway: config.leeway,
            keys: JwksCache {
                client,
                uri: config.jwks_uri,
                ttl: config.cache_ttl,
                min_refresh_interval: config.min_refresh_interval,
                snapshot: RwLock::new(None),
                refresh: Mutex::new(RefreshState::default()),
            },
        })
    }

    fn validation(&self, algorithm: Algorithm) -> Validation {
        let mut validation = Validation::new(algorithm);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = self.leeway.as_secs();
        validation.validate_nbf = true;
        validation
    }
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("jwks_uri", &self.keys.uri)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Claims {
    // A string, so an `iss` array is rejected even when it lists the issuer.
    #[allow(dead_code)]
    iss: String,
    sub: String,
    aud: super::Audience,
    exp: u64,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    jti: Option<String>,
}

impl TokenVerifier for JwtVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        Box::pin(async move {
            // Read the header first so opaque tokens fail fast, without a JWKS
            // fetch, and a composite verifier can try its next verifier.
            let header = decode_header(token).map_err(|_| invalid("not a JWT"))?;

            if !matches!(header.alg, Algorithm::EdDSA | Algorithm::RS256) {
                return Err(invalid(format!("unsupported JWT alg {:?}", header.alg)));
            }

            let kid = header.kid.ok_or_else(|| invalid("JWT has no kid"))?;
            let key = self.keys.key(&kid).await?;

            if key.algorithm != header.alg {
                return Err(invalid("JWT alg does not match its key"));
            }

            let claims = decode::<Claims>(token, &key.decoding, &self.validation(key.algorithm))
                .map_err(|error| invalid(format!("JWT rejected: {error}")))?
                .claims;

            Ok(AuthContext {
                subject: claims.sub,
                client_id: claims.client_id,
                scopes: super::split_scopes(claims.scope.as_deref()),
                audience: claims.aud.into_vec(),
                token_id: claims.jti,
                expires_at: Some(claims.exp),
            })
        })
    }
}

struct VerificationKey {
    algorithm: Algorithm,
    decoding: DecodingKey,
}

type KeySet = HashMap<String, Arc<VerificationKey>>;

#[derive(Clone)]
struct Snapshot {
    keys: Arc<KeySet>,
    fetched_at: Instant,
    generation: u64,
}

#[derive(Default)]
struct RefreshState {
    last_attempt: Option<Instant>,
    last_failed: bool,
}

struct JwksCache {
    client: reqwest::Client,
    uri: String,
    ttl: Duration,
    min_refresh_interval: Duration,
    snapshot: RwLock<Option<Snapshot>>,
    refresh: Mutex<RefreshState>,
}

impl JwksCache {
    fn current(&self) -> Option<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the key for `kid`, refreshing the JWKS when the key is unknown
    /// or the cache is stale, at most once per refresh interval.
    async fn key(&self, kid: &str) -> Result<Arc<VerificationKey>, AuthError> {
        let seen = self.current();

        if let Some(snapshot) = &seen
            && snapshot.fetched_at.elapsed() < self.ttl
            && let Some(key) = snapshot.keys.get(kid)
        {
            return Ok(key.clone());
        }

        let seen_generation = seen.map(|snapshot| snapshot.generation);
        let mut state = self.refresh.lock().await;
        let latest = self.current();
        let cached = latest
            .as_ref()
            .and_then(|snapshot| snapshot.keys.get(kid).cloned());

        // Another request refreshed the keys while this one waited.
        if latest.as_ref().map(|snapshot| snapshot.generation) != seen_generation {
            return cached.ok_or_else(|| invalid("unknown signing key"));
        }

        if state
            .last_attempt
            .is_some_and(|attempt| attempt.elapsed() < self.min_refresh_interval)
        {
            return match cached {
                Some(key) => Ok(key),
                None if latest.is_some() && !state.last_failed => {
                    Err(invalid("unknown signing key"))
                }
                None => Err(AuthError::Unavailable("issuer JWKS is unavailable".into())),
            };
        }

        state.last_attempt = Some(Instant::now());

        match self.fetch().await {
            Ok(keys) => {
                state.last_failed = false;
                let found = keys.get(kid).cloned();
                *self
                    .snapshot
                    .write()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Snapshot {
                    keys: Arc::new(keys),
                    fetched_at: Instant::now(),
                    generation: latest.map_or(1, |snapshot| snapshot.generation + 1),
                });
                found.ok_or_else(|| invalid("unknown signing key"))
            }
            Err(reason) => {
                state.last_failed = true;
                tracing::warn!(%reason, uri = %self.uri, "JWKS refresh failed");
                cached.ok_or(AuthError::Unavailable(reason))
            }
        }
    }

    async fn fetch(&self) -> Result<KeySet, String> {
        #[derive(Deserialize)]
        struct Document {
            keys: Vec<Value>,
        }

        let response = self
            .client
            .get(&self.uri)
            .send()
            .await
            .map_err(|error| format!("JWKS request failed: {error}"))?;

        if !response.status().is_success() {
            return Err(format!("JWKS answered {}", response.status()));
        }

        let document: Document = response
            .json()
            .await
            .map_err(|error| format!("JWKS is not valid JSON: {error}"))?;

        Ok(document
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
            .filter_map(usable_key)
            .collect())
    }
}

/// Keeps signing keys this verifier supports: Ed25519 `OKP` keys for `EdDSA`
/// and `RSA` keys for `RS256`. Others, such as symmetric `oct` keys, are
/// skipped so a JWKS can never introduce an HMAC key.
fn usable_key(jwk: Jwk) -> Option<(String, Arc<VerificationKey>)> {
    let algorithm = match &jwk.algorithm {
        AlgorithmParameters::OctetKeyPair(params) if params.curve == EllipticCurve::Ed25519 => {
            Algorithm::EdDSA
        }
        AlgorithmParameters::RSA(_) => Algorithm::RS256,
        _ => return None,
    };

    let declared = match jwk.common.key_algorithm {
        None => Some(algorithm),
        Some(KeyAlgorithm::EdDSA) => Some(Algorithm::EdDSA),
        Some(KeyAlgorithm::RS256) => Some(Algorithm::RS256),
        Some(_) => None,
    };

    if declared != Some(algorithm)
        || !matches!(
            jwk.common.public_key_use,
            None | Some(PublicKeyUse::Signature)
        )
    {
        return None;
    }

    let kid = jwk.common.key_id.clone()?;
    let decoding = DecodingKey::from_jwk(&jwk).ok()?;

    Some((
        kid,
        Arc::new(VerificationKey {
            algorithm,
            decoding,
        }),
    ))
}

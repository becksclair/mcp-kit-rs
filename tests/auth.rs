//! End-to-end resource-server tests against a local mock issuer.
//!
//! The PEM files in `tests/fixtures` are throwaway keys generated for these
//! tests only.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json, Router,
    extract::State,
    http::{HeaderMap, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header, encode,
    jwk::{Jwk, PublicKeyUse, ThumbprintHash},
};
use mcp_kit::{
    BoxFuture,
    auth::{
        AuthContext, AuthError, CompositeVerifier, IntrospectionConfig, IntrospectionVerifier,
        JwtConfig, JwtVerifier, ResourceServer, StaticTokenVerifier, TokenVerifier,
    },
    http::{self, HttpConfig},
};
use reqwest::{Client, StatusCode, header};
use rmcp::{
    ServerHandler,
    handler::server::tool::Extension,
    model::{ProtocolVersion, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const PUBLIC_BASE_URL: &str = "https://mcp.example.com";
const RESOURCE: &str = "https://mcp.example.com/mcp";
const METADATA_URL: &str = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
const INTROSPECTION_BASIC: &str = "Basic bWNwLWNsaWVudDpzM2NyZXQ=";

#[derive(Clone)]
struct Whoami;

#[tool_router]
impl Whoami {
    #[tool(description = "Describe the authenticated caller")]
    async fn whoami(&self, Extension(parts): Extension<Parts>) -> String {
        let context = parts
            .extensions
            .get::<AuthContext>()
            .expect("the bearer gate attaches an AuthContext");

        json!({
            "subject": context.subject,
            "client_id": context.client_id,
            "scopes": context.scopes,
            "audience": context.audience,
            "token_id": context.token_id,
            "expires_at": context.expires_at,
        })
        .to_string()
    }
}

#[tool_handler]
impl ServerHandler for Whoami {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

/// A mock authorization server serving a mutable JWKS and an introspection
/// endpoint.
#[derive(Clone, Default)]
struct Issuer {
    jwks: Arc<Mutex<Vec<Value>>>,
    jwks_hits: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
    introspection: Arc<Mutex<HashMap<String, Value>>>,
}

impl Issuer {
    async fn start(&self) -> String {
        self.start_at("").await
    }

    async fn start_at(&self, path: &str) -> String {
        let app = Router::new()
            .route(&format!("{path}/.well-known/jwks.json"), get(serve_jwks))
            .route(&format!("{path}/introspect"), post(introspect))
            .with_state(self.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}{path}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        base
    }

    fn publish(&self, signers: &[&Signer]) {
        *self.jwks.lock().unwrap() = signers.iter().map(|signer| signer.jwk.clone()).collect();
    }

    fn hits(&self) -> usize {
        self.jwks_hits.load(Ordering::SeqCst)
    }
}

async fn serve_jwks(State(issuer): State<Issuer>) -> Response {
    issuer.jwks_hits.fetch_add(1, Ordering::SeqCst);

    if issuer.down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    Json(json!({"keys": *issuer.jwks.lock().unwrap()})).into_response()
}

async fn introspect(
    State(issuer): State<Issuer>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if issuer.down.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if headers
        .get(header::AUTHORIZATION)
        .map(|value| value.as_bytes())
        != Some(INTROSPECTION_BASIC.as_bytes())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let answer = issuer
        .introspection
        .lock()
        .unwrap()
        .get(&form["token"])
        .cloned()
        .unwrap_or_else(|| json!({"active": false}));
    Json(answer).into_response()
}

/// A token signer whose public half is published as an RFC 7638 `kid` JWK, the
/// way sky-auth publishes its Ed25519 key.
struct Signer {
    algorithm: Algorithm,
    key: EncodingKey,
    kid: String,
    jwk: Value,
}

impl Signer {
    fn ed25519(pem: &[u8]) -> Self {
        Self::new(Algorithm::EdDSA, EncodingKey::from_ed_pem(pem).unwrap())
    }

    fn rsa() -> Self {
        Self::new(
            Algorithm::RS256,
            EncodingKey::from_rsa_pem(include_bytes!("fixtures/rsa.pem")).unwrap(),
        )
    }

    fn new(algorithm: Algorithm, key: EncodingKey) -> Self {
        let mut jwk = Jwk::from_encoding_key(&key, algorithm).unwrap();
        let kid = jwk.thumbprint(ThumbprintHash::SHA256).unwrap();
        jwk.common.key_id = Some(kid.clone());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);

        Self {
            algorithm,
            key,
            kid,
            jwk: serde_json::to_value(jwk).unwrap(),
        }
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_with_kid(claims, &self.kid)
    }

    fn sign_with_kid(&self, claims: &Value, kid: &str) -> String {
        let mut header = Header::new(self.algorithm);
        header.kid = Some(kid.to_owned());
        header.typ = Some("at+jwt".into());

        encode(&header, claims, &self.key).unwrap()
    }
}

fn current_key() -> Signer {
    Signer::ed25519(include_bytes!("fixtures/ed25519-current.pem"))
}

fn next_key() -> Signer {
    Signer::ed25519(include_bytes!("fixtures/ed25519-next.pem"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Claims shaped like a sky-auth access token.
fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer,
        "sub": "owner",
        "aud": RESOURCE,
        "client_id": "claude",
        "scope": "mcp:read mcp:write",
        "jti": "token-1",
        "iat": now(),
        "exp": now() + 300,
    })
}

fn with(mut claims: Value, key: &str, value: Value) -> Value {
    claims[key] = value;
    claims
}

fn jwt_config(issuer: &str) -> JwtConfig {
    JwtConfig::new(format!("{issuer}/"), RESOURCE)
}

/// Starts a protected MCP server and returns its base URL.
async fn start_protected(issuer: &str, verifier: impl TokenVerifier) -> String {
    let auth = ResourceServer::new(issuer, verifier)
        .with_required_scopes(["mcp:read"])
        .with_scopes_supported(["mcp:read", "mcp:write"])
        .with_resource_name("Test MCP");
    let config = HttpConfig::new("protected-mcp", "1.0.0")
        .unwrap()
        .with_public_base_url(PUBLIC_BASE_URL)
        .unwrap()
        .with_auth(auth)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(http::serve(
        listener,
        http::router(config, || Ok(Whoami)),
        CancellationToken::new(),
        http::DEFAULT_DRAIN_TIMEOUT,
    ));

    base
}

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

struct Answer {
    status: StatusCode,
    challenge: Option<String>,
    body: Value,
}

impl Answer {
    fn caller(&self) -> Value {
        let text = self.body["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no tool result in {}", self.body));

        serde_json::from_str(text).unwrap()
    }
}

async fn whoami(client: &Client, base: &str, token: Option<&str>) -> Answer {
    let mut request = client
        .post(format!("{base}/mcp"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(
            "mcp-protocol-version",
            ProtocolVersion::LATEST_WITH_INITIALIZE.as_str(),
        )
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "whoami", "arguments": {}}
        }));

    if let Some(token) = token {
        request = request.bearer_auth(token);
    }

    let response = request.send().await.unwrap();
    let status = response.status();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|value| value.to_str().unwrap().to_owned());
    let body = response.json().await.unwrap_or(Value::Null);

    Answer {
        status,
        challenge,
        body,
    }
}

fn invalid_token_challenge() -> String {
    format!("Bearer resource_metadata=\"{METADATA_URL}\", error=\"invalid_token\"")
}

#[tokio::test]
async fn admits_eddsa_and_rs256_tokens_and_exposes_auth_context_to_tools() {
    let issuer = Issuer::default();
    let ed25519 = current_key();
    let rsa = Signer::rsa();
    issuer.publish(&[&ed25519, &rsa]);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();

    let eddsa = whoami(&client, &base, Some(&ed25519.sign(&claims(&issuer_url)))).await;

    assert_eq!(eddsa.status, StatusCode::OK, "{}", eddsa.body);
    let caller = eddsa.caller();

    assert_eq!(caller["subject"], "owner");
    assert_eq!(caller["client_id"], "claude");
    assert_eq!(caller["scopes"], json!(["mcp:read", "mcp:write"]));
    assert_eq!(caller["audience"], json!([RESOURCE]));
    assert_eq!(caller["token_id"], "token-1");
    assert!(caller["expires_at"].as_u64().unwrap() > now());

    let array_audience = with(
        claims(&issuer_url),
        "aud",
        json!(["https://other.example.com/mcp", RESOURCE]),
    );
    let rs256 = whoami(&client, &base, Some(&rsa.sign(&array_audience))).await;

    assert_eq!(rs256.status, StatusCode::OK, "{}", rs256.body);
    assert_eq!(
        rs256.caller()["audience"],
        json!(["https://other.example.com/mcp", RESOURCE])
    );
}

#[tokio::test]
async fn jwt_preserves_path_issuer() {
    let issuer = Issuer::default();
    let key = current_key();
    issuer.publish(&[&key]);
    let tenant = issuer.start_at("/tenant").await;
    let configured = format!("{tenant}/");
    let verifier = JwtVerifier::new(JwtConfig::new(&configured, RESOURCE)).unwrap();

    let accepted = verifier
        .verify(&key.sign(&claims(&configured)))
        .await
        .unwrap();
    let rejected = verifier.verify(&key.sign(&claims(&tenant))).await;

    assert_eq!(accepted.subject, "owner");
    assert!(matches!(rejected, Err(AuthError::InvalidToken(_))));
}

#[tokio::test]
async fn rejects_missing_expired_foreign_and_forged_tokens_with_401() {
    let issuer = Issuer::default();
    let ed25519 = current_key();
    let rsa = Signer::rsa();
    issuer.publish(&[&ed25519, &rsa]);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();

    let missing = whoami(&client, &base, None).await;

    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing.challenge.as_deref(),
        Some(format!("Bearer resource_metadata=\"{METADATA_URL}\"").as_str())
    );
    assert_eq!(missing.body, json!({"error": "unauthorized"}));

    let valid = claims(&issuer_url);
    let unsigned = {
        let token = ed25519.sign(&valid);
        let (signed, _) = token.rsplit_once('.').unwrap();
        format!("{signed}.AAAA")
    };
    let rejected = [
        (
            "expired",
            ed25519.sign(&with(valid.clone(), "exp", json!(now() - 120))),
        ),
        (
            "not yet valid",
            ed25519.sign(&with(valid.clone(), "nbf", json!(now() + 600))),
        ),
        (
            "wrong audience",
            ed25519.sign(&with(
                valid.clone(),
                "aud",
                json!("https://other.example.com/mcp"),
            )),
        ),
        (
            "wrong issuer",
            ed25519.sign(&with(
                valid.clone(),
                "iss",
                json!("https://evil.example.com"),
            )),
        ),
        (
            "issuer array",
            ed25519.sign(&with(valid.clone(), "iss", json!([issuer_url]))),
        ),
        (
            "issuer with trailing slash",
            ed25519.sign(&with(valid.clone(), "iss", json!(format!("{issuer_url}/")))),
        ),
        ("bad signature", unsigned),
        (
            "RS256 token naming the Ed25519 key",
            rsa.sign_with_kid(&valid, &ed25519.kid),
        ),
        ("opaque", "not-a-jwt".to_owned()),
    ];

    for (case, token) in rejected {
        let answer = whoami(&client, &base, Some(&token)).await;

        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(
            answer.challenge.as_deref(),
            Some(invalid_token_challenge().as_str()),
            "{case}"
        );
        assert_eq!(answer.body, json!({"error": "invalid_token"}), "{case}");
    }
}

#[tokio::test]
async fn rejects_tokens_without_required_scope_with_403() {
    let issuer = Issuer::default();
    let ed25519 = current_key();
    issuer.publish(&[&ed25519]);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let token = ed25519.sign(&with(claims(&issuer_url), "scope", json!("mcp:write")));

    let answer = whoami(&client(), &base, Some(&token)).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(
        answer.challenge.as_deref(),
        Some(
            format!(
                "Bearer resource_metadata=\"{METADATA_URL}\", error=\"insufficient_scope\", \
                 scope=\"mcp:read\""
            )
            .as_str()
        )
    );
    assert_eq!(answer.body, json!({"error": "insufficient_scope"}));
}

#[tokio::test]
async fn serves_rfc9728_metadata_on_both_paths_without_a_token() {
    let base = start_protected("https://auth.example.com/", StaticTokenVerifier::new()).await;
    let client = client();

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let response = client.get(format!("{base}{path}")).send().await.unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({
                "resource": RESOURCE,
                "authorization_servers": ["https://auth.example.com"],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:read", "mcp:write"],
                "resource_name": "Test MCP",
            }),
            "{path}"
        );
    }

    let health = client.get(format!("{base}/healthz")).send().await.unwrap();

    assert_eq!(health.status(), StatusCode::OK);
}

#[tokio::test]
async fn protected_router_does_not_expose_an_authorization_server() {
    let base = start_protected("https://auth.example.com", StaticTokenVerifier::new()).await;
    let client = client();

    let discovery = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap();
    let token = client.post(format!("{base}/token")).send().await.unwrap();

    assert_eq!(discovery.status(), StatusCode::NOT_FOUND);
    assert_eq!(token.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metadata_preserves_path_issuer() {
    let issuer = "https://auth.example.com/tenant/";
    let base = start_protected(issuer, StaticTokenVerifier::new()).await;
    let metadata = client()
        .get(format!("{base}/.well-known/oauth-protected-resource/mcp"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();

    assert_eq!(metadata["authorization_servers"], json!([issuer]));
}

#[tokio::test]
async fn refreshes_once_for_concurrent_misses_and_on_key_rotation() {
    let issuer = Issuer::default();
    let current = current_key();
    let next = next_key();
    issuer.publish(&[&current]);
    let issuer_url = issuer.start().await;
    let verifier =
        JwtVerifier::new(jwt_config(&issuer_url).with_min_refresh_interval(Duration::ZERO))
            .unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();
    let token = current.sign(&claims(&issuer_url));

    let cold_start: Vec<_> = (0..8)
        .map(|_| {
            let client = client.clone();
            let base = base.clone();
            let token = token.clone();
            tokio::spawn(async move { whoami(&client, &base, Some(&token)).await.status })
        })
        .collect();

    for request in cold_start {
        assert_eq!(request.await.unwrap(), StatusCode::OK);
    }

    assert_eq!(issuer.hits(), 1, "concurrent cold misses share one fetch");

    issuer.publish(&[&current, &next]);
    let rotated = whoami(&client, &base, Some(&next.sign(&claims(&issuer_url)))).await;

    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert_eq!(issuer.hits(), 2, "an unknown kid refreshes the JWKS");
}

#[tokio::test]
async fn throttles_jwks_refreshes_for_forged_kids() {
    let issuer = Issuer::default();
    let current = current_key();
    issuer.publish(&[&current]);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();

    let warm = whoami(&client, &base, Some(&current.sign(&claims(&issuer_url)))).await;

    assert_eq!(warm.status, StatusCode::OK);

    for attempt in 0..20 {
        let forged = current.sign_with_kid(&claims(&issuer_url), &format!("forged-{attempt}"));
        let answer = whoami(&client, &base, Some(&forged)).await;

        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{attempt}");
    }

    assert_eq!(
        issuer.hits(),
        1,
        "forged kids inside the interval never reach the issuer"
    );
}

#[tokio::test]
async fn answers_503_while_the_jwks_is_unreachable_and_recovers() {
    let issuer = Issuer::default();
    let current = current_key();
    issuer.publish(&[&current]);
    issuer.down.store(true, Ordering::SeqCst);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(
        jwt_config(&issuer_url)
            .with_min_refresh_interval(Duration::ZERO)
            .with_cache_ttl(Duration::ZERO),
    )
    .unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();
    let token = current.sign(&claims(&issuer_url));

    let cold = whoami(&client, &base, Some(&token)).await;

    assert_eq!(cold.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(cold.challenge.is_none());
    assert_eq!(cold.body, json!({"error": "temporarily_unavailable"}));

    issuer.down.store(false, Ordering::SeqCst);
    let recovered = whoami(&client, &base, Some(&token)).await;

    assert_eq!(recovered.status, StatusCode::OK);

    issuer.down.store(true, Ordering::SeqCst);
    let stale = whoami(&client, &base, Some(&token)).await;

    assert_eq!(
        stale.status,
        StatusCode::OK,
        "a failed refresh keeps the last good keys"
    );
}

#[tokio::test]
async fn throttles_retries_against_a_cold_unreachable_jwks() {
    let issuer = Issuer::default();
    let current = current_key();
    issuer.down.store(true, Ordering::SeqCst);
    let issuer_url = issuer.start().await;
    let verifier = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();

    for _ in 0..5 {
        let answer = whoami(&client, &base, Some(&current.sign(&claims(&issuer_url)))).await;

        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    assert_eq!(issuer.hits(), 1);
}

/// A verifier that always fails the same way.
struct Fails(AuthError);

impl TokenVerifier for Fails {
    fn verify<'a>(&'a self, _token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        Box::pin(std::future::ready(Err(self.0.clone())))
    }
}

fn static_tokens() -> StaticTokenVerifier {
    StaticTokenVerifier::new().with_token(
        "mcpk_script",
        AuthContext {
            subject: "script".into(),
            scopes: vec!["mcp:read".into()],
            ..AuthContext::default()
        },
    )
}

#[tokio::test]
async fn composite_falls_through_only_on_invalid_token() {
    let client = client();
    let cases = [
        (AuthError::InvalidToken("not mine".into()), StatusCode::OK),
        (
            AuthError::Unavailable("issuer down".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            AuthError::Internal("bug".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];

    for (first, expected) in cases {
        let verifier = CompositeVerifier::new(Fails(first.clone())).or(static_tokens());
        let base = start_protected("https://auth.example.com", verifier).await;

        let answer = whoami(&client, &base, Some("mcpk_script")).await;

        assert_eq!(answer.status, expected, "{first:?}");
    }

    let verifier =
        CompositeVerifier::new(Fails(AuthError::InvalidToken("no".into()))).or(static_tokens());
    let base = start_protected("https://auth.example.com", verifier).await;

    let unknown = whoami(&client, &base, Some("mcpk_unknown")).await;

    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn composite_reaches_static_tokens_while_the_jwks_is_down() {
    let issuer = Issuer::default();
    let current = current_key();
    issuer.down.store(true, Ordering::SeqCst);
    let issuer_url = issuer.start().await;
    let jwt = JwtVerifier::new(jwt_config(&issuer_url)).unwrap();
    let base = start_protected(&issuer_url, CompositeVerifier::new(jwt).or(static_tokens())).await;
    let client = client();

    let script = whoami(&client, &base, Some("mcpk_script")).await;

    assert_eq!(script.status, StatusCode::OK);
    assert_eq!(script.caller()["subject"], "script");
    assert_eq!(
        issuer.hits(),
        0,
        "an opaque token never triggers a JWKS fetch"
    );

    let jwt = whoami(&client, &base, Some(&current.sign(&claims(&issuer_url)))).await;

    assert_eq!(jwt.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn introspection_admits_active_tokens_for_this_resource() {
    let issuer = Issuer::default();
    let issuer_url = issuer.start().await;
    let active = json!({
        "active": true,
        "iss": issuer_url,
        "sub": "owner",
        "aud": RESOURCE,
        "client_id": "claude",
        "scope": "mcp:read",
        "jti": "token-2",
        "exp": now() + 300,
    });
    issuer.introspection.lock().unwrap().extend([
        ("active".to_owned(), active.clone()),
        ("revoked".to_owned(), json!({"active": false})),
        (
            "foreign".to_owned(),
            with(
                active.clone(),
                "aud",
                json!("https://other.example.com/mcp"),
            ),
        ),
        (
            "expired".to_owned(),
            with(active.clone(), "exp", json!(now() - 1)),
        ),
    ]);
    let config = IntrospectionConfig::new(&issuer_url, RESOURCE, "mcp-client", "s3cret");
    let verifier = IntrospectionVerifier::new(config).unwrap();
    let base = start_protected(&issuer_url, verifier).await;
    let client = client();

    let admitted = whoami(&client, &base, Some("active")).await;

    assert_eq!(admitted.status, StatusCode::OK, "{}", admitted.body);
    assert_eq!(admitted.caller()["subject"], "owner");
    assert_eq!(admitted.caller()["token_id"], "token-2");

    for token in ["revoked", "foreign", "expired", "unknown"] {
        let answer = whoami(&client, &base, Some(token)).await;

        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{token}");
    }

    issuer.down.store(true, Ordering::SeqCst);
    let outage = whoami(&client, &base, Some("active")).await;

    assert_eq!(outage.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn introspection_preserves_path_issuer() {
    let issuer = Issuer::default();
    let tenant = issuer.start_at("/tenant").await;
    let configured = format!("{tenant}/");
    let active = with(claims(&configured), "active", json!(true));
    issuer.introspection.lock().unwrap().extend([
        ("exact".to_owned(), active.clone()),
        (
            "missing-slash".to_owned(),
            with(active, "iss", json!(tenant)),
        ),
    ]);
    let config = IntrospectionConfig::new(&configured, RESOURCE, "mcp-client", "s3cret");
    let verifier = IntrospectionVerifier::new(config).unwrap();

    let accepted = verifier.verify("exact").await.unwrap();
    let rejected = verifier.verify("missing-slash").await;

    assert_eq!(accepted.subject, "owner");
    assert!(matches!(rejected, Err(AuthError::InvalidToken(_))));
}

#[tokio::test]
async fn introspection_with_rejected_client_credentials_is_unavailable() {
    let issuer = Issuer::default();
    let issuer_url = issuer.start().await;
    let config = IntrospectionConfig::new(&issuer_url, RESOURCE, "mcp-client", "wrong");
    let verifier = IntrospectionVerifier::new(config).unwrap();
    let base = start_protected(&issuer_url, verifier).await;

    let answer = whoami(&client(), &base, Some("active")).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

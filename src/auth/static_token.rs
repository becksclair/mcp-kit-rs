//! Long-lived bearer tokens compared by SHA-256 digest in constant time.

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{AuthContext, AuthError, TokenVerifier, invalid};
use crate::BoxFuture;

/// Accepts a fixed set of bearer tokens, such as keys for scripts that cannot
/// run an OAuth flow.
///
/// Only SHA-256 digests are kept. Each check compares the presented token's
/// digest with every stored digest in constant time, and the plaintext passed
/// to [`Self::with_token`] is zeroized once hashed.
#[derive(Clone, Default)]
pub struct StaticTokenVerifier {
    tokens: Vec<([u8; 32], AuthContext)>,
}

impl StaticTokenVerifier {
    /// Creates a verifier that accepts no tokens.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts `token` as the caller described by `context`.
    /// A static credential never inherits an issuer grant from the context.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>, mut context: AuthContext) -> Self {
        context.grant_id = None;
        let token = Zeroizing::new(token.into());
        self.tokens.push((digest(&token), context));
        self
    }
}

impl fmt::Debug for StaticTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenVerifier")
            .field("tokens", &self.tokens.len())
            .finish()
    }
}

impl TokenVerifier for StaticTokenVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthContext, AuthError>> {
        let presented = digest(token);
        let mut matched = None;

        for (stored, context) in &self.tokens {
            if bool::from(stored.ct_eq(&presented)) {
                matched = Some(context);
            }
        }

        let outcome = matched
            .cloned()
            .ok_or_else(|| invalid("unknown static token"));
        Box::pin(std::future::ready(outcome))
    }
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

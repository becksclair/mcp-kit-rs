//! Building blocks for MCP resource servers, stateless by default.
//!
//! Each module sits behind a Cargo feature: `http` and `auth` are on by
//! default, and `widget` and `events` are opt-in.

#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "events")]
pub mod events;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "widget")]
pub mod widget;

/// A boxed future returned by the object-safe async traits in this crate.
#[cfg(any(feature = "auth", feature = "events"))]
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

//! Host MCP Apps and ChatGPT widgets: `ui://` resource metadata with a shared
//! CSP, and a static asset router that keeps cached widget cards loading
//! across deploys.
//!
//! ```
//! use std::{borrow::Cow, collections::HashMap};
//!
//! use mcp_kit::{http::HttpConfig, widget::{WidgetAssets, WidgetCsp}};
//!
//! let csp = WidgetCsp::new("https://tidal.example.com")?;
//! let html = r#"<script type="module" src="https://tidal.example.com/ui/assets/index-Ab12Cd34.js"></script>"#;
//! let resource = mcp_kit::widget::ui_resource("ui://widget/player.html", html, &csp)?;
//!
//! let files: HashMap<&'static str, &'static [u8]> =
//!     HashMap::from([("assets/index-Ab12Cd34.js", &b"export {}"[..])]);
//! let assets = WidgetAssets::new(files, ["assets/index-Ab12Cd34.js"]);
//! let config = HttpConfig::new("tidal", "1.0.0")?.merge(assets.router("/ui"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::{borrow::Cow, cmp::Reverse, collections::HashMap, sync::Arc};

use axum::{
    Router,
    extract::{Path, State},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::model::{MetaObject, ResourceContents};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// MIME type of an MCP Apps HTML resource.
pub const MIME_TYPE: &str = "text/html;profile=mcp-app";

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const REVALIDATE: &str = "no-cache";

/// Invalid widget configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WidgetError {
    #[error("public base URL must be an absolute http(s) URL")]
    InvalidPublicBaseUrl,
    #[error("widget resource URI must start with ui://")]
    NotUiUri,
}

/// The origins a widget may load from and connect to, published both as MCP
/// Apps `ui` metadata and as ChatGPT `openai/widget*` metadata.
#[derive(Clone, Debug)]
pub struct WidgetCsp {
    origin: String,
    connect_domains: Vec<String>,
    resource_domains: Vec<String>,
    prefers_border: bool,
}

impl WidgetCsp {
    /// Allows the origin of `public_base_url` for both connections and
    /// resources.
    ///
    /// # Errors
    ///
    /// Returns an error unless `public_base_url` is an absolute `http` or
    /// `https` URL.
    pub fn new(public_base_url: &str) -> Result<Self, WidgetError> {
        let uri: Uri = public_base_url
            .parse()
            .map_err(|_| WidgetError::InvalidPublicBaseUrl)?;
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return Err(WidgetError::InvalidPublicBaseUrl);
        };

        if !matches!(scheme, "http" | "https") {
            return Err(WidgetError::InvalidPublicBaseUrl);
        }

        let origin = format!("{scheme}://{}", authority.as_str().to_ascii_lowercase());

        Ok(Self {
            connect_domains: vec![origin.clone()],
            resource_domains: vec![origin.clone()],
            origin,
            prefers_border: false,
        })
    }

    /// Lets the widget fetch from `domain`.
    #[must_use]
    pub fn with_connect_domain(mut self, domain: impl Into<String>) -> Self {
        push_unique(&mut self.connect_domains, domain.into());
        self
    }

    /// Lets the widget load scripts, styles, images, and fonts from `domain`.
    #[must_use]
    pub fn with_resource_domain(mut self, domain: impl Into<String>) -> Self {
        push_unique(&mut self.resource_domains, domain.into());
        self
    }

    /// Asks the host to draw a border around the widget. Defaults to `false`.
    #[must_use]
    pub fn with_prefers_border(mut self, prefers_border: bool) -> Self {
        self.prefers_border = prefers_border;
        self
    }

    /// Returns the `_meta` map for a widget resource.
    #[must_use]
    pub fn resource_meta(&self) -> Map<String, Value> {
        let meta = json!({
            "ui": {
                "csp": {
                    "connectDomains": self.connect_domains,
                    "resourceDomains": self.resource_domains,
                },
                "domain": self.origin,
                "prefersBorder": self.prefers_border,
            },
            "openai/widgetCSP": {
                "connect_domains": self.connect_domains,
                "resource_domains": self.resource_domains,
            },
            "openai/widgetDomain": self.origin,
            "openai/widgetPrefersBorder": self.prefers_border,
        });

        let Value::Object(meta) = meta else {
            unreachable!("json! object literal")
        };

        meta
    }
}

fn push_unique(domains: &mut Vec<String>, domain: String) {
    if !domains.contains(&domain) {
        domains.push(domain);
    }
}

/// Builds the `resources/read` contents of a `ui://` widget with
/// [`MIME_TYPE`] and the CSP metadata.
///
/// # Errors
///
/// Returns an error unless `uri` starts with `ui://`.
pub fn ui_resource(
    uri: impl Into<String>,
    html: impl Into<String>,
    csp: &WidgetCsp,
) -> Result<ResourceContents, WidgetError> {
    let uri = uri.into();

    if !uri.starts_with("ui://") {
        return Err(WidgetError::NotUiUri);
    }

    Ok(ResourceContents::TextResourceContents {
        uri,
        mime_type: Some(MIME_TYPE.into()),
        text: html.into(),
        meta: Some(MetaObject(csp.resource_meta())),
    })
}

/// A fixed UTF-8 input to an inline widget, such as its bundled CSS, JS or a
/// license file. Construct with [`crate::widget_file!`].
#[derive(Clone, Copy, Debug)]
pub struct WidgetFile(FileSource);

#[derive(Clone, Copy, Debug)]
enum FileSource {
    Disk(&'static str),
    Embedded(&'static str),
}

impl WidgetFile {
    #[doc(hidden)]
    #[must_use]
    pub const fn on_disk(path: &'static str) -> Self {
        Self(FileSource::Disk(path))
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn embedded(text: &'static str) -> Self {
        Self(FileSource::Embedded(text))
    }

    /// Reads the file fresh in debug builds and borrows the embedded text in
    /// release builds. Call on every `resources/read`.
    ///
    /// # Errors
    ///
    /// In debug builds, returns I/O and UTF-8 errors without falling back to a
    /// stale copy.
    pub async fn read(self) -> std::io::Result<Cow<'static, str>> {
        match self.0 {
            FileSource::Disk(path) => tokio::fs::read_to_string(path).await.map(Cow::Owned),
            FileSource::Embedded(text) => Ok(Cow::Borrowed(text)),
        }
    }
}

/// Names a [`widget::WidgetFile`](crate::widget::WidgetFile) by a literal path
/// relative to the calling crate's `Cargo.toml`, independent of the working
/// directory.
///
/// The calling crate's build decides the mode, even when a profile override
/// changes how `mcp-kit` itself is built. With debug assertions, every read
/// loads the file from disk. The file is not a compile input there, so
/// editing it does not trigger a rebuild, and it may be absent at compile
/// time. Without them, the file is embedded with `include_str!` and the binary
/// never reads the disk.
#[macro_export]
macro_rules! widget_file {
    ($path:literal) => {{
        #[cfg(debug_assertions)]
        let file =
            $crate::widget::WidgetFile::on_disk(concat!(env!("CARGO_MANIFEST_DIR"), "/", $path));
        #[cfg(not(debug_assertions))]
        let file = $crate::widget::WidgetFile::embedded(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/",
            $path
        )));
        file
    }};
}

/// Bytes for a widget asset path relative to the mount, such as
/// `assets/index-Ab12Cd34.js`.
///
/// Closures fit `rust-embed`:
/// `|path: &str| Assets::get(path).map(|file| file.data)`.
pub trait AssetSource: Send + Sync + 'static {
    /// Returns the asset at `path`, if any.
    fn get(&self, path: &str) -> Option<Cow<'static, [u8]>>;
}

impl<F> AssetSource for F
where
    F: Fn(&str) -> Option<Cow<'static, [u8]>> + Send + Sync + 'static,
{
    fn get(&self, path: &str) -> Option<Cow<'static, [u8]>> {
        self(path)
    }
}

impl AssetSource for HashMap<&'static str, &'static [u8]> {
    fn get(&self, path: &str) -> Option<Cow<'static, [u8]>> {
        HashMap::get(self, path).map(|bytes| Cow::Borrowed(*bytes))
    }
}

/// A built widget bundle and the hashed entry files of the current build.
#[derive(Clone)]
pub struct WidgetAssets {
    source: Arc<dyn AssetSource>,
    entry_assets: Arc<[String]>,
}

impl WidgetAssets {
    /// Serves `source`, remapping stale entry requests to `entry_assets`, the
    /// current build's hashed entry paths such as `assets/index-Ab12Cd34.js`.
    pub fn new(
        source: impl AssetSource,
        entry_assets: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            source: Arc::new(source),
            entry_assets: entry_assets
                .into_iter()
                .map(|entry| entry.into().trim_start_matches('/').to_owned())
                .collect(),
        }
    }

    /// Serves the assets under `mount`, such as `/ui`, for
    /// [`HttpConfig::merge`](crate::http::HttpConfig::merge).
    ///
    /// Every asset allows cross-origin loads. Current hashed files are
    /// immutable for a year. HTML, unhashed files, and stale entry requests
    /// answered with the current entry revalidate on each load.
    pub fn router(self, mount: &str) -> Router {
        let mount = mount.trim_end_matches('/');

        Router::new()
            .route(&format!("{mount}/{{*path}}"), get(serve_asset))
            .with_state(self)
    }
}

async fn serve_asset(State(assets): State<WidgetAssets>, Path(path): Path<String>) -> Response {
    let path = path.trim_start_matches('/');

    let Some(bytes) = assets.source.get(path) else {
        // Only a missing file is stale; an existing chunk is never remapped.
        if let Some(current) = current_entry_asset_for(path, &assets.entry_assets)
            && let Some(bytes) = assets.source.get(current)
        {
            return asset_response(current, bytes, REVALIDATE);
        }

        return (
            StatusCode::NOT_FOUND,
            [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        )
            .into_response();
    };

    let cache = if !path.ends_with(".html") && hash_splits(path).next().is_some() {
        IMMUTABLE
    } else {
        REVALIDATE
    };

    asset_response(path, bytes, cache)
}

fn asset_response(path: &str, bytes: Cow<'static, [u8]>, cache: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type(path)),
            (header::CACHE_CONTROL, cache),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "cross-origin",
            ),
        ],
        bytes,
    )
        .into_response()
}

/// Maps a stale hashed entry request from an earlier deploy, such as
/// `assets/index-OLD12345.js`, to the current build's entry of the same name
/// and extension. A hash may contain `-`, so every reading of the name is
/// tried, and the longest matching name wins: a stale `index-admin-OLD.js`
/// maps to `index-admin-NEW.js`, never to `index-NEW.js`. Returns `None` for
/// current files and non-entry files.
#[must_use]
pub fn current_entry_asset_for<'a>(requested: &str, entry_assets: &'a [String]) -> Option<&'a str> {
    let requested = requested.trim_start_matches('/');

    entry_assets
        .iter()
        .map(|entry| entry.trim_start_matches('/'))
        .filter(|entry| *entry != requested)
        .filter_map(|entry| {
            let family = entry_splits(requested)
                .filter(|family| entry_splits(entry).any(|own| own == *family))
                .map(|(name, _)| name.len())
                .max()?;

            Some(((family, Reverse(entry.len())), entry))
        })
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, entry)| entry)
}

/// Every `(name, extension)` reading of a hashed `.js` or `.css` entry file.
fn entry_splits(path: &str) -> impl Iterator<Item = (&str, &str)> {
    hash_splits(path).filter(|(_, extension)| matches!(*extension, "js" | "css"))
}

/// Every way to read `path` as `name-HASH.ext`, where the hash has at least
/// six `[A-Za-z0-9_-]` characters. Bundler hashes may contain `-`, so one file
/// can have several readings.
fn hash_splits(path: &str) -> impl Iterator<Item = (&str, &str)> {
    let (stem, extension) = path.rsplit_once('.').unwrap_or((path, ""));
    let hash_byte = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');

    stem.match_indices('-')
        .map(|(index, _)| index)
        .filter(move |&index| {
            let hash = &stem[index + 1..];
            !extension.is_empty() && hash.len() >= 6 && hash.bytes().all(hash_byte)
        })
        .map(move |index| (&stem[..index], extension))
}

fn content_type(path: &str) -> &'static str {
    let extension = path.rsplit_once('.').map_or("", |(_, extension)| extension);

    match extension.to_ascii_lowercase().as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

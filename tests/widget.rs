use std::{borrow::Cow, collections::HashMap, time::Duration};

use mcp_kit::{
    http::{self, HttpConfig},
    widget::{self, MIME_TYPE, WidgetAssets, WidgetCsp, WidgetError, current_entry_asset_for},
};
use reqwest::{Client, StatusCode, header};
use rmcp::{
    ServerHandler,
    model::{ResourceContents, ServerCapabilities, ServerConfig},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct NoTools;

impl ServerHandler for NoTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::default())
    }
}

#[test]
fn remaps_only_stale_hashed_entries_to_the_current_build() {
    let entries = [
        "assets/index-Cur12345.js".to_owned(),
        "/assets/index-Sty98765.css".to_owned(),
    ];

    assert_eq!(
        current_entry_asset_for("/assets/index-Old00001.js", &entries),
        Some("assets/index-Cur12345.js")
    );
    assert_eq!(
        current_entry_asset_for("assets/index-Old-_0001.css", &entries),
        Some("assets/index-Sty98765.css")
    );
    assert_eq!(
        current_entry_asset_for("assets/index-A-123456.js", &entries),
        Some("assets/index-Cur12345.js"),
        "a hash may contain a hyphen"
    );
    assert_eq!(
        current_entry_asset_for("assets/index-Cur12345.js", &entries),
        None
    );
    assert_eq!(
        current_entry_asset_for("assets/vendor-Old00001.js", &entries),
        None
    );
    assert_eq!(
        current_entry_asset_for("assets/index-short.js", &entries),
        None
    );
    assert_eq!(
        current_entry_asset_for("assets/index-Old00001.png", &entries),
        None
    );
    assert_eq!(current_entry_asset_for("assets/index.js", &entries), None);
}

#[test]
fn remaps_stale_entries_to_the_most_specific_name_in_any_order() {
    let index = "assets/index-Cur12345.js".to_owned();
    let admin = "assets/index-admin-New12345.js".to_owned();

    for entries in [
        [index.clone(), admin.clone()],
        [admin.clone(), index.clone()],
    ] {
        assert_eq!(
            current_entry_asset_for("assets/index-admin-Old00001.js", &entries),
            Some(admin.as_str())
        );
        assert_eq!(
            current_entry_asset_for("assets/index-Old00001.js", &entries),
            Some(index.as_str())
        );
    }
}

#[test]
fn publishes_matching_mcp_apps_and_openai_csp_metadata() {
    let csp = WidgetCsp::new("https://Tidal.Example.com/ignored/path")
        .unwrap()
        .with_connect_domain("https://api.example.com")
        .with_resource_domain("https://cdn.example.com")
        .with_resource_domain("https://tidal.example.com")
        .with_prefers_border(true);

    assert_eq!(
        Value::Object(csp.resource_meta()),
        json!({
            "ui": {
                "csp": {
                    "connectDomains": ["https://tidal.example.com", "https://api.example.com"],
                    "resourceDomains": ["https://tidal.example.com", "https://cdn.example.com"],
                },
                "domain": "https://tidal.example.com",
                "prefersBorder": true,
            },
            "openai/widgetCSP": {
                "connect_domains": ["https://tidal.example.com", "https://api.example.com"],
                "resource_domains": ["https://tidal.example.com", "https://cdn.example.com"],
            },
            "openai/widgetDomain": "https://tidal.example.com",
            "openai/widgetPrefersBorder": true,
        })
    );

    let resource = widget::ui_resource("ui://widget/player.html", "<html></html>", &csp).unwrap();
    let ResourceContents::TextResourceContents {
        uri,
        mime_type,
        text,
        meta,
    } = resource
    else {
        panic!("widget resources are text");
    };

    assert_eq!(uri, "ui://widget/player.html");
    assert_eq!(mime_type.as_deref(), Some(MIME_TYPE));
    assert_eq!(text, "<html></html>");
    assert_eq!(meta.unwrap().0, csp.resource_meta());

    assert_eq!(
        widget::ui_resource("https://example.com/player.html", "", &csp).unwrap_err(),
        WidgetError::NotUiUri
    );
    assert_eq!(
        WidgetCsp::new("tidal.example.com").unwrap_err(),
        WidgetError::InvalidPublicBaseUrl
    );
}

#[tokio::test]
async fn serves_widget_assets_with_cache_and_cross_origin_headers() {
    let files: HashMap<&'static str, &'static [u8]> = HashMap::from([
        ("index.html", &b"<html></html>"[..]),
        (
            "assets/index-Cur12345.js",
            &b"export const current = 1;"[..],
        ),
        ("assets/logo.svg", &b"<svg/>"[..]),
        (
            "assets/index-chunk-Ab12Cd34.js",
            &b"export const chunk = 1;"[..],
        ),
    ]);
    let assets = WidgetAssets::new(files, ["assets/index-Cur12345.js"]);
    let embedded = WidgetAssets::new(
        |path: &str| (path == "app.css").then_some(Cow::Borrowed(&b"body{}"[..])),
        Vec::<String>::new(),
    );
    let config = HttpConfig::new("widget-mcp", "1.0.0")
        .unwrap()
        .merge(assets.router("/ui/"))
        .merge(embedded.router("/embedded"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(http::serve(
        listener,
        http::router(config, || Ok(NoTools)),
        CancellationToken::new(),
        Duration::from_secs(1),
    ));
    let client = Client::builder().no_proxy().build().unwrap();
    let get = |path: &str| client.get(format!("{base}{path}")).send();

    let stale = get("/ui/assets/index-Old00001.js").await.unwrap();

    assert_eq!(stale.status(), StatusCode::OK);
    assert_eq!(stale.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(
        stale.headers()[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(stale.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(
        stale.headers()["cross-origin-resource-policy"],
        "cross-origin"
    );
    assert_eq!(stale.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(stale.text().await.unwrap(), "export const current = 1;");

    let current = get("/ui/assets/index-Cur12345.js").await.unwrap();

    assert_eq!(
        current.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(current.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");

    let html = get("/ui/index.html").await.unwrap();

    assert_eq!(html.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(
        html.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );

    let unhashed = get("/ui/assets/logo.svg").await.unwrap();

    assert_eq!(unhashed.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(unhashed.headers()[header::CONTENT_TYPE], "image/svg+xml");

    let chunk = get("/ui/assets/index-chunk-Ab12Cd34.js").await.unwrap();

    assert_eq!(
        chunk.text().await.unwrap(),
        "export const chunk = 1;",
        "existing files are never remapped"
    );

    let missing = get("/ui/assets/vendor-Old00001.js").await.unwrap();

    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let head = client
        .head(format!("{base}/ui/assets/index-Cur12345.js"))
        .send()
        .await
        .unwrap();

    assert_eq!(head.status(), StatusCode::OK);

    let embedded = get("/embedded/app.css").await.unwrap();

    assert_eq!(embedded.status(), StatusCode::OK);
    assert_eq!(embedded.text().await.unwrap(), "body{}");
}

#[tokio::test]
async fn widget_file_resolves_from_the_callers_manifest() {
    let (text, again) = tokio::try_join!(
        mcp_kit::widget_file!("tests/widget.rs").read(),
        mcp_kit::widget_file!("tests/widget.rs").read(),
    )
    .unwrap();

    assert_eq!(text, include_str!("widget.rs"));
    assert_eq!(text, again);
    assert_eq!(matches!(text, Cow::Borrowed(_)), !cfg!(debug_assertions));
}

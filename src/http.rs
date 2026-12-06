//! The page and the JSON API. The page is compiled into the binary.

use std::net::SocketAddr;

use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::issue::App;

const INDEX: &str = include_str!("index.html");

pub async fn serve(
    listener: TcpListener,
    app: App,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let router = Router::new()
        .route("/", get(index))
        .route("/api/domains", get(list).post(add))
        .route("/api/domains/issue", post(issue_now))
        .route("/api/domains/remove", post(remove))
        .route("/api/routes", get(list_routes).post(add_route))
        .route("/api/routes/remove", post(remove_route))
        .route("/api/files", get(download))
        .with_state(app);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move { cancel.cancelled().await })
        .await?;
    Ok(())
}

pub async fn bind(address: SocketAddr) -> anyhow::Result<TcpListener> {
    Ok(TcpListener::bind(address).await?)
}

async fn index() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], Html(INDEX))
}

async fn list(State(app): State<App>, _: Authed) -> Response {
    match app.list() {
        Ok(domains) => Json(serde_json::json!({ "domains": domains })).into_response(),
        Err(error) => failure(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

async fn add(State(app): State<App>, _: Authed, Json(body): Json<DomainBody>) -> Response {
    match app.add_domain(&body.domain) {
        Ok(domain) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "domain": domain })),
        )
            .into_response(),
        Err(error) => failure(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

async fn issue_now(State(app): State<App>, _: Authed, Json(body): Json<DomainBody>) -> Response {
    match app.request_issue(&body.domain) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => failure(status_for(&error), &error.to_string()),
    }
}

async fn remove(State(app): State<App>, _: Authed, Json(body): Json<DomainBody>) -> Response {
    match app.remove_domain(&body.domain) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => failure(status_for(&error), &error.to_string()),
    }
}

async fn list_routes(State(app): State<App>, _: Authed) -> Response {
    match app.list_routes() {
        Ok(routes) => Json(routes).into_response(),
        Err(error) => failure(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

async fn add_route(State(app): State<App>, _: Authed, Json(body): Json<RouteBody>) -> Response {
    match app.add_route(&body.domain, &body.upstream, &body.directives) {
        Ok(domain) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "domain": domain })),
        )
            .into_response(),
        Err(error) => failure(status_for(&error), &error.to_string()),
    }
}

async fn remove_route(State(app): State<App>, _: Authed, Json(body): Json<DomainBody>) -> Response {
    match app.remove_domain(&body.domain) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => failure(status_for(&error), &error.to_string()),
    }
}

async fn download(State(app): State<App>, _: Authed, Query(query): Query<FileQuery>) -> Response {
    match app.read_file(&query.domain, &query.which) {
        Ok(bytes) => {
            let filename = format!(
                "{}-{}.pem",
                query.domain.replace('*', "wildcard"),
                query.which
            );
            let disposition = format!("attachment; filename=\"{filename}\"");
            let mut response = bytes.into_response();
            if let Ok(value) = HeaderValue::from_str(&disposition) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, value);
            }
            response
        }
        Err(error) => failure(status_for(&error), &error.to_string()),
    }
}

#[derive(Deserialize)]
struct DomainBody {
    domain: String,
}

#[derive(Deserialize)]
struct RouteBody {
    domain: String,
    upstream: String,
    #[serde(default)]
    directives: String,
}

#[derive(Deserialize)]
struct FileQuery {
    domain: String,
    which: String,
}

struct Authed;

impl FromRequestParts<App> for Authed {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &App) -> Result<Self, Self::Rejection> {
        let provided = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if provided.is_empty() || !keys_match(provided, state.api_key()) {
            return Err(failure(StatusCode::UNAUTHORIZED, "密钥不正确"));
        }
        Ok(Authed)
    }
}

fn status_for(error: &anyhow::Error) -> StatusCode {
    let message = error.to_string();
    if message.contains("unknown domain") || message.contains("还没有这份文件") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// Compares SHA-256 digests so the check does not stop at the first differing byte.
fn keys_match(provided: &str, expected: &str) -> bool {
    let provided = ring::digest::digest(&ring::digest::SHA256, provided.as_bytes());
    let expected = ring::digest::digest(&ring::digest::SHA256, expected.as_bytes());
    provided
        .as_ref()
        .iter()
        .zip(expected.as_ref())
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DAY_MS;
    use crate::issue::Settings;

    #[test]
    fn key_comparison_ignores_shared_prefixes() {
        assert!(keys_match("desk-key", "desk-key"));
        assert!(!keys_match("desk-key", "desk-key "));
        assert!(!keys_match("desk-key", "desk-kez"));
        assert!(!keys_match("", "desk-key"));
    }

    #[tokio::test]
    async fn the_page_rejects_a_missing_key_and_accepts_the_configured_one() {
        crate::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            Settings {
                state_dir: dir.path().into(),
                renew_before_ms: 30 * DAY_MS,
                retry_base_ms: 15_000,
                nginx_public_port: 9443,
            },
            "desk-key".into(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            serve(listener, app, stop).await.unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{address}");
        let page = client
            .get(&base)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(page.contains("证书签发"), "{page}");
        assert!(page.contains("代理"), "{page}");
        assert!(page.contains("增加一行"), "{page}");
        assert!(page.contains("修改"), "{page}");
        assert!(page.contains("原生配置"), "{page}");

        let denied = client
            .get(format!("{base}/api/domains"))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let created = client
            .post(format!("{base}/api/domains"))
            .header("authorization", "Bearer desk-key")
            .json(&serde_json::json!({ "domain": "*.Example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);

        let listed: serde_json::Value = client
            .get(format!("{base}/api/domains"))
            .header("authorization", "Bearer desk-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["domains"][0]["domain"], "*.example.com");
        assert_eq!(listed["domains"][0]["status"], "issuing");

        let removed = client
            .post(format!("{base}/api/domains/remove"))
            .header("authorization", "Bearer desk-key")
            .json(&serde_json::json!({ "domain": "*.example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(removed.status(), StatusCode::OK);

        let created_route = client
            .post(format!("{base}/api/routes"))
            .header("authorization", "Bearer desk-key")
            .json(&serde_json::json!({
                "domain": "ServiceA.home.Example.com",
                "upstream": " http://servicea:8080 ",
                "directives": "proxy_read_timeout 300s;"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created_route.status(), StatusCode::CREATED);

        let routes: serde_json::Value = client
            .get(format!("{base}/api/routes"))
            .header("authorization", "Bearer desk-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(routes["routes"][0]["domain"], "servicea.home.example.com");
        assert_eq!(routes["routes"][0]["upstream"], "http://servicea:8080");
        assert_eq!(routes["routes"][0]["published"], false);

        let rejected = client
            .post(format!("{base}/api/routes"))
            .header("authorization", "Bearer desk-key")
            .json(&serde_json::json!({
                "domain": "serviceb.home.example.com",
                "upstream": "http://serviceb:8080",
                "directives": "location / { alias /; }"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

        cancel.cancel();
    }
}

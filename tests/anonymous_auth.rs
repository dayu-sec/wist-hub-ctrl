//! 公开 registry（ghcr 就是这种）**匿名也要 Bearer token 交换**：
//! `/v2/` 回 `401 + WWW-Authenticate: Bearer realm=…` 时，客户端必须去 realm
//! 换一个 anonymous token，而不是直接放弃认证头。

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde_json::json;

use warp_hub_ctrl::oci::Registry;

#[derive(Clone, Default)]
struct Counters(Arc<Mutex<u32>>);

impl Counters {
    fn tokens(&self) -> u32 {
        *self.0.lock().unwrap()
    }
}

async fn v2(headers: HeaderMap) -> Response {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("127.0.0.1");
    let challenge = format!("Bearer realm=\"http://{host}/token\",service=\"fake\"");
    (
        StatusCode::UNAUTHORIZED,
        [(axum::http::header::WWW_AUTHENTICATE, challenge)],
    )
        .into_response()
}

async fn token(State(counters): State<Counters>) -> Response {
    *counters.0.lock().unwrap() += 1;
    axum::Json(json!({"token": "anon", "expires_in": 300})).into_response()
}

async fn manifest(Path(_rest): Path<String>, headers: HeaderMap) -> Response {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if auth != "Bearer anon" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut response = (StatusCode::OK, Bytes::from_static(b"{}")).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
    );
    response.headers_mut().insert(
        axum::http::HeaderName::from_static("docker-content-digest"),
        axum::http::HeaderValue::from_static("sha256:anonymous-ok"),
    );
    response
}

#[tokio::test]
async fn a_public_registry_gets_an_anonymous_token_and_caches_it() {
    let counters = Counters::default();
    let app = axum::Router::new()
        .route("/v2/", any(v2))
        .route("/v2/{*rest}", any(manifest))
        .route("/token", get(token))
        .with_state(counters.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{address}");

    let registry = Registry::new(&base, None, false, None).expect("registry");
    let manifest = registry
        .manifest("demo/demo", "v1")
        .await
        .expect("manifest");
    assert_eq!(manifest.digest, "sha256:anonymous-ok");
    assert_eq!(counters.tokens(), 1, "anonymous token should be fetched");

    // 第二次命中缓存，不再换 token。
    registry
        .manifest("demo/demo", "v1")
        .await
        .expect("manifest");
    assert_eq!(counters.tokens(), 1);
}

//! 管理面（只读 + 自查）：`/healthz`、`/metrics`、`/api/syncs`、`/api/targets`。
//!
//! 为什么管理面必须鉴权：这里能看到「哪个客户/环境在什么时候拉了哪个版本」，
//! 而在 HK 机器上它默认只绑回环 —— 两道保险都要有，不做「内网就没有坏人」的假设。

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::config::Config;
use crate::ledger::Ledger;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub ledger: Arc<dyn Ledger>,
}

pub fn router(state: AppState) -> axum::Router {
    axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/syncs", get(list_syncs))
        .route("/api/targets", get(list_targets))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "ledger": state.ledger.kind(),
        "targets": state.config.targets.len(),
        "sources": state.config.sources.len(),
    }))
}

/// P0 只给最小可抓取面；真正的计数器（按目标/结果）随 P1 的 web 一起补。
async fn metrics(State(state): State<AppState>) -> Response {
    let body = format!(
        "# TYPE warp_hub_up gauge\nwarp_hub_up 1\n\
         # TYPE warp_hub_targets gauge\nwarp_hub_targets {}\n",
        state.config.targets.len()
    );
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
        .into_response()
}

async fn list_syncs(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return *response;
    }
    match state.ledger.recent(50).await {
        Ok(runs) => Json(json!({ "runs": runs })).into_response(),
        Err(err) => {
            log::error!("list runs failed: {err}");
            server_error("ledger_unavailable", "read the ledger failed")
        }
    }
}

/// 目标清单：**不回声凭据**（只回报名字与非敏感字段）。
async fn list_targets(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return *response;
    }
    let targets: Vec<serde_json::Value> = state
        .config
        .targets
        .iter()
        .map(|target| {
            json!({
                "name": target.name,
                "registry": target.registry,
                "namespace": target.namespace,
                "insecure": target.insecure,
                "has_credentials": target.username.is_some(),
            })
        })
        .collect();
    Json(json!({
        "targets": targets,
        "sources": state.config.sources.iter().map(|s| json!({
            "component": s.component,
            "image": s.image(),
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), Box<Response>> {
    let Some(expected) = state.config.server.token.as_deref() else {
        // 启动时已经拦过「没令牌」，这里只防御配置被热改。
        return Err(Box::new(server_error(
            "admin_token_missing",
            "server.token is not configured",
        )));
    };
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim);
    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => Ok(()),
        Some(_) => Err(Box::new(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": {"code": "invalid_token", "message": "invalid admin token"}})),
            )
                .into_response(),
        )),
        None => Err(Box::new(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": {"code": "missing_token", "message": "missing Authorization: Bearer"}})),
            )
                .into_response(),
        )),
    }
}

fn server_error(code: &str, message: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (l, r) in left.iter().zip(right) {
        diff |= l ^ r;
    }
    diff == 0
}

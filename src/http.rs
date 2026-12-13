//! 两个面，一套凭据：
//!
//! | 面 | 路由 | 谁用 | 认证 |
//! |---|---|---|---|
//! | 管理面 | `/api/*` | 控制台 | `wcr_…`（admin 角色）或 break-glass |
//! | 开放面 | `/open/v1/*` | 站点 / 安装脚本 | `wcr_…`（`download` 角色 + `resources.components`）|
//! | 元接口 | `/livez` | 编排探活 | 匿名，**只回 `{"status":"ok"}`** |
//! | 内部面 | `/api/v1/internal/credentials` | wist-cred | mTLS（不在本路由） |
//!
//! 两条硬规则：
//!   1. **不靠网络位置给权限**：两个面都逐请求验凭据，来源 IP 不参与判断；
//!   2. **默认拒绝**：鉴权在路由层中间件，不在 handler 里；新增路由忘了标注也还是受保护的。

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::config::Source;
use crate::config_store::{ConfigStore, SourceAddError};
use crate::credentials::{Caller, ComponentScope, CredentialRuntime, VerifyError};
use crate::github::Github;
use crate::ledger::Ledger;
use crate::poller::rank_tags;
use crate::store::ObjectStore;
use crate::sync;

#[derive(Clone)]
pub struct AppState {
    /// 运行期可热更新的配置快照。
    pub config: Arc<ConfigStore>,
    pub ledger: Arc<dyn Ledger>,
    /// `[credentials]` 启用的 wist-cred 验证方；`None` = 只用 `[server] token`。
    pub credentials: Option<Arc<CredentialRuntime>>,
}

pub fn router(state: AppState) -> axum::Router {
    admin_router(state)
}

/// 管理面：控制台专用。`/livez` 是唯一匿名路由（零信息量），其余全部要 admin。
pub fn admin_router(state: AppState) -> axum::Router {
    let protected = axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/syncs", get(list_syncs))
        .route("/api/syncs/{id}", get(get_sync))
        .route("/api/targets", get(list_targets))
        .route("/api/sources", post(add_source))
        .route("/api/sources/{component}/artifacts", get(source_artifacts))
        .route("/api/components", get(list_components))
        .route("/api/storages", get(list_storages))
        .route("/api/meta", get(api_meta))
        .route(
            "/api/components/{component}/downloads",
            get(component_downloads),
        )
        .route(
            "/api/downloads/{component}/{version}/{file}",
            get(download_redirect),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_admin,
        ));
    axum::Router::new()
        .route("/livez", get(livez))
        .merge(protected)
        .with_state(state)
}

/// 开放面：站点 / 安装脚本。与管理面**不共用路由**：
/// 管理路由打到这里是 404，反过来也一样。
pub fn open_router(state: AppState) -> axum::Router {
    let protected = axum::Router::new()
        .route("/open/v1/meta", get(open_meta))
        .route(
            "/open/v1/components/{component}/downloads",
            get(open_component_downloads),
        )
        .route(
            "/open/v1/download/{component}/{version}/{file}",
            get(open_download_redirect),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_open,
        ));
    axum::Router::new()
        .route("/livez", get(livez))
        .merge(protected)
        .with_state(state)
}

/// 编排探活：**零信息量**，不接受、也不回报任何身份。
async fn livez() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// 管理面中间件：默认拒绝。
async fn require_admin(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if let Err(response) = authorize(&state, request.headers()) {
        return *response;
    }
    next.run(request).await
}

/// 开放面中间件：只认 **cred 签发的**凭据（break-glass 不接受），并按角色判面。
async fn require_open(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let config = state.config.current();
    let Some(open) = config.open.as_ref() else {
        return server_error("open_unavailable", "open surface is not configured");
    };
    let Some(runtime) = state.credentials.as_deref() else {
        return server_error(
            "open_unavailable",
            "open surface requires [credentials] (tokens come from wist-cred)",
        );
    };
    let Some(token) = wist_auth::bearer_token(request.headers()) else {
        return unauthorized("missing_token", "missing Authorization: Bearer");
    };
    let caller = match runtime.verify(token) {
        Ok(caller) => caller,
        Err(VerifyError::StoreUnavailable) => {
            return server_error(
                "credentials_unavailable",
                "read the credential store failed",
            );
        }
        // 开放面没有 break-glass：不认识就是 401。
        Err(_) => return unauthorized("invalid_token", "invalid token"),
    };
    let mut allowed = open.required_roles.clone();
    if open.allow_admin
        && let Some(credentials) = config.credentials.as_ref()
    {
        allowed.extend(credentials.required_roles.iter().cloned());
    }
    if !caller.has_any_role(&allowed) {
        log::warn!(
            "event=HubOpenForbidden subject={} roles={:?} required={:?}",
            caller.subject,
            caller.roles,
            allowed
        );
        return forbidden(
            "open_role_required",
            "credential is valid but does not grant access to the open surface",
        );
    }
    request.extensions_mut().insert(caller);
    next.run(request).await
}

/// 开放面的组件范围检查：没声明范围→403，不在范围里→404（不区分“不存在”与“无权”）。
fn component_scope_error(state: &AppState, caller: &Caller, component: &str) -> Option<Response> {
    let config = state.config.current();
    let admin_roles = config
        .credentials
        .as_ref()
        .map(|credentials| credentials.required_roles.clone())
        .unwrap_or_default();
    match caller.component_scope(component, &admin_roles) {
        ComponentScope::Allowed => None,
        ComponentScope::ScopeRequired => Some(forbidden(
            "component_scope_required",
            "this credential must declare resources.components",
        )),
        ComponentScope::Denied => Some(not_found_component()),
    }
}

fn not_found_component() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": {"code": "component_not_found", "message": "no such component"}})),
    )
        .into_response()
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let config = state.config.current();
    let credentials = state.credentials.as_deref().map(|runtime| {
        json!({
            "enabled": true,
            "audience": runtime.audience(),
            // 能通过认证的 token 条数；0 = cred 还没推过，先查对端登记与地址。
            "registered": runtime.registered(),
        })
    });
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "ledger": state.ledger.kind(),
        "targets": config.targets.len(),
        "sources": config.sources.len(),
        // 轮询是否真的开着：部署后先看这一块，别只看进程活着。
        "poller": {
            "enabled": config.poller.enabled,
            "interval_secs": config.poller.interval_secs,
        },
        "credentials": credentials,
    }))
}

/// P0 只给最小可抓取面；真正的计数器（按目标/结果）随 P1 的 web 一起补。
async fn metrics(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let body = format!(
        "# TYPE warp_hub_up gauge\nwarp_hub_up 1\n\
         # TYPE warp_hub_targets gauge\nwarp_hub_targets {}\n\
         # TYPE warp_hub_poller_enabled gauge\nwarp_hub_poller_enabled {}\n",
        config.targets.len(),
        u8::from(config.poller.enabled)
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

async fn list_syncs(State(state): State<AppState>) -> Response {
    match state.ledger.recent(50).await {
        Ok(runs) => Json(json!({ "runs": runs })).into_response(),
        Err(err) => {
            log::error!("list runs failed: {err}");
            server_error("ledger_unavailable", "read the ledger failed")
        }
    }
}

/// 一次同步的详情：run + 每个 target 的快照 + 逐层状态（Web 详情页用）。
async fn get_sync(State(state): State<AppState>, Path(run_id): Path<i64>) -> Response {
    let run = match state.ledger.run(run_id).await {
        Ok(run) => run,
        Err(err) => {
            log::error!("read run {run_id} failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    let Some(run) = run else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "run_not_found", "message": "no such run"}})),
        )
            .into_response();
    };
    let targets = match state.ledger.targets(run_id).await {
        Ok(targets) => targets,
        Err(err) => {
            log::error!("read targets of run {run_id} failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    let blobs = match state.ledger.blobs(run_id).await {
        Ok(blobs) => blobs,
        Err(err) => {
            log::error!("read blobs of run {run_id} failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    Json(json!({ "run": run, "targets": targets, "blobs": blobs })).into_response()
}

/// 目标清单：**不回声凭据**（只回报名字与非敏感字段）。
async fn list_targets(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let targets: Vec<serde_json::Value> = config
        .targets
        .iter()
        .map(|target| {
            json!({
                "name": target.name,
                "registry": target.registry,
                "namespace": target.namespace,
                "insecure": target.insecure,
                "has_credentials": target.username.is_some(),
                // 对象存储是 target 的子项；只给地址，不给凭据。
                "storage": target
                    .storage
                    .as_ref()
                    .map(|storage| storage_json(storage, Some(&target.name))),
            })
        })
        .collect();
    Json(json!({
        "targets": targets,
        "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// 新增一个订阅源。
///
/// 最简用法只传 `repo`（`owner/repo` 或 GitHub URL）：
///
/// - 组件名 = 仓库名；
/// - 镜像 = `ghcr.io/<owner>/<repo>`；
/// - Release 包 = 配了 `[github] token` 与 target 下的 `[targets.storage]` 时自动开启；
/// - 凭据：不填，私有源随后在覆盖层文件里补。
///
/// 保留了分字段写法（`component` / `registry` / `repository`）供高级使用。
#[derive(Debug, Deserialize)]
struct NewSourceRequest {
    /// `owner/repo`、`https://github.com/owner/repo`、`git@github.com:owner/repo.git`
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    component: Option<String>,
    #[serde(default)]
    registry: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    /// `None` = 按配置自动判断（仅 `repo` 写法）。
    #[serde(default)]
    releases: Option<bool>,
    #[serde(default)]
    storage: Option<Vec<String>>,
}

async fn add_source(State(state): State<AppState>, Json(body): Json<NewSourceRequest>) -> Response {
    let current = state.config.current();
    let mut notes = Vec::new();

    let (component, registry, repository, releases, storage) = if let Some(repo) = body
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let Some((owner, name)) = parse_github_repo(repo) else {
            return bad_request(
                "invalid_source",
                "repo must look like owner/repo or https://github.com/owner/repo",
            );
        };
        let can_sync_releases = !current.github.token.as_deref().unwrap_or("").is_empty()
            && current.storages().next().is_some();
        let releases = body.releases.unwrap_or(can_sync_releases);
        if body.releases.is_none() && !can_sync_releases {
            notes.push(
                "未自动开启 Release 包：需要 [github] token 与至少一个 [targets.storage]"
                    .to_string(),
            );
        }
        (
            name.clone(),
            "ghcr.io".to_string(),
            format!("{owner}/{name}"),
            releases,
            None,
        )
    } else {
        let component = body.component.unwrap_or_default().trim().to_string();
        let registry = body.registry.unwrap_or_default().trim().to_string();
        let repository = body.repository.unwrap_or_default().trim().to_string();
        if component.is_empty() || registry.is_empty() || repository.is_empty() {
            return bad_request(
                "invalid_source",
                "provide repo, or component + registry + repository",
            );
        }
        let storage = body
            .storage
            .map(|names| {
                names
                    .into_iter()
                    .map(|name| name.trim().to_string())
                    .filter(|name| !name.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|names| !names.is_empty());
        (
            component,
            registry,
            repository,
            body.releases.unwrap_or(false),
            storage,
        )
    };

    let source = Source {
        component,
        registry,
        repository,
        username: body
            .username
            .map(|value| value.trim().to_string())
            .filter(|v| !v.is_empty()),
        password: body
            .password
            .map(|value| value.trim().to_string())
            .filter(|v| !v.is_empty()),
        releases,
        storage,
    };

    match state.config.add_source(source.clone()) {
        Ok(config) => {
            log::info!(
                "config: added source {} ({}), releases={}, now {} source(s)",
                source.component,
                source.image(),
                source.releases,
                config.sources.len()
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "source": source_json(&source),
                    "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
                    "notes": notes,
                })),
            )
                .into_response()
        }
        Err(SourceAddError::Conflict(message)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": {"code": "source_exists", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Invalid(message)) => bad_request("invalid_source", &message),
        Err(SourceAddError::Persist(message)) => {
            log::error!(
                "config: persist source {} failed: {message}",
                source.component
            );
            server_error("config_write_failed", &message)
        }
    }
}

/// 从 `owner/repo` / GitHub URL / SSH URL 里取 `(owner, repo)`。
fn parse_github_repo(input: &str) -> Option<(String, String)> {
    let value = input.trim();
    let value = value
        .strip_prefix("git@github.com:")
        .or_else(|| value.strip_prefix("https://github.com/"))
        .or_else(|| value.strip_prefix("http://github.com/"))
        .or_else(|| value.strip_prefix("github.com/"))
        .unwrap_or(value);
    let path = value
        .split(['?', '#'])
        .next()
        .unwrap_or(value)
        .trim_matches('/');
    let mut parts = path.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// 源详情页的「制品」探测：镜像 tag 与 GitHub Release。
///
/// 两边都是 **best-effort**：一个挂了不影响另一个，错误只写进各自的 `error` 字段。
/// 不触发任何分发，也不写账本。
async fn source_artifacts(
    State(state): State<AppState>,
    Path(component): Path<String>,
) -> Response {
    let config = state.config.current();
    let Some(source) = config.source(&component) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    };

    let (tags, image_error) = match sync::source_registry(source) {
        Ok(registry) => match registry.tags_list(&source.repository).await {
            Ok(tags) => {
                let mut tags = rank_tags(tags);
                tags.truncate(30);
                (tags, None)
            }
            Err(err) => (Vec::new(), Some(err.to_string())),
        },
        Err(err) => (Vec::new(), Some(err.to_string())),
    };

    let (releases, release_error) =
        match Github::new(&config.github.api, config.github.token.as_deref()) {
            Ok(github) => match github.releases(&source.repository, 10).await {
                Ok(releases) => (releases, None),
                Err(err) => (Vec::new(), Some(err.to_string())),
            },
            Err(err) => (Vec::new(), Some(err.to_string())),
        };

    Json(json!({
        "component": source.component,
        "image": {
            "registry": source.registry,
            "repository": source.repository,
            "image": source.image(),
            "tags": tags,
            "error": image_error,
        },
        "releases": releases,
        "release_error": release_error,
    }))
    .into_response()
}

/// 开放面的自述：只列开放接口，**不提管理接口**。
async fn open_meta(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let open = config.open.as_ref();
    Json(json!({
        "surface": "open",
        "version": env!("CARGO_PKG_VERSION"),
        "auth": {
            "scheme": "bearer",
            "issuer": "wist-cred",
            "required_roles": open.map(|open| open.required_roles.clone()).unwrap_or_default(),
            "component_scope": "resources.components (required for download credentials)",
        },
        "endpoints": [
            {
                "method": "GET",
                "path": "/open/v1/meta",
                "summary": "开放面自述（方法 / 路径 / 鉴权要求）",
            },
            {
                "method": "GET",
                "path": "/open/v1/components/{component}/downloads",
                "summary": "镜像引用 + Release 包签名 URL（按 credential 的 components 范围过滤）",
            },
            {
                "method": "GET",
                "path": "/open/v1/download/{component}/{version}/{file}",
                "summary": "稳定下载入口：302 到现签 URL",
            },
            {
                "method": "GET",
                "path": "/livez",
                "summary": "进程存活（匿名，零信息量）",
            },
        ],
    }))
    .into_response()
}

/// 接口清单：WEB 的「接口自检」页用它渲染，避免文档与实现各写一份。
async fn api_meta(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let open = config.open.as_ref();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "endpoints": [
            {
                "method": "GET",
                "path": "/healthz",
                "summary": "进程、账本、轮询与计数（不需要令牌）",
                "auth": false,
                "probe": "health",
            },
            {
                "method": "GET",
                "path": "/api/meta",
                "summary": "本接口清单",
                "auth": true,
                "probe": "meta",
            },
            {
                "method": "GET",
                "path": "/api/targets",
                "summary": "目标云与订阅源（不回声凭据）",
                "auth": true,
                "probe": "targets",
            },
            {
                "method": "GET",
                "path": "/api/syncs",
                "summary": "最近 50 次分发",
                "auth": true,
                "probe": "syncs",
            },
            {
                "method": "GET",
                "path": "/api/syncs/{id}",
                "summary": "单次分发的 run + 逐目标 + 逐层",
                "auth": true,
                "probe": "sync_detail",
            },
            {
                "method": "GET",
                "path": "/api/components",
                "summary": "组件清单 + 最近一次分发",
                "auth": true,
                "probe": "components",
            },
            {
                "method": "GET",
                "path": "/api/storages",
                "summary": "对象存储端点 / 桶 / 前缀（不回声凭据）",
                "auth": true,
                "probe": "storages",
            },
            {
                "method": "GET",
                "path": "/api/components/{component}/downloads",
                "summary": "镜像引用 + Release 包签名 URL",
                "auth": true,
                "probe": "downloads",
            },
            {
                "method": "GET",
                "path": "/api/downloads/{component}/{version}/{file}",
                "summary": "稳定下载入口：302 到现签 URL（需具体文件，不自动探测）",
                "auth": true,
                "probe": "manual",
            },
            {
                "method": "GET",
                "path": "/api/sources/{component}/artifacts",
                "summary": "镜像 tag + GitHub Releases/assets（外部探测）",
                "auth": true,
                "probe": "source_artifacts",
                "external": true,
            },
            {
                "method": "POST",
                "path": "/api/sources",
                "summary": "新增订阅源（写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
            },
        ],
        // 开放面是**另一个监听上的另一份契约**，这里只给控制台一个展示视图；
        // 真正的自述在 `/open/v1/meta`。
        "open": {
            "enabled": open.is_some(),
            "listen": open.map(|open| open.listen_addr.clone()),
            "public_base_url": open.and_then(|open| open.public_base_url.clone()),
            "required_roles": open.map(|open| open.required_roles.clone()).unwrap_or_default(),
            "endpoints": [
                {
                    "method": "GET",
                    "path": "/open/v1/meta",
                    "summary": "开放面自述",
                },
                {
                    "method": "GET",
                    "path": "/open/v1/components/{component}/downloads",
                    "summary": "镜像引用 + Release 包签名 URL（按凭据范围过滤）",
                },
                {
                    "method": "GET",
                    "path": "/open/v1/download/{component}/{version}/{file}",
                    "summary": "稳定下载入口：302 到现签 URL",
                },
            ],
        },
    }))
    .into_response()
}

/// 组件清单：配置里的源 + 最近一次分发（供下载面发现组件）。
async fn list_components(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let runs = match state.ledger.recent(500).await {
        Ok(runs) => runs,
        Err(err) => {
            log::error!("list components: read runs failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    let mut latest = BTreeMap::new();
    for run in &runs {
        let replace =
            latest
                .get(&run.component)
                .is_none_or(|current: &&crate::ledger::RunSummary| {
                    (run.started_at, run.id) > (current.started_at, current.id)
                });
        if replace {
            latest.insert(run.component.clone(), run);
        }
    }

    let components: Vec<serde_json::Value> = config
        .sources
        .iter()
        .map(|source| {
            let run = latest.get(&source.component);
            json!({
                "component": source.component,
                "image": source.image(),
                "releases": source.releases,
                "latest_version": run.map(|run| run.version.clone()),
                "latest_state": run.map(|run| run.state.clone()),
                "latest_at": run.map(|run| run.started_at.to_rfc3339()),
            })
        })
        .collect();
    Json(json!({ "components": components })).into_response()
}

#[derive(Debug, Deserialize)]
struct DownloadsQuery {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    expires: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RedirectQuery {
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    expires: Option<u64>,
}

/// 对象存储端点清单：只给地址，**不回声任何凭据**。
async fn list_storages(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let mut storages: Vec<serde_json::Value> = Vec::new();
    for storage in &config.storage {
        storages.push(storage_json(storage, None));
    }
    for target in &config.targets {
        if let Some(storage) = &target.storage {
            storages.push(storage_json(storage, Some(&target.name)));
        }
    }
    Json(json!({ "storages": storages })).into_response()
}

fn storage_json(storage: &crate::config::Storage, target: Option<&str>) -> serde_json::Value {
    json!({
        "name": storage.name,
        "target": target,
        "kind": storage.kind,
        "region": storage.region,
        "bucket": storage.bucket,
        "prefix": storage.prefix,
        "endpoint": storage.public_endpoint(),
        "has_credentials": storage.secret_id.is_some() && storage.secret_key.is_some(),
    })
}

/// 表面：同一个 handler 服务两个监听，但**路径前缀不同**（稳定链接要指向自己那一面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Surface {
    Admin,
    Open,
}

impl Surface {
    fn download_prefix(self) -> &'static str {
        match self {
            Surface::Admin => "/api/downloads",
            Surface::Open => "/open/v1/download",
        }
    }
}

/// 组件的下载地址：镜像引用（源 + 各目标）+ Release 包签名 URL。
///
/// `version` 省略时取账本里该组件最近一次 run；都没有就看 `hub_object` 的最新版本。
async fn component_downloads(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Query(query): Query<DownloadsQuery>,
) -> Response {
    component_downloads_response(state, component, query, Surface::Admin).await
}

/// 开放面的同一份数据：先过组件范围，再走共用实现。
async fn open_component_downloads(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Query(query): Query<DownloadsQuery>,
    Extension(caller): Extension<Caller>,
) -> Response {
    if let Some(response) = component_scope_error(&state, &caller, &component) {
        return response;
    }
    component_downloads_response(state, component, query, Surface::Open).await
}

async fn component_downloads_response(
    state: AppState,
    component: String,
    query: DownloadsQuery,
    surface: Surface,
) -> Response {
    let config = state.config.current();
    let Some(source) = config.source(&component) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    };

    let version = match query
        .version
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
    {
        Some(version) => version,
        None => {
            let runs = state.ledger.recent(500).await.unwrap_or_default();
            if let Some(run) = runs.iter().find(|run| run.component == component) {
                run.version.clone()
            } else {
                match state.ledger.objects(&component, None).await {
                    Ok(objects) if !objects.is_empty() => objects[0].version.clone(),
                    _ => {
                        return bad_request(
                            "version_required",
                            "no version given and no runs/objects found for this component",
                        );
                    }
                }
            }
        }
    };

    let expires = query.expires.unwrap_or(300).clamp(30, 3600);
    let run = state
        .ledger
        .latest(&component, &version)
        .await
        .unwrap_or(None);
    let target_details = match &run {
        Some(run) => state.ledger.targets(run.id).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let mut by_target = BTreeMap::new();
    for detail in target_details {
        by_target.insert(detail.target.clone(), detail);
    }

    let mut images = vec![json!({
        "target": "source",
        "reference": format!(
            "{}/{}:{version}",
            source.registry.trim_end_matches('/'),
            source.repository
        ),
        "state": "source",
        "digest": null,
    })];
    for target in &config.targets {
        let detail = by_target.get(&target.name);
        images.push(json!({
            "target": target.name,
            "reference": format!(
                "{}/{}:{version}",
                target.registry.trim_end_matches('/'),
                target.repository_for(source)
            ),
            "state": detail.map(|detail| detail.state.clone()),
            "digest": detail.and_then(|detail| detail.target_digest.clone()),
        }));
    }

    let objects = match state.ledger.objects(&component, Some(&version)).await {
        Ok(objects) => objects,
        Err(err) => {
            log::error!("downloads {component} {version}: read objects failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    let mut packages = Vec::new();
    for object in objects {
        if object.state != "ok" && object.state != "skipped" {
            continue;
        }
        let file = object
            .key
            .rsplit('/')
            .next()
            .unwrap_or(&object.key)
            .to_string();
        let mut entry = json!({
            "storage": object.storage.clone(),
            "key": object.key.clone(),
            "file": file.clone(),
            "size": object.size,
            "sha256": object.sha256.clone(),
            "state": object.state.clone(),
            "download_path": format!(
                "{}/{}/{}/{}?storage={}",
                surface.download_prefix(),
                encode_segment(&component),
                encode_segment(&version),
                encode_segment(&file),
                encode_segment(&object.storage)
            ),
        });
        match config.storage(&object.storage) {
            Some(storage) => match ObjectStore::from_storage(storage) {
                Ok(store) => {
                    let url = store.presign_get(&object.key, expires);
                    entry["provider"] = json!(storage.kind);
                    entry["region"] = json!(storage.region);
                    entry["endpoint"] = json!(storage.public_endpoint());
                    entry["bucket"] = json!(storage.bucket);
                    entry["prefix"] = json!(storage.prefix);
                    entry["access_token_type"] = json!("presigned_url");
                    entry["access_token"] = json!(url.clone());
                    entry["url"] = json!(url);
                    entry["expires_at"] =
                        json!((Utc::now() + Duration::seconds(expires as i64)).to_rfc3339());
                }
                Err(err) => entry["error"] = json!(err.to_string()),
            },
            None => entry["error"] = json!("storage is no longer configured"),
        }
        packages.push(entry);
    }

    Json(json!({
        "component": component,
        "version": version,
        "expires_in": expires,
        "images": images,
        "packages": packages,
    }))
    .into_response()
}

/// 稳定的下载路径：现签一个短时 URL 并 302。
async fn download_redirect(
    State(state): State<AppState>,
    Path((component, version, file)): Path<(String, String, String)>,
    Query(query): Query<RedirectQuery>,
) -> Response {
    download_redirect_response(state, component, version, file, query).await
}

async fn open_download_redirect(
    State(state): State<AppState>,
    Path((component, version, file)): Path<(String, String, String)>,
    Query(query): Query<RedirectQuery>,
    Extension(caller): Extension<Caller>,
) -> Response {
    if let Some(response) = component_scope_error(&state, &caller, &component) {
        return response;
    }
    download_redirect_response(state, component, version, file, query).await
}

async fn download_redirect_response(
    state: AppState,
    component: String,
    version: String,
    file: String,
    query: RedirectQuery,
) -> Response {
    let config = state.config.current();
    if config.source(&component).is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    }

    let objects = match state.ledger.objects(&component, Some(&version)).await {
        Ok(objects) => objects,
        Err(err) => {
            log::error!("download {component} {version}/{file}: read objects failed: {err}");
            return server_error("ledger_unavailable", "read the ledger failed");
        }
    };
    let suffix = format!("/{file}");
    let object = objects.into_iter().find(|object| {
        (object.state == "ok" || object.state == "skipped")
            && (object.key == file || object.key.ends_with(&suffix))
            && query
                .storage
                .as_deref()
                .is_none_or(|storage| storage == object.storage)
    });
    let Some(object) = object else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "artifact_not_found", "message": "no such artifact"}})),
        )
            .into_response();
    };
    let Some(storage) = config.storage(&object.storage) else {
        return server_error("storage_unavailable", "storage is no longer configured");
    };
    let store = match ObjectStore::from_storage(storage) {
        Ok(store) => store,
        Err(err) => return server_error("storage_unavailable", &err.to_string()),
    };
    let expires = query.expires.unwrap_or(300).clamp(30, 3600);
    let url = store.presign_get(&object.key, expires);
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, url),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
    )
        .into_response()
}

fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn source_json(source: &Source) -> serde_json::Value {
    json!({
        "component": source.component,
        "image": source.image(),
        "registry": source.registry,
        "repository": source.repository,
        "releases": source.releases,
        "storage": source.storage,
        "has_credentials": source.username.is_some(),
    })
}

/// 管理面鉴权：`wist-cred` 凭据优先，`[server] token` 仅作 break-glass。
///
/// 语义与 `wist-center` 一致：
/// - 没带 token → 401 `missing_token`；
/// - token 不认识 / 过期 / 撤销 → 401 `invalid_token`（对外不区分原因）；
/// - 认证通过、角色不够 → **403** `admin_role_required`；
/// - 摘要表读不了 → 500（服务端故障，不是「令牌不对」）。
///
/// `[server] token` 保留只为「cred 不可用 / 轮换期」；命中会打 warn。
fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), Box<Response>> {
    let config = state.config.current();
    let credentials = state.credentials.as_deref();
    let break_glass = config
        .server
        .token
        .as_deref()
        .filter(|token| !token.is_empty());
    if credentials.is_none() && break_glass.is_none() {
        // 启动时已经拦过「两者都没配」，这里只防御配置被热改。
        return Err(Box::new(server_error(
            "admin_token_missing",
            "no [credentials] or [server] token is configured",
        )));
    }
    let Some(token) = wist_auth::bearer_token(headers) else {
        return Err(Box::new(unauthorized(
            "missing_token",
            "missing Authorization: Bearer",
        )));
    };

    if let Some(runtime) = credentials {
        match runtime.verify_admin(token) {
            Ok(_caller) => return Ok(()),
            Err(VerifyError::RoleRequired) => {
                return Err(Box::new(forbidden(
                    "admin_role_required",
                    "credential is valid but does not grant admin access",
                )));
            }
            Err(VerifyError::StoreUnavailable) => {
                return Err(Box::new(server_error(
                    "credentials_unavailable",
                    "read the credential store failed",
                )));
            }
            // 不在这里直接 401：同一个串可能还是 break-glass 口令。
            Err(VerifyError::Invalid) => {}
        }
    }

    if let Some(expected) = break_glass
        && constant_time_eq(token.as_bytes(), expected.as_bytes())
    {
        // 这条路径是应急用的：出现就说明有人在绕过凭据服务，留痕但不要刷屏。
        log::warn!("event=HubAuthGranted source=break_glass hint=prefer-credential-tokens");
        return Ok(());
    }
    Err(Box::new(unauthorized(
        "invalid_token",
        "invalid admin token",
    )))
}

fn server_error(code: &str, message: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn unauthorized(code: &str, message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn forbidden(code: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn bad_request(code: &str, message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use orion_variate::vars::EnvDict;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::{AppState, open_router, parse_github_repo, router};
    use crate::config::Config;
    use crate::config_store::ConfigStore;
    use crate::credentials::{CredentialRuntime, tests as cred_tests};
    use crate::ledger::MemoryLedger;

    #[test]
    fn parses_the_common_github_repo_forms() {
        for input in [
            "dayu-sec/wist-field-api",
            "https://github.com/dayu-sec/wist-field-api",
            "https://github.com/dayu-sec/wist-field-api.git",
            "https://github.com/dayu-sec/wist-field-api/",
            "https://github.com/dayu-sec/wist-field-api/tree/main",
            "git@github.com:dayu-sec/wist-field-api.git",
            "github.com/dayu-sec/wist-field-api",
        ] {
            assert_eq!(
                parse_github_repo(input),
                Some(("dayu-sec".to_string(), "wist-field-api".to_string())),
                "{input}"
            );
        }
        assert_eq!(parse_github_repo("not-a-repo"), None);
        assert_eq!(parse_github_repo("/"), None);
    }

    fn base_config(server_token: Option<&str>) -> Config {
        let mut text = String::from(
            r#"
[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        );
        if let Some(token) = server_token {
            text.push_str(&format!("\n[server]\ntoken = \"{token}\"\n"));
        }
        Config::parse_with(&text, &EnvDict::new()).expect("config")
    }

    fn app_with(config: Config, credentials: Option<Arc<CredentialRuntime>>) -> axum::Router {
        router(AppState {
            config: Arc::new(ConfigStore::in_memory(config)),
            ledger: Arc::new(MemoryLedger::new()),
            credentials,
        })
    }

    async fn get(app: &axum::Router, uri: &str, bearer: Option<&str>) -> (StatusCode, Value) {
        let mut builder = Request::builder().method("GET").uri(uri);
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = http_body_util::BodyExt::collect(response.into_body())
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn admin_app(tag: &str, token: &str, roles: &[&str]) -> axum::Router {
        let peer = cred_tests::peer(tag);
        cred_tests::register(&peer, cred_tests::entry(token, "tester", roles)).await;
        let runtime = CredentialRuntime::for_tests(peer, vec!["admin".to_string()]);
        app_with(base_config(None), Some(Arc::new(runtime)))
    }

    #[tokio::test]
    async fn an_admin_credential_reaches_the_management_api() {
        let app = admin_app("http-admin", "wcr-admin", &["admin"]).await;
        let (status, body) = get(&app, "/api/targets", Some("wcr-admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn a_valid_token_without_the_admin_role_is_forbidden() {
        let app = admin_app("http-read", "wcr-read", &["read"]).await;
        let (status, body) = get(&app, "/api/targets", Some("wcr-read")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "admin_role_required");
    }

    #[tokio::test]
    async fn an_unknown_or_missing_token_is_unauthorized() {
        let app = admin_app("http-unknown", "wcr-admin", &["admin"]).await;
        let (status, body) = get(&app, "/api/targets", Some("wcr-nobody")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "invalid_token");

        let (status, body) = get(&app, "/api/targets", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "missing_token");
    }

    #[tokio::test]
    async fn the_break_glass_token_still_works() {
        let app = app_with(base_config(Some("legacy-token")), None);
        let (status, body) = get(&app, "/api/targets", Some("legacy-token")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn healthz_reports_credential_state_without_leaking_secrets() {
        let app = admin_app("http-health", "wcr-admin", &["admin"]).await;
        // 零信任：healthz 也要令牌（它含版本 / 计数）；匿名只剩 livez。
        let (status, body) = get(&app, "/healthz", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = get(&app, "/healthz", Some("wcr-admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["credentials"]["enabled"], true);
        assert_eq!(body["credentials"]["audience"], "warp-hub");
        assert_eq!(body["credentials"]["registered"], 1);

        // 存活探针：匿名可访问，且不泄露任何计数。
        let (status, body) = get(&app, "/livez", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"status": "ok"}));
    }

    fn open_config() -> Config {
        Config::parse_with(
            r#"
[open]
listen_addr = "127.0.0.1:19301"
public_base_url = "https://dl.example.com"

[[sources]]
component = "wist-field-api"
registry = "ghcr.io"
repository = "dayu-sec/wist-field-api"
"#,
            &EnvDict::new(),
        )
        .expect("config")
    }

    async fn open_app(token: &str, roles: &[&str], components: Option<&[&str]>) -> axum::Router {
        let peer = cred_tests::peer("open");
        let entry = match components {
            Some(components) => cred_tests::scoped_entry(token, "site", roles, components),
            None => cred_tests::entry(token, "site", roles),
        };
        cred_tests::register(&peer, entry).await;
        let runtime = CredentialRuntime::for_tests(peer, vec!["admin".to_string()]);
        open_router(AppState {
            config: Arc::new(ConfigStore::in_memory(open_config())),
            ledger: Arc::new(MemoryLedger::new()),
            credentials: Some(Arc::new(runtime)),
        })
    }

    #[tokio::test]
    async fn surfaces_do_not_share_routes() {
        let open = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;
        let (status, _) = get(&open, "/api/targets", Some("wcr-dl")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let admin = admin_app("surface", "wcr-admin", &["admin"]).await;
        let (status, _) = get(&admin, "/open/v1/meta", Some("wcr-admin")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn open_surface_wants_a_credential_not_a_network_location() {
        let app = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;
        // 同一进程、回环地址：没令牌一样 401。
        let (status, body) = get(&app, "/open/v1/meta", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        // break-glass 只属于管理面。
        let (status, _) = get(&app, "/open/v1/meta", Some("legacy-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = get(&app, "/open/v1/meta", Some("wcr-dl")).await;
        assert_eq!(status, StatusCode::OK);

        // read 角色：认证通过，但不属于开放面 → 403。
        let read = open_app("wcr-readonly", &["read"], Some(&["wist-field-api"])).await;
        let (status, body) = get(&read, "/open/v1/meta", Some("wcr-readonly")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    #[tokio::test]
    async fn open_downloads_are_scoped_by_credential_resources() {
        let app = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // 声明了范围但不包含这个组件 → 404（不区分“不存在”与“无权”）。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-web/downloads?version=v1.0.0",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        // 没声明 resources.components → 403（签发疏漏，不是“全部可见”）。
        let unscoped = open_app("wcr-unscoped", &["download"], None).await;
        let (status, body) = get(
            &unscoped,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-unscoped"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "component_scope_required");
    }

    #[tokio::test]
    async fn open_meta_lists_only_the_open_surface() {
        let app = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;
        let (status, body) = get(&app, "/open/v1/meta", Some("wcr-dl")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let paths: Vec<&str> = body["endpoints"]
            .as_array()
            .expect("endpoints")
            .iter()
            .map(|entry| entry["path"].as_str().expect("path"))
            .collect();
        assert!(
            paths
                .iter()
                .all(|path| path.starts_with("/open/v1") || *path == "/livez"),
            "{paths:?}"
        );
    }
}

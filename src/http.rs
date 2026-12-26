//! 两个面，一套凭据：
//!
//! | 面 | 路由 | 谁用 | 认证 |
//! |---|---|---|---|
//! | 管理面 | `/api/*` | 控制台 | `wcr_…`（admin 角色）或 break-glass |
//! | 开放面 | `/open/v1/*` | 站点 / 安装脚本 | `wcr_…`（`download` 角色）|
//! | 元接口 | `/livez` | 编排探活 | 匿名，**只回 `{"status":"ok"}`** |
//! | 机器可读契约 | `/api/openapi.json`、`/open/v1/openapi.json` | AI / 客户端生成 | 匿名 |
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
use axum::routing::{get, post, put};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{Config, OpenConfig, Source};
use crate::config_store::{ConfigStore, SourceAddError};
use crate::credentials::{CredentialRuntime, VerifyError};
use crate::github::Github;
use crate::jobs::SyncJobs;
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
    /// 手动同步的后台任务状态（仅进程内）。
    pub jobs: Arc<SyncJobs>,
}

pub fn router(state: AppState) -> axum::Router {
    admin_router(state)
}

/// 管理面：控制台专用。除 `/livez`（零信息量）与 `/api/openapi.json`（公开接口契约）外全部要 admin。
pub fn admin_router(state: AppState) -> axum::Router {
    let protected = axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/syncs", get(list_syncs).post(manual_sync))
        .route("/api/syncs/jobs/{id}", get(get_sync_job))
        .route("/api/syncs/{id}", get(get_sync))
        .route(
            "/api/sources/{component}/packages/sync",
            post(manual_package_sync),
        )
        .route("/api/targets", get(list_targets))
        .route("/api/groups", post(create_group))
        .route("/api/groups/{name}", put(update_group_description))
        .route("/api/sources", post(add_source))
        .route(
            "/api/sources/{component}",
            put(update_source).delete(delete_source),
        )
        .route("/api/sources/{component}/artifacts", get(source_artifacts))
        .route("/api/components", get(list_components))
        .route("/api/storages", get(list_storages))
        .route("/api/meta", get(api_meta))
        .route("/api/api-status", get(api_status))
        .route("/api/api-self-check", post(api_self_check))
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
        .route("/api/openapi.json", get(public_openapi))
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
        // 探活的 listener/路由项：匿名，只回服务名与版本（不泄露业务数据）。
        .route("/open/v1/version", get(open_version))
        // 机器可读的接口契约：匿名，供 AI / 客户端生成阅读。
        .route("/open/v1/openapi.json", get(public_openapi))
        .merge(protected)
        .with_state(state)
}

/// 编排探活：**零信息量**，不接受、也不回报任何身份。
async fn livez() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// 开放面的 listener / 路由探活项（匿名）：证明 listener、路由前缀、TLS 可达。
async fn open_version() -> Json<serde_json::Value> {
    Json(json!({
        "service": "wist-hub",
        "surface": "open",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// 发起自检的人用的令牌（中间件注入，**不落日志**）。
#[derive(Clone)]
pub struct AuthToken(pub String);

/// 管理面中间件：默认拒绝。
async fn require_admin(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let token = wist_auth::bearer_token(request.headers()).map(str::to_string);
    if let Err(response) = authorize(&state, request.headers()) {
        return *response;
    }
    if let Some(token) = token {
        request.extensions_mut().insert(AuthToken(token));
    }
    next.run(request).await
}

/// 开放面中间件：只认 **cred 签发的**凭据（break-glass 不接受），并按角色判面。
async fn require_open(State(state): State<AppState>, request: Request, next: Next) -> Response {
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
    next.run(request).await
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let config = state.config.current();
    let credentials = state.credentials.as_deref().map(|runtime| {
        json!({
            "enabled": true,
            "audience": runtime.audience(),
            // 能通过认证的 token 条数；0 = cred 还没推过，先查对端登记与地址。
            "registered": runtime.registered(),
            // trust bundle / keyset 接收状态：未收到过时 revision = 0。
            "trust_bundle_supported": runtime.trust_bundle_supported(),
            "root_rotation_supported": runtime.root_rotation_supported(),
            "trust_bundle_revision": runtime.trust_bundle_revision(),
            "issuer_keys_generation": runtime.issuer_keys_generation(),
            "supported_signature_algorithms": runtime.supported_signature_algorithms(),
            // 安全资源订阅（cred 推送的密文信封）：enabled 后 cred 心跳从这里读公钥登记。
            "secrets_enabled": runtime.secrets_enabled(),
            "secret_items": runtime.secret_items(),
            "secret_unreadable": runtime.secret_unreadable(),
            "secret_kid": runtime.secret_kid(),
            "secret_public_key": runtime.secret_public_key(),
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
        "# TYPE wist_hub_up gauge\nwist_hub_up 1\n\
         # TYPE wist_hub_targets gauge\nwist_hub_targets {}\n\
         # TYPE wist_hub_poller_enabled gauge\nwist_hub_poller_enabled {}\n",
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

#[derive(Debug, Deserialize)]
struct ManualSyncRequest {
    component: String,
    tag: String,
    #[serde(default)]
    targets: Option<Vec<String>>,
    #[serde(default)]
    force: bool,
}

/// 手动触发一次镜像分发（控制台“手动同步”按钮）。
///
/// 立即返回 202 + job；真正同步在后台任务里执行，前端轮询 `/api/syncs/jobs/{id}`。
async fn manual_sync(
    State(state): State<AppState>,
    Json(body): Json<ManualSyncRequest>,
) -> Response {
    let config = state.config.current();
    let component = body.component.trim();
    let tag = body.tag.trim();
    if component.is_empty() || tag.is_empty() {
        return bad_request("invalid_sync_request", "component and tag are required");
    }
    if let Some(source) = config.source(component)
        && !source.images
    {
        return bad_request(
            "source_has_no_images",
            "source is configured with images = false",
        );
    }
    if config.source(component).is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    }
    let targets = body
        .targets
        .map(|names| {
            names
                .into_iter()
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|names| !names.is_empty());
    let request = sync::SyncRequest {
        component: component.to_string(),
        tag: tag.to_string(),
        targets,
        force: body.force,
        dry_run: false,
        actor: "web".to_string(),
    };
    let job = state.jobs.start("image", component, tag);
    let job_id = job.id;
    let jobs = state.jobs.clone();
    let ledger = state.ledger.clone();
    let config_for_task = config.clone();
    let job_label = format!("{}:{}", job.component, job.tag);
    tokio::spawn(async move {
        let outcome = match sync::run(config_for_task.as_ref(), ledger.as_ref(), request).await {
            Ok(report) => {
                log::info!(
                    "manual image sync {job_label} finished run {:?}",
                    report.run_id
                );
                serde_json::to_value(&report).map_err(|err| err.to_string())
            }
            Err(err) => {
                log::warn!("manual image sync {job_label} failed: {err}");
                Err(err.to_string())
            }
        };
        jobs.finish(job_id, outcome);
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

#[derive(Debug, Deserialize)]
struct ManualPackageSyncRequest {
    tag: String,
    #[serde(default)]
    storage: Option<Vec<String>>,
}

/// 手动把某个 tag 的 Release 资产同步到对象存储（不依赖 poller / 源上的 releases 开关）。
///
/// 立即返回 202 + job；真正上传在后台任务里执行，前端轮询 `/api/syncs/jobs/{id}`。
async fn manual_package_sync(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Json(body): Json<ManualPackageSyncRequest>,
) -> Response {
    let config = state.config.current();
    let Some(source) = config.source(&component) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    };
    let tag = body.tag.trim();
    if tag.is_empty() {
        return bad_request("invalid_sync_request", "tag is required");
    }
    let only = body
        .storage
        .map(|names| {
            names
                .into_iter()
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|names| !names.is_empty());
    let job = state.jobs.start("package", &component, tag);
    let job_id = job.id;
    let jobs = state.jobs.clone();
    let ledger = state.ledger.clone();
    let config_for_task = config.clone();
    let source_for_task = source.clone();
    let tag = tag.to_string();
    tokio::spawn(async move {
        let outcome = match crate::packages::sync_tag_with_actor(
            config_for_task.as_ref(),
            ledger.as_ref(),
            &source_for_task,
            &tag,
            only.as_deref(),
            "web",
        )
        .await
        {
            Ok(report) => {
                log::info!(
                    "manual package sync {}:{tag} finished run {:?}",
                    source_for_task.component,
                    report.run_id
                );
                serde_json::to_value(&report).map_err(|err| err.to_string())
            }
            Err(err) => {
                log::warn!(
                    "manual package sync {}:{tag} failed: {err}",
                    source_for_task.component
                );
                Err(err.to_string())
            }
        };
        jobs.finish(job_id, outcome);
    });
    (StatusCode::ACCEPTED, Json(job)).into_response()
}

async fn get_sync_job(State(state): State<AppState>, Path(job_id): Path<u64>) -> Response {
    match state.jobs.get(job_id) {
        Some(job) => Json(job).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "job_not_found", "message": "no such sync job"}})),
        )
            .into_response(),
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
                "download_registry": target.download_registry,
                "namespace": target.namespace,
                "insecure": target.insecure,
                "has_credentials": target.username.is_some(),
                // 二进制制品包存储与镜像并列；响应字段保留 storage 兼容。
                "storage": target
                    .binary_packages
                    .as_ref()
                    .map(|storage| storage_json(storage, Some(&target.name))),
            })
        })
        .collect();
    Json(json!({
        "targets": targets,
        "groups": groups_json(&config),
        "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
    }))
    .into_response()
}

fn groups_json(config: &Config) -> Vec<serde_json::Value> {
    config
        .groups
        .iter()
        .map(|group| {
            json!({
                "name": group.name,
                "description": group.description,
            })
        })
        .collect()
}

#[derive(Debug, Deserialize)]
struct NewGroupRequest {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize)]
struct UpdateGroupRequest {
    #[serde(default)]
    description: String,
}

/// 新建一个源分组（可空组；可选说明）。
async fn create_group(
    State(state): State<AppState>,
    Json(body): Json<NewGroupRequest>,
) -> Response {
    let name = body.name.trim();
    match state.config.add_group(name, &body.description) {
        Ok(config) => {
            log::info!(
                "config: added group {name}, now {} group(s)",
                config.groups.len()
            );
            let description = config
                .groups
                .iter()
                .find(|group| group.name == name)
                .and_then(|group| group.description.clone());
            (
                StatusCode::CREATED,
                Json(json!({
                    "group": name,
                    "description": description,
                    "groups": groups_json(&config),
                    "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
                })),
            )
                .into_response()
        }
        Err(SourceAddError::Conflict(message)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": {"code": "group_exists", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Invalid(message)) => bad_request("invalid_group", &message),
        Err(SourceAddError::Persist(message)) => {
            log::error!("config: persist group {name} failed: {message}");
            server_error("config_write_failed", &message)
        }
        Err(SourceAddError::NotFound(message)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "group_not_found", "message": message}})),
        )
            .into_response(),
    }
}

/// 修改已有分组的说明（空串 = 清除）。
async fn update_group_description(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<UpdateGroupRequest>,
) -> Response {
    let name = name.trim();
    match state
        .config
        .update_group_description(name, &body.description)
    {
        Ok(config) => {
            log::info!("config: updated group {name} description");
            let description = config
                .groups
                .iter()
                .find(|group| group.name == name)
                .and_then(|group| group.description.clone());
            Json(json!({
                "group": name,
                "description": description,
                "groups": groups_json(&config),
                "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
            }))
            .into_response()
        }
        Err(SourceAddError::NotFound(message)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "group_not_found", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Invalid(message)) => bad_request("invalid_group", &message),
        Err(SourceAddError::Persist(message)) => {
            log::error!("config: persist group {name} failed: {message}");
            server_error("config_write_failed", &message)
        }
        Err(SourceAddError::Conflict(message)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": {"code": "group_exists", "message": message}})),
        )
            .into_response(),
    }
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
    images: Option<bool>,
    #[serde(default)]
    releases: Option<bool>,
    #[serde(default)]
    storage: Option<Vec<String>>,
    #[serde(default)]
    group: Option<String>,
}

async fn add_source(State(state): State<AppState>, Json(body): Json<NewSourceRequest>) -> Response {
    let current = state.config.current();
    let mut notes = Vec::new();

    let (component, registry, repository, images, releases, storage) = if let Some(repo) = body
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
            body.images.unwrap_or(true),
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
            body.images.unwrap_or(true),
            body.releases.unwrap_or(false),
            storage,
        )
    };

    let group = body
        .group
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(group) = group.as_deref()
        && !current.groups.iter().any(|item| item.name == group)
    {
        return bad_request(
            "unknown_group",
            &format!("group {group} does not exist; create it first"),
        );
    }
    let source = Source {
        component,
        group,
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
        images,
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
        Err(SourceAddError::NotFound(message)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": message}})),
        )
            .into_response(),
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

#[derive(Debug, Deserialize)]
struct UpdateSourceRequest {
    /// 新组件名（重命名）；省略时如果只改了仓库路径且原名取自仓库名，会自动跟随。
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
    #[serde(default)]
    images: Option<bool>,
    #[serde(default)]
    releases: Option<bool>,
    #[serde(default)]
    storage: Option<Vec<String>>,
    #[serde(default)]
    group: Option<String>,
}

/// 修改已有源：其余字段按请求体覆盖（凭据留空 = 保持原值）；支持改名。
async fn update_source(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Json(body): Json<UpdateSourceRequest>,
) -> Response {
    let current = state.config.current();
    let Some(existing) = current.source(&component) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    };
    let original_leaf = existing.leaf().to_string();
    let mut next = existing.clone();
    if let Some(repository) = body.repository {
        let value = repository.trim();
        if value.is_empty() {
            return bad_request("invalid_source", "repository cannot be empty");
        }
        next.repository = value.to_string();
    }
    if let Some(component) = body.component {
        let value = component.trim();
        if value.is_empty() {
            return bad_request("invalid_source", "component cannot be empty");
        }
        next.component = value.to_string();
    } else if next.repository != existing.repository && existing.component == original_leaf {
        // 组件名约定取自仓库最后一段：只改仓库路径时同步改名，避免只改 path 不改名称。
        if let Some((_, name)) = parse_github_repo(&next.repository) {
            next.component = name;
        }
    }
    if let Some(registry) = body.registry {
        next.registry = registry.trim().to_string();
    }
    if let Some(username) = body.username {
        let value = username.trim();
        if !value.is_empty() {
            next.username = Some(value.to_string());
        }
    }
    if let Some(password) = body.password {
        let value = password.trim();
        if !value.is_empty() {
            next.password = Some(value.to_string());
        }
    }
    if let Some(images) = body.images {
        next.images = images;
    }
    if let Some(releases) = body.releases {
        next.releases = releases;
    }
    if let Some(storage) = body.storage {
        let names: Vec<String> = storage
            .into_iter()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect();
        next.storage = (!names.is_empty()).then_some(names);
    }
    if let Some(group) = body.group {
        let value = group.trim();
        if !value.is_empty() && !current.groups.iter().any(|item| item.name == value) {
            return bad_request(
                "unknown_group",
                &format!("group {value} does not exist; create it first"),
            );
        }
        next.group = (!value.is_empty()).then(|| value.to_string());
    }

    match state.config.update_source(&component, next.clone()) {
        Ok(config) => {
            if next.component != component {
                log::info!("config: renamed source {component} -> {}", next.component);
            }
            log::info!(
                "config: updated source {} ({}), images={}, releases={}",
                next.component,
                next.image(),
                next.images,
                next.releases
            );
            Json(json!({
                "source": source_json(&next),
                "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
            }))
            .into_response()
        }
        Err(SourceAddError::NotFound(message)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Invalid(message)) => bad_request("invalid_source", &message),
        Err(SourceAddError::Conflict(message)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": {"code": "source_exists", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Persist(message)) => {
            log::error!(
                "config: persist source {} failed: {message}",
                next.component
            );
            server_error("config_write_failed", &message)
        }
    }
}

#[derive(Debug, Deserialize)]
struct DeleteSourceQuery {
    #[serde(default)]
    confirm: Option<String>,
}

/// 删除已有源：必须用 `?confirm=<组件名>` 再确认一次；旧名字写 tombstone，重启后不会复活。
async fn delete_source(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Query(query): Query<DeleteSourceQuery>,
) -> Response {
    if state.config.current().source(&component).is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": "no such source"}})),
        )
            .into_response();
    }
    if query.confirm.as_deref().map(str::trim) != Some(component.as_str()) {
        return bad_request(
            "confirmation_required",
            "type the source name in ?confirm=<component> to delete it",
        );
    }
    match state.config.remove_source(&component) {
        Ok(config) => {
            log::info!(
                "config: removed source {component}, now {} source(s)",
                config.sources.len()
            );
            Json(json!({
                "removed": component,
                "sources": config.sources.iter().map(source_json).collect::<Vec<_>>(),
            }))
            .into_response()
        }
        Err(SourceAddError::NotFound(message)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "source_not_found", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Invalid(message)) => bad_request("invalid_source", &message),
        Err(SourceAddError::Conflict(message)) => (
            StatusCode::CONFLICT,
            Json(json!({"error": {"code": "source_exists", "message": message}})),
        )
            .into_response(),
        Err(SourceAddError::Persist(message)) => {
            log::error!("config: persist removed source {component} failed: {message}");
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

    let (tags, image_error) = if !source.images {
        (Vec::new(), None)
    } else {
        match sync::source_registry(source) {
            Ok(registry) => match registry.tags_list(&source.repository).await {
                Ok(tags) => {
                    let ranked = rank_tags(tags);
                    let picked = pick_channel_versions(&ranked, |tag| tag.as_str());
                    (picked, None)
                }
                Err(err) => (Vec::new(), Some(err.to_string())),
            },
            Err(err) => (Vec::new(), Some(err.to_string())),
        }
    };

    let (releases, release_error) =
        match Github::new(&config.github.api, config.github.token.as_deref()) {
            Ok(github) => match github.releases(&source.repository, 30).await {
                Ok(mut releases) => {
                    releases.sort_by(|left, right| {
                        let (left_semver, left_version) = version_sort_key(&left.tag_name);
                        let (right_semver, right_version) = version_sort_key(&right.tag_name);
                        right_semver
                            .cmp(&left_semver)
                            .then_with(|| right_version.cmp(&left_version))
                            .then_with(|| right.tag_name.cmp(&left.tag_name))
                    });
                    let picked =
                        pick_channel_versions(&releases, |release| release.tag_name.as_str());
                    (picked, None)
                }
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

/// 版本通道（用于源详情页按通道挑版本）：stable > beta > alpha。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionChannel {
    Stable,
    Beta,
    Alpha,
}

fn version_channel(tag: &str) -> VersionChannel {
    let raw = tag.strip_prefix('v').unwrap_or(tag);
    if let Ok(version) = semver::Version::parse(raw) {
        if version.pre.is_empty() {
            return VersionChannel::Stable;
        }
        let first = version
            .pre
            .as_str()
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if first.starts_with("beta") {
            return VersionChannel::Beta;
        }
        return VersionChannel::Alpha;
    }
    let lower = tag.to_ascii_lowercase();
    if lower.contains("beta") {
        VersionChannel::Beta
    } else if lower.contains("alpha") {
        VersionChannel::Alpha
    } else {
        VersionChannel::Stable
    }
}

fn version_sort_key(tag: &str) -> (u8, semver::Version) {
    let raw = tag.strip_prefix('v').unwrap_or(tag);
    match semver::Version::parse(raw) {
        Ok(version) => (1, version),
        Err(_) => (0, semver::Version::new(0, 0, 0)),
    }
}

/// 从已按版本从新到旧排好的列表里选最多 3 个：
/// 先每个通道（stable / beta / alpha）取最新一个，不够 3 个再按版本序补齐。
fn pick_channel_versions<T: Clone>(ordered: &[T], tag_of: impl Fn(&T) -> &str) -> Vec<T> {
    const MAX: usize = 3;
    let mut picked: Vec<usize> = Vec::new();
    let mut seen_channels: Vec<VersionChannel> = Vec::new();
    for (index, item) in ordered.iter().enumerate() {
        if picked.len() >= MAX {
            break;
        }
        let channel = version_channel(tag_of(item));
        if !seen_channels.contains(&channel) {
            seen_channels.push(channel);
            picked.push(index);
        }
    }
    if picked.len() < MAX {
        for index in 0..ordered.len() {
            if picked.len() >= MAX {
                break;
            }
            if !picked.contains(&index) {
                picked.push(index);
            }
        }
    }
    picked.sort_unstable();
    picked
        .into_iter()
        .filter_map(|index| ordered.get(index).cloned())
        .collect()
}

/// 公开的 OpenAPI 3.1 文档：无鉴权，供 AI / 客户端生成器阅读（内容与页面上展示的一致）。
async fn public_openapi(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    Json(openapi_document(&config)).into_response()
}

fn openapi_document(config: &Config) -> Value {
    let open = config.open.as_ref();
    let base_url = open.and_then(|open| open.base_url());
    // 契约层目录是全集（云 × 大区）；当前部署配置的 target 追加到枚举里。
    let mut targets: Vec<crate::openapi::TargetOption> = crate::targets::TARGET_CATALOG
        .iter()
        .map(|profile| crate::openapi::TargetOption {
            name: profile.id.to_string(),
        })
        .collect();
    for target in &config.targets {
        if !targets.iter().any(|item| item.name == target.name) {
            targets.push(crate::openapi::TargetOption {
                name: target.name.clone(),
            });
        }
    }
    crate::openapi::open_surface(env!("CARGO_PKG_VERSION"), base_url.as_deref(), &targets)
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
            "component_scope": "unrestricted (role check only)",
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
                "summary": "镜像引用 + Release 包签名 URL（可按 target 选云/地域）",
            },
            {
                "method": "GET",
                "path": "/open/v1/download/{component}/{version}/{file}",
                "summary": "稳定下载入口：302 到现签 URL",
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
                "path": "/api/meta",
                "summary": "本接口清单",
                "auth": true,
                "probe": "meta",
            },
            {
                "method": "POST",
                "path": "/api/groups",
                "summary": "新建源分组（写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
            },
            {
                "method": "PUT",
                "path": "/api/groups/{name}",
                "summary": "修改分组说明（写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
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
                "path": "/api/syncs/jobs/{id}",
                "summary": "手动同步后台任务的状态与结果",
                "auth": true,
                "probe": "none",
            },
            {
                "method": "GET",
                "path": "/api/syncs/{id}",
                "summary": "单次分发的 run + 逐目标 + 逐层",
                "auth": true,
                "probe": "sync_detail",
            },
            {
                "method": "POST",
                "path": "/api/syncs",
                "summary": "手动触发镜像分发（写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
            },
            {
                "method": "POST",
                "path": "/api/sources/{component}/packages/sync",
                "summary": "手动同步 Release 包到对象存储（写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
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
            {
                "method": "PUT",
                "path": "/api/sources/{component}",
                "summary": "修改已有源（可改组件名 / 重命名，写接口，不自动探测）",
                "auth": true,
                "probe": "none",
                "write": true,
            },
            {
                "method": "DELETE",
                "path": "/api/sources/{component}?confirm=<component>",
                "summary": "删除已有源（需确认组件名，写 tombstone）",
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
                    "summary": "镜像引用 + Release 包签名 URL（按凭据范围；可按 target 选云/地域）",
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
    /// 目标云/地域端点（`[[targets]].name`）。省略时返回 source + 全部 target（目录用途）。
    #[serde(default)]
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedirectQuery {
    #[serde(default)]
    storage: Option<String>,
}

/// 对象存储端点清单：只给地址，**不回声任何凭据**。
async fn list_storages(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let mut storages: Vec<serde_json::Value> = Vec::new();
    for storage in &config.storage {
        storages.push(storage_json(storage, None));
    }
    for target in &config.targets {
        if let Some(storage) = &target.binary_packages {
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

/// 预签名下载 URL 的有效期：服务端策略，不接受调用方覆盖。
const PRESIGN_TTL_SECS: u64 = 300;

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

/// 开放面的同一份数据：只检查角色（由 `require_open` 中间件完成），不限制组件范围。
async fn open_component_downloads(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Query(query): Query<DownloadsQuery>,
) -> Response {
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

    let target_filter = query
        .target
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(name) = target_filter
        && config.target(name).is_none()
    {
        let (code, message) = if crate::targets::profile(name).is_some() {
            (
                "target_not_configured",
                "target is defined in the catalog but not configured on this hub",
            )
        } else {
            ("target_not_found", "no such target")
        };
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": code, "message": message}})),
        )
            .into_response();
    }

    let expires = PRESIGN_TTL_SECS;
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

    let mut images = Vec::new();
    if source.images {
        if target_filter.is_none() {
            images.push(json!({
                "target": "source",
                "reference": format!(
                    "{}/{}:{version}",
                    source.registry.trim_end_matches('/'),
                    source.repository
                ),
                "state": "source",
                "digest": null,
            }));
        }
        for target in &config.targets {
            if target_filter.is_some_and(|name| target.name != name) {
                continue;
            }
            let detail = by_target.get(&target.name);
            images.push(json!({
                "target": target.name,
                "reference": format!(
                    "{}/{}:{version}",
                    target.image_registry().trim_end_matches('/'),
                    target.repository_for(source)
                ),
                "state": detail.map(|detail| detail.state.clone()),
                "digest": detail.and_then(|detail| detail.target_digest.clone()),
            }));
        }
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
        if target_filter.is_some_and(|name| object.storage != name) {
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
                    let url = store.presign_get(&storage.download_key(&object.key), expires);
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

    // 给了 target 时，把该目标的地址单独投影成 recommended：
    // image 是唯一的镜像地址；packages 可能多个（不同平台/文件），全部保留让调用方按需选。
    let recommended = target_filter.map(|name| {
        json!({
            "target": name,
            "image": images.first().cloned(),
            "packages": packages.clone(),
        })
    });
    let mut response = json!({
        "component": component,
        "version": version,
        "expires_in": expires,
        "images": images,
        "packages": packages,
    });
    if let Some(recommended) = recommended {
        response["recommended"] = recommended;
    }
    Json(response).into_response()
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
) -> Response {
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
    let expires = PRESIGN_TTL_SECS;
    let url = store.presign_get(&storage.download_key(&object.key), expires);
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
        "group": source.group,
        "image": source.image(),
        "registry": source.registry,
        "repository": source.repository,
        "images": source.images,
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

// ── 接口展示与验证（doc/api-display）──────────────────────────────────────
//
// 控制台只打管理面：`/api/api-status` 一次拿到探活结果 + OpenAPI；
// `/api/api-self-check` 用一把令牌做**固定列表**的回环真实调用（不是通用代理）。

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// 监听地址 → 回环基地址（`0.0.0.0` / `[::]` 改写成 `127.0.0.1`）。
fn loopback_base(listen: &str) -> String {
    let (host, port) = listen.rsplit_once(':').unwrap_or((listen, "19301"));
    let host = match host.trim_matches(['[', ']']) {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        other => other,
    };
    format!("http://{host}:{port}")
}

fn probe_client(no_proxy: bool, timeout_ms: u64, ca_file: Option<&str>) -> Option<reqwest::Client> {
    let mut builder =
        reqwest::Client::builder().timeout(std::time::Duration::from_millis(timeout_ms));
    if no_proxy {
        builder = builder.no_proxy();
    }
    if let Some(path) = ca_file {
        // 只追加这一把 CA；不是「接受任意证书」。
        match std::fs::read(path) {
            Ok(pem) => match reqwest::Certificate::from_pem(&pem) {
                Ok(cert) => builder = builder.add_root_certificate(cert),
                Err(err) => log::warn!("probe CA {path}: parse failed: {err}"),
            },
            Err(err) => log::warn!("probe CA {path}: read failed: {err}"),
        }
    }
    builder.build().ok()
}

#[allow(clippy::too_many_arguments)]
fn probe_row(
    id: &str,
    label: &str,
    covers: &str,
    url: &str,
    status: &str,
    latency_ms: i64,
    detail: String,
    checked_at_ms: i64,
) -> Value {
    json!({
        "id": id,
        "label": label,
        "covers": covers,
        "url": url,
        "status": status,
        "latency_ms": latency_ms,
        "detail": detail,
        "checked_at_ms": checked_at_ms,
    })
}

/// 被动探活：listener / 鉴权闸 / 对外 TLS。不需要业务令牌。
async fn probe_open_surface(open: &OpenConfig, checked_at_ms: i64) -> Vec<Value> {
    let loopback = loopback_base(&open.listen_addr);
    let mut rows = Vec::new();
    let Some(client) = probe_client(true, 2500, None) else {
        rows.push(probe_row(
            "listener",
            "listener / 路由",
            "监听、路由前缀、HTTP 可达",
            "",
            "not_verified",
            0,
            "无法创建探活 HTTP 客户端".into(),
            checked_at_ms,
        ));
        return rows;
    };

    // 1) listener + 路由前缀
    let url = format!("{loopback}/open/v1/version");
    let started = std::time::Instant::now();
    let row = match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            probe_row(
                "listener",
                "listener / 路由",
                "监听、路由前缀、HTTP 可达",
                &url,
                if status == 200 { "ok" } else { "unavailable" },
                started.elapsed().as_millis() as i64,
                format!("GET /open/v1/version → {status}（期望 200）"),
                checked_at_ms,
            )
        }
        Err(err) => probe_row(
            "listener",
            "listener / 路由",
            "监听、路由前缀、HTTP 可达",
            &url,
            "unavailable",
            started.elapsed().as_millis() as i64,
            format!("GET /open/v1/version 失败：{err}"),
            checked_at_ms,
        ),
    };
    rows.push(row);

    // 2) 鉴权闸：受保护路由不带令牌必须是 401
    let url = format!("{loopback}/open/v1/meta");
    let started = std::time::Instant::now();
    let row = match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            probe_row(
                "auth_gate",
                "鉴权闸",
                "受保护路由不带令牌时返回 401",
                &url,
                if status == 401 { "ok" } else { "unavailable" },
                started.elapsed().as_millis() as i64,
                format!("GET /open/v1/meta（无令牌）→ {status}（期望 401）"),
                checked_at_ms,
            )
        }
        Err(err) => probe_row(
            "auth_gate",
            "鉴权闸",
            "受保护路由不带令牌时返回 401",
            &url,
            "unavailable",
            started.elapsed().as_millis() as i64,
            format!("GET /open/v1/meta 失败：{err}"),
            checked_at_ms,
        ),
    };
    rows.push(row);

    // 3) 对外 TLS：没配地址 / 明文 / 真实验证
    match open.base_url().as_deref() {
        None => rows.push(probe_row(
            "api_tls",
            "对外 TLS 证书",
            "证书链 / 主机名 / 到期时间",
            "",
            "not_configured",
            0,
            "没有配置 [open].public_base_url：调用方拿不到可拼的对外地址".into(),
            checked_at_ms,
        )),
        Some(base) if base.starts_with("http://") => rows.push(probe_row(
            "api_tls",
            "对外 TLS 证书",
            "证书链 / 主机名 / 到期时间",
            base,
            "unavailable",
            0,
            "对外地址是 http://：令牌会明文传输".into(),
            checked_at_ms,
        )),
        Some(base) => {
            let url = format!("{}/open/v1/version", base.trim_end_matches('/'));
            let started = std::time::Instant::now();
            let row = match probe_client(false, 3000, open.probe_ca_file.as_deref()) {
                None => probe_row(
                    "api_tls",
                    "对外 TLS 证书",
                    "证书链 / 主机名 / 到期时间",
                    &url,
                    "not_verified",
                    0,
                    "无法创建 TLS 校验客户端".into(),
                    checked_at_ms,
                ),
                Some(tls) => match tls.get(&url).send().await {
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let base = base.to_string();
                        let cert =
                            tokio::task::spawn_blocking(move || read_leaf_certificate(&base))
                                .await
                                .ok()
                                .flatten();
                        let (tone, detail) = if status != 200 {
                            (
                                "unavailable",
                                format!("用系统信任链访问 {url} → {status}（入口没有返回 200）"),
                            )
                        } else {
                            match cert {
                                Some((subject, issuer, Some(not_after))) => {
                                    let days = (not_after - Utc::now().naive_utc()).num_days();
                                    let detail = format!(
                                        "证书链与主机名校验通过；subject={subject} issuer={issuer} 到期={not_after}（剩余 {days} 天）"
                                    );
                                    if days < 0 {
                                        ("unavailable", format!("{detail} —— 已过期"))
                                    } else if days <= 30 {
                                        ("warning", detail)
                                    } else {
                                        ("ok", detail)
                                    }
                                }
                                Some((subject, issuer, None)) => (
                                    "ok",
                                    format!("证书链与主机名校验通过；subject={subject} issuer={issuer}（到期时间未读取）"),
                                ),
                                None => (
                                    "ok",
                                    "证书链与主机名校验通过（到期时间未读取：容器里没有 openssl？）"
                                        .to_string(),
                                ),
                            }
                        };
                        probe_row(
                            "api_tls",
                            "对外 TLS 证书",
                            "证书链 / 主机名 / 到期时间",
                            &url,
                            tone,
                            started.elapsed().as_millis() as i64,
                            detail,
                            checked_at_ms,
                        )
                    }
                    Err(err) => {
                        let text = err.to_string();
                        let detail = if text.contains("certificate") || text.contains("tls") {
                            format!("证书校验失败：{text}")
                        } else {
                            format!("连接失败：{text}")
                        };
                        probe_row(
                            "api_tls",
                            "对外 TLS 证书",
                            "证书链 / 主机名 / 到期时间",
                            &url,
                            "unavailable",
                            started.elapsed().as_millis() as i64,
                            detail,
                            checked_at_ms,
                        )
                    }
                },
            };
            rows.push(row);
        }
    }

    rows
}

/// 读叶证书元数据：**不校验证书**的一次 TLS 握手，只取 subject / issuer / notAfter。
///
/// 信任判定完全交给上面那条 reqwest 校验连接（系统根 + `probe_ca_file`）；
/// 这条连接只回答「入口证书什么时候到期」，不能拿它当「验过了」。
fn read_leaf_certificate(base: &str) -> Option<(String, String, Option<chrono::NaiveDateTime>)> {
    let url = reqwest::Url::parse(base).ok()?;
    let host = url.host_str()?.to_string();
    let port = url.port_or_known_default()?;
    if !host
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':'))
    {
        return None;
    }
    let script = format!(
        "openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null \
         | openssl x509 -noout -subject -issuer -enddate"
    );
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut not_after = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("subject=") {
            subject = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("issuer=") {
            issuer = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("notAfter=")
            && let Ok(parsed) =
                chrono::NaiveDateTime::parse_from_str(value.trim(), "%b %e %H:%M:%S %Y GMT")
        {
            not_after = Some(parsed);
        }
    }
    Some((subject, issuer, not_after))
}

/// 控制台只打这一个接口：探活结果 + OpenAPI（唯一真源）。
async fn api_status(State(state): State<AppState>) -> Response {
    let config = state.config.current();
    let open = config.open.as_ref();
    let checked_at_ms = now_ms();
    let base_url = open.and_then(|open| open.base_url());
    let openapi = openapi_document(&config);
    // listener 只有在 cred 就位时才启动；没 cred 仍返回基址与 spec（页面要显示真实地址）。
    let enabled = open.is_some() && state.credentials.is_some();
    let interfaces = match open {
        Some(open) if enabled => probe_open_surface(open, checked_at_ms).await,
        _ => Vec::new(),
    };
    Json(json!({
        "enabled": enabled,
        "listen_addr": open.map(|open| open.listen_addr.clone()),
        "base_url": base_url,
        "credentials_enabled": state.credentials.is_some(),
        "required_role": open
            .and_then(|open| open.required_roles.first().cloned())
            .unwrap_or_default(),
        "required_roles": open.map(|open| open.required_roles.clone()).unwrap_or_default(),
        "checked_at_ms": checked_at_ms,
        "interfaces": interfaces,
        "openapi": openapi,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfCheckRequest {
    /// 被验证的令牌；留空 = 用发起自检的人自己的令牌。
    #[serde(default)]
    token: Option<String>,
}

fn truncate_body(text: &str) -> (Value, bool) {
    const LIMIT: usize = 4096;
    let truncated = text.len() > LIMIT;
    let mut end = text.len().min(LIMIT);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text[..end];
    let body =
        serde_json::from_str::<Value>(slice).unwrap_or_else(|_| Value::String(slice.to_string()));
    (body, truncated)
}

#[allow(clippy::too_many_arguments)]
async fn self_check_row(
    results: &mut Vec<Value>,
    client: &reqwest::Client,
    id: &str,
    label: &str,
    base: &str,
    path: &str,
    token: Option<&str>,
    expect: u16,
) {
    let url = format!("{base}{path}");
    let started = std::time::Instant::now();
    let mut request = client.get(&url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            let (body, truncated) = truncate_body(&text);
            let mut row = json!({
                "id": id,
                "label": label,
                "method": "GET",
                "path": path,
                "expect": expect,
                "http_status": status,
                "ok": status == expect,
                "latency_ms": started.elapsed().as_millis() as i64,
                "detail": format!("GET {path} → {status}（期望 {expect}）"),
                "body": body,
            });
            if truncated {
                row["body_truncated"] = json!(true);
            }
            results.push(row);
        }
        Err(err) => results.push(json!({
            "id": id,
            "label": label,
            "method": "GET",
            "path": path,
            "expect": expect,
            "http_status": Value::Null,
            "ok": false,
            "latency_ms": started.elapsed().as_millis() as i64,
            "detail": format!("GET {path} 失败：{err}"),
        })),
    }
}

/// 用一把令牌做回环真实调用。**固定列表**，不接受 URL / 方法。
async fn api_self_check(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthToken>,
    body: Option<Json<SelfCheckRequest>>,
) -> Response {
    let config = state.config.current();
    let Some(open) = config.open.as_ref() else {
        return Json(json!({
            "enabled": false,
            "checked_at_ms": now_ms(),
            "results": [],
        }))
        .into_response();
    };
    if state.credentials.is_none() {
        return Json(json!({
            "enabled": false,
            "checked_at_ms": now_ms(),
            "results": [],
        }))
        .into_response();
    }
    let provided = body
        .and_then(|Json(body)| body.token)
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty());
    let token_source = if provided.is_some() {
        "provided"
    } else {
        "login"
    };
    let token = provided.unwrap_or(auth.0);
    if token.is_empty()
        || token.len() > 512
        || !token.is_ascii()
        || token.chars().any(char::is_whitespace)
    {
        return bad_request(
            "invalid_token_shape",
            "token 必须是非空 ASCII、无空白、长度 <= 512",
        );
    }

    let base = loopback_base(&open.listen_addr);
    let Some(client) = probe_client(true, 2500, None) else {
        return server_error("probe_unavailable", "无法创建自检 HTTP 客户端");
    };
    let mut results = Vec::new();

    self_check_row(
        &mut results,
        &client,
        "meta",
        "开放面自述",
        &base,
        "/open/v1/meta",
        Some(&token),
        200,
    )
    .await;

    match config.sources.first() {
        Some(source) => {
            let path = format!(
                "/open/v1/components/{}/downloads?version=v0.0.0",
                encode_segment(&source.component)
            );
            self_check_row(
                &mut results,
                &client,
                "downloads",
                "组件下载地址",
                &base,
                &path,
                Some(&token),
                200,
            )
            .await;
        }
        None => results.push(json!({
            "id": "downloads",
            "label": "组件下载地址",
            "method": "GET",
            "path": "/open/v1/components/{component}/downloads",
            "expect": 200,
            "http_status": Value::Null,
            "ok": Value::Null,
            "latency_ms": 0,
            "detail": "没有配置任何源，跳过",
        })),
    }

    // 不存在 / 不在范围 → 404：证明「鉴权已过、路由也通」，与 401 区分开。
    self_check_row(
        &mut results,
        &client,
        "not_found",
        "不存在的组件（鉴权已过）",
        &base,
        "/open/v1/components/__wist_hub_self_check__/downloads",
        Some(&token),
        404,
    )
    .await;

    self_check_row(
        &mut results,
        &client,
        "baseline",
        "鉴权闸（无令牌）",
        &base,
        "/open/v1/meta",
        None,
        401,
    )
    .await;
    self_check_row(
        &mut results,
        &client,
        "listener",
        "listener / 路由（匿名）",
        &base,
        "/open/v1/version",
        None,
        200,
    )
    .await;

    Json(json!({
        "enabled": true,
        "checked_at_ms": now_ms(),
        "listen_addr": open.listen_addr,
        "base_url": open.public_base_url,
        "required_roles": open.required_roles,
        "token_source": token_source,
        "results": results,
    }))
    .into_response()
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

    use super::{AppState, open_router, parse_github_repo, pick_channel_versions, router};
    use crate::config::Config;
    use crate::config_store::ConfigStore;
    use crate::credentials::{CredentialRuntime, tests as cred_tests};
    use crate::ledger::{Ledger, MemoryLedger, ObjectRecord};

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
name = "txc-cn"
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

            jobs: Arc::new(crate::jobs::SyncJobs::new()),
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

    async fn send_json(
        app: &axum::Router,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(
                builder
                    .body(Body::from(serde_json::to_vec(&body).expect("json")))
                    .expect("request"),
            )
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

    async fn post_json(
        app: &axum::Router,
        uri: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        send_json(app, "POST", uri, bearer, body).await
    }

    async fn put_json(
        app: &axum::Router,
        uri: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        send_json(app, "PUT", uri, bearer, body).await
    }

    async fn delete(app: &axum::Router, uri: &str, bearer: Option<&str>) -> (StatusCode, Value) {
        let mut builder = Request::builder().method("DELETE").uri(uri);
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
    async fn manual_sync_endpoints_are_admin_only_and_check_the_source() {
        let app = admin_app("http-manual-sync", "wcr-admin", &["admin"]).await;
        let (status, body) = post_json(
            &app,
            "/api/syncs",
            Some("wcr-admin"),
            json!({"component": "missing", "tag": "v1"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "source_not_found");

        let (status, body) = post_json(
            &app,
            "/api/sources/missing/packages/sync",
            Some("wcr-admin"),
            json!({"tag": "v1"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "source_not_found");

        let (status, _) = post_json(
            &app,
            "/api/syncs",
            None,
            json!({"component": "missing", "tag": "v1"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = get(&app, "/api/syncs/jobs/1", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn manual_sync_rejects_blank_requests_and_package_only_sources() {
        let config = Config::parse_with(
            r#"
[server]
token = "test-token"

[[sources]]
component = "tools"
repository = "dayu-sec/tools"
images = false

[[targets]]
name = "txc-cn"
registry = "example.invalid"
namespace = "cloud"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let app = app_with(config, None);

        let (status, body) = post_json(
            &app,
            "/api/syncs",
            Some("test-token"),
            json!({"component": " ", "tag": "v1"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_sync_request");

        let (status, body) = post_json(
            &app,
            "/api/syncs",
            Some("test-token"),
            json!({"component": "tools", "tag": "v1"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "source_has_no_images");

        let (status, body) = post_json(
            &app,
            "/api/sources/tools/packages/sync",
            Some("test-token"),
            json!({"tag": "   "}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_sync_request");
    }

    fn update_source_config() -> Config {
        Config::parse_with(
            r#"
[server]
token = "test-token"

[[sources]]
component = "wist-agent"
registry = "ghcr.io"
repository = "dayu-sec/wist-agent"
username = "u"
password = "p"

[[sources]]
component = "taken"
registry = "ghcr.io"
repository = "dayu-sec/taken"

[[sources]]
component = "custom"
registry = "ghcr.io"
repository = "dayu-sec/old"

[[targets]]
name = "txc-cn"
registry = "example.invalid"
namespace = "cloud"
"#,
            &EnvDict::new(),
        )
        .expect("config")
    }

    #[tokio::test]
    async fn updating_a_source_can_rename_it_and_keeps_credentials() {
        let app = app_with(update_source_config(), None);
        let (status, body) = put_json(
            &app,
            "/api/sources/wist-agent",
            Some("test-token"),
            json!({
                "component": "wist-agent2",
                "repository": "dayu-sec/wist-agent2",
                "images": false,
                "storage": []
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"]["component"], "wist-agent2");
        assert_eq!(body["source"]["repository"], "dayu-sec/wist-agent2");
        assert_eq!(body["source"]["images"], false);
        assert_eq!(body["source"]["has_credentials"], true);
        assert!(
            body["sources"]
                .as_array()
                .expect("sources")
                .iter()
                .all(|source| source["component"] != "wist-agent"),
            "{body}"
        );

        let (status, body) = put_json(
            &app,
            "/api/sources/wist-agent",
            Some("test-token"),
            json!({"repository": "dayu-sec/wist-agent2"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "source_not_found");
    }

    #[tokio::test]
    async fn updating_only_the_repository_follows_the_repo_name() {
        let app = app_with(update_source_config(), None);
        let (status, body) = put_json(
            &app,
            "/api/sources/wist-agent",
            Some("test-token"),
            json!({"repository": "dayu-sec/wist-agent-renamed"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"]["component"], "wist-agent-renamed");

        // 自定义组件名不跟仓库最后一段绑定时，只改仓库不改名。
        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"repository": "dayu-sec/custom-renamed"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"]["component"], "custom");
    }

    #[tokio::test]
    async fn source_groups_can_be_created_and_assigned() {
        let app = app_with(update_source_config(), None);

        // 分组必须先显式创建，给源传未建过的组要拒绝。
        let (status, body) = post_json(
            &app,
            "/api/sources",
            Some("test-token"),
            json!({"repo": "dayu-sec/new-src", "group": "team-b"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "unknown_group");
        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"group": "team-a"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "unknown_group");

        // 新建空分组（trim 后落库，带说明）。
        let (status, body) = post_json(
            &app,
            "/api/groups",
            Some("test-token"),
            json!({"name": " team-a ", "description": " dayu-sec 的源 "}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["group"], "team-a");
        assert_eq!(body["description"], "dayu-sec 的源");
        assert_eq!(
            body["groups"],
            json!([{"name": "team-a", "description": "dayu-sec 的源"}])
        );
        assert_eq!(body["sources"].as_array().expect("sources").len(), 3);

        // 分组说明可更新、可清空；空名/不存在分组有对应错误。
        let (status, body) = put_json(
            &app,
            "/api/groups/team-a",
            Some("test-token"),
            json!({"description": " 更新后的说明 "}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["description"], "更新后的说明");
        let (status, body) = put_json(
            &app,
            "/api/groups/missing",
            Some("test-token"),
            json!({"description": "x"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "group_not_found");

        // 重复建组冲突；空名非法。
        let (status, body) = post_json(
            &app,
            "/api/groups",
            Some("test-token"),
            json!({"name": "team-a"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "group_exists");
        let (status, body) = post_json(
            &app,
            "/api/groups",
            Some("test-token"),
            json!({"name": "   "}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_group");

        let (status, body) = post_json(
            &app,
            "/api/groups",
            Some("test-token"),
            json!({"name": "team-b"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        // 在组内添加源（组名 trim 后落库）。
        let (status, body) = post_json(
            &app,
            "/api/sources",
            Some("test-token"),
            json!({"repo": "dayu-sec/new-src", "group": " team-b "}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["source"]["group"], "team-b");

        // 把已有源移入组。
        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"group": " team-a "}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"]["group"], "team-a");

        let (status, body) = get(&app, "/api/targets", Some("test-token")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["groups"],
            json!([
                {"name": "team-a", "description": "更新后的说明"},
                {"name": "team-b", "description": null}
            ])
        );
        let custom = body["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .find(|source| source["component"] == "custom")
            .expect("custom source");
        assert_eq!(custom["group"], "team-a");

        // 清空分组。
        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"group": "  "}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["source"]["group"].is_null(), "{body}");

        // 分组说明可以清空；超长分组名拒绝。
        let (status, body) = put_json(
            &app,
            "/api/groups/team-a",
            Some("test-token"),
            json!({"description": "   "}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["description"].is_null(), "{body}");
        let (status, body) = post_json(
            &app,
            "/api/groups",
            Some("test-token"),
            json!({"name": "x".repeat(65), "description": "too long"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_group");
    }

    #[tokio::test]
    async fn updating_a_source_rejects_conflicts_and_blank_names() {
        let app = app_with(update_source_config(), None);
        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"component": "taken"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "source_exists");

        let (status, body) = put_json(
            &app,
            "/api/sources/custom",
            Some("test-token"),
            json!({"component": "   "}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_source");
    }

    #[tokio::test]
    async fn deleting_a_source_requires_the_exact_name_confirmation() {
        let app = app_with(update_source_config(), None);
        let (status, _) = delete(&app, "/api/sources/custom?confirm=custom", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body) = delete(
            &app,
            "/api/sources/missing?confirm=missing",
            Some("test-token"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "source_not_found");

        let (status, body) = delete(&app, "/api/sources/custom", Some("test-token")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "confirmation_required");

        let (status, body) = delete(
            &app,
            "/api/sources/custom?confirm=wrong",
            Some("test-token"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "confirmation_required");

        let (status, body) = delete(
            &app,
            "/api/sources/custom?confirm=custom",
            Some("test-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["removed"], "custom");
        assert!(
            body["sources"]
                .as_array()
                .expect("sources")
                .iter()
                .all(|source| source["component"] != "custom"),
            "{body}"
        );

        // 删除只影响这一个源：其余源与 target 列表保持不变。
        let (status, body) = get(&app, "/api/targets", Some("test-token")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sources = body["sources"].as_array().expect("sources");
        assert!(
            sources
                .iter()
                .any(|source| source["component"] == "wist-agent"),
            "{body}"
        );
        assert!(
            sources.iter().all(|source| source["component"] != "custom"),
            "{body}"
        );
        assert_eq!(
            body["targets"].as_array().expect("targets").len(),
            1,
            "{body}"
        );

        let (status, body) = delete(
            &app,
            "/api/sources/custom?confirm=custom",
            Some("test-token"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "source_not_found");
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
        assert_eq!(body["credentials"]["audience"], "wist-hub");
        assert_eq!(body["credentials"]["registered"], 1);
        assert_eq!(body["credentials"]["trust_bundle_supported"], false);
        assert_eq!(body["credentials"]["root_rotation_supported"], false);
        assert_eq!(body["credentials"]["trust_bundle_revision"], 0);
        assert_eq!(body["credentials"]["issuer_keys_generation"], 0);
        assert_eq!(
            body["credentials"]["supported_signature_algorithms"],
            json!(["ed25519", "ecdsa-p384-sha384"])
        );
        assert_eq!(body["credentials"]["secrets_enabled"], false);
        assert_eq!(body["credentials"]["secret_items"], 0);
        assert_eq!(body["credentials"]["secret_unreadable"], 0);
        assert!(body["credentials"]["secret_kid"].is_null());
        assert!(body["credentials"]["secret_public_key"].is_null());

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

[[targets]]
name = "txc-cn"
registry = "dy-sec.tencentcloudcr.com"
namespace = "cloud"

[targets.storage]
kind = "cos"
region = "ap-guangzhou"
bucket = "wist-test"
secret_id = "test-id"
secret_key = "test-key"

[[targets]]
name = "txc-hk"
registry = "dy-sec-hk.tencentcloudcr.com"
namespace = "cloud"

[targets.storage]
kind = "cos"
region = "ap-hongkong"
bucket = "wist-test-hk"
secret_id = "test-id"
secret_key = "test-key"

[[targets]]
name = "ali-cn"
registry = "cn-hangzhou.cr.aliyuncs.com"
namespace = "cloud"

[targets.storage]
kind = "oss"
region = "cn-hangzhou"
bucket = "ali-test"
secret_id = "test-id"
secret_key = "test-key"

[[targets]]
name = "ali-hk"
registry = "cn-hongkong.cr.aliyuncs.com"
namespace = "cloud"
"#,
            &EnvDict::new(),
        )
        .expect("config")
    }

    async fn open_app(token: &str, roles: &[&str], components: Option<&[&str]>) -> axum::Router {
        open_app_with_ledger(token, roles, components, Arc::new(MemoryLedger::new())).await
    }

    async fn open_app_with_ledger(
        token: &str,
        roles: &[&str],
        components: Option<&[&str]>,
        ledger: Arc<MemoryLedger>,
    ) -> axum::Router {
        let peer = cred_tests::peer("open");
        let entry = match components {
            Some(components) => cred_tests::scoped_entry(token, "site", roles, components),
            None => cred_tests::entry(token, "site", roles),
        };
        cred_tests::register(&peer, entry).await;
        let runtime = CredentialRuntime::for_tests(peer, vec!["admin".to_string()]);
        open_router(AppState {
            config: Arc::new(ConfigStore::in_memory(open_config())),
            ledger,
            credentials: Some(Arc::new(runtime)),

            jobs: Arc::new(crate::jobs::SyncJobs::new()),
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
    async fn open_downloads_only_check_the_role_not_component_resources() {
        // 即使凭据声明了不包含该组件的 resources.components，也只按角色放行。
        let scoped_other = open_app("wcr-other", &["download"], Some(&["other-component"])).await;
        let (status, body) = get(
            &scoped_other,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-other"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // 没声明 resources.components 的下载凭据同样可用。
        let unscoped = open_app("wcr-unscoped", &["download"], None).await;
        let (status, body) = get(
            &unscoped,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-unscoped"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // 角色不够仍然拒绝；开放面不接受 read 角色。
        let read = open_app("wcr-read", &["read"], None).await;
        let (status, body) = get(
            &read,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-read"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "open_role_required");

        // 稳定下载入口也不再返回组件范围错误（这里只走到对象不存在）。
        let (status, body) = get(
            &unscoped,
            "/open/v1/download/wist-field-api/v1.0.0/a.tar.gz",
            Some("wcr-unscoped"),
        )
        .await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
        assert_ne!(
            body["error"]["code"],
            json!("component_scope_required"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn open_downloads_can_select_a_target() {
        let app = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;

        // 不指定 target：保留目录语义（source + 全部 target）。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let targets: Vec<&str> = body["images"]
            .as_array()
            .expect("images")
            .iter()
            .map(|image| image["target"].as_str().expect("target"))
            .collect();
        assert_eq!(
            targets,
            vec!["source", "txc-cn", "txc-hk", "ali-cn", "ali-hk"]
        );
        assert!(body.get("recommended").is_none());

        // 大陆：返回大陆端点；香港：返回香港端点（地址按 target 变化）。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=txc-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "dy-sec.tencentcloudcr.com/cloud/wist-field-api:v1.0.0"
        );
        assert_eq!(body["recommended"]["target"], "txc-cn");

        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=txc-hk",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "dy-sec-hk.tencentcloudcr.com/cloud/wist-field-api:v1.0.0"
        );

        // 阿里云大陆也能被单独选中。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=ali-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "cn-hangzhou.cr.aliyuncs.com/cloud/wist-field-api:v1.0.0"
        );

        // 没配 storage 的阿里云香港 target：镜像仍可推荐，包为空。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=ali-hk",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "cn-hongkong.cr.aliyuncs.com/cloud/wist-field-api:v1.0.0"
        );
        assert!(
            body["recommended"]["packages"]
                .as_array()
                .expect("recommended packages")
                .is_empty()
        );

        // 目录里定义了但当前未配置：明确 404 target_not_configured。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=aws-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "target_not_configured");

        // target 两端空白被忽略；旧 expires 参数被忽略，固定 300s。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=%20txc-cn%20&expires=9999",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["recommended"]["target"], "txc-cn");
        assert_eq!(body["expires_in"], 300);

        // target 大小写敏感：完全未知的 target 返回 404 target_not_found。
        for target in ["TXC-CN", "missing"] {
            let (status, body) = get(
                &app,
                &format!(
                    "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target={target}"
                ),
                Some("wcr-dl"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(body["error"]["code"], "target_not_found");
        }
    }

    #[tokio::test]
    async fn open_downloads_target_filters_packages() {
        let ledger = Arc::new(MemoryLedger::new());
        for (storage, file, state) in [
            ("txc-cn", "cn-a.tar.gz", "ok"),
            ("txc-cn", "cn-b.tar.gz", "skipped"),
            ("txc-cn", "cn-failed.tar.gz", "failed"),
            ("txc-hk", "hk.tar.gz", "ok"),
            ("ali-cn", "ali.tar.gz", "ok"),
            ("other", "other.tar.gz", "ok"),
        ] {
            ledger
                .object(ObjectRecord {
                    component: "wist-field-api",
                    version: "v1.0.0",
                    storage,
                    key: file,
                    size: 1,
                    sha256: None,
                    state,
                })
                .await
                .expect("record object");
        }
        let app =
            open_app_with_ledger("wcr-dl", &["download"], Some(&["wist-field-api"]), ledger).await;

        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=txc-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let packages = body["packages"].as_array().expect("packages");
        assert_eq!(packages.len(), 2, "{body}");
        assert!(
            packages
                .iter()
                .all(|package| package["storage"] == "txc-cn"),
            "{body}"
        );
        let files: std::collections::BTreeSet<&str> = packages
            .iter()
            .map(|package| package["file"].as_str().expect("file"))
            .collect();
        assert_eq!(files, ["cn-a.tar.gz", "cn-b.tar.gz"].into_iter().collect());
        assert_eq!(body["expires_in"], 300);
        let recommended = body["recommended"]["packages"]
            .as_array()
            .expect("recommended packages");
        // 同一 target 的多个包全部保留，不替调用方选一个；failed 对象不出现。
        assert_eq!(recommended.len(), 2, "{body}");
        assert!(
            recommended
                .iter()
                .all(|package| package["storage"] == "txc-cn"),
            "{body}"
        );

        // 香港 target 只拿香港存储的包。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=txc-hk",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["recommended"]["packages"][0]["storage"], "txc-hk");
        assert_eq!(body["recommended"]["packages"][0]["file"], "hk.tar.gz");

        // 阿里云 target 的包来自 OSS，地址带地域信息。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=ali-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "cn-hangzhou.cr.aliyuncs.com/cloud/wist-field-api:v1.0.0"
        );
        let ali_packages = body["recommended"]["packages"]
            .as_array()
            .expect("recommended packages");
        assert_eq!(ali_packages.len(), 1, "{body}");
        assert_eq!(ali_packages[0]["storage"], "ali-cn");
        assert_eq!(ali_packages[0]["provider"], "oss");
        assert_eq!(ali_packages[0]["region"], "cn-hangzhou");
        assert_eq!(
            ali_packages[0]["endpoint"],
            "https://ali-test.oss-cn-hangzhou.aliyuncs.com"
        );

        // 没配 storage 的 target：镜像仍可推荐，但包为空。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0&target=ali-hk",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["recommended"]["packages"]
                .as_array()
                .expect("recommended packages")
                .is_empty()
        );

        // 不传 target：全部合法对象（ok/skipped）都出现，failed 被过滤。
        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?version=v1.0.0",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let all_files: std::collections::BTreeSet<&str> = body["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .map(|package| package["file"].as_str().expect("file"))
            .collect();
        assert_eq!(
            all_files,
            [
                "ali.tar.gz",
                "cn-a.tar.gz",
                "cn-b.tar.gz",
                "hk.tar.gz",
                "other.tar.gz"
            ]
            .into_iter()
            .collect()
        );
        assert!(body.get("recommended").is_none());
    }

    #[tokio::test]
    async fn open_downloads_target_uses_latest_object_version_when_version_is_omitted() {
        let ledger = Arc::new(MemoryLedger::new());
        ledger
            .object(ObjectRecord {
                component: "wist-field-api",
                version: "v2.0.0",
                storage: "txc-cn",
                key: "wist-field-api/v2.0.0/latest.tar.gz",
                size: 1,
                sha256: None,
                state: "ok",
            })
            .await
            .expect("record object");
        let app =
            open_app_with_ledger("wcr-dl", &["download"], Some(&["wist-field-api"]), ledger).await;

        let (status, body) = get(
            &app,
            "/open/v1/components/wist-field-api/downloads?target=txc-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["version"], "v2.0.0");
        assert_eq!(
            body["recommended"]["image"]["reference"],
            "dy-sec.tencentcloudcr.com/cloud/wist-field-api:v2.0.0"
        );
        let packages = body["recommended"]["packages"]
            .as_array()
            .expect("recommended packages");
        assert_eq!(packages.len(), 1, "{body}");
        assert_eq!(packages[0]["file"], "latest.tar.gz");

        // target 校验先于版本解析：即使没给 version，未知/未配置 target 也是 404。
        for target in ["aws-cn", "missing"] {
            let (status, body) = get(
                &app,
                &format!("/open/v1/components/wist-field-api/downloads?target={target}"),
                Some("wcr-dl"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        }
    }

    #[tokio::test]
    async fn open_download_redirect_signs_only_the_selected_storage_object() {
        let ledger = Arc::new(MemoryLedger::new());
        ledger
            .object(ObjectRecord {
                component: "wist-field-api",
                version: "v1.0.0",
                storage: "txc-cn",
                key: "wist-field-api/v1.0.0/a.tar.gz",
                size: 1,
                sha256: None,
                state: "ok",
            })
            .await
            .expect("record object");
        ledger
            .object(ObjectRecord {
                component: "wist-field-api",
                version: "v1.0.0",
                storage: "other",
                key: "wist-field-api/v1.0.0/a.tar.gz",
                size: 1,
                sha256: None,
                state: "ok",
            })
            .await
            .expect("record other object");
        let app =
            open_app_with_ledger("wcr-dl", &["download"], Some(&["wist-field-api"]), ledger).await;

        let request = Request::builder()
            .method("GET")
            .uri("/open/v1/download/wist-field-api/v1.0.0/a.tar.gz?storage=txc-cn")
            .header("authorization", "Bearer wcr-dl")
            .body(Body::empty())
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::FOUND);
        let location = response
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("location string");
        assert!(
            location.contains("wist-test.cos.ap-guangzhou.myqcloud.com"),
            "{location}"
        );
        assert!(
            location.contains("wist-field-api/v1.0.0/a.tar.gz"),
            "{location}"
        );

        // storage 不存在 → 404 artifact_not_found（不是 500）。
        let (status, body) = get(
            &app,
            "/open/v1/download/wist-field-api/v1.0.0/a.tar.gz?storage=missing",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "artifact_not_found");

        // 不在 credential 组件范围内 → 404（不区分不存在与无权）。
        let (status, body) = get(
            &app,
            "/open/v1/download/wist-field-web/v1.0.0/a.tar.gz?storage=txc-cn",
            Some("wcr-dl"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn openapi_documents_are_public_on_both_surfaces() {
        // 管理面同源入口（控制台所在端口）：匿名可读机器可读契约。
        let admin = admin_app("openapi-public", "wcr-admin", &["admin"]).await;
        let (status, body) = get(&admin, "/api/openapi.json", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["openapi"], "3.1.0");
        assert!(body["paths"]["/open/v1/components/{component}/downloads"].is_object());
        assert!(body["paths"]["/open/v1/openapi.json"].is_object());
        // 其他管理面接口仍然要求令牌。
        let (status, _) = get(&admin, "/api/targets", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // 开放面同样匿名可读，且不需要 download 角色令牌。
        let open = open_app("wcr-dl", &["download"], None).await;
        let (status, body) = get(&open, "/open/v1/openapi.json", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["paths"]["/open/v1/openapi.json"]["get"]["security"],
            json!([])
        );
        // 受保护接口仍要求令牌。
        let (status, _) = get(&open, "/open/v1/meta", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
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

    #[test]
    fn openapi_declares_exactly_the_open_routes() {
        let mut routes = crate::openapi::declared_routes();
        routes.sort();
        let mut expected = vec![
            (
                "GET".to_string(),
                "/open/v1/components/{component}/downloads".to_string(),
            ),
            (
                "GET".to_string(),
                "/open/v1/download/{component}/{version}/{file}".to_string(),
            ),
            ("GET".to_string(), "/open/v1/meta".to_string()),
            ("GET".to_string(), "/open/v1/openapi.json".to_string()),
            ("GET".to_string(), "/open/v1/version".to_string()),
        ];
        expected.sort();
        assert_eq!(routes, expected);
    }

    #[tokio::test]
    async fn api_status_needs_a_token_and_returns_the_spec() {
        let app = admin_app("status", "wcr-admin", &["admin"]).await;
        let (status, body) = get(&app, "/api/api-status", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = get(&app, "/api/api-status", Some("wcr-admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false);
        assert!(body["interfaces"].as_array().unwrap().is_empty());
        assert_eq!(body["openapi"]["openapi"], "3.1.0");
        assert_eq!(body["openapi"]["servers"][0]["url"], "https://<开放面地址>");
        // 管理面接口绝不能出现在开放面 spec 里。
        for path in body["openapi"]["paths"].as_object().unwrap().keys() {
            assert!(path.starts_with("/open/v1"), "{path}");
        }
        // target 是配置里有限的 target 名集合，spec 里必须是枚举而不是自由字符串。
        let parameters = body["openapi"]["paths"]
            ["/open/v1/components/{component}/downloads"]["get"]["parameters"]
            .as_array()
            .expect("parameters");
        let target = parameters
            .iter()
            .find(|parameter| parameter["name"] == "target")
            .expect("target parameter");
        assert_eq!(
            target["schema"]["enum"],
            json!(["txc-cn", "txc-hk", "ali-cn", "ali-hk", "aws-cn", "aws-hk"])
        );
        let description = target["description"].as_str().expect("description");
        assert!(description.contains("目标端"), "{description}");
        assert!(!description.contains("腾讯云"), "{description}");
        assert!(!description.contains("example.invalid"), "{description}");
    }

    #[tokio::test]
    async fn open_base_url_is_reported_even_before_credentials() {
        // 配了地址、还没接 cred：listener 不启动（enabled=false），但基址要写进 spec，
        // 页面 curl 才能显示真实地址而不是占位符。
        let config = Config::parse_with(
            r#"
[server]
token = "legacy-token"

[open]
public_base_url = "hub.dev.wist.lab"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let app = app_with(config, None);
        let (status, body) = get(&app, "/api/api-status", Some("legacy-token")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false);
        assert!(body["interfaces"].as_array().unwrap().is_empty());
        assert_eq!(body["base_url"], "https://hub.dev.wist.lab");
        assert_eq!(
            body["openapi"]["servers"][0]["url"],
            "https://hub.dev.wist.lab"
        );
    }

    #[tokio::test]
    async fn self_check_reports_disabled_when_open_is_absent() {
        let app = admin_app("selfcheck", "wcr-admin", &["admin"]).await;
        let (status, body) =
            post_json(&app, "/api/api-self-check", Some("wcr-admin"), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false);
        assert!(body["results"].as_array().unwrap().is_empty());
    }

    fn open_config_on(listen: &str) -> Config {
        Config::parse_with(
            &format!(
                r#"
[credentials]
file = "./cred.toml"
required_roles = ["admin"]

[open]
listen_addr = "{listen}"

[[sources]]
component = "wist-field-api"
registry = "ghcr.io"
repository = "dayu-sec/wist-field-api"
"#
            ),
            &EnvDict::new(),
        )
        .expect("config")
    }

    #[tokio::test]
    async fn api_status_probes_a_live_open_listener_and_self_check_calls_it() {
        let peer = cred_tests::peer("probe");
        cred_tests::register(&peer, cred_tests::entry("wcr-admin", "admin", &["admin"])).await;
        cred_tests::register(
            &peer,
            cred_tests::scoped_entry("wcr-dl", "site", &["download"], &["wist-field-api"]),
        )
        .await;
        let runtime = Arc::new(CredentialRuntime::for_tests(
            peer,
            vec!["admin".to_string()],
        ));

        // 开放面真的起在一个临时端口上。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let open_state = AppState {
            config: Arc::new(ConfigStore::in_memory(open_config_on(&addr.to_string()))),
            ledger: Arc::new(MemoryLedger::new()),
            credentials: Some(runtime.clone()),

            jobs: Arc::new(crate::jobs::SyncJobs::new()),
        };
        let open_app_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, open_router(open_state)).await;
        });

        // 管理面拿着同一个 runtime，[open] 指向刚起的端口。
        let admin = router(AppState {
            config: Arc::new(ConfigStore::in_memory(open_config_on(&addr.to_string()))),
            ledger: Arc::new(MemoryLedger::new()),
            credentials: Some(runtime),

            jobs: Arc::new(crate::jobs::SyncJobs::new()),
        });

        let (status, body) = get(&admin, "/api/api-status", Some("wcr-admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], true);
        let probes = body["interfaces"].as_array().expect("interfaces");
        assert_eq!(probes.len(), 3, "{probes:?}");
        assert_eq!(probes[0]["status"], "ok", "listener: {probes:?}");
        assert_eq!(probes[1]["status"], "ok", "auth gate: {probes:?}");
        assert_eq!(probes[2]["status"], "not_configured", "tls: {probes:?}");

        let (status, body) =
            post_json(&admin, "/api/api-self-check", Some("wcr-admin"), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], true);
        assert_eq!(body["token_source"], "login");
        let results = body["results"].as_array().expect("results");
        let ok = results
            .iter()
            .filter(|row| row["ok"] == json!(true))
            .count();
        assert_eq!(ok, results.len(), "{results:?}");

        // 页面填写的 API token 真的被拿去回环调用，而不是忽略输入框。
        let (status, body) = post_json(
            &admin,
            "/api/api-self-check",
            Some("wcr-admin"),
            json!({"token": "wcr-dl"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["token_source"], "provided");
        let results = body["results"].as_array().expect("results");
        let meta = results
            .iter()
            .find(|row| row["id"] == "meta")
            .expect("meta row");
        assert_eq!(meta["http_status"], 200, "{meta}");
        let downloads = results
            .iter()
            .find(|row| row["id"] == "downloads")
            .expect("downloads row");
        assert_eq!(downloads["http_status"], 200, "{downloads}");

        let (status, body) = post_json(
            &admin,
            "/api/api-self-check",
            Some("wcr-admin"),
            json!({"token": "wcr-invalid"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["token_source"], "provided");
        let results = body["results"].as_array().expect("results");
        let meta = results
            .iter()
            .find(|row| row["id"] == "meta")
            .expect("meta row");
        assert_eq!(meta["http_status"], 401, "{meta}");
        assert_eq!(meta["ok"], false, "{meta}");
        let baseline = results
            .iter()
            .find(|row| row["id"] == "baseline")
            .expect("baseline row");
        assert_eq!(baseline["ok"], true, "{baseline}");

        // 只填空白等于没填：回退到当前登录令牌，不把空白当 provided。
        let (status, body) = post_json(
            &admin,
            "/api/api-self-check",
            Some("wcr-admin"),
            json!({"token": "   "}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["token_source"], "login");
        let results = body["results"].as_array().expect("results");
        let ok = results
            .iter()
            .filter(|row| row["ok"] == json!(true))
            .count();
        assert_eq!(ok, results.len(), "{results:?}");

        // 形状不合法的 token 直接被拒（不发起回环调用）。
        let (status, body) = post_json(
            &admin,
            "/api/api-self-check",
            Some("wcr-admin"),
            json!({"token": "has space"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_token_shape");

        open_app_handle.abort();
    }

    #[test]
    fn artifacts_pick_at_most_three_versions_covering_channels() {
        let ordered = vec![
            "v0.62.2-alpha",
            "v0.62.1-alpha",
            "v0.61.0-beta",
            "v0.60.0",
            "v0.59.0",
        ];
        let picked = pick_channel_versions(&ordered, |tag| *tag);
        assert_eq!(picked, vec!["v0.62.2-alpha", "v0.61.0-beta", "v0.60.0"]);

        let all_alpha = vec![
            "v0.62.2-alpha",
            "v0.62.1-alpha",
            "v0.62.0-alpha",
            "v0.61.9-alpha",
        ];
        let picked = pick_channel_versions(&all_alpha, |tag| *tag);
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0], "v0.62.2-alpha");
        assert_eq!(picked[2], "v0.62.0-alpha");
    }

    #[tokio::test]
    async fn open_version_is_anonymous_and_carries_no_business_data() {
        let app = open_app("wcr-dl", &["download"], Some(&["wist-field-api"])).await;
        let (status, body) = get(&app, "/open/v1/version", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["surface"], "open");
        assert!(body.get("components").is_none());
        assert!(body.get("sources").is_none());
    }
}

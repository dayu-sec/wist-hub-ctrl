//! Release 包 → COS / OSS 的端到端契约：对着进程内的假 GitHub + 假对象存储跑。
//!
//! 验五件事：
//!
//! 1. 按 tag 找到 release，逐个资产上传到 `<prefix>/<component>/<version>/<file>`；
//! 2. COS 上传请求带 v5 的 `Authorization`（`q-sign-algorithm=sha1`）；
//! 3. OSS 上传请求带 V4 的 `Authorization`（`OSS4-HMAC-SHA256`）；
//! 4. 第二轮靠目标端 `HEAD` 跳过，零 PUT；
//! 5. 没有 Release 时是空操作。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};
use tower::ServiceExt;

use orion_variate::vars::EnvDict;
use wist_hub_ctrl::config::Config;
use wist_hub_ctrl::config_store::ConfigStore;
use wist_hub_ctrl::jobs::SyncJobs;
use wist_hub_ctrl::ledger::{Ledger, MemoryLedger};
use wist_hub_ctrl::packages;

// ── 假 GitHub ──────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Gh(Arc<Mutex<GhState>>);

#[derive(Default)]
struct GhState {
    release_tag: Option<String>,
    /// id → (name, bytes)
    assets: BTreeMap<u64, (String, Bytes)>,
}

impl Gh {
    fn set_release(&self, tag: &str, assets: Vec<(u64, &str, &[u8])>) {
        let mut state = self.0.lock().unwrap();
        state.release_tag = Some(tag.to_string());
        state.assets.clear();
        for (id, name, bytes) in assets {
            state
                .assets
                .insert(id, (name.to_string(), Bytes::from(bytes.to_vec())));
        }
    }
}

async fn gh_release(
    State(gh): State<Gh>,
    method: Method,
    Path((_owner, _repo, tag)): Path<(String, String, String)>,
) -> Response {
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let state = gh.0.lock().unwrap();
    if state.release_tag.as_deref() != Some(tag.as_str()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let assets: Vec<_> = state
        .assets
        .iter()
        .map(|(id, (name, bytes))| {
            json!({
                "id": id,
                "name": name,
                "size": bytes.len(),
                "content_type": "application/gzip",
                "state": "uploaded",
            })
        })
        .collect();
    axum::Json(json!({
        "tag_name": tag,
        "draft": false,
        "assets": assets,
    }))
    .into_response()
}

async fn gh_asset(
    State(gh): State<Gh>,
    Path((_owner, _repo, id)): Path<(String, String, String)>,
) -> Response {
    let id: u64 = match id.parse() {
        Ok(id) => id,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let state = gh.0.lock().unwrap();
    match state.assets.get(&id) {
        Some((_, bytes)) => (StatusCode::OK, bytes.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn spawn_github() -> (String, Gh) {
    let gh = Gh::default();
    let app = axum::Router::new()
        .route("/repos/{owner}/{repo}/releases/tags/{tag}", any(gh_release))
        .route("/repos/{owner}/{repo}/releases/assets/{id}", any(gh_asset))
        .with_state(gh.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), gh)
}

// ── 假对象存储（COS / OSS 共用） ──────────────────────────────────────────

#[derive(Clone)]
struct FakeStore(Arc<Mutex<StoreState>>);

struct StoreState {
    objects: BTreeMap<String, Bytes>,
    puts: usize,
    auth: Vec<String>,
    /// PUT 必须带的 `Authorization` 前缀（区分 COS v5 与 OSS V4）。
    auth_prefix: &'static str,
}

impl FakeStore {
    fn new(auth_prefix: &'static str) -> Self {
        Self(Arc::new(Mutex::new(StoreState {
            objects: BTreeMap::new(),
            puts: 0,
            auth: Vec::new(),
            auth_prefix,
        })))
    }

    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.0
            .lock()
            .unwrap()
            .objects
            .get(key)
            .cloned()
            .map(|b| b.to_vec())
    }

    fn puts(&self) -> usize {
        self.0.lock().unwrap().puts
    }

    fn auth(&self) -> Vec<String> {
        self.0.lock().unwrap().auth.clone()
    }
}

async fn store_handler(
    State(store): State<FakeStore>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = uri.path().trim_start_matches('/').to_string();
    match method {
        Method::HEAD => {
            let state = store.0.lock().unwrap();
            match state.objects.get(&key) {
                Some(bytes) => (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_LENGTH, bytes.len().to_string())],
                )
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        Method::PUT => {
            let auth = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let prefix = store.0.lock().unwrap().auth_prefix;
            if !auth.starts_with(prefix) {
                return StatusCode::FORBIDDEN.into_response();
            }
            if prefix.starts_with("OSS4-") {
                let sha = headers
                    .get("x-oss-content-sha256")
                    .and_then(|value| value.to_str().ok());
                let date = headers
                    .get("x-oss-date")
                    .and_then(|value| value.to_str().ok());
                if sha != Some("UNSIGNED-PAYLOAD") || date.unwrap_or_default().is_empty() {
                    return StatusCode::FORBIDDEN.into_response();
                }
            }
            let mut state = store.0.lock().unwrap();
            state.objects.insert(key, body);
            state.puts += 1;
            state.auth.push(auth);
            StatusCode::OK.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn spawn_store(prefix: &'static str) -> (String, FakeStore) {
    let store = FakeStore::new(prefix);
    let app = axum::Router::new()
        .route("/{*key}", any(store_handler))
        .with_state(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), store)
}

async fn spawn_cos() -> (String, FakeStore) {
    spawn_store("q-sign-algorithm=sha1&").await
}

async fn spawn_oss() -> (String, FakeStore) {
    spawn_store("OSS4-HMAC-SHA256 Credential=").await
}

// ── 配置 ───────────────────────────────────────────────────────────────────

fn config_for(github: &str, cos: &str) -> Config {
    Config::parse_with(
        &format!(
            r#"
[server]
token = "test-token"

[github]
api = "{github}"
token = "test-token"

[[storage]]
name = "tx-cos"
kind = "cos"
region = "ap-hongkong"
bucket = "github-1347593047"
prefix = "wist-hub"
secret_id = "AKIDtest"
secret_key = "secret"
endpoint = "{cos}"

[[sources]]
component = "demo"
registry = "example.invalid"
repository = "dayu-sec/demo"
releases = true
storage = ["tx-cos"]
"#
        ),
        &EnvDict::new(),
    )
    .expect("config")
}

fn config_for_oss(github: &str, oss: &str) -> Config {
    Config::parse_with(
        &format!(
            r#"
[server]
token = "test-token"

[github]
api = "{github}"
token = "test-token"

[[storage]]
name = "ali-oss"
kind = "oss"
region = "cn-hongkong"
bucket = "demo-bucket"
prefix = "wist-hub"
secret_id = "LTAItest"
secret_key = "secret"
endpoint = "{oss}"

[[sources]]
component = "demo"
registry = "example.invalid"
repository = "dayu-sec/demo"
releases = true
storage = ["ali-oss"]
"#
        ),
        &EnvDict::new(),
    )
    .expect("config")
}

// ── 用例 ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn release_assets_are_uploaded_and_then_skipped() {
    let (github_url, github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    github.set_release("v1.2.3", vec![(1, "agent.tar.gz", b"payload")]);
    let config = config_for(&github_url, &cos_url);
    let ledger = MemoryLedger::new();
    let source = config.source("demo").expect("source");

    let first = packages::sync_tag(&config, &ledger, source, "v1.2.3", None)
        .await
        .expect("sync");
    assert_eq!(first.release_tag.as_deref(), Some("v1.2.3"), "{first:?}");
    assert_eq!(first.uploaded, 1, "{first:?}");
    assert_eq!(first.failed, 0, "{first:?}");
    assert_eq!(
        cos.get("wist-hub/demo/v1.2.3/agent.tar.gz"),
        Some(b"payload".to_vec())
    );
    assert_eq!(cos.puts(), 1);
    let auth = cos.auth().pop().expect("authorization");
    assert!(auth.contains("q-ak=AKIDtest"), "{auth}");
    assert_eq!(
        ledger
            .object_state(
                "demo",
                "v1.2.3",
                "tx-cos",
                "wist-hub/demo/v1.2.3/agent.tar.gz"
            )
            .as_deref(),
        Some("ok")
    );
    let runs = ledger.recent(10).await.expect("runs");
    let run = runs
        .iter()
        .find(|run| run.component == "demo" && run.version == "v1.2.3")
        .expect("package run recorded");
    assert_eq!(run.state, "ok");
    assert_eq!(run.actor, "package");
    assert_eq!(first.run_id, Some(run.id));
    let targets = ledger.targets(run.id).await.expect("targets");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target, "tx-cos");
    assert_eq!(targets[0].state, "ok");
    assert_eq!(targets[0].blobs_total, 1);
    assert_eq!(targets[0].blobs_done, 1);

    // 第二轮：目标端 HEAD 命中，零 PUT。
    let second = packages::sync_tag(&config, &ledger, source, "v1.2.3", None)
        .await
        .expect("sync");
    assert_eq!(second.uploaded, 0, "{second:?}");
    assert_eq!(second.skipped, 1, "{second:?}");
    assert_eq!(cos.puts(), 1);
    assert_eq!(
        ledger
            .object_state(
                "demo",
                "v1.2.3",
                "tx-cos",
                "wist-hub/demo/v1.2.3/agent.tar.gz"
            )
            .as_deref(),
        Some("skipped")
    );
    // 同 Release digest 且上次 OK：不重复写 run。
    let runs_after = ledger.recent(10).await.expect("runs");
    assert_eq!(
        runs_after
            .iter()
            .filter(|run| run.component == "demo" && run.version == "v1.2.3")
            .count(),
        1,
        "{runs_after:?}"
    );
    let latest_package = ledger
        .latest_package("demo", "v1.2.3")
        .await
        .expect("latest package")
        .expect("package run");
    assert_eq!(latest_package.id, run.id);
    assert!(
        latest_package
            .source_ref
            .starts_with("github:dayu-sec/demo#")
    );
    assert!(
        ledger
            .latest("demo", "v1.2.3")
            .await
            .expect("latest")
            .is_none()
    );
}

#[tokio::test]
async fn release_assets_can_go_to_oss() {
    let (github_url, github) = spawn_github().await;
    let (oss_url, oss) = spawn_oss().await;
    github.set_release(
        "v2.0.0",
        vec![
            (1, "agent.tar.gz", b"payload"),
            (2, "checksums.txt", b"abc123"),
        ],
    );
    let config = config_for_oss(&github_url, &oss_url);
    let ledger = MemoryLedger::new();
    let source = config.source("demo").expect("source");

    let first = packages::sync_tag(&config, &ledger, source, "v2.0.0", None)
        .await
        .expect("sync");
    assert_eq!(first.uploaded, 2, "{first:?}");
    assert_eq!(first.failed, 0, "{first:?}");
    assert_eq!(
        oss.get("wist-hub/demo/v2.0.0/agent.tar.gz"),
        Some(b"payload".to_vec())
    );
    assert_eq!(oss.puts(), 2);
    let auth = oss.auth().pop().expect("authorization");
    assert!(
        auth.starts_with("OSS4-HMAC-SHA256 Credential=LTAItest/"),
        "{auth}"
    );
    assert!(
        auth.contains("/cn-hongkong/oss/aliyun_v4_request"),
        "{auth}"
    );

    // 第二轮：目标端 HEAD 命中，零 PUT。
    let second = packages::sync_tag(&config, &ledger, source, "v2.0.0", None)
        .await
        .expect("sync");
    assert_eq!(second.uploaded, 0, "{second:?}");
    assert_eq!(second.skipped, 2, "{second:?}");
    assert_eq!(oss.puts(), 2);
}

#[tokio::test]
async fn a_v_prefixed_release_is_found_for_an_unprefixed_image_tag() {
    let (github_url, github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    github.set_release("v1.2.3", vec![(1, "agent.tar.gz", b"payload")]);
    let config = config_for(&github_url, &cos_url);
    let ledger = MemoryLedger::new();
    let source = config.source("demo").expect("source");

    let report = packages::sync_tag(&config, &ledger, source, "1.2.3", None)
        .await
        .expect("sync");
    assert_eq!(report.release_tag.as_deref(), Some("v1.2.3"), "{report:?}");
    assert_eq!(report.uploaded, 1, "{report:?}");
    // key 用**传入的镜像 tag**（1.2.3），不是 Release tag（v1.2.3）。
    assert_eq!(
        cos.get("wist-hub/demo/1.2.3/agent.tar.gz"),
        Some(b"payload".to_vec())
    );
}

#[tokio::test]
async fn release_assets_can_go_to_a_target_owned_storage() {
    let (github_url, github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    github.set_release("v1.2.3", vec![(1, "agent.tar.gz", b"payload")]);
    let config = Config::parse_with(
        &format!(
            r#"
[server]
token = "test-token"

[github]
api = "{github_url}"
token = "test-token"

[[sources]]
component = "demo"
registry = "example.invalid"
repository = "dayu-sec/demo"
releases = true

[[targets]]
name = "txc"
registry = "example.invalid"

[targets.storage]
kind = "cos"
region = "ap-hongkong"
bucket = "demo-bucket"
prefix = "wist-hub"
secret_id = "AKIDtest"
secret_key = "secret"
endpoint = "{cos_url}"
"#
        ),
        &EnvDict::new(),
    )
    .expect("config");
    let ledger = MemoryLedger::new();
    let source = config.source("demo").expect("source");

    let report = packages::sync_tag(&config, &ledger, source, "v1.2.3", None)
        .await
        .expect("sync");
    assert_eq!(report.uploaded, 1, "{report:?}");
    assert_eq!(
        cos.get("wist-hub/demo/v1.2.3/agent.tar.gz"),
        Some(b"payload".to_vec())
    );
    assert_eq!(
        ledger
            .object_state("demo", "v1.2.3", "txc", "wist-hub/demo/v1.2.3/agent.tar.gz")
            .as_deref(),
        Some("ok")
    );
}

#[tokio::test]
async fn manual_package_sync_runs_in_the_background_and_exposes_a_job() {
    let (github_url, github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    github.set_release("v1.2.3", vec![(1, "agent.tar.gz", b"payload")]);
    let config = config_for(&github_url, &cos_url);
    let ledger = Arc::new(MemoryLedger::new());
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: ledger.clone(),
        credentials: None,
        jobs: Arc::new(SyncJobs::new()),
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/sources/demo/packages/sync")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tag":"v1.2.3"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let mut job: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(job["state"], "running");
    assert_eq!(job["kind"], "package");
    let job_id = job["id"].as_u64().expect("job id");

    for _ in 0..200 {
        if job["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/syncs/jobs/{job_id}"))
                    .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        job = serde_json::from_slice(&body).expect("json");
    }
    assert_eq!(job["state"], "ok", "{job}");
    assert_eq!(job["result"]["uploaded"], 1);
    assert!(job["run_id"].as_i64().is_some(), "{job}");
    assert_eq!(
        cos.get("wist-hub/demo/v1.2.3/agent.tar.gz"),
        Some(b"payload".to_vec())
    );
}

async fn post_package_sync_job(app: &axum::Router, body: &str) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/sources/demo/packages/sync")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let job: Value = serde_json::from_slice(&bytes).expect("json");
    let job_id = job["id"].as_u64().expect("job id");
    let mut job = job;
    for _ in 0..200 {
        if job["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/syncs/jobs/{job_id}"))
                    .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        job = serde_json::from_slice(&bytes).expect("json");
    }
    job
}

#[tokio::test]
async fn manual_package_sync_job_reports_failed_when_storage_is_unknown() {
    let (github_url, github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    github.set_release("v1.2.3", vec![(1, "agent.tar.gz", b"payload")]);
    let config = config_for(&github_url, &cos_url);
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,
        jobs: Arc::new(SyncJobs::new()),
    });

    let job = post_package_sync_job(&app, r#"{"tag":"v1.2.3","storage":["missing"]}"#).await;
    assert_eq!(job["state"], "failed", "{job}");
    assert_eq!(job["kind"], "package");
    assert!(
        job["error"]
            .as_str()
            .is_some_and(|error| error.contains("unknown storage missing")),
        "{job}"
    );
    assert!(job["result"].is_null(), "{job}");
    assert!(job["run_id"].is_null(), "{job}");
    assert_eq!(cos.puts(), 0);
}

#[tokio::test]
async fn manual_package_sync_job_is_ok_without_run_id_when_release_is_missing() {
    let (github_url, _github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    let config = config_for(&github_url, &cos_url);
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,
        jobs: Arc::new(SyncJobs::new()),
    });

    let job = post_package_sync_job(&app, r#"{"tag":"v9"}"#).await;
    assert_eq!(job["state"], "ok", "{job}");
    assert!(job["run_id"].is_null(), "{job}");
    assert!(job["result"]["release_tag"].is_null(), "{job}");
    assert_eq!(job["result"]["uploaded"], 0);
    assert!(job["result"]["run_id"].is_null(), "{job}");
    assert_eq!(cos.puts(), 0);
}

#[tokio::test]
async fn a_missing_release_is_a_no_op() {
    let (github_url, _github) = spawn_github().await;
    let (cos_url, cos) = spawn_cos().await;
    let config = config_for(&github_url, &cos_url);
    let ledger = MemoryLedger::new();
    let source = config.source("demo").expect("source");

    let report = packages::sync_tag(&config, &ledger, source, "v9", None)
        .await
        .expect("sync");
    assert!(report.release_tag.is_none(), "{report:?}");
    assert!(report.run_id.is_none(), "{report:?}");
    assert_eq!(report.assets_total, 0);
    assert_eq!(cos.puts(), 0);
}

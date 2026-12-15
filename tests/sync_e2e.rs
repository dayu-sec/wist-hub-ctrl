//! 分发引擎的端到端契约：对着**进程内真 HTTP** 的两个假 registry（源 / 目标）跑。
//!
//! 验的是四件只有真协议能回答的事：
//!
//! 1. index 树（多平台 + attestation）都被搬过去；
//! 2. **tag 最后写**（顺序：所有 blob → 子 manifest → tag）；
//! 3. 重跑零上传（HEAD 幂等）；
//! 4. 中断后重跑只补缺层；tag 漂移 / 目标 tag 冲突会被挡。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};
use tower::ServiceExt;

use orion_variate::vars::EnvDict;
use wist_hub_ctrl::config::Config;
use wist_hub_ctrl::config_store::ConfigStore;
use wist_hub_ctrl::ledger::{Ledger, MemoryLedger};
use wist_hub_ctrl::oci::sha256_digest;
use wist_hub_ctrl::poller;
use wist_hub_ctrl::sync::{self, SyncRequest};

// ── 假 registry ─────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Store(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    blobs: BTreeMap<String, Bytes>,
    manifests: BTreeMap<String, (String, Bytes)>,
    tags: BTreeMap<String, String>,
    uploads: BTreeMap<String, Bytes>,
    /// 成功写过的东西，按发生顺序（用来断言 tag 最后写）。
    order: Vec<String>,
    /// 源端：GET 这个 digest 的 blob 直接 500（模拟"层没了"）。
    fail_blob_get: Option<String>,
    /// 目标端：上传这个 digest 直接 500（模拟"推送到一半断"）。
    fail_blob_put: Option<String>,
    blob_puts: usize,
}

impl Store {
    fn put_blob(&self, digest: &str, bytes: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .blobs
            .insert(digest.to_string(), Bytes::from(bytes.to_vec()));
    }

    fn put_manifest(&self, digest: &str, media_type: &str, body: &[u8]) {
        self.0.lock().unwrap().manifests.insert(
            digest.to_string(),
            (media_type.to_string(), Bytes::from(body.to_vec())),
        );
    }

    fn tag(&self, tag: &str, digest: &str) {
        self.0
            .lock()
            .unwrap()
            .tags
            .insert(tag.to_string(), digest.to_string());
    }

    fn tag_digest(&self, tag: &str) -> Option<String> {
        self.0.lock().unwrap().tags.get(tag).cloned()
    }

    fn has_blob(&self, digest: &str) -> bool {
        self.0.lock().unwrap().blobs.contains_key(digest)
    }

    fn order(&self) -> Vec<String> {
        self.0.lock().unwrap().order.clone()
    }

    fn blob_puts(&self) -> usize {
        self.0.lock().unwrap().blob_puts
    }

    fn set_fail_blob_get(&self, digest: Option<&str>) {
        self.0.lock().unwrap().fail_blob_get = digest.map(str::to_string);
    }

    fn set_fail_blob_put(&self, digest: Option<&str>) {
        self.0.lock().unwrap().fail_blob_put = digest.map(str::to_string);
    }
}

async fn ping() -> StatusCode {
    StatusCode::OK
}

fn insert_digest(response: &mut Response, digest: &str) {
    response.headers_mut().insert(
        axum::http::header::HeaderName::from_static("docker-content-digest"),
        axum::http::HeaderValue::from_str(digest).expect("digest"),
    );
}

async fn handle(
    State(store): State<Store>,
    method: Method,
    uri: Uri,
    Path(rest): Path<String>,
    body: Bytes,
) -> Response {
    if rest.is_empty() {
        return StatusCode::OK.into_response();
    }

    if let Some(pos) = rest.find("/blobs/uploads/") {
        let tail = &rest[pos + "/blobs/uploads/".len()..];
        if tail.is_empty() && method == Method::POST {
            let id = format!("u{}", store.0.lock().unwrap().uploads.len() + 1);
            store
                .0
                .lock()
                .unwrap()
                .uploads
                .insert(id.clone(), Bytes::new());
            return (
                StatusCode::ACCEPTED,
                [(
                    axum::http::header::LOCATION,
                    format!("/v2/x/blobs/uploads/{id}"),
                )],
            )
                .into_response();
        }
        if method == Method::PATCH {
            let mut inner = store.0.lock().unwrap();
            let slot = inner.uploads.entry(tail.to_string()).or_default();
            let mut merged = slot.to_vec();
            merged.extend_from_slice(&body);
            *slot = Bytes::from(merged);
            return (
                StatusCode::ACCEPTED,
                [(
                    axum::http::header::LOCATION,
                    format!("/v2/x/blobs/uploads/{tail}"),
                )],
            )
                .into_response();
        }
        if method == Method::PUT {
            let digest = uri
                .query()
                .and_then(|query| {
                    query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("digest="))
                })
                .unwrap_or_default()
                .to_string();
            let mut inner = store.0.lock().unwrap();
            if inner.fail_blob_put.as_deref() == Some(digest.as_str()) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let bytes = inner.uploads.remove(tail).unwrap_or_default();
            inner.blobs.insert(digest.clone(), bytes);
            inner.order.push(format!("blob:{digest}"));
            inner.blob_puts += 1;
            let mut response = StatusCode::CREATED.into_response();
            insert_digest(&mut response, &digest);
            return response;
        }
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    if let Some(pos) = rest.find("/tags/list") {
        if method == Method::GET {
            let inner = store.0.lock().unwrap();
            let tags: Vec<&String> = inner.tags.keys().collect();
            return (
                StatusCode::OK,
                axum::Json(json!({"name": &rest[..pos], "tags": tags})),
            )
                .into_response();
        }
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    if let Some(pos) = rest.find("/manifests/") {
        let reference = &rest[pos + "/manifests/".len()..];
        if method == Method::GET {
            let inner = store.0.lock().unwrap();
            let digest = if reference.starts_with("sha256:") {
                reference.to_string()
            } else {
                match inner.tags.get(reference) {
                    Some(digest) => digest.clone(),
                    None => return StatusCode::NOT_FOUND.into_response(),
                }
            };
            let Some((media_type, body)) = inner.manifests.get(&digest) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let mut response = (StatusCode::OK, body.clone()).into_response();
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_str(media_type).expect("media type"),
            );
            insert_digest(&mut response, &digest);
            return response;
        }
        if method == Method::PUT {
            let digest = sha256_digest(&body);
            let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let mut inner = store.0.lock().unwrap();
            // 目标端纪律：引用的 blob / manifest 必须已在，否则拒绝。
            for child in value
                .get("manifests")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let child_digest = child["digest"].as_str().unwrap_or_default().to_string();
                if !inner.manifests.contains_key(&child_digest) {
                    return (
                        StatusCode::BAD_REQUEST,
                        format!("missing child manifest {child_digest}"),
                    )
                        .into_response();
                }
            }
            for blob in referenced_blobs(&value) {
                if !inner.blobs.contains_key(&blob) {
                    return (StatusCode::BAD_REQUEST, format!("missing blob {blob}"))
                        .into_response();
                }
            }
            inner.manifests.insert(
                digest.clone(),
                ("application/json".to_string(), body.clone()),
            );
            if !reference.starts_with("sha256:") {
                inner.tags.insert(reference.to_string(), digest.clone());
            }
            inner.order.push(format!("manifest:{reference}"));
            let mut response = StatusCode::CREATED.into_response();
            insert_digest(&mut response, &digest);
            return response;
        }
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    if let Some(pos) = rest.find("/blobs/") {
        let digest = &rest[pos + "/blobs/".len()..];
        let inner = store.0.lock().unwrap();
        if inner.fail_blob_get.as_deref() == Some(digest) {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        match inner.blobs.get(digest) {
            Some(bytes) if method == Method::GET => (StatusCode::OK, bytes.clone()).into_response(),
            Some(bytes) if method == Method::HEAD => (
                StatusCode::OK,
                [(axum::http::header::CONTENT_LENGTH, bytes.len().to_string())],
            )
                .into_response(),
            Some(_) => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn referenced_blobs(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(config) = value.get("config").and_then(|c| c["digest"].as_str()) {
        out.push(config.to_string());
    }
    for layer in value
        .get("layers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        if let Some(digest) = layer["digest"].as_str() {
            out.push(digest.to_string());
        }
    }
    out
}

/// 起一个假 registry，返回 (base_url, store)。
async fn spawn() -> (String, Store) {
    let store = Store::default();
    let app = axum::Router::new()
        // 真实 registry 的 `/v2/` 是鉴权入口；客户端会先打一次（匿名也要 challenge）。
        // 它没有路径参数，不能复用 `handle` 的 `Path<String>`。
        .route("/v2", any(ping))
        .route("/v2/", any(ping))
        .route("/v2/{*rest}", any(handle))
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

// ── 夹具：一个 index + 两个子 manifest（amd64 + attestation） ───────────────

struct Fixture {
    index_digest: String,
    blob_digests: Vec<String>,
    child_digests: Vec<String>,
}

fn manifest_json(config: &str, layers: &[&str]) -> Vec<u8> {
    let layers: Vec<Value> = layers
        .iter()
        .map(|digest| json!({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest, "size": 3}))
        .collect();
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 2},
        "layers": layers,
    }))
    .expect("json")
}

fn seed_source(store: &Store, tag: &str, marker: &str) -> Fixture {
    // 每个 blob 的内容带 marker：第二次 seed 时换 marker 就能造出「tag 被移动」。
    let config_a = format!("cfg-amd64-{marker}");
    let config_b = format!("cfg-att-{marker}");
    let layer_a = format!("layer-amd64-{marker}");
    let layer_b = format!("layer-att-{marker}");
    for bytes in [&config_a, &layer_a, &config_b, &layer_b] {
        store.put_blob(&sha256_digest(bytes.as_bytes()), bytes.as_bytes());
    }

    let manifest_a = manifest_json(
        &sha256_digest(config_a.as_bytes()),
        &[&sha256_digest(layer_a.as_bytes())],
    );
    let digest_a = sha256_digest(&manifest_a);
    store.put_manifest(
        &digest_a,
        "application/vnd.oci.image.manifest.v1+json",
        &manifest_a,
    );

    let manifest_b = manifest_json(
        &sha256_digest(config_b.as_bytes()),
        &[&sha256_digest(layer_b.as_bytes())],
    );
    let digest_b = sha256_digest(&manifest_b);
    store.put_manifest(
        &digest_b,
        "application/vnd.oci.image.manifest.v1+json",
        &manifest_b,
    );

    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest_a, "size": manifest_a.len(),
             "platform": {"architecture": "amd64", "os": "linux"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest_b, "size": manifest_b.len(),
             "platform": {"architecture": "unknown", "os": "unknown"}},
        ],
    }))
    .expect("json");
    let index_digest = sha256_digest(&index);
    store.put_manifest(
        &index_digest,
        "application/vnd.oci.image.index.v1+json",
        &index,
    );
    store.tag(tag, &index_digest);

    Fixture {
        index_digest,
        blob_digests: vec![
            sha256_digest(config_a.as_bytes()),
            sha256_digest(layer_a.as_bytes()),
            sha256_digest(config_b.as_bytes()),
            sha256_digest(layer_b.as_bytes()),
        ],
        child_digests: vec![digest_a, digest_b],
    }
}

fn config_for(source: &str, target: &str) -> Config {
    // 多数用例要验「多个新 tag 都搬」，显式关掉 latest_only。
    config_for_poller(
        source,
        target,
        "tag_regex = \"^v[0-9]\"\nmax_per_round = 10\nlatest_only = false",
    )
}

fn config_for_poller(source: &str, target: &str, poller: &str) -> Config {
    Config::parse_with(
        &format!(
            r#"
[server]
listen_addr = "127.0.0.1:0"
token = "test-token"

[poller]
enabled = true
{poller}

[[sources]]
component = "demo"
registry = "{source}"
repository = "dayu-sec/demo"

[[targets]]
name = "tcr"
registry = "{target}"
namespace = "cloud"
"#
        ),
        &EnvDict::new(),
    )
    .expect("config")
}

fn request() -> SyncRequest {
    SyncRequest {
        component: "demo".to_string(),
        tag: "v1".to_string(),
        targets: None,
        force: false,
        dry_run: false,
        actor: "test".to_string(),
    }
}

fn enable_fast_retry() {
    // 退避基数压到 1ms：测试不应该因为重试等 15 秒。
    unsafe { std::env::set_var("WIST_HUB_RETRY_BASE_MS", "1") };
}

// ── 用例 ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn index_tree_is_copied_and_the_tag_is_written_last() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    let report = sync::run(&config, &ledger, request()).await.expect("sync");
    assert!(report.all_ok(), "{report:?}");
    assert_eq!(
        target.tag_digest("v1").as_deref(),
        Some(fixture.index_digest.as_str())
    );
    for blob in &fixture.blob_digests {
        assert!(target.has_blob(blob), "missing blob {blob}");
    }
    for child in &fixture.child_digests {
        assert!(
            target.0.lock().unwrap().manifests.contains_key(child),
            "missing child manifest {child}"
        );
    }

    // 顺序：所有 blob → 子 manifest → tag。
    let order = target.order();
    let tag_position = order
        .iter()
        .position(|entry| entry == "manifest:v1")
        .expect("tag written");
    for blob in &fixture.blob_digests {
        let position = order
            .iter()
            .position(|entry| entry == &format!("blob:{blob}"))
            .expect("blob written");
        assert!(position < tag_position, "blob after tag: {order:?}");
    }
    for child in &fixture.child_digests {
        let position = order
            .iter()
            .position(|entry| entry == &format!("manifest:{child}"))
            .expect("child written");
        assert!(position < tag_position, "child after tag: {order:?}");
    }
}

#[tokio::test]
async fn a_second_run_uploads_nothing() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    sync::run(&config, &ledger, request()).await.expect("first");
    let puts_after_first = target.blob_puts();
    assert!(puts_after_first > 0);

    let report = sync::run(&config, &ledger, request())
        .await
        .expect("second");
    assert!(report.all_ok(), "{report:?}");
    assert_eq!(report.targets[0].state, "skipped");
    assert_eq!(
        target.blob_puts(),
        puts_after_first,
        "second run must not upload blobs"
    );
}

#[tokio::test]
async fn an_interrupted_upload_resumes_with_only_the_missing_layer() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    // 目标端对最后一个层持续失败：第一次必然 failed，且前面几层已经落地。
    let blocked = fixture.blob_digests.last().expect("blob").clone();
    target.set_fail_blob_put(Some(&blocked));
    let first = sync::run(&config, &ledger, request()).await.expect("run");
    assert!(!first.all_ok(), "should fail: {first:?}");
    assert!(
        target.tag_digest("v1").is_none(),
        "tag must not be written on failure"
    );

    let puts_before = target.blob_puts();
    target.set_fail_blob_put(None);
    let second = sync::run(&config, &ledger, request()).await.expect("retry");
    assert!(second.all_ok(), "{second:?}");
    assert!(second.targets[0].blobs_uploaded < fixture.blob_digests.len());
    assert!(target.blob_puts() > puts_before);
    assert_eq!(
        target.tag_digest("v1").as_deref(),
        Some(fixture.index_digest.as_str())
    );
}

#[tokio::test]
async fn an_existing_tag_with_another_digest_needs_force() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    // 目标早就有 v1，但指向别的内容（模拟误发 / 回滚需求）。
    let other = b"{}".to_vec();
    let other_digest = sha256_digest(&other);
    target.put_manifest(
        &other_digest,
        "application/vnd.oci.image.index.v1+json",
        &other,
    );
    target.tag("v1", &other_digest);

    let report = sync::run(&config, &ledger, request()).await.expect("run");
    assert_eq!(report.targets[0].state, "skipped");
    assert_eq!(
        report.targets[0].target_digest.as_deref(),
        Some(other_digest.as_str())
    );
    assert!(
        report.targets[0]
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("already exists"),
        "{report:?}"
    );
    assert!(report.all_ok(), "{report:?}");
    let run = ledger
        .latest("demo", "v1")
        .await
        .expect("latest")
        .expect("run");
    assert_eq!(run.state, "ok");
    assert_eq!(
        target.tag_digest("v1").as_deref(),
        Some(other_digest.as_str())
    );

    let mut forced = request();
    forced.force = true;
    let report = sync::run(&config, &ledger, forced).await.expect("forced");
    assert!(report.all_ok(), "{report:?}");
    assert_eq!(
        target.tag_digest("v1").as_deref(),
        Some(fixture.index_digest.as_str())
    );
}

#[tokio::test]
async fn a_moved_source_tag_is_refused_without_force() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, _target) = spawn().await;
    seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    sync::run(&config, &ledger, request()).await.expect("first");

    // 源端把 v1 重新指向另一份内容。
    let moved = seed_source(&source, "v1", "b");
    let err = sync::run(&config, &ledger, request())
        .await
        .expect_err("must refuse");
    assert!(err.to_string().contains("moved"), "{err}");

    let mut forced = request();
    forced.force = true;
    let report = sync::run(&config, &ledger, forced).await.expect("forced");
    assert!(report.all_ok(), "{report:?}");
    assert_eq!(report.source_digest, moved.index_digest);
}

#[tokio::test]
async fn a_missing_source_blob_fails_then_succeeds_after_recovery() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    // 源端读某一层持续 500：重试后仍失败，整次分发失败且不写 tag。
    let blocked = fixture.blob_digests[1].clone();
    source.set_fail_blob_get(Some(&blocked));
    let first = sync::run(&config, &ledger, request()).await.expect("run");
    assert!(!first.all_ok(), "{first:?}");
    assert!(target.tag_digest("v1").is_none());

    source.set_fail_blob_get(None);
    let second = sync::run(&config, &ledger, request()).await.expect("retry");
    assert!(second.all_ok(), "{second:?}");
}

#[tokio::test]
async fn plan_counts_missing_layers_without_writing_anything() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    let mut dry = request();
    dry.dry_run = true;
    let report = sync::run(&config, &ledger, dry).await.expect("plan");
    assert_eq!(report.run_id, None);
    assert_eq!(report.targets[0].state, "planned");
    assert_eq!(report.targets[0].blobs_uploaded, fixture.blob_digests.len());
    assert_eq!(target.blob_puts(), 0);
    assert!(target.tag_digest("v1").is_none());
}

/// 管理面：没有令牌不给数据，令牌错了 401。
#[tokio::test]
async fn poller_syncs_only_matching_new_tags() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let v1 = seed_source(&source, "v1", "a");
    let v2 = seed_source(&source, "v2", "b");
    // 不匹配 `^v[0-9]` 的 tag 不该被轮询搬走。
    seed_source(&source, "latest", "c");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    let first = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(first.discovered, 2, "{first:?}");
    assert_eq!(first.started.len(), 2, "{first:?}");
    assert_eq!(
        target.tag_digest("v1").as_deref(),
        Some(v1.index_digest.as_str())
    );
    assert_eq!(
        target.tag_digest("v2").as_deref(),
        Some(v2.index_digest.as_str())
    );
    assert!(target.tag_digest("latest").is_none());

    // 第二轮：账本说已经同步过，零分发。
    let second = poller::run_round(&config, &ledger).await.expect("round");
    assert!(second.started.is_empty(), "{second:?}");
    assert_eq!(second.skipped, 2, "{second:?}");

    // 新增一个 tag：只补它。
    seed_source(&source, "v3", "d");
    let third = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(third.started.len(), 1, "{third:?}");
    assert_eq!(third.started[0].tag, "v3");
}

#[tokio::test]
async fn poller_latest_only_takes_the_highest_semver_including_prereleases() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    // 字典序里 v1.9.0 > v1.10.0，semver 里正好相反；v1.11.0-beta 比两者都新。
    seed_source(&source, "v1.9.0", "a");
    seed_source(&source, "v1.10.0", "b");
    let beta = seed_source(&source, "v1.11.0-beta", "c");
    let config = config_for_poller(
        &source_url,
        &target_url,
        "tag_regex = \"^v\"\nlatest_only = true",
    );
    let ledger = MemoryLedger::new();

    let round = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(round.discovered, 3, "{round:?}");
    assert_eq!(round.started.len(), 1, "{round:?}");
    assert_eq!(round.started[0].tag, "v1.11.0-beta");
    assert_eq!(
        target.tag_digest("v1.11.0-beta").as_deref(),
        Some(beta.index_digest.as_str())
    );
    assert!(target.tag_digest("v1.10.0").is_none());
    assert!(target.tag_digest("v1.9.0").is_none());

    // 第二轮：最新的已经同步过，不回头补旧 tag。
    let second = poller::run_round(&config, &ledger).await.expect("round");
    assert!(second.started.is_empty(), "{second:?}");
    assert!(target.tag_digest("v1.10.0").is_none());
}

#[tokio::test]
async fn poller_reports_a_moved_tag_once_then_waits_for_a_human() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, _target) = spawn().await;
    seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = MemoryLedger::new();

    let first = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(first.started.len(), 1, "{first:?}");

    // 源 tag 被重指：让 sync 报 `source_tag_moved`（只报一次）。
    seed_source(&source, "v1", "b");
    let second = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(second.failed, 1, "{second:?}");
    let latest = ledger
        .latest("demo", "v1")
        .await
        .expect("latest")
        .expect("run");
    assert_eq!(latest.error_code.as_deref(), Some("source_tag_moved"));

    // 失败不自动重试：否则下一轮会把漂移后的 digest 当成基线，等于静默接受。
    let third = poller::run_round(&config, &ledger).await.expect("round");
    assert_eq!(third.failed, 0, "{third:?}");
    assert!(third.started.is_empty(), "{third:?}");
}

#[tokio::test]
async fn healthz_reports_the_poller_state() {
    let config = Config::parse_with(
        r#"
[server]
token = "s3cret"

[poller]
enabled = true
interval_secs = 15

[[sources]]
component = "demo"
registry = "example.invalid"
repository = "dayu-sec/demo"
"#,
        &EnvDict::new(),
    )
    .expect("config");
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/healthz")
                .header("authorization", "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["poller"]["enabled"], true);
    assert_eq!(value["poller"]["interval_secs"], 15);
}

#[tokio::test]
async fn run_detail_exposes_targets_and_blobs() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, _target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = Arc::new(MemoryLedger::new());

    let report = sync::run(&config, ledger.as_ref(), request())
        .await
        .expect("sync");
    assert!(report.all_ok(), "{report:?}");
    let latest = ledger
        .latest("demo", "v1")
        .await
        .expect("latest")
        .expect("run");

    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: ledger.clone(),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/syncs/{}", latest.id))
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["run"]["state"], "ok");
    assert_eq!(value["targets"][0]["target"], "tcr");
    assert_eq!(value["targets"][0]["state"], "ok");
    assert_eq!(value["targets"][0]["target_digest"], fixture.index_digest);
    assert_eq!(
        value["targets"][0]["blobs_total"],
        fixture.blob_digests.len()
    );
    assert_eq!(
        value["blobs"].as_array().expect("blobs").len(),
        fixture.blob_digests.len()
    );
    let blob = &value["blobs"][0];
    assert!(
        blob["digest"]
            .as_str()
            .expect("digest")
            .starts_with("sha256:")
    );
    assert_eq!(blob["state"], "uploaded");
    assert_eq!(blob["attempts"], 1);

    let missing = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/syncs/999999")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn manual_sync_runs_in_the_background_and_exposes_a_job() {
    enable_fast_retry();
    let (source_url, source) = spawn().await;
    let (target_url, target) = spawn().await;
    let fixture = seed_source(&source, "v1", "a");
    let config = config_for(&source_url, &target_url);
    let ledger = Arc::new(MemoryLedger::new());
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: ledger.clone(),
        credentials: None,
        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/syncs")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"component":"demo","tag":"v1"}"#))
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
    assert_eq!(job["kind"], "image");
    let job_id = job["id"].as_u64().expect("job id");

    for _ in 0..200 {
        if job["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/syncs/jobs/{job_id}"))
                    .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                    .body(axum::body::Body::empty())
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
    assert_eq!(job["result"]["targets"][0]["target"], "tcr");
    assert_eq!(job["result"]["targets"][0]["state"], "ok");
    assert!(job["run_id"].as_i64().is_some(), "{job}");
    assert_eq!(target.tag_digest("v1"), Some(fixture.index_digest));

    let missing = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/syncs/jobs/999999")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn manual_sync_reports_a_failed_job_when_the_source_tag_is_missing() {
    enable_fast_retry();
    let (source_url, _source) = spawn().await;
    let (target_url, _target) = spawn().await;
    let config = config_for(&source_url, &target_url);
    let ledger = Arc::new(MemoryLedger::new());
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: ledger.clone(),
        credentials: None,
        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/syncs")
                .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"component":"demo","tag":"v9"}"#))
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
    let job_id = job["id"].as_u64().expect("job id");

    for _ in 0..200 {
        if job["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/syncs/jobs/{job_id}"))
                    .header(axum::http::header::AUTHORIZATION, "Bearer test-token")
                    .body(axum::body::Body::empty())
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
    assert_eq!(job["state"], "failed", "{job}");
    assert_eq!(job["kind"], "image");
    assert!(
        job["error"]
            .as_str()
            .is_some_and(|error| error.contains("tag v9 not found")),
        "{job}"
    );
    assert!(job["result"].is_null(), "{job}");
    assert!(job["run_id"].is_null(), "{job}");
    let runs = ledger.recent(10).await.expect("recent runs");
    assert!(runs.is_empty(), "{runs:?}");
}

#[tokio::test]
async fn adding_a_source_updates_the_live_configuration() {
    let config = Config::parse_with(
        r#"
[server]
token = "s3cret"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        &EnvDict::new(),
    )
    .expect("config");
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/sources")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    r#"{"repo":"https://github.com/dayu-sec/new-service"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let created: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(created["source"]["component"], "new-service");
    assert_eq!(created["source"]["image"], "ghcr.io/dayu-sec/new-service");
    // 没配 [github] token / [[storage]]：默认不自动开 Release 包。
    assert_eq!(created["source"]["releases"], false);
    assert!(
        created["notes"]
            .as_array()
            .expect("notes")
            .iter()
            .any(|note| note.as_str().unwrap_or_default().contains("Release 包")),
        "{created}"
    );

    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/targets")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert!(
        value["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .any(|source| source["component"] == "new-service"),
        "{value}"
    );
}

#[tokio::test]
async fn targets_report_their_own_storage_without_secrets() {
    let config = Config::parse_with(
        r#"
[server]
token = "s3cret"

[[targets]]
name = "txc"
registry = "example.invalid"
namespace = "cloud"

[targets.storage]
kind = "cos"
region = "ap-guangzhou"
bucket = "wist-demo"
prefix = "wist-hub"
secret_id = "AKIDtest"
secret_key = "secret"
"#,
        &EnvDict::new(),
    )
    .expect("config");
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/targets")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value: Value = serde_json::from_slice(&body).expect("json");
    let storage = &value["targets"][0]["storage"];
    // 存储属于 target：名字自动取 target 名，地址按云推导。
    assert_eq!(storage["name"], "txc");
    assert_eq!(storage["target"], "txc");
    assert_eq!(storage["kind"], "cos");
    assert_eq!(
        storage["endpoint"],
        "https://wist-demo.cos.ap-guangzhou.myqcloud.com"
    );
    assert_eq!(storage["has_credentials"], true);
    // 只给地址，不回声凭据。
    assert!(storage.get("secret_id").is_none(), "{storage}");
    assert!(storage.get("secret_key").is_none(), "{storage}");
}

#[tokio::test]
async fn component_downloads_expose_images_and_signed_package_urls() {
    let config = Config::parse_with(
        r#"
[server]
token = "s3cret"

[[storage]]
name = "tx-cos"
kind = "cos"
region = "ap-hongkong"
bucket = "demo-bucket"
prefix = "wist-hub"
secret_id = "AKIDtest"
secret_key = "secret"

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        &EnvDict::new(),
    )
    .expect("config");
    let ledger = Arc::new(MemoryLedger::new());
    ledger
        .object(wist_hub_ctrl::ledger::ObjectRecord {
            component: "demo",
            version: "v1",
            storage: "tx-cos",
            key: "wist-hub/demo/v1/agent.tar.gz",
            size: 7,
            sha256: Some("abc123"),
            state: "ok",
        })
        .await
        .expect("object");
    let app = wist_hub_ctrl::http::router(wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(config)),
        ledger: ledger.clone(),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    });

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/components")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let components: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(components["components"][0]["component"], "demo");

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/components/demo/downloads?version=v1&expires=120")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let downloads: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(downloads["component"], "demo");
    assert_eq!(downloads["version"], "v1");
    assert_eq!(
        downloads["images"][0]["reference"],
        "ghcr.io/dayu-sec/demo:v1"
    );
    assert_eq!(
        downloads["images"][1]["reference"],
        "example.invalid/cloud/demo:v1"
    );
    assert_eq!(downloads["packages"][0]["file"], "agent.tar.gz");
    let url = downloads["packages"][0]["url"]
        .as_str()
        .expect("package url");
    assert!(
        url.starts_with(
            "https://demo-bucket.cos.ap-hongkong.myqcloud.com/wist-hub/demo/v1/agent.tar.gz?"
        ),
        "{url}"
    );
    assert!(url.contains("q-signature="), "{url}");
    assert_eq!(
        downloads["packages"][0]["download_path"],
        "/api/downloads/demo/v1/agent.tar.gz?storage=tx-cos"
    );
    assert_eq!(
        downloads["packages"][0]["endpoint"],
        "https://demo-bucket.cos.ap-hongkong.myqcloud.com"
    );
    assert_eq!(downloads["packages"][0]["bucket"], "demo-bucket");
    assert_eq!(downloads["packages"][0]["provider"], "cos");
    assert_eq!(
        downloads["packages"][0]["access_token_type"],
        "presigned_url"
    );
    assert_eq!(downloads["packages"][0]["access_token"], url);

    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/storages")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let storages: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(storages["storages"][0]["name"], "tx-cos");
    assert_eq!(
        storages["storages"][0]["endpoint"],
        "https://demo-bucket.cos.ap-hongkong.myqcloud.com"
    );
    assert!(storages["storages"][0].get("secret_id").is_none());
    assert!(storages["storages"][0].get("secret_key").is_none());

    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/downloads/demo/v1/agent.tar.gz?storage=tx-cos")
                .header(axum::http::header::AUTHORIZATION, "Bearer s3cret")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("location");
    assert!(location.contains("q-signature="), "{location}");
}

#[tokio::test]
async fn management_api_requires_the_admin_token() {
    let source = Config::parse_with(
        r#"
[server]
token = "s3cret"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        &EnvDict::new(),
    )
    .expect("config");
    let state = wist_hub_ctrl::http::AppState {
        config: Arc::new(ConfigStore::in_memory(source)),
        ledger: Arc::new(MemoryLedger::new()),
        credentials: None,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    };
    let app = wist_hub_ctrl::http::router(state);

    for (header, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("Bearer wrong"), StatusCode::UNAUTHORIZED),
        (Some("Bearer s3cret"), StatusCode::OK),
    ] {
        let mut request = axum::http::Request::builder().uri("/api/syncs");
        if let Some(value) = header {
            request = request.header(axum::http::header::AUTHORIZATION, value);
        }
        let response = app
            .clone()
            .oneshot(request.body(axum::body::Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(response.status(), expected, "header={header:?}");
    }
}

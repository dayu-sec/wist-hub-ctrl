//! 分发引擎：源 tag → (index 树) → 每个目标「先 blob、再子 manifest、最后 tag」。
//!
//! 三条不变量（设计稿 §4.3 / §8）：
//!
//! 1. **tag 最后写**：任何时刻中断，目标端都不会出现「tag 在、层缺」的不可用镜像；
//! 2. **blob 幂等靠 HEAD**：目标已有的层直接跳过，重跑只补缺的；
//! 3. **digest 判等**：目标回报的 digest 必须与源一致，不一致按失败处理，不看 tag。

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::anyhow;
use futures_util::StreamExt;
use serde::Serialize;

use crate::config::{Config, Source, Target};
use crate::ledger::{self, Ledger, NewRun, TargetUpdate};
use crate::oci::{Auth, Manifest, OciError, Registry};

/// 单个 blob 的重试次数（指数退避 1s→8s）：跨境链路偶发断，重试比整轮回滚便宜。
const BLOB_ATTEMPTS: usize = 4;

#[derive(Debug, Clone)]
pub struct SyncRequest {
    pub component: String,
    pub tag: String,
    /// 只跑这些目标；`None` = 全部。
    pub targets: Option<Vec<String>>,
    /// 允许覆盖「源 tag 被移动」与「目标 tag 已存在但 digest 不同」。
    pub force: bool,
    pub dry_run: bool,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub component: String,
    pub version: String,
    pub source_digest: String,
    pub run_id: Option<i64>,
    pub targets: Vec<TargetReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetReport {
    pub target: String,
    pub state: String,
    pub target_digest: Option<String>,
    pub blobs_total: usize,
    pub blobs_uploaded: usize,
    pub bytes_uploaded: u64,
    pub note: Option<String>,
}

impl SyncReport {
    pub fn all_ok(&self) -> bool {
        self.targets
            .iter()
            .all(|target| target.state == ledger::OK || target.state == ledger::SKIPPED)
    }
}

/// 源侧的完整内容树。
struct Tree {
    root: Manifest,
    /// 需要单独 PUT 的子 manifest（多平台 + attestation），按 digest 去重。
    children: Vec<Manifest>,
    /// digest → size（来自 manifest 的 descriptor；缺失按 0 计）。
    blobs: BTreeMap<String, u64>,
}

pub async fn run(
    config: &Config,
    ledger: &dyn Ledger,
    request: SyncRequest,
) -> anyhow::Result<SyncReport> {
    let source = config
        .source(&request.component)
        .ok_or_else(|| anyhow!("component {} is not in [[sources]]", request.component))?;
    if !source.images {
        anyhow::bail!("source {} has no image (images = false)", source.component);
    }

    let source_registry = source_registry(source)?;
    let root = match source_registry
        .manifest(&source.repository, &request.tag)
        .await
    {
        Ok(manifest) => manifest,
        Err(err) if is_not_found(&err) => {
            return Err(anyhow!(
                "tag {} not found in {}",
                request.tag,
                source.image()
            ));
        }
        Err(err) => return Err(anyhow!("read source manifest: {err}")),
    };
    let tree = collect_tree(&source_registry, &source.repository, root).await?;

    let targets = select_targets(config, &request.targets)?;

    if request.dry_run {
        let reports = plan_targets(source, &tree, &targets).await;
        return Ok(SyncReport {
            component: request.component,
            version: request.tag,
            source_digest: tree.root.digest.clone(),
            run_id: None,
            targets: reports,
        });
    }

    let run_id = ledger
        .begin_run(NewRun {
            component: &request.component,
            version: &request.tag,
            source_ref: &format!("{}:{}", source.image(), request.tag),
            source_digest: &tree.root.digest,
            actor: &request.actor,
        })
        .await?;

    // tag 被移动：同一个 (组件, 版本) 上一次是另一个 digest，说明源端 tag 重指过。
    // 这是「内容偷偷换了」的典型信号，必须显式 --force 才能继续。
    if !request.force
        && let Some(previous) = ledger
            .previous_digest(&request.component, &request.tag, run_id)
            .await?
        && previous != tree.root.digest
    {
        let message = format!(
            "source tag {} moved: {} -> {} (use --force to accept)",
            request.tag, previous, tree.root.digest
        );
        ledger
            .finish_run(
                run_id,
                ledger::FAILED,
                Some("source_tag_moved"),
                Some(&message),
            )
            .await?;
        return Err(anyhow!(message));
    }

    let mut reports = Vec::with_capacity(targets.len());
    for target in &targets {
        let report = sync_target(
            &source_registry,
            source,
            target,
            &tree,
            &request.tag,
            run_id,
            request.force,
            ledger,
        )
        .await;
        reports.push(report);
    }

    let failed = reports.iter().any(|report| report.state == ledger::FAILED);
    if failed {
        let message = reports
            .iter()
            .find(|report| report.state == ledger::FAILED)
            .and_then(|report| report.note.clone());
        ledger
            .finish_run(
                run_id,
                ledger::FAILED,
                Some("target_failed"),
                message.as_deref(),
            )
            .await?;
    } else {
        ledger.finish_run(run_id, ledger::OK, None, None).await?;
    }

    Ok(SyncReport {
        component: request.component,
        version: request.tag,
        source_digest: tree.root.digest,
        run_id: Some(run_id),
        targets: reports,
    })
}

pub(crate) fn source_registry(source: &Source) -> anyhow::Result<Registry> {
    let auth = match (&source.username, &source.password) {
        (Some(username), Some(password)) => Some(Auth::Basic {
            username: username.clone(),
            password: password.clone(),
        }),
        (None, Some(token)) => Some(Auth::Bearer(token.clone())),
        _ => None,
    };
    Registry::new(&source.registry, auth, false, None)
}

fn target_registry(target: &Target) -> anyhow::Result<Registry> {
    let auth = match (&target.username, &target.password) {
        (Some(username), password) => Some(Auth::Basic {
            username: username.clone(),
            password: password.clone().unwrap_or_default(),
        }),
        _ => None,
    };
    Registry::new(
        &target.registry,
        auth,
        target.insecure,
        target.ca_file.as_deref().map(std::path::Path::new),
    )
}

fn select_targets<'a>(
    config: &'a Config,
    names: &Option<Vec<String>>,
) -> anyhow::Result<Vec<&'a Target>> {
    match names {
        None => Ok(config.targets.iter().collect()),
        Some(names) => names
            .iter()
            .map(|name| {
                config
                    .target(name)
                    .ok_or_else(|| anyhow!("target {name} is not in [[targets]]"))
            })
            .collect(),
    }
}

#[derive(serde::Deserialize)]
struct IndexBody {
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

#[derive(serde::Deserialize, Clone)]
struct Descriptor {
    digest: String,
    #[serde(default)]
    size: u64,
}

#[derive(serde::Deserialize)]
struct ManifestBody {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

fn is_index(manifest: &Manifest) -> bool {
    manifest.media_type.contains("image.index")
        || manifest.media_type.contains("manifest.list")
        || has_manifests(&manifest.body)
}

fn has_manifests(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("manifests").map(|v| v.is_array()))
        .unwrap_or(false)
}

/// 展开 index 树：子 manifest 按 digest 去重，blob 收集 config + layers。
async fn collect_tree(registry: &Registry, repo: &str, root: Manifest) -> anyhow::Result<Tree> {
    let mut tree = Tree {
        root,
        children: Vec::new(),
        blobs: BTreeMap::new(),
    };
    let mut queue: Vec<Descriptor> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    if is_index(&tree.root) {
        let index: IndexBody = serde_json::from_slice(&tree.root.body)
            .map_err(|err| anyhow!("source index is not JSON: {err}"))?;
        queue.extend(index.manifests);
    } else {
        collect_blobs(&tree.root, &mut tree.blobs)?;
    }

    while let Some(descriptor) = queue.pop() {
        if !seen.insert(descriptor.digest.clone()) {
            continue;
        }
        let manifest = registry
            .manifest(repo, &descriptor.digest)
            .await
            .map_err(|err| anyhow!("read child manifest {}: {err}", descriptor.digest))?;
        if is_index(&manifest) {
            let index: IndexBody = serde_json::from_slice(&manifest.body)
                .map_err(|err| anyhow!("nested index is not JSON: {err}"))?;
            queue.extend(index.manifests);
        } else {
            collect_blobs(&manifest, &mut tree.blobs)?;
            tree.children.push(manifest);
        }
    }
    Ok(tree)
}

fn collect_blobs(manifest: &Manifest, blobs: &mut BTreeMap<String, u64>) -> anyhow::Result<()> {
    let body: ManifestBody = serde_json::from_slice(&manifest.body)
        .map_err(|err| anyhow!("source manifest {} is not JSON: {err}", manifest.digest))?;
    if let Some(config) = body.config {
        blobs.insert(config.digest, config.size);
    }
    for layer in body.layers {
        blobs.insert(layer.digest, layer.size);
    }
    Ok(())
}

/// 只算不搬：每个目标差多少层、tag 现在指哪儿。
async fn plan_targets(source: &Source, tree: &Tree, targets: &[&Target]) -> Vec<TargetReport> {
    let mut reports = Vec::with_capacity(targets.len());
    for target in targets {
        let repo = target.repository_for(source);
        let mut report = TargetReport {
            target: target.name.clone(),
            state: "planned".to_string(),
            target_digest: None,
            blobs_total: tree.blobs.len(),
            blobs_uploaded: 0,
            bytes_uploaded: 0,
            note: None,
        };
        let registry = match target_registry(target) {
            Ok(registry) => registry,
            Err(err) => {
                report.state = ledger::FAILED.to_string();
                report.note = Some(err.to_string());
                reports.push(report);
                continue;
            }
        };
        match registry.manifest(&repo, &tree.root.digest).await {
            Ok(manifest) if manifest.digest == tree.root.digest => {
                report.state = ledger::SKIPPED.to_string();
                report.target_digest = Some(manifest.digest);
                report.note = Some("index already present".to_string());
                reports.push(report);
                continue;
            }
            Ok(_) | Err(_) => {}
        }
        let mut missing = 0usize;
        let mut missing_bytes = 0u64;
        for (digest, size) in &tree.blobs {
            match registry.blob_exists(&repo, digest).await {
                Ok(true) => {}
                Ok(false) => {
                    missing += 1;
                    missing_bytes += size;
                }
                Err(err) => {
                    report.state = ledger::FAILED.to_string();
                    report.note = Some(err.to_string());
                    break;
                }
            }
        }
        report.blobs_uploaded = missing;
        report.bytes_uploaded = missing_bytes;
        report.note = Some(format!("{missing} blobs to upload"));
        reports.push(report);
    }
    reports
}

#[allow(clippy::too_many_arguments)]
async fn sync_target(
    source_registry: &Registry,
    source: &Source,
    target: &Target,
    tree: &Tree,
    tag: &str,
    run_id: i64,
    force: bool,
    ledger: &dyn Ledger,
) -> TargetReport {
    let repo = target.repository_for(source);
    let mut report = TargetReport {
        target: target.name.clone(),
        state: ledger::FAILED.to_string(),
        target_digest: None,
        blobs_total: tree.blobs.len(),
        blobs_uploaded: 0,
        bytes_uploaded: 0,
        note: None,
    };

    let registry = match target_registry(target) {
        Ok(registry) => registry,
        Err(err) => {
            report.note = Some(err.to_string());
            return report;
        }
    };

    // 1) 目标 tag 现在指哪儿？
    let existing = match registry.manifest(&repo, tag).await {
        Ok(manifest) => Some(manifest.digest),
        Err(err) if is_not_found(&err) => None,
        Err(err) => {
            report.note = Some(format!("target unreachable: {err}"));
            return report;
        }
    };
    if existing.as_deref() == Some(tree.root.digest.as_str()) {
        report.state = ledger::SKIPPED.to_string();
        report.target_digest = existing;
        report.note = Some("already in sync".to_string());
        record_target(ledger, run_id, target, &report, 0, 0).await;
        return report;
    }
    if existing.is_some() && !force {
        // 默认不覆盖目标已有 tag：这是保护性跳过，不是失败；需要覆盖时显式 --force。
        report.state = ledger::SKIPPED.to_string();
        report.target_digest = existing;
        report.note = Some(format!(
            "tag {tag} already exists with a different digest (use --force to overwrite)"
        ));
        record_target(ledger, run_id, target, &report, 0, 0).await;
        return report;
    }

    // 2) blob：HEAD 跳过，缺的流式上传（并发上限来自目标配置）。
    let total_bytes: u64 = tree.blobs.values().sum();
    record_target(ledger, run_id, target, &report, 0, 0).await;

    let concurrency = target.concurrency.max(1);
    let mut uploaded = 0usize;
    let mut uploaded_bytes = 0u64;
    let mut done = 0usize;

    let registry_ref = &registry;
    let repo_ref = &repo;
    // 先把 (digest, size) 拷成 owned：让闭包不持有引用，避免调用方把整条
    // future `tokio::spawn` 出去时撞上 rustc 的
    // “implementation of `FnOnce` is not general enough”（引用元组的 HRTB 推断缺陷）。
    let blobs: Vec<(String, u64)> = tree
        .blobs
        .iter()
        .map(|(digest, size)| (digest.clone(), *size))
        .collect();
    let tasks = futures_util::stream::iter(blobs.into_iter().map(|(digest, size)| async move {
        let existed = registry_ref.blob_exists(repo_ref, &digest).await?;
        if existed {
            return Ok::<_, OciError>((digest, size, false));
        }
        upload_with_retry(
            source_registry,
            &source.repository,
            registry_ref,
            repo_ref,
            &digest,
        )
        .await?;
        Ok((digest, size, true))
    }))
    .buffer_unordered(concurrency);

    futures_util::pin_mut!(tasks);
    while let Some(result) = tasks.next().await {
        match result {
            Ok((digest, size, uploaded_now)) => {
                done += 1;
                if uploaded_now {
                    uploaded += 1;
                    uploaded_bytes += size;
                }
                let state = if uploaded_now { "uploaded" } else { "skipped" };
                let _ = ledger
                    .blob(run_id, &target.name, &digest, size, state)
                    .await;
            }
            Err(err) => {
                report.blobs_uploaded = uploaded;
                report.bytes_uploaded = uploaded_bytes;
                report.note = Some(format!("blob failed: {err}"));
                record_target(ledger, run_id, target, &report, done, total_bytes).await;
                return report;
            }
        }
    }

    // 3) 子 manifest（按 digest 引用，不带 tag）。
    for child in &tree.children {
        if let Err(err) = registry
            .put_manifest(&repo, &child.digest, &child.media_type, &child.body)
            .await
        {
            report.blobs_uploaded = uploaded;
            report.bytes_uploaded = uploaded_bytes;
            report.note = Some(format!("child manifest {}: {err}", child.digest));
            record_target(ledger, run_id, target, &report, done, total_bytes).await;
            return report;
        }
    }

    // 4) tag 最后写，并校验 digest。
    match registry
        .put_manifest(&repo, tag, &tree.root.media_type, &tree.root.body)
        .await
    {
        Ok(digest) if digest == tree.root.digest => {
            report.state = ledger::OK.to_string();
            report.target_digest = Some(digest);
            report.blobs_uploaded = uploaded;
            report.bytes_uploaded = uploaded_bytes;
            report.note = if uploaded == 0 {
                Some("all blobs already present".to_string())
            } else {
                None
            };
        }
        Ok(digest) => {
            report.note = Some(format!(
                "digest mismatch after push: target {digest}, source {}",
                tree.root.digest
            ));
        }
        Err(err) => {
            report.note = Some(format!("write tag {tag}: {err}"));
        }
    }
    record_target(ledger, run_id, target, &report, done, total_bytes).await;
    report
}

async fn record_target(
    ledger: &dyn Ledger,
    run_id: i64,
    target: &Target,
    report: &TargetReport,
    blobs_done: usize,
    bytes_total: u64,
) {
    let update = TargetUpdate {
        run_id,
        target: &target.name,
        state: &report.state,
        target_digest: report.target_digest.as_deref(),
        blobs_total: report.blobs_total,
        blobs_done,
        bytes_total,
        bytes_done: report.bytes_uploaded,
        error: report.note.as_deref(),
    };
    if let Err(err) = ledger.target(update).await {
        log::warn!(
            "ledger update failed for run {run_id} target {}: {err}",
            target.name
        );
    }
}

async fn upload_with_retry(
    source: &Registry,
    source_repo: &str,
    target: &Registry,
    repo: &str,
    digest: &str,
) -> Result<(), OciError> {
    let mut last: Option<OciError> = None;
    for attempt in 1..=BLOB_ATTEMPTS {
        // 每次重试都重新开流：源的 GET 可能已经超时/断开。
        let stream = match source.blob_stream(source_repo, digest).await {
            Ok(stream) => stream,
            Err(err) => {
                last = Some(err);
                backoff(attempt).await;
                continue;
            }
        };
        match target.upload_blob(repo, digest, stream).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                log::warn!(
                    "blob {digest} attempt {attempt} failed (timeout={}): {err}",
                    err.is_timeout()
                );
                last = Some(err);
                backoff(attempt).await;
            }
        }
    }
    Err(last.unwrap_or_else(|| OciError::Shape(format!("blob {digest} exhausted retries"))))
}

async fn backoff(attempt: usize) {
    // 退避基数可用环境变量压短（测试里设 1ms；生产别设）。
    let base: u64 = std::env::var("WIST_HUB_RETRY_BASE_MS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000);
    let delay = Duration::from_millis(base << (attempt.min(4) as u64 - 1));
    tokio::time::sleep(delay).await;
}

fn is_not_found(err: &OciError) -> bool {
    matches!(
        err,
        OciError::Status { code, .. } if *code == reqwest::StatusCode::NOT_FOUND
    )
}

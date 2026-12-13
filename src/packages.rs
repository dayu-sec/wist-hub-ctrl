//! Release 包 → 对象存储（P1：腾讯 COS、阿里 OSS）。
//!
//! 纪律与镜像分发一致：**幂等看目标端**（`HEAD` + 大小一致就跳过）、流式转发
//! （GitHub 的字节流直接喂对象存储）、失败只影响单个资产，其余继续。
//!
//! 包与镜像用同一个 tag / version；没有对应 GitHub Release 时是空操作（返回 `release_tag = None`），
//! 这样「有的仓库只发镜像、不发包」不需要额外配置。

use anyhow::anyhow;
use serde::Serialize;

use crate::config::{Config, Source, Storage};
use crate::github::Github;
use crate::ledger::{self, Ledger, ObjectRecord};
use crate::store::ObjectStore;

#[derive(Debug, Default, Clone, Serialize)]
pub struct PackageReport {
    pub component: String,
    pub version: String,
    /// GitHub 上确实存在同名 Release 时才有值。
    pub release_tag: Option<String>,
    pub assets_total: usize,
    pub uploaded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub storages: Vec<StorageReport>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct StorageReport {
    pub storage: String,
    pub uploaded: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// 把一个 tag 的 Release 资产同步到选中的对象存储。
///
/// `only` = CLI 的 `--storage`；`None` 时按源上的 `storage = [...]`，再退化到全部 storage。
pub async fn sync_tag(
    config: &Config,
    ledger: &dyn Ledger,
    source: &Source,
    tag: &str,
    only: Option<&[String]>,
) -> anyhow::Result<PackageReport> {
    let mut report = PackageReport {
        component: source.component.clone(),
        version: tag.to_string(),
        ..Default::default()
    };

    let storages = select_storages(config, source, only)?;
    if storages.is_empty() {
        return Ok(report);
    }

    let github = Github::new(&config.github.api, config.github.token.as_deref())?;
    let Some(release) = github.release_by_tag(&source.repository, tag).await? else {
        log::debug!("packages: {} {tag}: no GitHub release", source.component);
        return Ok(report);
    };
    if release.draft {
        log::info!(
            "packages: {} {tag}: release is a draft, skipping",
            source.component
        );
        return Ok(report);
    }
    report.release_tag = Some(release.tag_name.clone());

    // 只搬 `uploaded` 的 asset；名字带 `/` 的（理论上没有）会破坏 key，直接跳过。
    let assets: Vec<_> = release
        .assets
        .iter()
        .filter(|asset| {
            asset
                .state
                .as_deref()
                .is_none_or(|state| state == "uploaded")
        })
        .filter(|asset| !asset.name.is_empty() && !asset.name.contains('/'))
        .collect();
    report.assets_total = assets.len();

    for storage in storages {
        let store = ObjectStore::from_storage(storage)?;
        let mut summary = StorageReport {
            storage: storage.name.clone(),
            ..Default::default()
        };

        for asset in &assets {
            let key = storage.key(&source.component, tag, &asset.name);
            let sha256 = asset
                .digest
                .as_deref()
                .and_then(|digest| digest.strip_prefix("sha256:"));
            let content_type = asset
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream");

            match sync_asset(
                &github,
                &store,
                source,
                tag,
                &storage.name,
                &key,
                asset,
                content_type,
                sha256,
                ledger,
            )
            .await
            {
                Ok(true) => summary.uploaded += 1,
                Ok(false) => summary.skipped += 1,
                Err(err) => {
                    summary.failed += 1;
                    log::warn!(
                        "packages: {} {tag} {} -> {}: {err}",
                        source.component,
                        storage.name,
                        key
                    );
                    record(
                        ledger,
                        source,
                        tag,
                        &storage.name,
                        &key,
                        asset.size,
                        sha256,
                        ledger::FAILED,
                    )
                    .await;
                }
            }
        }

        report.uploaded += summary.uploaded;
        report.skipped += summary.skipped;
        report.failed += summary.failed;
        report.storages.push(summary);
    }

    // 每轮都有 HEAD 跳过，全部无事时降级成 debug，避免 60s 刷屏。
    if report.uploaded > 0 || report.failed > 0 {
        log::info!(
            "packages: {} {tag}: {} uploaded, {} skipped, {} failed across {} storage(s)",
            source.component,
            report.uploaded,
            report.skipped,
            report.failed,
            report.storages.len()
        );
    } else {
        log::debug!(
            "packages: {} {tag}: all {} asset(s) already present",
            source.component,
            report.skipped
        );
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn sync_asset(
    github: &Github,
    store: &ObjectStore,
    source: &Source,
    tag: &str,
    storage: &str,
    key: &str,
    asset: &crate::github::Asset,
    content_type: &str,
    sha256: Option<&str>,
    ledger: &dyn Ledger,
) -> anyhow::Result<bool> {
    if store.object_exists(key, asset.size).await? {
        record(
            ledger,
            source,
            tag,
            storage,
            key,
            asset.size,
            sha256,
            ledger::SKIPPED,
        )
        .await;
        return Ok(false);
    }
    let stream = github
        .asset_stream(&source.repository, asset.id)
        .await
        .map_err(|err| anyhow!("open asset {}: {err}", asset.name))?;
    store
        .put_object(key, asset.size, content_type, stream)
        .await
        .map_err(|err| anyhow!("upload {key}: {err}"))?;
    record(
        ledger,
        source,
        tag,
        storage,
        key,
        asset.size,
        sha256,
        ledger::OK,
    )
    .await;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn record(
    ledger: &dyn Ledger,
    source: &Source,
    tag: &str,
    storage: &str,
    key: &str,
    size: u64,
    sha256: Option<&str>,
    state: &str,
) {
    let record = ObjectRecord {
        component: &source.component,
        version: tag,
        storage,
        key,
        size,
        sha256,
        state,
    };
    if let Err(err) = ledger.object(record).await {
        log::warn!("packages: ledger object {key}: {err}");
    }
}

fn select_storages<'a>(
    config: &'a Config,
    source: &Source,
    only: Option<&[String]>,
) -> anyhow::Result<Vec<&'a Storage>> {
    let names: Vec<String> = match only {
        Some(names) => names.to_vec(),
        None => match &source.storage {
            Some(names) => names.clone(),
            None => config
                .storages()
                .map(|storage| storage.name.clone())
                .collect(),
        },
    };
    names
        .iter()
        .map(|name| {
            config
                .storage(name)
                .ok_or_else(|| anyhow!("unknown storage {name}"))
        })
        .collect()
}

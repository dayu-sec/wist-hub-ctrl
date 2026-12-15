//! 定时轮询：发现源 registry 上的新 tag，自动触发分发。
//!
//! 为什么先做轮询、不做 GitHub webhook（设计稿 §4.6 / §11.1）：
//!
//! - HK 主机是**只出不进**的，webhook 需要一个公网可达的 HTTPS 接收端点；
//! - 轮询只发 `GET /v2/<repo>/tags/list`（出站、只读），部署形态不用改；
//! - 延迟 = `interval_secs`（默认 60s），对「打完 tag 后分钟级就绪」够用。
//!
//! 去重靠账本（`Ledger::latest`），不靠内存：进程重启后不会把已同步的版本再推一遍。
//!
//! 三条不静默的纪律：
//!
//! 1. **失败不自动重试**：上一个 run 是 `failed` 就跳过，等人工 `sync` / `retry` ——
//!    否则「源 tag 被移动」这类失败会在每轮重复，第二轮的 `previous_digest` 还会把
//!    移动后的 digest 当成基线，等于静默接受了漂移；
//! 2. **`running` 只在超时后才重跑**：上次进程崩了（设计稿 §8「恢复」），
//!    超过 `stale_running_secs` 才当作可重跑，避免和正在跑的 CLI 撞车；
//! 3. **每轮有预算**：`max_per_round` 限制自动触发的次数，首次接入不会把历史 tag 全推一遍。
//!
//! 「最新」语义（`latest_only`，默认开）：tag 按版本序排序（能解析成 semver 的优先，
//! `-alpha` / `-beta` 按 semver 规则参与比较；解析不了的按字典序排后面），
//! 每个订阅项只处理 semver 最大的那一个；它已同步就什么都不做，不回头补旧 tag。
//! 想批量回填时关掉 `latest_only`，并把 `max_per_round` 调大。

use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use chrono::Utc;
use regex::Regex;
use serde::Serialize;

use crate::config::{Config, PollerConfig, Source};
use crate::config_store::ConfigStore;
use crate::github::Github;
use crate::ledger::{self, Ledger, RunSummary};
use crate::oci::{OciError, Registry};
use crate::sync::{self, SyncRequest};

/// 轮询间隔的下限：更密只会把源 registry 打爆，不会更早发现 tag。
const MIN_INTERVAL_SECS: u64 = 10;

#[derive(Debug, Default, Clone, Serialize)]
pub struct RoundReport {
    /// 本轮匹配过滤条件的 tag 数（含已同步的）。
    pub discovered: usize,
    /// 本轮真正触发并成功的分发。
    pub started: Vec<Started>,
    /// 账本显示已同步 / 在跑 / 失败待人工而跳过的。
    pub skipped: usize,
    /// 触发了但分发失败（账本会留下 `failed`，下一轮不会再自动试）。
    pub failed: usize,
    /// 本轮完成过包同步的 tag 数（资产级计数见 `packages::sync_tag` 的日志）。
    pub packages: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Started {
    pub component: String,
    pub tag: String,
}

/// 跑循环（`serve` 里 spawn；`enabled = false` 时不会被调到）。
///
/// 每轮都取一次配置快照：Web 新增源之后，下一轮就会看到，不用重启。
pub async fn serve(store: Arc<ConfigStore>, ledger: Arc<dyn Ledger>) {
    let initial = store.current();
    log::info!(
        "poller: every {}s over {} source(s), max {} sync(s)/round",
        initial.poller.interval_secs.max(MIN_INTERVAL_SECS),
        initial.sources.len(),
        initial.poller.max_per_round.max(1)
    );
    loop {
        let config = store.current();
        let interval = Duration::from_secs(config.poller.interval_secs.max(MIN_INTERVAL_SECS));
        match run_round(config.as_ref(), ledger.as_ref()).await {
            Ok(report) => {
                if !report.started.is_empty() || report.failed > 0 || report.packages > 0 {
                    log::info!(
                        "poller: {} candidate(s), {} started, {} skipped, {} failed, {} package tag(s)",
                        report.discovered,
                        report.started.len(),
                        report.skipped,
                        report.failed,
                        report.packages
                    );
                } else {
                    log::debug!("poller: {} candidate(s), nothing to do", report.discovered);
                }
            }
            // 单轮失败（比如源 registry 暂时不可达）不该让后台任务退出。
            Err(err) => log::warn!("poller: round failed: {err}"),
        }
        tokio::time::sleep(interval).await;
    }
}

/// 跑一轮（`poll` 子命令与 `serve` 的循环共用）。
///
/// 不检查 `poller.enabled`：调用方决定要不要跑。
pub async fn run_round(config: &Config, ledger: &dyn Ledger) -> anyhow::Result<RoundReport> {
    let filter = compile_filter(&config.poller)?;
    let mut report = RoundReport::default();
    // `latest_only` 时预算按「每个订阅项 1 个」算；否则是全轮共用的预算。
    let mut global_left = config.poller.max_per_round.max(1);

    'sources: for source in &config.sources {
        if !source.images {
            if source.releases
                && let Err(err) = sync_release_packages(
                    config,
                    ledger,
                    source,
                    filter.as_ref(),
                    &mut report,
                    &mut global_left,
                )
                .await
            {
                log::warn!(
                    "poller: {}: list releases of {}: {err}",
                    source.component,
                    source.repository
                );
            }
            continue;
        }
        let registry = match sync::source_registry(source) {
            Ok(registry) => registry,
            Err(err) => {
                log::warn!("poller: {}: build source client: {err}", source.component);
                continue;
            }
        };
        let mut tags = match registry.tags_list(&source.repository).await {
            Ok(tags) => tags,
            Err(err) => {
                log::warn!(
                    "poller: {}: list tags of {}: {err}",
                    source.component,
                    source.repository
                );
                if source.releases
                    && let Err(fallback_err) = sync_release_packages(
                        config,
                        ledger,
                        source,
                        filter.as_ref(),
                        &mut report,
                        &mut global_left,
                    )
                    .await
                {
                    log::warn!(
                        "poller: {}: GitHub release fallback failed: {fallback_err}",
                        source.component
                    );
                }
                continue;
            }
        };
        tags.sort();
        tags.dedup();
        if let Some(filter) = &filter {
            tags.retain(|tag| filter.is_match(tag));
        }
        report.discovered += tags.len();

        let mut tags = rank_tags(tags);
        if config.poller.latest_only {
            // 「最新制品」：只看 semver 最大的那一个；它已经同步过就什么都不做，
            // 不回头补旧 tag（回填走 `latest_only = false` 或 `backfill`）。
            tags.truncate(1);
        }
        let mut left = if config.poller.latest_only {
            1
        } else {
            global_left
        };

        for tag in tags {
            if left == 0 {
                log::info!("poller: round budget exhausted, the rest waits for the next round");
                break 'sources;
            }
            // 镜像没成功就不动包：tag 漂移 / 分发失败都要先人工处理。
            let mut image_ok = true;
            match decide(&registry, source, &tag, ledger, &config.poller).await {
                Err(err) => {
                    image_ok = false;
                    log::warn!("poller: {}:{tag}: {err}", source.component);
                }
                Ok(Decision::Skip(reason)) => {
                    report.skipped += 1;
                    log::debug!("poller: {}:{tag} skipped ({reason})", source.component);
                }
                Ok(Decision::Sync) => {
                    left -= 1;
                    let request = SyncRequest {
                        component: source.component.clone(),
                        tag: tag.clone(),
                        targets: config.poller.targets.clone(),
                        force: false,
                        dry_run: false,
                        actor: "poller".to_string(),
                    };
                    match sync::run(config, ledger, request).await {
                        Ok(result) => {
                            log::info!(
                                "poller: {}:{tag} -> {}",
                                source.component,
                                result.source_digest
                            );
                            report.started.push(Started {
                                component: source.component.clone(),
                                tag: tag.clone(),
                            });
                        }
                        Err(err) => {
                            image_ok = false;
                            report.failed += 1;
                            log::warn!("poller: {}:{tag} sync failed: {err}", source.component);
                        }
                    }
                }
            }

            // 包与镜像同一个 tag；没配 `releases` 的源不受影响。
            if source.releases && image_ok {
                match crate::packages::sync_tag_with_actor(
                    config, ledger, source, &tag, None, "poller",
                )
                .await
                {
                    Ok(package_report) => {
                        if package_report.release_tag.is_some() {
                            report.packages += 1;
                        }
                    }
                    Err(err) => log::warn!(
                        "poller: {}:{tag} package sync failed: {err}",
                        source.component
                    ),
                }
            }
        }

        if !config.poller.latest_only {
            global_left = left;
            if global_left == 0 {
                log::info!("poller: round budget exhausted, the rest waits for the next round");
                break 'sources;
            }
        }
    }
    Ok(report)
}

/// 版本序：能解析成 semver 的排前面（高版本优先，`-alpha` / `-beta` 按 semver 规则参与比较）；
/// 解析不了的按字典序排在后面。
pub(crate) fn rank_tags(mut tags: Vec<String>) -> Vec<String> {
    tags.sort_by(|a, b| {
        let (a_is_semver, a_version) = parse_semver(a);
        let (b_is_semver, b_version) = parse_semver(b);
        b_is_semver
            .cmp(&a_is_semver)
            .then_with(|| b_version.cmp(&a_version))
            .then_with(|| b.cmp(a))
    });
    tags
}

fn parse_semver(tag: &str) -> (u8, semver::Version) {
    let raw = tag.strip_prefix('v').unwrap_or(tag);
    match semver::Version::parse(raw) {
        Ok(version) => (1, version),
        Err(_) => (0, semver::Version::new(0, 0, 0)),
    }
}

enum Decision {
    Sync,
    Skip(&'static str),
}

/// 一个 tag 该不该分发。只有「没有记录」和「记录是 ok 但源 digest 变了」会触发；
/// 其它情况都交给人工（理由见文件头的三条纪律）。
async fn decide(
    registry: &Registry,
    source: &Source,
    tag: &str,
    ledger: &dyn Ledger,
    poller: &PollerConfig,
) -> anyhow::Result<Decision> {
    let Some(run) = ledger.latest(&source.component, tag).await? else {
        return Ok(Decision::Sync);
    };
    match run.state.as_str() {
        ledger::OK => {
            // 已同步过：只有源 digest 变了才动。真被移动了的话，sync 会写一条
            // `source_tag_moved` 失败（且因为上面「失败不自动重试」，只写一次）。
            let current = match registry.manifest(&source.repository, tag).await {
                Ok(manifest) => manifest.digest,
                // tag 在 tags list 之后被删了：没东西可分。每轮 60s 都 warn 一次只会刷屏。
                Err(OciError::Status { code, .. }) if code == reqwest::StatusCode::NOT_FOUND => {
                    return Ok(Decision::Skip("tag no longer exists at source"));
                }
                Err(err) => return Err(anyhow!("read source manifest: {err}")),
            };
            if current == run.source_digest {
                Ok(Decision::Skip("already synced"))
            } else {
                log::warn!(
                    "poller: {}:{tag} source tag moved ({} -> {}), letting sync report it",
                    source.component,
                    run.source_digest,
                    current
                );
                Ok(Decision::Sync)
            }
        }
        ledger::RUNNING if !is_stale(&run, poller.stale_running_secs) => {
            Ok(Decision::Skip("another run is in progress"))
        }
        ledger::RUNNING => {
            log::warn!(
                "poller: {}:{tag} has a stale running run (started {}), retrying",
                source.component,
                run.started_at
            );
            Ok(Decision::Sync)
        }
        // failed：等人工 retry / --force。自动重试会掩盖真实失败，也可能静默接受 tag 漂移。
        _ => Ok(Decision::Skip("previous run failed, needs manual action")),
    }
}

fn is_stale(run: &RunSummary, stale_after_secs: u64) -> bool {
    let age = Utc::now()
        .signed_duration_since(run.started_at)
        .num_seconds();
    age.max(0) as u64 > stale_after_secs
}

/// 纯包（或镜像探测失败）的源：从 GitHub Releases 的 tag 里选版本并同步资产，
/// 不走 registry tags/list。
async fn sync_release_packages(
    config: &Config,
    ledger: &dyn Ledger,
    source: &Source,
    filter: Option<&Regex>,
    report: &mut RoundReport,
    global_left: &mut usize,
) -> anyhow::Result<()> {
    let github = Github::new(&config.github.api, config.github.token.as_deref())?;
    let releases = github.releases(&source.repository, 30).await?;
    let mut tags: Vec<String> = releases
        .into_iter()
        .filter(|release| !release.draft)
        .map(|release| release.tag_name)
        .collect();
    tags.sort();
    tags.dedup();
    if let Some(filter) = filter {
        tags.retain(|tag| filter.is_match(tag));
    }
    if tags.is_empty() {
        return Ok(());
    }
    report.discovered += tags.len();
    let mut tags = rank_tags(tags);
    if config.poller.latest_only {
        tags.truncate(1);
    }
    let mut left = if config.poller.latest_only {
        1
    } else {
        *global_left
    };
    for tag in tags {
        if left == 0 {
            break;
        }
        left -= 1;
        match crate::packages::sync_tag_with_actor(config, ledger, source, &tag, None, "poller")
            .await
        {
            Ok(package_report) => {
                if package_report.release_tag.is_some() {
                    report.packages += 1;
                }
            }
            Err(err) => {
                report.failed += 1;
                log::warn!(
                    "poller: {}:{tag} package sync failed: {err}",
                    source.component
                );
            }
        }
    }
    if !config.poller.latest_only {
        *global_left = left;
    }
    Ok(())
}

fn compile_filter(poller: &PollerConfig) -> anyhow::Result<Option<Regex>> {
    match poller.tag_regex.as_deref() {
        Some(pattern) => Regex::new(pattern)
            .map(Some)
            .map_err(|err| anyhow!("[poller] tag_regex {pattern:?}: {err}")),
        None => Ok(None),
    }
}

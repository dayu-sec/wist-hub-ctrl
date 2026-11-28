//! 账本：链上「谁在什么时候把哪个版本推到哪个目标、卡在哪一层」。
//!
//! 关键取舍：**断点续传的事实来源是目标端的 HEAD**（`blob_exists`），账本不承担正确性，
//! 只承担可观测性与审计。这样即使账本丢了几行，重跑也不会漏层/重传。

use anyhow::anyhow;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;

pub const RUNNING: &str = "running";
pub const OK: &str = "ok";
pub const FAILED: &str = "failed";
pub const SKIPPED: &str = "skipped";

/// 一次分发的总览（`/api/syncs` 与 `status` 用）。
#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub id: i64,
    pub component: String,
    pub version: String,
    pub source_digest: String,
    pub state: String,
    pub actor: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

pub struct NewRun<'a> {
    pub component: &'a str,
    pub version: &'a str,
    pub source_ref: &'a str,
    pub source_digest: &'a str,
    pub actor: &'a str,
}

/// 一个目标的状态快照（写账本与查账本共用）。
pub struct TargetUpdate<'a> {
    pub run_id: i64,
    pub target: &'a str,
    pub state: &'a str,
    pub target_digest: Option<&'a str>,
    pub blobs_total: usize,
    pub blobs_done: usize,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub error: Option<&'a str>,
}

#[async_trait]
pub trait Ledger: Send + Sync {
    fn kind(&self) -> &'static str;

    async fn begin_run(&self, run: NewRun<'_>) -> anyhow::Result<i64>;

    /// 同 `(component, version)` 上一次记录的源 digest：用来发现 tag 被移动。
    async fn previous_digest(
        &self,
        component: &str,
        version: &str,
        run_id: i64,
    ) -> anyhow::Result<Option<String>>;

    async fn target(&self, update: TargetUpdate<'_>) -> anyhow::Result<()>;

    async fn blob(
        &self,
        run_id: i64,
        target: &str,
        digest: &str,
        size: u64,
        state: &str,
    ) -> anyhow::Result<()>;

    async fn finish_run(
        &self,
        run_id: i64,
        state: &str,
        error_code: Option<&str>,
        message: Option<&str>,
    ) -> anyhow::Result<()>;

    async fn recent(&self, limit: i64) -> anyhow::Result<Vec<RunSummary>>;
}

/// 目标行的可读快照（内存实现里也能读回来查）。
#[derive(Debug, Clone)]
pub struct TargetSnapshot {
    pub state: String,
    pub target_digest: Option<String>,
    pub blobs_total: usize,
    pub blobs_done: usize,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub error: Option<String>,
}

// ── 内存实现（测试 / 本地联调） ──────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct MemoryLedger {
    inner: std::sync::Mutex<MemoryState>,
}

#[derive(Debug, Default)]
struct MemoryState {
    next_id: i64,
    runs: Vec<RunSummary>,
    targets: std::collections::BTreeMap<(i64, String), TargetSnapshot>,
    blobs: std::collections::BTreeSet<(i64, String, String)>,
}

impl MemoryLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn target_state(&self, run_id: i64, target: &str) -> Option<TargetSnapshot> {
        self.inner
            .lock()
            .expect("ledger poisoned")
            .targets
            .get(&(run_id, target.to_string()))
            .cloned()
    }

    pub fn blob_count(&self, run_id: i64) -> usize {
        self.inner
            .lock()
            .expect("ledger poisoned")
            .blobs
            .iter()
            .filter(|(id, _, _)| *id == run_id)
            .count()
    }
}

#[async_trait]
impl Ledger for MemoryLedger {
    fn kind(&self) -> &'static str {
        "memory"
    }

    async fn begin_run(&self, run: NewRun<'_>) -> anyhow::Result<i64> {
        let mut state = self.inner.lock().expect("ledger poisoned");
        state.next_id += 1;
        let id = state.next_id;
        let _ = run.source_ref;
        state.runs.push(RunSummary {
            id,
            component: run.component.to_string(),
            version: run.version.to_string(),
            source_digest: run.source_digest.to_string(),
            state: RUNNING.to_string(),
            actor: run.actor.to_string(),
            error_code: None,
            message: None,
            started_at: Utc::now(),
            finished_at: None,
        });
        Ok(id)
    }

    async fn previous_digest(
        &self,
        component: &str,
        version: &str,
        run_id: i64,
    ) -> anyhow::Result<Option<String>> {
        let state = self.inner.lock().expect("ledger poisoned");
        Ok(state
            .runs
            .iter()
            .filter(|run| run.id != run_id && run.component == component && run.version == version)
            .max_by_key(|run| (run.started_at, run.id))
            .map(|run| run.source_digest.clone()))
    }

    async fn target(&self, update: TargetUpdate<'_>) -> anyhow::Result<()> {
        let mut state = self.inner.lock().expect("ledger poisoned");
        state.targets.insert(
            (update.run_id, update.target.to_string()),
            TargetSnapshot {
                state: update.state.to_string(),
                target_digest: update.target_digest.map(str::to_string),
                blobs_total: update.blobs_total,
                blobs_done: update.blobs_done,
                bytes_total: update.bytes_total,
                bytes_done: update.bytes_done,
                error: update.error.map(str::to_string),
            },
        );
        Ok(())
    }

    async fn blob(
        &self,
        run_id: i64,
        target: &str,
        digest: &str,
        size: u64,
        state: &str,
    ) -> anyhow::Result<()> {
        let _ = (size, state);
        self.inner.lock().expect("ledger poisoned").blobs.insert((
            run_id,
            target.to_string(),
            digest.to_string(),
        ));
        Ok(())
    }

    async fn finish_run(
        &self,
        run_id: i64,
        state: &str,
        error_code: Option<&str>,
        message: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().expect("ledger poisoned");
        let run = inner
            .runs
            .iter_mut()
            .find(|run| run.id == run_id)
            .ok_or_else(|| anyhow!("run {run_id} not found"))?;
        run.state = state.to_string();
        run.error_code = error_code.map(str::to_string);
        run.message = message.map(str::to_string);
        run.finished_at = Some(Utc::now());
        Ok(())
    }

    async fn recent(&self, limit: i64) -> anyhow::Result<Vec<RunSummary>> {
        let state = self.inner.lock().expect("ledger poisoned");
        let mut runs = state.runs.clone();
        runs.sort_by_key(|run| std::cmp::Reverse((run.started_at, run.id)));
        runs.truncate(limit.max(1) as usize);
        Ok(runs)
    }
}

// ── PostgreSQL 实现 ─────────────────────────────────────────────────────────

#[cfg(feature = "pg")]
pub use pg::PgLedger;

#[cfg(feature = "pg")]
mod pg {
    //! 单库（平台级账本，不跟客户走）。SQL 全走运行时绑定：`cargo check` 不需要连库。

    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    use super::{Ledger, NewRun, RunSummary, TargetUpdate};

    #[derive(Debug)]
    pub struct PgLedger {
        pool: PgPool,
    }

    impl PgLedger {
        pub async fn connect(database_url: &str) -> anyhow::Result<Self> {
            let pool = PgPoolOptions::new()
                .max_connections(8)
                .connect(database_url)
                .await
                .map_err(|err| anyhow::anyhow!("connect postgres: {err}"))?;
            Ok(Self { pool })
        }

        pub async fn migrate(&self) -> anyhow::Result<()> {
            sqlx::migrate!("./migrations")
                .run(&self.pool)
                .await
                .map_err(|err| anyhow::anyhow!("migrate: {err}"))
        }
    }

    #[async_trait]
    impl Ledger for PgLedger {
        fn kind(&self) -> &'static str {
            "postgres"
        }

        async fn begin_run(&self, run: NewRun<'_>) -> anyhow::Result<i64> {
            let id: i64 = sqlx::query_scalar(
                "insert into hub_run (component, version, source_ref, source_digest, state, actor) \
                 values ($1, $2, $3, $4, 'running', $5) returning id",
            )
            .bind(run.component)
            .bind(run.version)
            .bind(run.source_ref)
            .bind(run.source_digest)
            .bind(run.actor)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("begin run: {err}"))?;
            Ok(id)
        }

        async fn previous_digest(
            &self,
            component: &str,
            version: &str,
            run_id: i64,
        ) -> anyhow::Result<Option<String>> {
            sqlx::query_scalar(
                "select source_digest from hub_run \
                 where component = $1 and version = $2 and id <> $3 \
                 order by started_at desc, id desc limit 1",
            )
            .bind(component)
            .bind(version)
            .bind(run_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("previous digest: {err}"))
        }

        async fn target(&self, update: TargetUpdate<'_>) -> anyhow::Result<()> {
            sqlx::query(
                "insert into hub_target (run_id, target, state, target_digest, blobs_total, \
                    blobs_done, bytes_total, bytes_done, error, updated_at) \
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now()) \
                 on conflict (run_id, target) do update set \
                    state = excluded.state, \
                    target_digest = excluded.target_digest, \
                    blobs_total = excluded.blobs_total, \
                    blobs_done = excluded.blobs_done, \
                    bytes_total = excluded.bytes_total, \
                    bytes_done = excluded.bytes_done, \
                    error = excluded.error, \
                    updated_at = now()",
            )
            .bind(update.run_id)
            .bind(update.target)
            .bind(update.state)
            .bind(update.target_digest)
            .bind(update.blobs_total as i64)
            .bind(update.blobs_done as i64)
            .bind(update.bytes_total as i64)
            .bind(update.bytes_done as i64)
            .bind(update.error)
            .execute(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("update target: {err}"))?;
            Ok(())
        }

        async fn blob(
            &self,
            run_id: i64,
            target: &str,
            digest: &str,
            size: u64,
            state: &str,
        ) -> anyhow::Result<()> {
            sqlx::query(
                "insert into hub_blob (run_id, target, digest, size, state, attempts) \
                 values ($1, $2, $3, $4, $5, 1) \
                 on conflict (run_id, target, digest) do update set \
                    state = excluded.state, attempts = hub_blob.attempts + 1, updated_at = now()",
            )
            .bind(run_id)
            .bind(target)
            .bind(digest)
            .bind(size as i64)
            .bind(state)
            .execute(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("update blob: {err}"))?;
            Ok(())
        }

        async fn finish_run(
            &self,
            run_id: i64,
            state: &str,
            error_code: Option<&str>,
            message: Option<&str>,
        ) -> anyhow::Result<()> {
            sqlx::query(
                "update hub_run set state = $2, error_code = $3, message = $4, finished_at = now() \
                 where id = $1",
            )
            .bind(run_id)
            .bind(state)
            .bind(error_code)
            .bind(message)
            .execute(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("finish run: {err}"))?;
            Ok(())
        }

        async fn recent(&self, limit: i64) -> anyhow::Result<Vec<RunSummary>> {
            #[derive(sqlx::FromRow)]
            struct Row {
                id: i64,
                component: String,
                version: String,
                source_digest: String,
                state: String,
                actor: String,
                error_code: Option<String>,
                message: Option<String>,
                started_at: DateTime<Utc>,
                finished_at: Option<DateTime<Utc>>,
            }
            let rows = sqlx::query_as::<_, Row>(
                "select id, component, version, source_digest, state, actor, error_code, message, \
                 started_at, finished_at from hub_run order by started_at desc, id desc limit $1",
            )
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("recent runs: {err}"))?;
            Ok(rows
                .into_iter()
                .map(|row| RunSummary {
                    id: row.id,
                    component: row.component,
                    version: row.version,
                    source_digest: row.source_digest,
                    state: row.state,
                    actor: row.actor,
                    error_code: row.error_code,
                    message: row.message,
                    started_at: row.started_at,
                    finished_at: row.finished_at,
                })
                .collect())
        }
    }
}

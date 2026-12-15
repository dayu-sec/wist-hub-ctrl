//! 手动同步的后台任务状态。
//!
//! 手动镜像 / Release 包同步可能持续几十秒到数分钟，不能在 HTTP 请求里同步等待
//! （浏览器和反代都有超时）。接口先返回一个 job，后台 `tokio::spawn` 执行；
//! 前端轮询 `GET /api/syncs/jobs/{id}`，直到 `state` 变成 `ok` / `failed`。
//!
//! 任务状态只在进程内保存：它描述的是这次 HTTP 触发的返回值，可观测事实仍以账本为准。

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::ledger::{FAILED, OK, RUNNING};

const MAX_JOBS: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct SyncJob {
    pub id: u64,
    /// `image` 或 `package`。
    pub kind: String,
    pub component: String,
    pub tag: String,
    /// `running` / `ok` / `failed`。
    pub state: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// 已完成任务的 run id（镜像同步 / 有写入账本的包同步）。
    pub run_id: Option<i64>,
    /// 业务报告（SyncReport / PackageReport）；`failed` 时为 `None`。
    pub result: Option<Value>,
    pub error: Option<String>,
}

#[derive(Default)]
struct JobsInner {
    next_id: u64,
    jobs: HashMap<u64, SyncJob>,
}

#[derive(Default)]
pub struct SyncJobs {
    inner: Mutex<JobsInner>,
}

impl SyncJobs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start(&self, kind: &str, component: &str, tag: &str) -> SyncJob {
        let mut inner = self.inner.lock().expect("sync jobs poisoned");
        prune(&mut inner.jobs);
        inner.next_id += 1;
        let id = inner.next_id;
        let job = SyncJob {
            id,
            kind: kind.to_string(),
            component: component.to_string(),
            tag: tag.to_string(),
            state: RUNNING.to_string(),
            started_at: Utc::now(),
            finished_at: None,
            run_id: None,
            result: None,
            error: None,
        };
        inner.jobs.insert(id, job.clone());
        job
    }

    pub fn finish(&self, id: u64, outcome: Result<Value, String>) {
        let mut inner = self.inner.lock().expect("sync jobs poisoned");
        let Some(job) = inner.jobs.get_mut(&id) else {
            return;
        };
        job.finished_at = Some(Utc::now());
        match outcome {
            Ok(value) => {
                job.run_id = value.get("run_id").and_then(Value::as_i64);
                job.result = Some(value);
                job.state = OK.to_string();
            }
            Err(err) => {
                job.error = Some(err);
                job.state = FAILED.to_string();
            }
        }
    }

    pub fn get(&self, id: u64) -> Option<SyncJob> {
        let inner = self.inner.lock().expect("sync jobs poisoned");
        inner.jobs.get(&id).cloned()
    }
}

/// 只保留最近的任务，避免长期运行进程内存无限增长；运行中的不动。
fn prune(jobs: &mut HashMap<u64, SyncJob>) {
    if jobs.len() < MAX_JOBS {
        return;
    }
    let mut done: Vec<u64> = jobs
        .iter()
        .filter(|(_, job)| job.state != RUNNING)
        .map(|(id, _)| *id)
        .collect();
    done.sort_unstable();
    for id in done {
        if jobs.len() < MAX_JOBS {
            break;
        }
        jobs.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_job_starts_running_and_finishes_with_result_or_error() {
        let jobs = SyncJobs::new();
        let job = jobs.start("image", "demo", "v1");
        assert_eq!(job.state, "running");
        assert_eq!(job.run_id, None);
        assert_eq!(jobs.get(job.id).expect("job").component, "demo");

        jobs.finish(job.id, Ok(json!({"run_id": 7, "targets": []})));
        let done = jobs.get(job.id).expect("job");
        assert_eq!(done.state, "ok");
        assert_eq!(done.run_id, Some(7));
        assert!(done.finished_at.is_some());
        assert!(done.result.is_some());
        assert_eq!(done.error, None);

        let failed = jobs.start("package", "demo", "v2");
        jobs.finish(failed.id, Err("github 404".to_string()));
        let done = jobs.get(failed.id).expect("job");
        assert_eq!(done.state, "failed");
        assert_eq!(done.error.as_deref(), Some("github 404"));
        assert!(done.result.is_none());
        assert!(jobs.get(999_999).is_none());

        // 包同步没有写入账本（无 release / 同 digest 去重）时结果没有 run_id。
        let no_run = jobs.start("package", "demo", "v3");
        jobs.finish(no_run.id, Ok(json!({"uploaded": 0})));
        let done = jobs.get(no_run.id).expect("job");
        assert_eq!(done.state, "ok");
        assert_eq!(done.run_id, None);
        assert_eq!(done.result.expect("result")["uploaded"], 0);

        // 对已不存在的 job 收尾是 no-op，不会凭空创建记录。
        jobs.finish(999_999, Ok(json!({"run_id": 1})));
        assert!(jobs.get(999_999).is_none());
    }

    #[test]
    fn pruning_keeps_running_jobs_and_bounds_finished_history() {
        let jobs = SyncJobs::new();
        let running = jobs.start("image", "demo", "running");
        let first_finished = jobs.start("image", "demo", "v0");
        jobs.finish(first_finished.id, Ok(json!({"run_id": 1})));
        for index in 1..=MAX_JOBS + 10 {
            let job = jobs.start("package", "demo", &format!("v{index}"));
            jobs.finish(job.id, Ok(json!({"run_id": index as i64})));
        }
        assert!(jobs.get(running.id).is_some());
        assert!(jobs.get(first_finished.id).is_none());
    }
}

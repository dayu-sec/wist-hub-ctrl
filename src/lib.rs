//! 制品与镜像分发控制面（`warp-hub-ctrl`）。
//!
//! 设计稿：`wist-design/doc/design/foundation/artifact-and-image-distribution.md`。
//!
//! 分层：
//!
//! - [`config`]：源（allowlist）/ 目标（多云）/ 账本 / 管理面的配置口径；
//! - [`oci`]：OCI Distribution API 最小客户端（manifest / blob / tag，流式转发）；
//! - [`ledger`]：账本（PG；测试用内存）—— 可观测性与审计，不承担正确性；
//! - [`sync`]：分发引擎（tag 最后写、blob 靠 HEAD 幂等、digest 判等）；
//! - [`http`]：`/healthz`、`/metrics`、`/api/syncs`、`/api/targets`。

pub mod config;
pub mod http;
pub mod ledger;
pub mod oci;
pub mod sync;

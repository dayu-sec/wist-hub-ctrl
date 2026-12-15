//! 制品与镜像分发控制面（`wist-hub-ctrl`）。
//!
//! 设计稿：`wist-design/doc/design/foundation/artifact-and-image-distribution.md`。
//!
//! 分层：
//!
//! - [`config`]：源（allowlist）/ 目标（多云）/ 账本 / 管理面的配置口径；
//! - [`oci`]：OCI Distribution API 最小客户端（manifest / blob / tag，流式转发）；
//! - [`ledger`]：账本（PG；测试用内存）—— 可观测性与审计，不承担正确性；
//! - [`sync`]：分发引擎（tag 最后写、blob 靠 HEAD 幂等、digest 判等）；
//! - [`poller`]：定时轮询 `tags/list`，靠账本去重后自动触发分发；
//! - [`github`] / [`cos`] / [`oss`] / [`s3`] / [`store`] / [`packages`]：Release 包 → 对象存储
//!   （P1：腾讯 COS、阿里 OSS；支持 S3 兼容端点）；
//! - [`http`]：管理面 `/api/*`、开放面 `/open/v1/*`、探活 `/livez`；
//! - [`openapi`]：开放面的 OpenAPI 3.1 清单（控制台「接口定义」的唯一真源）；
//! - [`credentials`]：管理面访问凭据（`wist-cred` 的验证方 X）。

pub mod config;
pub mod config_store;
pub mod cos;
pub mod credentials;
pub mod github;
pub mod http;
pub mod jobs;
pub mod ledger;
pub mod oci;
pub mod openapi;
pub mod oss;
pub mod packages;
pub mod poller;
pub mod s3;
pub mod store;
pub mod sync;
pub mod targets;

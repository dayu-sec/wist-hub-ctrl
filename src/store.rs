//! 对象存储分发层：把 storage（`[targets.storage]` 或顶层 `[[storage]]`）的 kind 收口成一个可用的客户端。
//!
//! P1 实现腾讯 COS、阿里 OSS 与 S3 兼容对象存储；只暴露「目标端是否存在」与
//! 「流式写对象」两个动作，幂等与流式纪律由 [`crate::packages`] 统一执行。

use bytes::Bytes;
use futures_util::Stream;

use crate::config::Storage;
use crate::cos::Cos;
use crate::oss::Oss;
use crate::s3::S3;

pub enum ObjectStore {
    Cos(Cos),
    Oss(Oss),
    S3(S3),
}

impl ObjectStore {
    pub fn from_storage(storage: &Storage) -> anyhow::Result<Self> {
        match storage.kind.as_str() {
            "cos" => Ok(Self::Cos(Cos::new_with_download(
                &storage.region,
                &storage.bucket,
                storage.secret_id.as_deref().unwrap_or_default(),
                storage.secret_key.as_deref().unwrap_or_default(),
                storage.endpoint.as_deref(),
                storage.download_endpoint.as_deref(),
            )?)),
            "oss" => {
                let mut oss = Oss::new_with_download(
                    &storage.region,
                    &storage.bucket,
                    storage.secret_id.as_deref().unwrap_or_default(),
                    storage.secret_key.as_deref().unwrap_or_default(),
                    storage.endpoint.as_deref(),
                    storage.download_endpoint.as_deref(),
                )?;
                oss.set_presign_target(storage.read_bucket(), storage.read_region());
                Ok(Self::Oss(oss))
            }
            "s3" => {
                let mut s3 = S3::new_with_download_options(
                    &storage.region,
                    &storage.bucket,
                    storage.secret_id.as_deref().unwrap_or_default(),
                    storage.secret_key.as_deref().unwrap_or_default(),
                    storage.endpoint.as_deref(),
                    storage.download_endpoint.as_deref(),
                    storage.download_path_style,
                )?;
                s3.set_presign_target(storage.read_bucket(), storage.read_region());
                Ok(Self::S3(s3))
            }
            other => anyhow::bail!("unsupported storage kind {other}"),
        }
    }

    pub async fn object_exists(&self, key: &str, size: u64) -> anyhow::Result<bool> {
        match self {
            Self::Cos(cos) => Ok(cos.object_exists(key, size).await?),
            Self::Oss(oss) => Ok(oss.object_exists(key, size).await?),
            Self::S3(s3) => Ok(s3.object_exists(key, size).await?),
        }
    }

    pub async fn put_object<S>(
        &self,
        key: &str,
        size: u64,
        content_type: &str,
        stream: S,
    ) -> anyhow::Result<()>
    where
        S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    {
        match self {
            Self::Cos(cos) => Ok(cos.put_object(key, size, content_type, stream).await?),
            Self::Oss(oss) => Ok(oss.put_object(key, size, content_type, stream).await?),
            Self::S3(s3) => Ok(s3.put_object(key, size, content_type, stream).await?),
        }
    }

    /// 生成预签名 GET URL（站点直接下载）。
    pub fn presign_get(&self, key: &str, expires_secs: u64) -> String {
        match self {
            Self::Cos(cos) => cos.presign_get(key, expires_secs),
            Self::Oss(oss) => oss.presign_get(key, expires_secs),
            Self::S3(s3) => s3.presign_get(key, expires_secs),
        }
    }
}

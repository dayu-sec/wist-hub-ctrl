//! OCI Distribution API 的最小客户端：manifest / blob / tag。
//!
//! 为什么不用 docker daemon：分发服务要跑在没有 dockerd 的机器上（HK 主机只做转发），
//! 而且 daemon 的 pull→tag→push 会先把整镜像落到本地盘 —— 一个 1 GB 镜像就是 2 GB IO，
//! 断点续传也没法按层控制。这里直接说 registry 协议：
//!
//! - manifest 一次读进内存（index / manifest 都是 KB 级）；
//! - blob **流式**转发：源 `GET blob` 的字节流直接喂给目标 `PATCH upload`；
//! - tag 只在所有 blob 到位后才 `PUT manifest`（由 [`crate::sync`] 保证顺序）。

use std::path::Path;

use bytes::Bytes;
use futures_util::Stream;
use sha2::{Digest, Sha256};

/// manifest 的 Accept：index / manifest list / OCI / Docker schema2 全要。
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json,\
application/vnd.docker.distribution.manifest.list.v2+json,\
application/vnd.oci.image.manifest.v1+json,\
application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug)]
pub enum OciError {
    Http(reqwest::Error),
    /// registry 回了非 2xx：`code` 由调用方判断 404（不存在）还是其它。
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
    /// 响应形状不认识（缺 digest、缺 Location 等）。
    Shape(String),
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(err) => write!(f, "registry http error: {err}"),
            Self::Status { code, path, body } => {
                write!(f, "registry returned {code} for {path}: {body}")
            }
            Self::Shape(message) => write!(f, "unexpected registry response: {message}"),
        }
    }
}

impl std::error::Error for OciError {}

impl From<reqwest::Error> for OciError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

#[derive(Debug, Clone)]
pub enum Auth {
    Basic { username: String, password: String },
    Bearer(String),
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub digest: String,
    pub media_type: String,
    pub body: Vec<u8>,
}

pub struct Registry {
    /// `https://dy-sec.tencentcloudcr.com`（host 里带 scheme 时原样用，测试用的明文服务靠这个）。
    root: String,
    host: String,
    auth: Option<Auth>,
    http: reqwest::Client,
}

impl Registry {
    pub fn new(
        host: &str,
        auth: Option<Auth>,
        insecure: bool,
        ca_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let host = host.trim_end_matches('/').to_string();
        let (root, bare_host) = if host.starts_with("http://") || host.starts_with("https://") {
            let bare = host
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .to_string();
            (host, bare)
        } else {
            (format!("https://{host}"), host)
        };
        if insecure {
            log::warn!("registry {bare_host}: TLS verification disabled (internal-only)");
        }
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("warp-hub-ctrl/{}", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(insecure)
            // 卡死的直接对策（2026-11-28 事故）：连接与读都设上限，不无限等。
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(60));
        if let Some(path) = ca_file {
            let pem = std::fs::read(path)
                .map_err(|err| anyhow::anyhow!("read ca_file {}: {err}", path.display()))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|err| anyhow::anyhow!("parse ca_file {}: {err}", path.display()))?;
            builder = builder.add_root_certificate(cert);
        }
        Ok(Self {
            root,
            host: bare_host,
            auth,
            http: builder.build()?,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// `GET /v2/`：鉴权与可达性。
    pub async fn ping(&self) -> Result<(), OciError> {
        let response = self
            .apply(self.http.get(format!("{}/v2/", self.root)))
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(self.status_error(status, "/v2/", response).await)
        }
    }

    pub async fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest, OciError> {
        let path = format!("/v2/{repo}/manifests/{reference}");
        let response = self
            .apply(self.http.get(format!("{}{path}", self.root)))
            .header(reqwest::header::ACCEPT, MANIFEST_ACCEPT)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let media_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            // `; charset=utf-8` 之类去掉，只留媒体类型。
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let header_digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = response.bytes().await?.to_vec();
        let digest = header_digest.unwrap_or_else(|| sha256_digest(&body));
        Ok(Manifest {
            digest,
            media_type,
            body,
        })
    }

    /// 目标端是否已有这个 blob。只看 200/404：其它状态一律当错（401 不能当「没有」）。
    pub async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, OciError> {
        let path = format!("/v2/{repo}/blobs/{digest}");
        let response = self
            .apply(self.http.head(format!("{}{path}", self.root)))
            .send()
            .await?;
        match response.status() {
            status if status.is_success() => Ok(true),
            reqwest::StatusCode::NOT_FOUND => Ok(false),
            status => Err(self.status_error(status, &path, response).await),
        }
    }

    /// 打开源 blob 的字节流（交给目标端的 upload 直接消费）。
    pub async fn blob_stream(
        &self,
        repo: &str,
        digest: &str,
    ) -> Result<impl Stream<Item = Result<Bytes, reqwest::Error>> + use<>, OciError> {
        let path = format!("/v2/{repo}/blobs/{digest}");
        let response = self
            .apply(self.http.get(format!("{}{path}", self.root)))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        Ok(response.bytes_stream())
    }

    /// 把一段字节流作为 blob 上传：`POST uploads` → `PATCH`（流式）→ `PUT ?digest=`。
    ///
    /// 不用 monolithic `PUT`：distribution 的实现对 monolithic 上传的支持参差（TCR/Harbor
    /// 都可用 PATCH，反过来则不一定）。
    pub async fn upload_blob<S>(&self, repo: &str, digest: &str, stream: S) -> Result<(), OciError>
    where
        S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    {
        let path = format!("/v2/{repo}/blobs/uploads/");
        let response = self
            .apply(self.http.post(format!("{}{path}", self.root)))
            .header(reqwest::header::CONTENT_LENGTH, 0)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let location = self.location(response, &path)?;

        let response = self
            .apply(self.http.patch(self.absolute(&location)))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &location, response).await);
        }
        let location = self.location(response, &location)?;

        let separator = if location.contains('?') { '&' } else { '?' };
        let path = format!("{location}{separator}digest={digest}");
        let response = self
            .apply(self.http.put(self.absolute(&path)))
            .header(reqwest::header::CONTENT_LENGTH, 0)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        Ok(())
    }

    /// 写 manifest（子 manifest 用 digest 引用，tag 只在最后写）。
    /// 返回目标端回报的 digest。
    pub async fn put_manifest(
        &self,
        repo: &str,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<String, OciError> {
        let path = format!("/v2/{repo}/manifests/{reference}");
        let response = self
            .apply(self.http.put(format!("{}{path}", self.root)))
            .header(reqwest::header::CONTENT_TYPE, media_type)
            .body(body.to_vec())
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| sha256_digest(body));
        Ok(digest)
    }

    fn apply(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth {
            Some(Auth::Basic { username, password }) => {
                request.basic_auth(username, Some(password))
            }
            Some(Auth::Bearer(token)) => request.bearer_auth(token),
            None => request,
        }
    }

    /// `Location` 可能是相对路径（`/v2/...`），也可能是绝对 URL。
    fn location(&self, response: reqwest::Response, path: &str) -> Result<String, OciError> {
        response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| OciError::Shape(format!("missing Location header for {path}")))
    }

    fn absolute(&self, location: &str) -> String {
        if location.starts_with("http://") || location.starts_with("https://") {
            location.to_string()
        } else {
            format!("{}{}", self.root, ensure_leading_slash(location))
        }
    }

    async fn status_error(
        &self,
        code: reqwest::StatusCode,
        path: &str,
        response: reqwest::Response,
    ) -> OciError {
        // 错误正文留一小段：足够看到 `DENIED` / `NAME_UNKNOWN`，又不至于把页面灌满。
        let body = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect::<String>();
        OciError::Status {
            code,
            path: format!("{} {path}", self.host),
            body,
        }
    }
}

fn ensure_leading_slash(value: &str) -> String {
    if value.starts_with('/') {
        value.to_string()
    } else {
        format!("/{value}")
    }
}

/// `sha256:<hex>`（registry 的 digest 口径）。
pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_sha256_prefixed() {
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn relative_locations_are_resolved_against_the_registry() {
        let registry = Registry::new("reg.example", None, false, None).expect("registry");
        assert_eq!(
            registry.absolute("/v2/a/blobs/uploads/1"),
            "https://reg.example/v2/a/blobs/uploads/1"
        );
        assert_eq!(
            registry.absolute("http://storage.example/x"),
            "http://storage.example/x"
        );
        // host 里带 scheme 时原样用（测试的明文服务）。
        let plain = Registry::new("http://127.0.0.1:9", None, false, None).expect("plain");
        assert_eq!(plain.absolute("/v2/a"), "http://127.0.0.1:9/v2/a");
    }
}

//! OCI Distribution API 的最小客户端：manifest / blob / tag。
//!
//! 为什么不用 docker daemon：分发服务要跑在没有 dockerd 的机器上（HK 主机只做转发），
//! 而且 daemon 的 pull→tag→push 会先把整镜像落到本地盘 —— 一个 1 GB 镜像就是 2 GB IO，
//! 断点续传也没法按层控制。这里直接说 registry 协议：
//!
//! - manifest 一次读进内存（index / manifest 都是 KB 级）；
//! - blob **流式**转发：源 `GET blob` 的字节流直接喂给目标 `PATCH upload`；
//! - tag 只在所有 blob 到位后才 `PUT manifest`（由 [`crate::sync`] 保证顺序）。
//!
//! 认证：`/v2/` 回 401 + `WWW-Authenticate: Bearer realm=…,service=…` 的 registry
//! （ghcr、Harbor / TCR 都是）要走 **token 交换**：用 Basic 凭据去 realm 换一个带
//! `scope=repository:<repo>:<actions>` 的短期 token。直接发 Basic 是 401，不是凭据错。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::Stream;
use sha2::{Digest, Sha256};

/// manifest 的 Accept：index / manifest list / OCI / Docker schema2 全要。
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json,\
application/vnd.docker.distribution.manifest.list.v2+json,\
application/vnd.oci.image.manifest.v1+json,\
application/vnd.docker.distribution.manifest.v2+json";

/// token 的缓存上限：低于它就用服务端给的 `expires_in`（减 30s 余量）。
const TOKEN_MAX_TTL: Duration = Duration::from_secs(600);

#[derive(Debug)]
pub enum OciError {
    Http(reqwest::Error),
    /// registry 回了非 2xx：`code` 由调用方判断 404（不存在）还是其它。
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
    /// 响应形状不认识（缺 digest、缺 Location、401 但没有 Bearer 挑战等）。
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

impl OciError {
    /// 传输层超时（源读流卡住 / 目标写卡住）：重试值得，别当成鉴权或数据错。
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Http(err) if err.is_timeout())
    }
}

/// 配置里的凭据：`Basic` 用于 token 交换；`Bearer` 是直接可用的静态 token（少见）。
#[derive(Debug, Clone)]
pub enum Auth {
    Basic { username: String, password: String },
    Bearer(String),
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct AuthState {
    /// `/v2/` 直接给了 200：这个 registry 认 Basic，不必换 token。
    basic_ok: bool,
    /// `(repo, actions)` → token。
    tokens: HashMap<(String, String), CachedToken>,
}

#[derive(Debug, Clone)]
enum AuthHeader {
    None,
    Basic,
    Bearer(String),
}

pub struct Registry {
    /// `https://dy-sec.tencentcloudcr.com`（host 里带 scheme 时原样用，测试用的明文服务靠这个）。
    root: String,
    host: String,
    auth: Option<Auth>,
    state: Mutex<AuthState>,
    http: reqwest::Client,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub digest: String,
    pub media_type: String,
    pub body: Vec<u8>,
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
            // 读上限放到 5 分钟：跨境拉 30 MB 层时 60s 会把「慢但没死」当成故障
            // （2026-11-28 实测：ghcr 读流 60s 超时 → 上传请求整体失败）。
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(300));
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
            state: Mutex::new(AuthState::default()),
            http: builder.build()?,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// `GET /v2/`：鉴权与可达性（会走完整的 token 交换）。
    pub async fn ping(&self) -> Result<(), OciError> {
        let path = "/v2/";
        let response = self
            .send("", "pull", || self.http.get(format!("{}{path}", self.root)))
            .await?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(self.status_error(status, path, response).await)
        }
    }

    pub async fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest, OciError> {
        let path = format!("/v2/{repo}/manifests/{reference}");
        let response = self
            .send(repo, "pull", || {
                self.http
                    .get(format!("{}{path}", self.root))
                    .header(reqwest::header::ACCEPT, MANIFEST_ACCEPT)
            })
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

    /// 列出仓库的 tag：`GET /v2/<repo>/tags/list`，跟 `Link: <…>; rel="next"` 翻页。
    ///
    /// 轮询只需要这一条读接口（不碰 GitHub API）：ghcr / Harbor / TCR 都实现了
    /// OCI Distribution 的 tags list，认证走同一套 Bearer 交换。
    pub async fn tags_list(&self, repo: &str) -> Result<Vec<String>, OciError> {
        const PAGE: usize = 1000;
        // 一万个 tag 以上就不再翻：版本仓库不会有这么多，继续翻只能是分页参数没被支持。
        const MAX_PAGES: usize = 10;
        let mut tags = Vec::new();
        let mut last: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let path = match &last {
                Some(last) => format!("/v2/{repo}/tags/list?n={PAGE}&last={last}"),
                None => format!("/v2/{repo}/tags/list?n={PAGE}"),
            };
            let response = self
                .send(repo, "pull", || {
                    self.http.get(format!("{}{path}", self.root))
                })
                .await?;
            let status = response.status();
            if !status.is_success() {
                return Err(self.status_error(status, &path, response).await);
            }
            let next = response
                .headers()
                .get(reqwest::header::LINK)
                .and_then(|value| value.to_str().ok())
                .and_then(last_from_link);
            let value: serde_json::Value = response.json().await?;
            if let Some(items) = value.get("tags").and_then(|v| v.as_array()) {
                tags.extend(
                    items
                        .iter()
                        .filter_map(|tag| tag.as_str().map(str::to_string)),
                );
            }
            match next {
                Some(next) => last = Some(next),
                None => return Ok(tags),
            }
        }
        Ok(tags)
    }

    /// 目标端是否已有这个 blob。只看 200/404：其它状态一律当错（401 不能当「没有」）。
    pub async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, OciError> {
        let path = format!("/v2/{repo}/blobs/{digest}");
        let response = self
            .send(repo, "pull", || {
                self.http.head(format!("{}{path}", self.root))
            })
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
            .send(repo, "pull", || {
                self.http.get(format!("{}{path}", self.root))
            })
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
            .send(repo, "pull,push", || {
                self.http
                    .post(format!("{}{path}", self.root))
                    .header(reqwest::header::CONTENT_LENGTH, 0)
            })
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let location = self.location(response, &path)?;

        // PATCH 是流：token 必须在起流前就拿好（401 时无法重放流）。
        let auth = self.authorize(repo, "pull,push").await?;
        let response = self
            .attach(
                self.http
                    .patch(self.absolute(&location))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(reqwest::Body::wrap_stream(stream)),
                &auth,
            )
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &location, response).await);
        }
        let location = self.location(response, &location)?;

        let separator = if location.contains('?') { '&' } else { '?' };
        let put_path = format!("{location}{separator}digest={digest}");
        let response = self
            .send(repo, "pull,push", || {
                self.http
                    .put(self.absolute(&put_path))
                    .header(reqwest::header::CONTENT_LENGTH, 0)
            })
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &put_path, response).await);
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
            .send(repo, "pull,push", || {
                self.http
                    .put(format!("{}{path}", self.root))
                    .header(reqwest::header::CONTENT_TYPE, media_type)
                    .body(body.to_vec())
            })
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

    // ── 认证 ─────────────────────────────────────────────────────────────

    /// 发一个**无请求体**的请求；Bearer token 过期（401）时清缓存重试一次。
    async fn send(
        &self,
        repo: &str,
        actions: &str,
        make: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, OciError> {
        let auth = self.authorize(repo, actions).await?;
        let response = self.attach(make(), &auth).send().await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            && matches!(auth, AuthHeader::Bearer(_))
        {
            // token 可能刚好过期：清掉重换一次再打。
            self.forget(repo, actions);
            let auth = self.authorize(repo, actions).await?;
            return Ok(self.attach(make(), &auth).send().await?);
        }
        Ok(response)
    }

    /// 拿到本次请求该用的认证头（必要时做 token 交换并缓存）。
    ///
    /// **匿名也要交换 token**：ghcr 对公开包同样回 `401 + Bearer realm=…`，
    /// 直接不带认证头请求永远 401。只有源上配了凭据时才可能落到 Basic。
    async fn authorize(&self, repo: &str, actions: &str) -> Result<AuthHeader, OciError> {
        if let Some(Auth::Bearer(token)) = self.auth.as_ref() {
            return Ok(AuthHeader::Bearer(token.clone()));
        }
        let key = (repo.to_string(), actions.to_string());
        {
            let state = self.state.lock().expect("auth state poisoned");
            if self.auth.is_some() && state.basic_ok {
                return Ok(AuthHeader::Basic);
            }
            if let Some(cached) = state.tokens.get(&key)
                && cached.expires_at > Instant::now()
            {
                return Ok(AuthHeader::Bearer(cached.token.clone()));
            }
        }
        let Some((realm, service)) = self.challenge().await? else {
            // `/v2/` 直接 200：配了凭据就发 Basic；匿名就什么都不带。
            return Ok(if self.auth.is_some() {
                AuthHeader::Basic
            } else {
                AuthHeader::None
            });
        };
        let token = self.fetch_token(&realm, &service, repo, actions).await?;
        Ok(AuthHeader::Bearer(token))
    }

    /// `GET /v2/`：200 = Basic 可用；401 = 解析 `WWW-Authenticate: Bearer`。
    async fn challenge(&self) -> Result<Option<(String, String)>, OciError> {
        let path = "/v2/";
        let response = self
            .attach_with_basic(self.http.get(format!("{}{path}", self.root)))
            .send()
            .await?;
        if response.status().is_success() {
            self.state.lock().expect("auth state poisoned").basic_ok = true;
            return Ok(None);
        }
        if response.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Err(self.status_error(response.status(), path, response).await);
        }
        let header = response
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let realm = quoted_field(&header, "realm")
            .ok_or_else(|| OciError::Shape(format!("401 without realm: {header}")))?;
        let service = quoted_field(&header, "service").unwrap_or_default();
        Ok(Some((realm, service)))
    }

    /// 去 realm 换 token（带 Basic 凭据），写缓存。
    async fn fetch_token(
        &self,
        realm: &str,
        service: &str,
        repo: &str,
        actions: &str,
    ) -> Result<String, OciError> {
        let separator = if realm.contains('?') { '&' } else { '?' };
        let url = if service.is_empty() {
            format!("{realm}{separator}scope=repository:{repo}:{actions}")
        } else {
            format!("{realm}{separator}service={service}&scope=repository:{repo}:{actions}")
        };
        let response = self.attach_with_basic(self.http.get(&url)).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &url, response).await);
        }
        let value: serde_json::Value = response.json().await?;
        let token = value
            .get("token")
            .or_else(|| value.get("access_token"))
            .and_then(|value| value.as_str())
            .ok_or_else(|| OciError::Shape("token response has no token".to_string()))?
            .to_string();
        let ttl = value
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .map(|seconds| Duration::from_secs(seconds.saturating_sub(30).max(30)))
            .unwrap_or(TOKEN_MAX_TTL)
            .min(TOKEN_MAX_TTL);
        self.state
            .lock()
            .expect("auth state poisoned")
            .tokens
            .insert(
                (repo.to_string(), actions.to_string()),
                CachedToken {
                    token: token.clone(),
                    expires_at: Instant::now() + ttl,
                },
            );
        Ok(token)
    }

    fn forget(&self, repo: &str, actions: &str) {
        self.state
            .lock()
            .expect("auth state poisoned")
            .tokens
            .remove(&(repo.to_string(), actions.to_string()));
    }

    fn attach(
        &self,
        request: reqwest::RequestBuilder,
        auth: &AuthHeader,
    ) -> reqwest::RequestBuilder {
        match auth {
            AuthHeader::None => request,
            AuthHeader::Basic => self.attach_with_basic(request),
            AuthHeader::Bearer(token) => request.bearer_auth(token),
        }
    }

    fn attach_with_basic(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth {
            Some(Auth::Basic { username, password }) => {
                request.basic_auth(username, Some(password))
            }
            _ => request,
        }
    }

    // ── URL / 错误 ───────────────────────────────────────────────────────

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

/// 从 `Bearer realm="…",service="…",scope="…"` 里取一个带引号的字段。
fn quoted_field(header: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let start = header.find(&needle)? + needle.len();
    let rest = &header[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// 从 `Link: </v2/x/tags/list?n=1000&last=v1>; rel="next"` 里取下一页的 `last`。
fn last_from_link(header: &str) -> Option<String> {
    let start = header.find('<')? + 1;
    let end = header[start..].find('>')? + start;
    let url = &header[start..end];
    let (_, query) = url.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("last="))
        .map(str::to_string)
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
    fn challenge_fields_are_parsed() {
        let header = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:dayu-sec/x:pull""#;
        assert_eq!(
            quoted_field(header, "realm").as_deref(),
            Some("https://ghcr.io/token")
        );
        assert_eq!(quoted_field(header, "service").as_deref(), Some("ghcr.io"));
        assert_eq!(
            quoted_field(header, "scope"),
            Some("repository:dayu-sec/x:pull".to_string())
        );
    }

    #[test]
    fn next_page_last_is_parsed_from_the_link_header() {
        let header = r#"</v2/x/tags/list?n=1000&last=v0.9.0>; rel="next""#;
        assert_eq!(last_from_link(header).as_deref(), Some("v0.9.0"));
        assert_eq!(
            last_from_link(r#"<https://ghcr.io/v2/a/tags/list?last=v1>"#).as_deref(),
            Some("v1")
        );
        assert_eq!(last_from_link("garbage"), None);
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

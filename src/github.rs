//! GitHub Release 读取：按 tag 找 release、列 assets、流式下载单个 asset。
//!
//! 只用公开 REST：
//!
//! - `GET /repos/{owner}/{repo}/releases/tags/{tag}`
//! - `GET /repos/{owner}/{repo}/releases/assets/{id}`（`Accept: application/octet-stream`）
//!
//! 私有仓库需要 `[github] token`（`contents:read`）；公开仓库可省略。
//! asset 下载会 302 到对象存储的签名 URL，reqwest 跨域重定向时会剥掉 `Authorization`。

use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use serde::Deserialize;

#[derive(Debug)]
pub enum GithubError {
    Http(reqwest::Error),
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
    Shape(String),
}

impl std::fmt::Display for GithubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(err) => write!(f, "github http error: {err}"),
            Self::Status { code, path, body } => {
                write!(f, "github returned {code} for {path}: {body}")
            }
            Self::Shape(message) => write!(f, "unexpected github response: {message}"),
        }
    }
}

impl std::error::Error for GithubError {}

impl From<reqwest::Error> for GithubError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct Asset {
    pub id: u64,
    pub name: String,
    pub size: u64,
    #[serde(default)]
    pub content_type: Option<String>,
    /// `uploaded` 才算可用（上传中的 asset 会被跳过）。
    #[serde(default)]
    pub state: Option<String>,
    /// GitHub 现在会给 `sha256:…`（旧仓库可能没有）。
    #[serde(default)]
    pub digest: Option<String>,
}

pub struct Github {
    api: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl Github {
    pub fn new(api: &str, token: Option<&str>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(format!("wist-hub-ctrl/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self {
            api: api.trim_end_matches('/').to_string(),
            token: token.map(str::to_string),
            http,
        })
    }

    /// 按 tag 找 release；没有（404）返回 `None`，不当作错误。
    ///
    /// GitHub 上镜像 tag 与 Release tag 可能差一个 `v` 前缀（例如 ghcr 是
    /// `0.39.0-alpha`、Release 是 `v0.39.0-alpha`）。精确匹配不到时回退试一次另一形式；
    /// 精确匹配优先，两者都存在时不会串。
    pub async fn release_by_tag(
        &self,
        repo: &str,
        tag: &str,
    ) -> Result<Option<Release>, GithubError> {
        if let Some(release) = self.release_by_exact_tag(repo, tag).await? {
            return Ok(Some(release));
        }
        let Some(alternate) = alternate_tag(tag) else {
            return Ok(None);
        };
        log::debug!("github: {repo}: no release {tag}, trying {alternate}");
        self.release_by_exact_tag(repo, &alternate).await
    }

    async fn release_by_exact_tag(
        &self,
        repo: &str,
        tag: &str,
    ) -> Result<Option<Release>, GithubError> {
        let path = format!("/repos/{repo}/releases/tags/{}", encode_segment(tag));
        let response = self.get(&path, "application/vnd.github+json").await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let release: Release = response.json().await?;
        Ok(Some(release))
    }

    /// 最近若干个 Release（源详情页的「制品包」探测）。
    pub async fn releases(&self, repo: &str, limit: usize) -> Result<Vec<Release>, GithubError> {
        let path = format!("/repos/{repo}/releases?per_page={}", limit.clamp(1, 50));
        let response = self.get(&path, "application/vnd.github+json").await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        let releases: Vec<Release> = response.json().await?;
        Ok(releases)
    }

    /// 打开 asset 的字节流（GitHub 会 302 到签名 URL）。
    pub async fn asset_stream(
        &self,
        repo: &str,
        asset_id: u64,
    ) -> Result<impl Stream<Item = Result<Bytes, reqwest::Error>> + use<>, GithubError> {
        let path = format!("/repos/{repo}/releases/assets/{asset_id}");
        let response = self.get(&path, "application/octet-stream").await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        Ok(response.bytes_stream())
    }

    async fn get(&self, path: &str, accept: &str) -> Result<reqwest::Response, GithubError> {
        let url = format!("{}{path}", self.api);
        let mut request = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, accept)
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        Ok(request.send().await?)
    }

    async fn status_error(
        &self,
        code: reqwest::StatusCode,
        path: &str,
        response: reqwest::Response,
    ) -> GithubError {
        let body = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect::<String>();
        GithubError::Status {
            code,
            path: format!("{} {path}", self.api),
            body,
        }
    }
}

/// 仓库名 / tag 里的路径段做 percent-encoding（tag 可能带 `/`、`+`）。
fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `0.39.0` ↔ `v0.39.0`；只对「`v` + 数字」这种版本形态回退，避免误判 `version-x`。
fn alternate_tag(tag: &str) -> Option<String> {
    if let Some(rest) = tag.strip_prefix('v') {
        if rest.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
            return Some(rest.to_string());
        }
    } else if tag.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        return Some(format!("v{tag}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::alternate_tag;

    #[test]
    fn alternate_tag_handles_a_v_prefix() {
        assert_eq!(
            alternate_tag("0.39.0-alpha").as_deref(),
            Some("v0.39.0-alpha")
        );
        assert_eq!(
            alternate_tag("v0.39.0-alpha").as_deref(),
            Some("0.39.0-alpha")
        );
        assert_eq!(alternate_tag("version-x"), None);
        assert_eq!(alternate_tag("main"), None);
    }
}

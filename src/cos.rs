//! 腾讯 COS 的最小客户端：`HEAD Object` + `PUT Object`（XML API + v5 签名）。
//!
//! 为什么不用 SDK：P1 只要两个动作（存在性、上传），自己签名比引入一套 SDK 更可控；
//! 签名算法见腾讯云文档「COS 签名」（`q-sign-algorithm=sha1`）。
//!
//! 两条与 OCI 侧一致的纪律：
//!
//! - **幂等看目标端**：`HEAD` 到对象且 `Content-Length` 与资产大小一致就跳过，不靠账本；
//! - **流式上传**：资产从 GitHub 的字节流直接喂给 COS，不落本地整包。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::Stream;
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};

#[derive(Debug)]
pub enum CosError {
    Http(reqwest::Error),
    /// 非 2xx：`code` 由调用方区分 404（不存在）还是其它。
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
}

impl std::fmt::Display for CosError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(err) => write!(f, "cos http error: {err}"),
            Self::Status { code, path, body } => {
                write!(f, "cos returned {code} for {path}: {body}")
            }
        }
    }
}

impl std::error::Error for CosError {}

impl From<reqwest::Error> for CosError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

pub struct Cos {
    /// 写入根：`https://<bucket>.cos.<region>.myqcloud.com`（测试时可用 `endpoint` 覆盖）。
    root: String,
    /// 写入 Host（含端口，若有）。
    host: String,
    /// 开放下载（预签名）根；未配 `download_endpoint` 时与写入相同。
    presign_root: String,
    /// 开放下载 Host。
    presign_host: String,
    secret_id: String,
    secret_key: String,
    http: reqwest::Client,
}

impl Cos {
    pub fn new(
        region: &str,
        bucket: &str,
        secret_id: &str,
        secret_key: &str,
        endpoint: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::new_with_download(region, bucket, secret_id, secret_key, endpoint, None)
    }

    pub fn new_with_download(
        region: &str,
        bucket: &str,
        secret_id: &str,
        secret_key: &str,
        endpoint: Option<&str>,
        download_endpoint: Option<&str>,
    ) -> anyhow::Result<Self> {
        let (root, host) = endpoint_parts(region, bucket, endpoint);
        let (presign_root, presign_host) = match download_endpoint
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(endpoint) => endpoint_parts(region, bucket, Some(endpoint)),
            None => (root.clone(), host.clone()),
        };
        let http = reqwest::Client::builder()
            .user_agent(format!("wist-hub-ctrl/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self {
            root,
            host,
            presign_root,
            presign_host,
            secret_id: secret_id.to_string(),
            secret_key: secret_key.to_string(),
            http,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// 目标端是否已有这个对象，且大小一致。只看 200/404：其它状态一律当错。
    pub async fn object_exists(&self, key: &str, size: u64) -> Result<bool, CosError> {
        let path = object_path(key);
        let url = format!("{}{path}", self.root);
        let auth = self.authorization_at("head", &path, now());
        let response = self
            .http
            .head(&url)
            .header(reqwest::header::HOST, &self.host)
            .header(reqwest::header::AUTHORIZATION, auth)
            .send()
            .await?;
        match response.status() {
            status if status.is_success() => {
                let remote = response
                    .headers()
                    .get(reqwest::header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok());
                Ok(remote.map(|remote| remote == size).unwrap_or(true))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(false),
            status => Err(self.status_error(status, &path, response).await),
        }
    }

    /// 流式写对象。调用方负责先 `object_exists` 做幂等。
    pub async fn put_object<S>(
        &self,
        key: &str,
        size: u64,
        content_type: &str,
        stream: S,
    ) -> Result<(), CosError>
    where
        S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    {
        let path = object_path(key);
        let url = format!("{}{path}", self.root);
        let auth = self.authorization_at("put", &path, now());
        let response = self
            .http
            .put(&url)
            .header(reqwest::header::HOST, &self.host)
            .header(reqwest::header::AUTHORIZATION, auth)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header(reqwest::header::CONTENT_LENGTH, size)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &path, response).await);
        }
        Ok(())
    }

    /// 生成预签名 GET URL（站点直接下载，不经过 ctrl）。
    ///
    /// v5 签名把 `q-signature` 放进查询串；浏览器不需要 `Authorization` 头。
    pub fn presign_get(&self, key: &str, expires_secs: u64) -> String {
        self.presign_get_at(key, expires_secs, now())
    }

    fn presign_get_at(&self, key: &str, expires_secs: u64, now: u64) -> String {
        let path = object_path(key);
        let key_time = format!("{now};{}", now.saturating_add(expires_secs));
        let sign_key = hex(&hmac_sha1(self.secret_key.as_bytes(), key_time.as_bytes()));
        let header_list = "host";
        let http_string = format!(
            "get\n{path}\n\n{header_list}={}\n",
            encode_component(&self.presign_host)
        );
        let string_to_sign = format!("sha1\n{key_time}\n{}\n", sha1_hex(http_string.as_bytes()));
        let signature = hex(&hmac_sha1(sign_key.as_bytes(), string_to_sign.as_bytes()));
        format!(
            "{}{path}?q-sign-algorithm=sha1&q-ak={}&q-sign-time={key_time}&q-key-time={key_time}\
             &q-header-list={header_list}&q-url-param-list=&q-signature={signature}",
            self.presign_root, self.secret_id
        )
    }

    /// `Authorization: q-sign-algorithm=sha1&q-ak=…&q-sign-time=…&q-key-time=…&q-header-list=host&q-url-param-list=&q-signature=…`
    ///
    /// `method` 用小写；`path` 必须与请求行里的路径**逐字节一致**（已做 percent-encoding）。
    fn authorization_at(&self, method: &str, path: &str, now: u64) -> String {
        let key_time = format!("{now};{}", now + 3600);
        let sign_key = hex(&hmac_sha1(self.secret_key.as_bytes(), key_time.as_bytes()));
        // 只签 host：Content-Type / Content-Length 可以不进 header-list。
        let header_list = "host";
        let http_string = format!(
            "{method}\n{path}\n\n{header_list}={}\n",
            encode_component(&self.host)
        );
        let string_to_sign = format!("sha1\n{key_time}\n{}\n", sha1_hex(http_string.as_bytes()));
        let signature = hex(&hmac_sha1(sign_key.as_bytes(), string_to_sign.as_bytes()));
        format!(
            "q-sign-algorithm=sha1&q-ak={}&q-sign-time={key_time}&q-key-time={key_time}\
             &q-header-list={header_list}&q-url-param-list=&q-signature={signature}",
            self.secret_id
        )
    }

    async fn status_error(
        &self,
        code: reqwest::StatusCode,
        path: &str,
        response: reqwest::Response,
    ) -> CosError {
        let body = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect::<String>();
        CosError::Status {
            code,
            path: format!("{} {path}", self.host),
            body,
        }
    }
}

fn endpoint_parts(region: &str, bucket: &str, endpoint: Option<&str>) -> (String, String) {
    match endpoint.map(|value| value.trim_end_matches('/')) {
        Some(endpoint) if !endpoint.is_empty() => {
            let bare = endpoint
                .strip_prefix("https://")
                .or_else(|| endpoint.strip_prefix("http://"))
                .unwrap_or(endpoint);
            (endpoint.to_string(), bare.to_string())
        }
        _ => {
            let host = format!("{bucket}.cos.{region}.myqcloud.com");
            (format!("https://{host}"), host)
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn object_path(key: &str) -> String {
    let mut path = String::from("/");
    for (index, segment) in key.trim_start_matches('/').split('/').enumerate() {
        if index > 0 {
            path.push('/');
        }
        path.push_str(&encode_component(segment));
    }
    path
}

/// RFC 3986 unreserved 之外的字节都 percent-encode（大写十六进制）。
/// COS 的 UriPathname 要求是「URL 编码后」的路径，所以签名与请求共用同一份结果。
fn encode_component(value: &str) -> String {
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

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn sha1_hex(data: &[u8]) -> String {
    hex::encode(Sha1::digest(data))
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_path_encodes_each_segment() {
        assert_eq!(
            object_path("wist-hub/demo/v1/a.tar.gz"),
            "/wist-hub/demo/v1/a.tar.gz"
        );
        assert_eq!(object_path("/x/a b+c.tar.gz"), "/x/a%20b%2Bc.tar.gz");
    }

    #[test]
    fn authorization_has_the_documented_shape() {
        let cos = Cos::new(
            "ap-hongkong",
            "github-1347593047",
            "AKIDtest",
            "secret",
            None,
        )
        .expect("cos");
        let auth = cos.authorization_at("put", "/wist-hub/demo/v1/a.tar.gz", 1_700_000_000);
        assert!(auth.starts_with("q-sign-algorithm=sha1&q-ak=AKIDtest&"));
        assert!(
            auth.contains("&q-sign-time=1700000000;1700003600&q-key-time=1700000000;1700003600")
        );
        assert!(auth.contains("&q-header-list=host&q-url-param-list="));
        let signature = auth.split("q-signature=").nth(1).expect("signature");
        assert_eq!(signature.len(), 40);
        assert!(
            signature
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn presign_get_url_contains_signature_params() {
        let cos = Cos::new(
            "ap-hongkong",
            "github-1347593047",
            "AKIDtest",
            "secret",
            None,
        )
        .expect("cos");
        let url = cos.presign_get_at("wist-hub/demo/v1/a.tar.gz", 120, 1_700_000_000);
        assert!(
            url.starts_with(
                "https://github-1347593047.cos.ap-hongkong.myqcloud.com/\
                 wist-hub/demo/v1/a.tar.gz?q-sign-algorithm=sha1&q-ak=AKIDtest\
                 &q-sign-time=1700000000;1700000120&q-key-time=1700000000;1700000120"
            ),
            "{url}"
        );
        assert!(
            url.contains("&q-header-list=host&q-url-param-list=&q-signature="),
            "{url}"
        );
        let signature = url.split("q-signature=").nth(1).expect("signature");
        assert_eq!(signature.len(), 40, "{url}");
    }

    #[test]
    fn signature_is_stable_for_fixed_inputs() {
        let cos = Cos::new(
            "ap-hongkong",
            "github-1347593047",
            "AKIDtest",
            "secret",
            None,
        )
        .expect("cos");
        let auth = cos.authorization_at("put", "/k", 1_700_000_000);
        assert_eq!(auth, cos.authorization_at("put", "/k", 1_700_000_000));
    }
}

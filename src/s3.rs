//! S3 兼容对象存储的最小客户端：`HEAD Object` + `PUT Object`（AWS Signature V4）。
//!
//! 与 [`crate::cos`] / [`crate::oss`] 同一套取舍：只需要「存在性、上传、预签名 GET」，
//! 自己签 SigV4 比引入 SDK 更可控。支持两类端点：
//!
//! - 显式 `endpoint`：按 **path-style** 访问（`<endpoint>/<bucket>/<key>`），
//!   用于 S3 兼容服务（MinIO / Ceph RGW / 私有网关）；
//! - 未配 `endpoint`：按 AWS **virtual-hosted-style** 推导
//!   `https://<bucket>.s3.<region>.amazonaws.com`（`cn-*` 用 `amazonaws.com.cn`）。
//!
//! 两条与 OCI 侧一致的纪律：
//!
//! - **幂等看目标端**：`HEAD` 到对象且 `Content-Length` 与资产大小一致就跳过；
//! - **流式上传**：资产从 GitHub 的字节流直接喂给 S3，不落本地整包。

use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use futures_util::Stream;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub enum S3Error {
    Http(reqwest::Error),
    /// 非 2xx：`code` 由调用方区分 404（不存在）还是其它。
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(err) => write!(f, "s3 http error: {err}"),
            Self::Status { code, path, body } => {
                write!(f, "s3 returned {code} for {path}: {body}")
            }
        }
    }
}

impl std::error::Error for S3Error {}

impl From<reqwest::Error> for S3Error {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

pub struct S3 {
    /// 写入请求根：自定义 endpoint 或 `https://<bucket>.s3.<region>.<domain>`。
    root: String,
    /// 写入 Host（含端口，若有）。
    host: String,
    /// 开放下载（预签名）根；未配 `download_endpoint` 时与写入根相同。
    presign_root: String,
    /// 开放下载 Host；预签名必须按客户端访问的 Host 签。
    presign_host: String,
    bucket: String,
    region: String,
    /// 预签名侧的桶 / 地域（允许读桶与写桶不同，例如跨地域复制后的桶）。
    presign_bucket: String,
    presign_region: String,
    access_key_id: String,
    access_key_secret: String,
    path_style: bool,
    presign_path_style: bool,
    http: reqwest::Client,
}

impl S3 {
    pub fn new(
        region: &str,
        bucket: &str,
        access_key_id: &str,
        access_key_secret: &str,
        endpoint: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::new_with_download(
            region,
            bucket,
            access_key_id,
            access_key_secret,
            endpoint,
            None,
        )
    }

    pub fn new_with_download(
        region: &str,
        bucket: &str,
        access_key_id: &str,
        access_key_secret: &str,
        endpoint: Option<&str>,
        download_endpoint: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::new_with_download_options(
            region,
            bucket,
            access_key_id,
            access_key_secret,
            endpoint,
            download_endpoint,
            None,
        )
    }

    pub fn new_with_download_options(
        region: &str,
        bucket: &str,
        access_key_id: &str,
        access_key_secret: &str,
        endpoint: Option<&str>,
        download_endpoint: Option<&str>,
        download_path_style: Option<bool>,
    ) -> anyhow::Result<Self> {
        let region = match region.trim() {
            "" => "us-east-1",
            value => value,
        };
        let (root, host, path_style) = endpoint_parts(region, bucket, endpoint, None);
        let (presign_root, presign_host, presign_path_style) = match download_endpoint
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(endpoint) => endpoint_parts(region, bucket, Some(endpoint), download_path_style),
            None => (root.clone(), host.clone(), path_style),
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
            bucket: bucket.to_string(),
            region: region.to_string(),
            presign_bucket: bucket.to_string(),
            presign_region: region.to_string(),
            access_key_id: access_key_id.to_string(),
            access_key_secret: access_key_secret.to_string(),
            path_style,
            presign_path_style,
            http,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// 设置预签名侧的目标桶 / 地域（不影响写入侧的 HEAD / PUT）。
    pub fn set_presign_target(&mut self, bucket: &str, region: &str) {
        if !bucket.trim().is_empty() {
            self.presign_bucket = bucket.trim().to_string();
        }
        if !region.trim().is_empty() {
            self.presign_region = region.trim().to_string();
        }
    }

    fn canonical_uri(&self, key: &str) -> String {
        object_uri(&self.bucket, key, self.path_style)
    }

    fn presign_uri(&self, key: &str) -> String {
        object_uri(&self.presign_bucket, key, self.presign_path_style)
    }

    /// 目标端是否已有这个对象，且大小一致。只看 200/404：其它状态一律当错。
    pub async fn object_exists(&self, key: &str, size: u64) -> Result<bool, S3Error> {
        let path = self.canonical_uri(key);
        let url = format!("{}{path}", self.root);
        let timestamp = timestamp();
        let auth = self.authorization("HEAD", &path, &timestamp, None);
        let response = self
            .http
            .head(&url)
            .header(reqwest::header::HOST, &self.host)
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .header("x-amz-date", &timestamp)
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
    ) -> Result<(), S3Error>
    where
        S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    {
        let path = self.canonical_uri(key);
        let url = format!("{}{path}", self.root);
        let timestamp = timestamp();
        let auth = self.authorization("PUT", &path, &timestamp, Some(content_type));
        let response = self
            .http
            .put(&url)
            .header(reqwest::header::HOST, &self.host)
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .header("x-amz-date", &timestamp)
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
    pub fn presign_get(&self, key: &str, expires_secs: u64) -> String {
        self.presign_get_at(key, expires_secs, timestamp())
    }

    fn presign_get_at(&self, key: &str, expires_secs: u64, timestamp: String) -> String {
        let path = self.presign_uri(key);
        let date = sign_date(&timestamp);
        let scope = format!("{date}/{}/s3/aws4_request", self.presign_region);
        let credential = format!("{}/{scope}", self.access_key_id);
        let params = [
            (
                "X-Amz-Algorithm".to_string(),
                "AWS4-HMAC-SHA256".to_string(),
            ),
            ("X-Amz-Credential".to_string(), credential),
            ("X-Amz-Date".to_string(), timestamp.clone()),
            ("X-Amz-Expires".to_string(), expires_secs.to_string()),
            ("X-Amz-SignedHeaders".to_string(), "host".to_string()),
        ];
        let mut encoded: Vec<(String, String)> = params
            .iter()
            .map(|(name, value)| (encode_component(name), encode_component(value)))
            .collect();
        encoded.sort_by(|left, right| left.0.cmp(&right.0));
        let query = encoded
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&");

        let headers = [("host", self.presign_host.as_str())];
        let canonical = canonical_request("GET", &path, &query, &headers);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            hex(&sha256(canonical.as_bytes()))
        );
        let signing_key = signing_key(&self.access_key_secret, date, &self.presign_region);
        let signature = hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        format!(
            "{}{path}?{query}&X-Amz-Signature={signature}",
            self.presign_root
        )
    }

    fn authorization(
        &self,
        method: &str,
        path: &str,
        timestamp: &str,
        content_type: Option<&str>,
    ) -> String {
        let mut headers = vec![
            ("host", self.host.as_str()),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-amz-date", timestamp),
        ];
        if let Some(content_type) = content_type {
            headers.push(("content-type", content_type));
        }
        let canonical = canonical_request(method, path, "", &headers);
        let date = sign_date(timestamp);
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            hex(&sha256(canonical.as_bytes()))
        );
        let key = signing_key(&self.access_key_secret, date, &self.region);
        let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));

        let mut names: Vec<String> = headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        names.sort();
        let signed_headers = names.join(";");
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        )
    }

    async fn status_error(
        &self,
        code: reqwest::StatusCode,
        path: &str,
        response: reqwest::Response,
    ) -> S3Error {
        let body = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect::<String>();
        S3Error::Status {
            code,
            path: format!("{} {path}", self.host),
            body,
        }
    }
}

fn canonical_request(method: &str, path: &str, query: &str, headers: &[(&str, &str)]) -> String {
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    sorted.sort_by(|left, right| left.0.cmp(&right.0));
    let canonical_headers: String = sorted
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed_headers = sorted
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD")
}

fn signing_key(secret: &str, date: &str, region: &str) -> Vec<u8> {
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    hmac_sha256(&service_key, b"aws4_request")
}

fn timestamp() -> String {
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

fn sign_date(timestamp: &str) -> &str {
    &timestamp[..8]
}

fn endpoint_parts(
    region: &str,
    bucket: &str,
    endpoint: Option<&str>,
    path_style_override: Option<bool>,
) -> (String, String, bool) {
    match endpoint.map(|value| value.trim_end_matches('/')) {
        Some(endpoint) if !endpoint.is_empty() => {
            let bare = endpoint
                .strip_prefix("https://")
                .or_else(|| endpoint.strip_prefix("http://"))
                .unwrap_or(endpoint);
            // 显式给了 path-style 判定就用它；否则 host 已带 `<bucket>.` 视为虚拟主机风格。
            let path_style =
                path_style_override.unwrap_or_else(|| !bare.starts_with(&format!("{bucket}.")));
            (endpoint.to_string(), bare.to_string(), path_style)
        }
        _ => {
            let domain = if region.starts_with("cn-") {
                "amazonaws.com.cn"
            } else {
                "amazonaws.com"
            };
            let host = format!("{bucket}.s3.{region}.{domain}");
            (format!("https://{host}"), host, false)
        }
    }
}

fn object_uri(bucket: &str, key: &str, path_style: bool) -> String {
    if path_style {
        format!("/{}/{}", encode_component(bucket), encode_key(key))
    } else {
        object_path(key)
    }
}

fn object_path(key: &str) -> String {
    format!("/{}", encode_key(key))
}

/// 对象 key 的路径编码：保留 `/` 作为分隔符，其余按 RFC 3986 编码。
fn encode_key(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// RFC 3986 unreserved 之外的字节都 percent-encode（大写十六进制）。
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

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3() -> S3 {
        S3::new(
            "ap-east-1",
            "demo-bucket",
            "AKIDEXAMPLEACCESSKEY",
            "SECRETKEYEXAMPLE0001",
            None,
        )
        .expect("s3")
    }

    #[test]
    fn object_path_encodes_each_segment() {
        assert_eq!(
            object_path("wist-hub/demo/v1/a.tar.gz"),
            "/wist-hub/demo/v1/a.tar.gz"
        );
        assert_eq!(object_path("/x/a b+c.tar.gz"), "/x/a%20b%2Bc.tar.gz");
    }

    #[test]
    fn the_default_endpoint_is_virtual_hosted() {
        assert_eq!(s3().host(), "demo-bucket.s3.ap-east-1.amazonaws.com");
        let cn = S3::new("cn-north-1", "demo-bucket", "ak", "sk", None).expect("s3");
        assert_eq!(cn.host(), "demo-bucket.s3.cn-north-1.amazonaws.com.cn");
    }

    #[test]
    fn download_endpoint_is_used_only_for_presigned_get() {
        let s3 = S3::new_with_download(
            "ap-east-1",
            "demo-bucket",
            "AKIDEXAMPLEACCESSKEY",
            "SECRETKEYEXAMPLE0001",
            Some("https://s3.internal:9000"),
            Some("https://dl.example.com"),
        )
        .expect("s3");
        assert_eq!(s3.host(), "s3.internal:9000");
        let url = s3.presign_get_at(
            "wist-hub/demo/v1/a.tar.gz",
            120,
            "20261113T000000Z".to_string(),
        );
        assert!(
            url.starts_with("https://dl.example.com/demo-bucket/wist-hub/demo/v1/a.tar.gz?"),
            "{url}"
        );
        assert!(url.contains("X-Amz-Signature="), "{url}");
    }

    #[test]
    fn presign_can_use_a_different_bucket_and_region() {
        let mut s3 = S3::new_with_download_options(
            "ap-east-1",
            "up-bucket",
            "AKIDEXAMPLEACCESSKEY",
            "SECRETKEYEXAMPLE0001",
            Some("https://up.example"),
            Some("https://down.example"),
            Some(true),
        )
        .expect("s3");
        s3.set_presign_target("down-bucket", "eu-west-1");
        let url = s3.presign_get_at(
            "wist-hub/demo/v1/a.tar.gz",
            120,
            "20261113T000000Z".to_string(),
        );
        assert!(
            url.starts_with("https://down.example/down-bucket/wist-hub/demo/v1/a.tar.gz?"),
            "{url}"
        );
        assert!(url.contains("%2Feu-west-1%2Fs3%2Faws4_request"), "{url}");
    }

    #[test]
    fn a_custom_endpoint_uses_path_style() {
        let s3 = S3::new(
            "us-east-1",
            "demo-bucket",
            "ak",
            "sk",
            Some("https://s3.example.com/"),
        )
        .expect("s3");
        assert_eq!(s3.host(), "s3.example.com");
        assert_eq!(
            s3.canonical_uri("wist-hub/demo/v1/a b+c.tar.gz"),
            "/demo-bucket/wist-hub/demo/v1/a%20b%2Bc.tar.gz"
        );
    }

    /// 固定向量（期望值由独立的 Python 实现按 AWS SigV4 计算）。
    #[test]
    fn presign_get_matches_the_fixed_vector() {
        let url = s3().presign_get_at(
            "wist-hub/demo/v1/a.tar.gz",
            120,
            "20261113T000000Z".to_string(),
        );
        assert_eq!(
            url,
            "https://demo-bucket.s3.ap-east-1.amazonaws.com/wist-hub/demo/v1/a.tar.gz?\
             X-Amz-Algorithm=AWS4-HMAC-SHA256&\
             X-Amz-Credential=AKIDEXAMPLEACCESSKEY%2F20261113%2Fap-east-1%2Fs3%2Faws4_request&\
             X-Amz-Date=20261113T000000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host&\
             X-Amz-Signature=b53916df284f66d03c0b36d13c6d83c6104837e0f129a5c2aacc59f70355ac49"
        );
    }

    #[test]
    fn authorization_matches_the_fixed_vector() {
        let auth = s3().authorization(
            "HEAD",
            "/wist-hub/demo/v1/a.tar.gz",
            "20261113T000000Z",
            None,
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLEACCESSKEY/20261113/ap-east-1/s3/aws4_request, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
             Signature=89ca37ab72cb5012f254c9b720efdd8d96391580526ed55beb5bf166499ec434"
        );
    }
}

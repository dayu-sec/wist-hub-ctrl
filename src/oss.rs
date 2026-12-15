//! 阿里云 OSS 的最小客户端：`HEAD Object` + `PUT Object`（Signature V4）。
//!
//! 与 [`crate::cos`] 同一套取舍：P1 只要两个动作（存在性、上传），自己签名比引入 SDK
//! 更可控。签名算法见阿里云文档「在 Header 中包含 V4 签名（推荐）」：
//!
//! - `Authorization: OSS4-HMAC-SHA256 Credential=<AK>/<date>/<region>/oss/aliyun_v4_request,
//!   AdditionalHeaders=<…>, Signature=<…>`
//! - 必签 `x-oss-content-sha256: UNSIGNED-PAYLOAD`；`x-oss-date`、`Content-Type` 存在即参与签名；
//! - payload 哈希固定为 `UNSIGNED-PAYLOAD`（流式上传不预读整包）。
//!
//! 两条与 OCI 侧一致的纪律：
//!
//! - **幂等看目标端**：`HEAD` 到对象且 `Content-Length` 与资产大小一致就跳过，不靠账本；
//! - **流式上传**：资产从 GitHub 的字节流直接喂给 OSS，不落本地整包。

use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use futures_util::Stream;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub enum OssError {
    Http(reqwest::Error),
    /// 非 2xx：`code` 由调用方区分 404（不存在）还是其它。
    Status {
        code: reqwest::StatusCode,
        path: String,
        body: String,
    },
}

impl std::fmt::Display for OssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(err) => write!(f, "oss http error: {err}"),
            Self::Status { code, path, body } => {
                write!(f, "oss returned {code} for {path}: {body}")
            }
        }
    }
}

impl std::error::Error for OssError {}

impl From<reqwest::Error> for OssError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

pub struct Oss {
    /// 写入根：`https://<bucket>.oss-<region>.aliyuncs.com`（测试时可用 `endpoint` 覆盖）。
    root: String,
    /// 写入 `Host`（含端口，若有）。V4 签名不强制签 host。
    host: String,
    /// 开放下载（预签名）根；未配 `download_endpoint` 时与写入相同。
    presign_root: String,
    bucket: String,
    region: String,
    /// 预签名侧的桶 / 地域（允许读写桶不同）。
    presign_bucket: String,
    presign_region: String,
    access_key_id: String,
    access_key_secret: String,
    http: reqwest::Client,
}

impl Oss {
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
        let (root, host) = endpoint_parts(region, bucket, endpoint);
        let presign_root = match download_endpoint
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(endpoint) => endpoint_parts(region, bucket, Some(endpoint)).0,
            None => root.clone(),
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
            bucket: bucket.to_string(),
            region: region.trim_start_matches("oss-").to_string(),
            presign_bucket: bucket.to_string(),
            presign_region: region.trim_start_matches("oss-").to_string(),
            access_key_id: access_key_id.to_string(),
            access_key_secret: access_key_secret.to_string(),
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
            self.presign_region = region.trim().trim_start_matches("oss-").to_string();
        }
    }

    /// 目标端是否已有这个对象，且大小一致。只看 200/404：其它状态一律当错。
    pub async fn object_exists(&self, key: &str, size: u64) -> Result<bool, OssError> {
        let path = object_path(key);
        let canonical = self.canonical_resource(key);
        let url = format!("{}{path}", self.root);
        let timestamp = timestamp();
        let auth = self.authorization("HEAD", &canonical, &timestamp, None);
        let response = self
            .http
            .head(&url)
            .header(reqwest::header::HOST, &self.host)
            .header("x-oss-content-sha256", "UNSIGNED-PAYLOAD")
            .header("x-oss-date", &timestamp)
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
            status => Err(self.status_error(status, &canonical, response).await),
        }
    }

    /// 流式写对象。调用方负责先 `object_exists` 做幂等。
    pub async fn put_object<S>(
        &self,
        key: &str,
        size: u64,
        content_type: &str,
        stream: S,
    ) -> Result<(), OssError>
    where
        S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
    {
        let path = object_path(key);
        let canonical = self.canonical_resource(key);
        let url = format!("{}{path}", self.root);
        let timestamp = timestamp();
        let auth = self.authorization("PUT", &canonical, &timestamp, Some(content_type));
        let response = self
            .http
            .put(&url)
            .header(reqwest::header::HOST, &self.host)
            .header("x-oss-content-sha256", "UNSIGNED-PAYLOAD")
            .header("x-oss-date", &timestamp)
            .header(reqwest::header::AUTHORIZATION, auth)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header(reqwest::header::CONTENT_LENGTH, size)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.status_error(status, &canonical, response).await);
        }
        Ok(())
    }

    /// 生成预签名 GET URL（站点直接下载，不经过 ctrl）。
    ///
    /// V4 的签名参数全部放进查询串；签名时不包含 `x-oss-signature` 自身。
    pub fn presign_get(&self, key: &str, expires_secs: u64) -> String {
        self.presign_get_at(key, expires_secs, timestamp())
    }

    fn presign_get_at(&self, key: &str, expires_secs: u64, timestamp: String) -> String {
        let date = sign_date(&timestamp);
        let scope = format!("{date}/{}/oss/aliyun_v4_request", self.presign_region);
        let credential = format!("{}/{scope}", self.access_key_id);
        let params = [
            ("x-oss-credential".to_string(), credential),
            ("x-oss-date".to_string(), timestamp.clone()),
            ("x-oss-expires".to_string(), expires_secs.to_string()),
            (
                "x-oss-signature-version".to_string(),
                "OSS4-HMAC-SHA256".to_string(),
            ),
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

        let canonical_resource = format!("/{}/{}", self.presign_bucket, encode_key(key));
        let canonical = canonical_request("GET", &canonical_resource, &query, &[], &[]);
        let string_to_sign = format!(
            "OSS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            hex(&sha256(canonical.as_bytes()))
        );
        let signing_key = signing_key(&self.access_key_secret, date, &self.presign_region);
        let signature = hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        format!(
            "{}{}?{query}&x-oss-signature={signature}",
            self.presign_root,
            object_path(key)
        )
    }

    /// 我们实际发出的请求只签 `x-oss-content-sha256` / `x-oss-date` / `Content-Type`，
    /// 没有可选的 `AdditionalHeaders`。
    fn authorization(
        &self,
        method: &str,
        canonical: &str,
        timestamp: &str,
        content_type: Option<&str>,
    ) -> String {
        let mut headers = vec![
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", timestamp),
        ];
        if let Some(content_type) = content_type {
            headers.push(("content-type", content_type));
        }
        self.sign(method, canonical, timestamp, &headers, &[])
    }

    fn sign(
        &self,
        method: &str,
        canonical: &str,
        timestamp: &str,
        headers: &[(&str, &str)],
        additional: &[&str],
    ) -> String {
        let canonical_request = canonical_request(method, canonical, "", headers, additional);
        let date = sign_date(timestamp);
        let scope = format!("{date}/{}/oss/aliyun_v4_request", self.region);
        let string_to_sign = format!(
            "OSS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            hex(&sha256(canonical_request.as_bytes()))
        );
        let key = signing_key(&self.access_key_secret, date, &self.region);
        let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));
        // 与官方 SDK 一致：没有可选请求头时整段省略 `AdditionalHeaders=`，逗号后不带空格。
        let additional_headers = canonical_additional(additional);
        if additional_headers.is_empty() {
            format!(
                "OSS4-HMAC-SHA256 Credential={}/{scope},Signature={signature}",
                self.access_key_id
            )
        } else {
            format!(
                "OSS4-HMAC-SHA256 Credential={}/{scope},AdditionalHeaders={additional_headers},\
                 Signature={signature}",
                self.access_key_id
            )
        }
    }

    /// OSS 的 Canonical URI 总是带 bucket（即使请求走的是虚拟主机风格的 `/<key>`）。
    fn canonical_resource(&self, key: &str) -> String {
        format!("/{}/{}", self.bucket, encode_key(key))
    }

    async fn status_error(
        &self,
        code: reqwest::StatusCode,
        path: &str,
        response: reqwest::Response,
    ) -> OssError {
        let body = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect::<String>();
        OssError::Status {
            code,
            path: format!("{} {path}", self.host),
            body,
        }
    }
}

/// 规范化请求（与文档 §1 一致）：
///
/// ```text
/// HTTP Verb \n
/// Canonical URI \n
/// Canonical Query String \n
/// Canonical Headers（每行以 \n 结尾）
/// \n
/// Additional Headers \n
/// UNSIGNED-PAYLOAD
/// ```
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
            // region 允许写成 `cn-hongkong` 或 `oss-cn-hongkong`。
            let suffix = if region.starts_with("oss-") {
                region.to_string()
            } else {
                format!("oss-{region}")
            };
            let host = format!("{bucket}.{suffix}.aliyuncs.com");
            (format!("https://{host}"), host)
        }
    }
}

fn canonical_request(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    additional: &[&str],
) -> String {
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    sorted.sort_by(|left, right| left.0.cmp(&right.0));
    let canonical_headers: String = sorted
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{}\nUNSIGNED-PAYLOAD",
        canonical_additional(additional)
    )
}

fn canonical_additional(additional: &[&str]) -> String {
    let mut names: Vec<String> = additional
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    names.sort();
    names.join(";")
}

fn signing_key(secret: &str, date: &str, region: &str) -> Vec<u8> {
    let date_key = hmac_sha256(format!("aliyun_v4{secret}").as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"oss");
    hmac_sha256(&service_key, b"aliyun_v4_request")
}

fn timestamp() -> String {
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

fn sign_date(timestamp: &str) -> &str {
    &timestamp[..8]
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
/// OSS 的 Canonical URI 要求是「URL 编码后」的路径，所以签名与请求共用同一份结果。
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

    fn oss() -> Oss {
        Oss::new(
            "cn-hangzhou",
            "examplebucket",
            "LTAI****************",
            "yourAccessKeySecret",
            None,
        )
        .expect("oss")
    }

    #[test]
    fn object_path_encodes_each_segment() {
        assert_eq!(
            object_path("wist-hub/demo/v1/a.tar.gz"),
            "/wist-hub/demo/v1/a.tar.gz"
        );
        assert_eq!(object_path("/x/a b+c.tar.gz"), "/x/a%20b%2Bc.tar.gz");
    }

    /// OSS 的 Canonical URI 总是带 bucket，即使请求 URL 走的是虚拟主机风格。
    #[test]
    fn canonical_resource_includes_the_bucket() {
        let oss = oss();
        assert_eq!(
            oss.canonical_resource("wist-hub/demo/v1/a b+c.tar.gz"),
            "/examplebucket/wist-hub/demo/v1/a%20b%2Bc.tar.gz"
        );
        assert_eq!(
            object_path("wist-hub/demo/v1/a b+c.tar.gz"),
            "/wist-hub/demo/v1/a%20b%2Bc.tar.gz"
        );
    }

    #[test]
    fn the_default_endpoint_is_virtual_hosted() {
        assert_eq!(oss().host(), "examplebucket.oss-cn-hangzhou.aliyuncs.com");
        let explicit = Oss::new("oss-cn-hongkong", "demo-bucket", "ak", "sk", None).expect("oss");
        assert_eq!(explicit.host(), "demo-bucket.oss-cn-hongkong.aliyuncs.com");
    }

    /// 复刻官方文档「签名计算示例」的规范化请求哈希（文档值与之一致）。
    ///
    /// 文档里打印的最终 Signature 用的是未公开的真实 AccessKeySecret，无法用占位串复现；
    /// 这里锁定「派生密钥 + 待签名串」的本地回归值（已按官方 SDK 的推导顺序核对）。
    #[test]
    fn signature_matches_the_documented_v4_vector() {
        let headers = [
            ("content-disposition", "attachment"),
            ("content-length", "3"),
            ("content-md5", "ICy5YqxZB1uWSwcVLSNLcA=="),
            ("content-type", "text/plain"),
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20250411T064124Z"),
        ];
        let additional = ["content-disposition", "content-length"];
        let canonical = canonical_request(
            "PUT",
            "/examplebucket/exampleobject",
            "",
            &headers,
            &additional,
        );
        assert_eq!(
            hex(&sha256(canonical.as_bytes())),
            "c46d96390bdbc2d739ac9363293ae9d710b14e48081fcb22cd8ad54b63136eca"
        );

        let auth = oss().sign(
            "PUT",
            "/examplebucket/exampleobject",
            "20250411T064124Z",
            &headers,
            &additional,
        );
        assert_eq!(
            auth,
            "OSS4-HMAC-SHA256 Credential=LTAI****************/20250411/cn-hangzhou/\
             oss/aliyun_v4_request,AdditionalHeaders=content-disposition;content-length,\
             Signature=d3694c2dfc5371ee6acd35e88c4871ac95a7ba01d3a2f476768fe61218590097"
        );
    }

    #[test]
    fn presign_get_url_has_v4_query_params() {
        let oss =
            Oss::new("cn-hangzhou", "examplebucket", "LTAItest", "secret", None).expect("oss");
        let url = oss.presign_get_at(
            "wist-hub/demo/v1/a.tar.gz",
            120,
            "20250411T064124Z".to_string(),
        );
        assert!(
            url.starts_with(
                "https://examplebucket.oss-cn-hangzhou.aliyuncs.com/wist-hub/demo/v1/a.tar.gz?"
            ),
            "{url}"
        );
        assert!(
            url.contains(
                "x-oss-credential=LTAItest%2F20250411%2Fcn-hangzhou%2Foss%2Faliyun_v4_request"
            ),
            "{url}"
        );
        assert!(url.contains("x-oss-date=20250411T064124Z"), "{url}");
        assert!(url.contains("x-oss-expires=120"), "{url}");
        assert!(
            url.contains("x-oss-signature-version=OSS4-HMAC-SHA256"),
            "{url}"
        );
        assert!(url.contains("&x-oss-signature="), "{url}");
        let signature = url.split("x-oss-signature=").nth(1).expect("signature");
        assert_eq!(signature.len(), 64, "{url}");
    }

    #[test]
    fn authorization_has_the_documented_shape() {
        let auth = oss().authorization("HEAD", "/k", "20250411T064124Z", None);
        assert!(
            auth.starts_with(
                "OSS4-HMAC-SHA256 Credential=LTAI****************/20250411/cn-hangzhou/\
                 oss/aliyun_v4_request,Signature="
            ),
            "{auth}"
        );
        assert!(!auth.contains("AdditionalHeaders="), "{auth}");
        let signature = auth.split("Signature=").nth(1).expect("signature");
        assert_eq!(signature.len(), 64);
        assert!(
            signature
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
}

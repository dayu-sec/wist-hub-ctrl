//! 配置：源（allowlist）、目标（多云 registry）、账本、管理面。
//!
//! 三条纪律（与设计稿 §4/§9 对应）：
//!
//! 1. **源是白名单**：只有 `[[sources]]` 里登记过的组件能被分发，传别的直接 400；
//! 2. **凭据只从密钥文件/环境来**：与 `wist-evidence` / `wist-center` 同一套口径 ——
//!    `${SEC_XXX}` 先查 `WIST_HUB_SEC_FILE` 指向的 YAML（缺省 `~/.galaxy/sec_value.yml`），
//!    再用进程环境变量覆盖；展开后仍含占位符就报错（fail-closed，绝不把 `${...}` 当字面值用）；
//! 3. **目标命名空间显式**：`namespace` + 源仓库的最后一段（`dayu-sec/wist-field-api`
//!    → `<namespace>/wist-field-api`），不靠猜前缀。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};

/// 密钥文件路径的环境变量名（与 `WIST_EVIDENCE_SEC_FILE` 同一个用法）。
const SEC_FILE_ENV: &str = "WIST_HUB_SEC_FILE";

/// 运行期新增源的覆盖层目录：主配置同级的 `<配置名>.d/`。
///
/// 例：`conf/sync-hub.toml` → `conf/sync-hub.d/`；
/// `/root/wist-hub/wist-hub-ctrl.toml` → `/root/wist-hub/wist-hub-ctrl.d/`。
/// 一个源一个 `<component>.toml`，不再套 `sources/` 子目录。
pub fn overlay_dir(config_path: &Path) -> PathBuf {
    let stem = config_path
        .file_stem()
        .map(|stem| stem.to_os_string())
        .unwrap_or_else(|| "wist-hub-ctrl".into());
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    let mut dir = stem;
    dir.push(".d");
    parent.join(dir)
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub ledger: LedgerConfig,
    #[serde(default)]
    pub poller: PollerConfig,
    #[serde(default)]
    pub github: GithubConfig,
    /// 包落地的对象存储（P1：腾讯 COS / 阿里 OSS）。
    #[serde(default)]
    pub storage: Vec<Storage>,
    /// 管理面访问凭据（wist-cred）：「本服务是验证方 X」。
    ///
    /// 配了就按 cred 签发的 token 验；`[server] token` 降级为 break-glass。
    #[serde(default)]
    pub credentials: Option<CredentialsConfig>,
    /// 开放面（站点 / 安装脚本）。配了才起第二个 listener，且必须同时配 `[credentials]`。
    #[serde(default)]
    pub open: Option<OpenConfig>,
    #[serde(default)]
    pub sources: Vec<Source>,
    /// 显式声明的源分组（`[[groups]]`）；allow 空组，source.group 引用这里的名字。
    #[serde(default)]
    pub groups: Vec<SourceGroup>,
    /// 覆盖层里标记删除的源（重命名旧名字时落 tombstone，加载时过滤掉）。
    #[serde(default)]
    pub removed_sources: Vec<String>,
    #[serde(default)]
    pub targets: Vec<Target>,
}

/// GitHub API 访问口径（读 Release 资产）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GithubConfig {
    #[serde(default = "default_github_api")]
    pub api: String,
    /// 私有仓库需要（`contents:read`）；公开仓库可省略。
    #[serde(default)]
    pub token: Option<String>,
}

impl Default for GithubConfig {
    fn default() -> Self {
        Self {
            api: default_github_api(),
            token: None,
        }
    }
}

fn default_github_api() -> String {
    "https://api.github.com".to_string()
}

/// 管理面访问凭据（`wist-cred` 的验证方 `X`）。
///
/// 材料都在接入命令落的 `cred.toml` 里（`[identity]` + `[verify]`），这里只写一句 `file`；
/// 把凭据值再抄一遍就一定会漂（与 wist-center / wist-field-api 同口径）。
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialsConfig {
    /// 接入命令落的 `cred.toml`；相对路径按进程 CWD 解（部署栈里建议写绝对路径）。
    pub file: PathBuf,
    /// cred 推送摘要的 mTLS 监听（默认 `0.0.0.0:3103`）。
    #[serde(default = "default_credentials_listen")]
    pub listen_addr: String,
    /// 摘要表落盘（只存 sha256）；缺省 = `cred.toml` 同目录的 `credentials.json`。
    /// 相对路径按 `cred.toml` 所在目录解。
    #[serde(default)]
    pub store_path: Option<PathBuf>,
    /// 进管理面需要的角色（命中一个即可，默认 `admin`）。
    #[serde(default = "default_admin_roles")]
    pub required_roles: Vec<String>,
    /// 角色 → 有效期上限（秒）。命中多条取最小。
    ///
    /// 凭据是 cred 签的，但**用多久算有效是本服务（X）的决定**：
    /// 这里把「谁能持有多久」收回到部署侧，换个签发时长不需要改 X。
    #[serde(default)]
    pub max_ttl_by_role: std::collections::BTreeMap<String, i64>,
    /// 向 cred 暴露的信任证书（cred 主动来拉取）：本服务自己的 CA / 证书文件。
    #[serde(default)]
    pub trust_anchors: Vec<TrustAnchorConfig>,
    /// 安全资源（cred 推送的密文信封）缓存文件；缺省 = `store_path` 同目录的 `secrets.json`。
    /// 相对路径按 `cred.toml` 所在目录解。
    #[serde(default)]
    pub secrets_store_path: Option<PathBuf>,
    /// 订阅者 X25519 私钥（0600，不存在时自动生成）；缺省 = `store_path` 同目录的 `secret.key`。
    /// 相对路径按 `cred.toml` 所在目录解。
    #[serde(default)]
    pub secrets_key_path: Option<PathBuf>,
}

/// `[credentials.trust_anchors]`：一个公开给 cred 拉取的证书文件。
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorConfig {
    /// 证书 PEM 路径；相对路径按 `[credentials] file` 指向的 `cred.toml` 所在目录解。
    pub file: PathBuf,
    /// 这个锁定适用的主机名；空 = 由 cred 回落为该认证系统登记的 host。
    #[serde(default)]
    pub hosts: Vec<String>,
    /// 可选自定义 id；不写时由 cred 按 `peer-<service>-<sha12>` 生成。
    #[serde(default)]
    pub id: Option<String>,
}

fn default_credentials_listen() -> String {
    "0.0.0.0:3103".to_string()
}

fn default_admin_roles() -> Vec<String> {
    vec!["admin".to_string()]
}

/// 开放面（站点 / 安装脚本）。
///
/// **和不出名的管理面分监听、分角色**：
///   · 管理面（`[server]`）只给控制台，绑定内网 / 回环；
///   · 开放面单独绑定，对外发布；两边的路由在对方监听上直接 404。
///
/// 凭据**只来自 wist-cred**（同一块摘要表），这里不存任何站点令牌：
/// 角色决定哪个面可用（当前不按 `resources.components` 限制组件范围）。
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenConfig {
    /// 开放面监听（默认 `0.0.0.0:19301`）。
    #[serde(default = "default_open_listen")]
    pub listen_addr: String,
    /// 进开放面需要的角色（默认 `download`）。启用 `allow_admin` 时管理角色也算。
    #[serde(default = "default_open_roles")]
    pub required_roles: Vec<String>,
    /// 管理角色（`[credentials].required_roles`）是否也能用开放面。
    /// 默认开：控制台要用自己的令牌展示下载地址。
    #[serde(default = "default_true")]
    pub allow_admin: bool,
    /// 对外基址（如 `https://dl.example.com`），用于拼稳定下载链接；
    /// 不配时只返回相对路径 `/open/v1/download/...`。
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// 对外 TLS 探活额外信任的 CA（PEM 路径，容器内）。
    ///
    /// 自签 / 私有 CA 的入口不可能出现在容器的系统根里；**只信这一把 CA**
    /// （不是“接受任意证书”）。不配 = 只认系统根。
    #[serde(default)]
    pub probe_ca_file: Option<String>,
}

fn default_open_listen() -> String {
    "0.0.0.0:19301".to_string()
}

fn default_open_roles() -> Vec<String> {
    vec!["download".to_string()]
}

fn default_true() -> bool {
    true
}

impl OpenConfig {
    /// 对外基址：**允许只写主机名**（`hub.dev.wist.lab`），缺 scheme 时按 `https://` 补。
    ///
    /// 现场值里写域名比写完整 URL 更不容易错；下游（OpenAPI `servers` / TLS 探活）
    /// 都需要带 scheme 的绝对地址，所以在读取处归一，而不是要求每处调用方自己拼。
    pub fn base_url(&self) -> Option<String> {
        let raw = self.public_base_url.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        if raw.contains("://") {
            Some(raw.trim_end_matches('/').to_string())
        } else {
            Some(format!("https://{}", raw.trim_end_matches('/')))
        }
    }
}

/// 一个对象存储端点（P1：腾讯 COS / 阿里 OSS；支持 S3 兼容端点）。
///
/// 推荐作为 target 的子表使用：`[targets.binary_packages]`（旧的 `[targets.storage]`
/// 作为别名兼容），名称自动取 target 名；顶层 `[[storage]]` 保留为全局/兼容写法。
///
/// 现场配置只需关心两个地址：
/// - `push_endpoint`：写入根地址（含 bucket 与 prefix）；
/// - `down_endpoint`：开放下载根地址（含相同路径前缀）；空 = 与 `push_endpoint` 相同。
///
/// `kind` / `region` / `bucket` / `prefix` 从这两个 URL 推导；旧的扁平字段仍兼容。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Storage {
    /// 顶层存储必填；target 子表可省略（归一化时取 target 名）。
    #[serde(default)]
    pub name: String,
    /// `cos` / `oss` / `s3`；配了 `push_endpoint` 时按 URL 推导。
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    /// 对象 key 前缀；空 = 直接 `<component>/<version>/<file>`。
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub secret_id: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    /// 写入地址：`host/path`（不含协议），含 bucket 与 prefix。
    /// 例：`<bucket>.s3.<region>.amazonaws.com/<prefix>`；
    /// 自定义 S3 端点用 path-style：`<endpoint>/<bucket>/<prefix>`。
    /// 协议由实现决定（固定 `https`）。
    #[serde(default, alias = "write_url")]
    pub push_endpoint: Option<String>,
    /// 开放下载根地址（`host/path`，预签名 URL 基于它）；空 = 与 `push_endpoint` 相同。
    #[serde(default, alias = "read_url")]
    pub down_endpoint: Option<String>,
    /// 旧写法 / 高级覆盖：写入 base endpoint（不含 bucket / prefix）。
    #[serde(default)]
    pub endpoint: Option<String>,
    /// 旧写法 / 高级覆盖：下载 base endpoint（不含 bucket / prefix）。
    #[serde(default)]
    pub download_endpoint: Option<String>,
    /// 由 `down_endpoint` 解析出的读取侧字段（可不同于写入桶/地域）。
    #[serde(skip)]
    pub download_kind: String,
    #[serde(skip)]
    pub download_region: String,
    #[serde(skip)]
    pub download_bucket: String,
    /// 由 `down_endpoint` 解析出的读取路径前缀；空 = 沿用 `prefix`。
    #[serde(skip)]
    pub download_prefix: String,
    /// 由 `down_endpoint` 解析出的 path-style 判定（S3 预签名用）。
    #[serde(skip)]
    pub download_path_style: Option<bool>,
}

impl Storage {
    /// 把 `push_endpoint` / `down_endpoint` 解析成内部字段；旧写法不动。
    fn normalize(&mut self) -> anyhow::Result<()> {
        let write_raw = self
            .push_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let Some(write_raw) = write_raw else {
            return Ok(());
        };
        let parsed = parse_storage_url(
            &write_raw,
            UrlHints {
                kind: self.kind.trim(),
                region: self.region.trim(),
                bucket: self.bucket.trim(),
            },
        )
        .map_err(|err| {
            anyhow::anyhow!("storage {}: push_endpoint {write_raw:?}: {err}", self.name)
        })?;
        self.kind = parsed.kind;
        self.region = parsed.region;
        self.bucket = parsed.bucket;
        self.prefix = parsed.prefix;
        self.endpoint = Some(parsed.root);

        let read_raw = self
            .down_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        if let Some(read_raw) = read_raw {
            let parsed_read = parse_storage_url(
                &read_raw,
                UrlHints {
                    kind: &self.kind,
                    region: &self.region,
                    bucket: &self.bucket,
                },
            )
            .map_err(|err| {
                anyhow::anyhow!("storage {}: down_endpoint {read_raw:?}: {err}", self.name)
            })?;
            if !parsed_read.kind.is_empty() && parsed_read.kind != self.kind {
                anyhow::bail!(
                    "storage {}: down_endpoint provider {:?} differs from push_endpoint provider {:?}",
                    self.name,
                    parsed_read.kind,
                    self.kind
                );
            }
            self.download_kind = parsed_read.kind;
            self.download_region = parsed_read.region;
            self.download_bucket = parsed_read.bucket;
            self.download_endpoint = Some(parsed_read.root);
            self.download_prefix = if parsed_read.prefix.is_empty() {
                self.prefix.clone()
            } else {
                parsed_read.prefix
            };
            self.download_path_style = Some(parsed_read.path_style);
        } else {
            self.download_kind.clear();
            self.download_region.clear();
            self.download_bucket.clear();
            self.download_endpoint = None;
            self.download_prefix.clear();
            self.download_path_style = None;
        }
        Ok(())
    }

    /// 读取侧桶；没配 `down_endpoint` 时与写入桶相同。
    pub fn read_bucket(&self) -> &str {
        if self.download_bucket.is_empty() {
            &self.bucket
        } else {
            &self.download_bucket
        }
    }

    /// 读取侧地域；没配 `down_endpoint` 时与写入地域相同。
    pub fn read_region(&self) -> &str {
        if self.download_region.is_empty() {
            &self.region
        } else {
            &self.download_region
        }
    }

    /// 读取侧前缀；没配 `down_endpoint` 时与写入前缀相同。
    pub fn read_prefix(&self) -> &str {
        if self.download_prefix.is_empty() {
            &self.prefix
        } else {
            &self.download_prefix
        }
    }

    /// 把账本里的写入对象 key 映射成读取侧 key（仅在读写前缀不同时改写）。
    pub fn download_key(&self, key: &str) -> String {
        let write_prefix = self.prefix.trim_matches('/');
        let read_prefix = self.read_prefix().trim_matches('/');
        if write_prefix == read_prefix {
            return key.to_string();
        }
        let rest = key
            .strip_prefix(write_prefix)
            .map(|rest| rest.trim_start_matches('/'))
            .unwrap_or(key);
        if read_prefix.is_empty() {
            rest.to_string()
        } else {
            format!("{read_prefix}/{rest}")
        }
    }

    /// 对象 key：`<prefix>/<component>/<version>/<file>`（prefix 为空时省略）。
    pub fn key(&self, component: &str, version: &str, file: &str) -> String {
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            format!("{component}/{version}/{file}")
        } else {
            format!("{prefix}/{component}/{version}/{file}")
        }
    }

    /// 对外可读的存储端点（不含任何凭据）。
    ///
    /// `endpoint` 显式配置时原样返回（测试 / 私有化端点）；否则按云推导：
    /// - COS：`https://<bucket>.cos.<region>.myqcloud.com`
    /// - OSS：`https://<bucket>.oss-<region>.aliyuncs.com`
    /// - S3：`https://<bucket>.s3.<region>.amazonaws.com`（`cn-*` 用 `amazonaws.com.cn`）
    pub fn public_endpoint(&self) -> String {
        if let Some(endpoint) = self
            .download_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                self.endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            })
        {
            return endpoint.trim_end_matches('/').to_string();
        }
        match self.kind.as_str() {
            "cos" => format!("https://{}.cos.{}.myqcloud.com", self.bucket, self.region),
            "oss" => {
                let suffix = if self.region.starts_with("oss-") {
                    self.region.clone()
                } else {
                    format!("oss-{}", self.region)
                };
                format!("https://{}.{}.aliyuncs.com", self.bucket, suffix)
            }
            "s3" => {
                let region = match self.region.trim() {
                    "" => "us-east-1",
                    value => value,
                };
                let domain = if region.starts_with("cn-") {
                    "amazonaws.com.cn"
                } else {
                    "amazonaws.com"
                };
                format!("https://{}.s3.{}.{}", self.bucket, region, domain)
            }
            _ => String::new(),
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    /// 管理面令牌：配了就必须带 `Authorization: Bearer`；没配则 `serve` 拒绝启动。
    #[serde(default)]
    pub token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen(),
            token: None,
        }
    }
}

fn default_listen() -> String {
    "127.0.0.1:19300".to_string()
}

/// 定时轮询：从源 registry 的 `tags/list` 发现新 tag 并触发分发。
///
/// 为什么是轮询而不是 GitHub webhook：HK 主机「只出不进」（设计稿 §11.1），
/// webhook 需要公网可达的接收端点。轮询只发出站请求，部署形态不用改。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PollerConfig {
    /// 开不开轮询（`serve` 只在这个开关为真时起后台任务）。
    #[serde(default)]
    pub enabled: bool,
    /// 两轮之间的间隔（秒）。低于 10 按 10 算，避免把 registry 打爆。
    #[serde(default = "default_poll_interval")]
    pub interval_secs: u64,
    /// 只轮询匹配的 tag（Rust regex，**搜索式**，不是整串匹配）。缺省 = 全部。
    /// 例：`^v[0-9]` 只认版本 tag。
    #[serde(default)]
    pub tag_regex: Option<String>,
    /// 每个订阅项只搬 **semver 最大**的那个 tag（「最新制品」语义，含 `-alpha` / `-beta`）。
    /// 关掉 = 所有尚未成功的新 tag 按版本从新到旧搬（受 `max_per_round` 约束），适合回填。
    #[serde(default = "default_latest_only")]
    pub latest_only: bool,
    /// 每轮最多触发几次分发（`latest_only = false` 时生效）：首次接入不会一口气推完历史 tag。
    #[serde(default = "default_poll_max")]
    pub max_per_round: usize,
    /// 只对这些目标分发；缺省 = 全部。
    #[serde(default)]
    pub targets: Option<Vec<String>>,
    /// `running` 超过这个秒数视为上次进程崩了留下的，按可重跑处理（设计稿 §8「恢复」）。
    #[serde(default = "default_stale_running")]
    pub stale_running_secs: u64,
}

impl Default for PollerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_poll_interval(),
            tag_regex: None,
            latest_only: default_latest_only(),
            max_per_round: default_poll_max(),
            targets: None,
            stale_running_secs: default_stale_running(),
        }
    }
}

fn default_poll_interval() -> u64 {
    60
}

fn default_poll_max() -> usize {
    5
}

fn default_latest_only() -> bool {
    true
}

fn default_stale_running() -> u64 {
    3600
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct LedgerConfig {
    /// `postgres://…`；不配 = 内存账本（只用于本地联调与测试）。
    #[serde(default)]
    pub database_url: Option<String>,
}

/// 源分组（在源之上的一层管理维度，可以有 0 个源）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SourceGroup {
    pub name: String,
    /// 分组说明（可选，用于展示 / 提示）。
    #[serde(default)]
    pub description: Option<String>,
}

/// 一个可被分发的组件（= 源镜像仓库）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Source {
    /// 组件名 = 目标仓库最后一段的来源，也 CLI 里 `--component` 的取值。
    pub component: String,
    /// 所属分组（可选，用于 Web 按组查看 / 筛选）。
    #[serde(default)]
    pub group: Option<String>,
    /// `ghcr.io`；`images = false` 时可省略。
    #[serde(default)]
    pub registry: String,
    /// `dayu-sec/wist-field-api`（GitHub 仓库；同时用于镜像与 Release 包）
    pub repository: String,
    /// 私有包的凭据（Basic）。公开包可以省略。
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 是否有容器镜像（默认 true）；纯二进制项目可设 `images = false`。
    #[serde(default = "default_true")]
    pub images: bool,
    /// 同时同步该 tag 的 GitHub Release 资产（包 → 对象存储）。
    #[serde(default)]
    pub releases: bool,
    /// 包落到哪些对象存储：写 target 名（`[targets.storage]`）或顶层 storage 名；
    /// 缺省 = 全部。
    #[serde(default)]
    pub storage: Option<Vec<String>>,
}

impl Source {
    /// 源镜像的完整仓库名（`ghcr.io/dayu-sec/wist-field-api`）。
    pub fn image(&self) -> String {
        format!(
            "{}/{}",
            self.registry.trim_end_matches('/'),
            self.repository
        )
    }

    /// 仓库最后一段：目标端用它拼 `<namespace>/<leaf>`。
    pub fn leaf(&self) -> &str {
        self.repository
            .rsplit('/')
            .next()
            .unwrap_or(&self.repository)
    }
}

/// target 下的「Docker 镜像」配置（`[targets.docker_images]`）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DockerImages {
    /// 推送/同步用的镜像服务地址：`dy-sec.tencentcloudcr.com`。
    #[serde(alias = "registry")]
    pub push_registry: String,
    /// 开放下载返回的镜像服务地址；空 = 与 `push_registry` 相同。
    #[serde(default, alias = "download_registry")]
    pub down_registry: Option<String>,
    /// `cloud`（TCR）/ `<project>`（Harbor）；留空表示目标仓库名与源相同。
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 自签证书的 CA（PEM）。与 `insecure` 二选一。
    #[serde(default)]
    pub ca_file: Option<String>,
    /// 跳过证书校验：**只允许内网自签**，日志会 warn。
    #[serde(default)]
    pub insecure: bool,
    /// 该目标的 blob 并发数（默认 4）。
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
}

/// 一个分发目标（一朵云 / 一个私有 Harbor）。
///
/// 推荐结构：`[targets.docker_images]` 与 `[targets.binary_packages]` 并列；
/// 旧版扁平写法（registry 直接放 target 下 / `[targets.storage]`）继续兼容。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Target {
    pub name: String,
    /// Docker 镜像配置（推荐）；缺省时从旧的扁平字段读取。
    #[serde(default)]
    pub docker_images: Option<DockerImages>,
    /// 二进制制品包的对象存储（推荐）；`storage` 是旧名字的别名。
    #[serde(default, alias = "storage")]
    pub binary_packages: Option<Storage>,
    // ── 兼容旧版扁平字段（归一化后与 docker_images 互相同步）──
    #[serde(default, alias = "push_registry")]
    pub registry: String,
    #[serde(default, alias = "down_registry")]
    pub download_registry: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
}

fn default_concurrency() -> usize {
    4
}

impl Target {
    /// 下载面返回的镜像服务地址（`down_registry` 优先，空则用 `push_registry`）。
    pub fn image_registry(&self) -> &str {
        self.download_registry
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(&self.registry)
    }

    pub fn repository_for(&self, source: &Source) -> String {
        match self.namespace.as_deref().filter(|ns| !ns.is_empty()) {
            Some(namespace) => format!("{namespace}/{}", source.leaf()),
            None => source.repository.clone(),
        }
    }
}

impl Config {
    /// 读文件 + 从密钥文件/环境展开 `${...}` + 解析。
    ///
    /// 除了主配置，还会合并主配置同级的 `<配置名>.d/*.toml`：
    /// - `[[sources]]`：`wist-hub-web`「添加源」写出的运行期增量；
    /// - `[[targets]]` / `[[storage]]`：现场维护的目标/存储数据
    ///   （例如 `wist-hub-ctrl.d/targets.toml`）。这类文件由 localize 只做
    ///   一次性种子，之后升级不覆盖，主配置模板也不再渲染它们。
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let dict = secret_dict()?;
        let raw = std::fs::read_to_string(path)
            .map_err(|err| anyhow::anyhow!("read config {}: {err}", path.display()))?;
        let mut config = Self::parse_raw(&raw, &dict)?;

        let overlay = overlay_dir(path);
        if overlay.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&overlay)
                .map_err(|err| anyhow::anyhow!("read {}: {err}", overlay.display()))?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|file| file.extension().is_some_and(|ext| ext == "toml"))
                .collect();
            // `sources.toml` 先读，其余单组件覆盖文件后读（同名组件后写覆盖前写）。
            files.sort_by(|left, right| {
                let rank = |path: &PathBuf| {
                    usize::from(path.file_name().is_none_or(|name| name != "sources.toml"))
                };
                rank(left).cmp(&rank(right)).then_with(|| left.cmp(right))
            });
            for file in files {
                let raw = std::fs::read_to_string(&file)
                    .map_err(|err| anyhow::anyhow!("read {}: {err}", file.display()))?;
                let fragment = Self::parse_raw(&raw, &dict)
                    .map_err(|err| anyhow::anyhow!("overlay config {}: {err}", file.display()))?;
                for source in fragment.sources {
                    if let Some(existing) = config
                        .sources
                        .iter_mut()
                        .find(|item| item.component == source.component)
                    {
                        *existing = source;
                    } else {
                        config.sources.push(source);
                    }
                }
                if !fragment.removed_sources.is_empty() {
                    config
                        .sources
                        .retain(|item| !fragment.removed_sources.contains(&item.component));
                }
                // `groups.toml` 会重复写出主配置里已声明的分组；同名时以覆盖层为准（含说明）。
                // 旧版 overlay 没有 description 字段时保留主配置里的说明。
                for group in fragment.groups {
                    let name = group.name.trim();
                    if let Some(existing) = config
                        .groups
                        .iter_mut()
                        .find(|existing| existing.name.trim() == name)
                    {
                        if group.description.is_some() {
                            existing.description = group.description;
                        }
                    } else {
                        config.groups.push(group);
                    }
                }
                config.targets.extend(fragment.targets);
                config.storage.extend(fragment.storage);
            }
        }

        config.normalize()?;
        config.validate()?;
        Ok(config)
    }

    /// 用给定字典展开并解析（测试，以及「配置内容来自别处」的场景）。
    pub fn parse_with(raw: &str, dict: &EnvDict) -> anyhow::Result<Self> {
        let mut config = Self::parse_raw(raw, dict)?;
        config.normalize()?;
        config.validate()?;
        Ok(config)
    }

    /// 不校验的解析：供 `load` 先合并覆盖层、最后统一校验。
    fn parse_raw(raw: &str, dict: &EnvDict) -> anyhow::Result<Self> {
        let expanded: String = raw.to_string().env_eval(dict);
        if expanded.needs_env_eval() {
            anyhow::bail!(
                "unresolved variable(s) in config: {}",
                expanded.list_env_vars().join(", ")
            );
        }
        let config: Config =
            toml::from_str(&expanded).map_err(|err| anyhow::anyhow!("parse config: {err}"))?;
        Ok(config)
    }

    /// 运行期新增一个源（先校验再提交；调用方负责持久化与热替换）。
    pub fn with_added_source(&self, source: Source) -> anyhow::Result<Self> {
        let mut next = self.clone();
        next.sources.push(source);
        next.validate()?;
        Ok(next)
    }

    /// 运行期修改已有源（支持重命名：按 `original_component` 定位，再用 `source` 整体替换）。
    pub fn with_updated_source(
        &self,
        original_component: &str,
        source: Source,
    ) -> anyhow::Result<Self> {
        let mut next = self.clone();
        let Some(index) = next
            .sources
            .iter()
            .position(|item| item.component == original_component)
        else {
            anyhow::bail!("component {original_component} does not exist");
        };
        next.sources[index] = source;
        next.validate()?;
        Ok(next)
    }

    /// 运行期删除源（调用方负责写 tombstone 与落盘）。
    /// 新增一个显式分组（可空组；同名冲突由调用方或验证报错）。
    pub fn with_added_group(&self, name: &str, description: &str) -> anyhow::Result<Self> {
        let mut next = self.clone();
        if next.groups.iter().any(|group| group.name == name) {
            anyhow::bail!("group {name} already exists");
        }
        let description = description.trim();
        next.groups.push(SourceGroup {
            name: name.to_string(),
            description: (!description.is_empty()).then(|| description.to_string()),
        });
        next.validate()?;
        Ok(next)
    }

    /// 修改已有分组的说明（空串 = 清除说明）。
    pub fn with_updated_group_description(
        &self,
        name: &str,
        description: &str,
    ) -> anyhow::Result<Self> {
        let mut next = self.clone();
        let Some(group) = next.groups.iter_mut().find(|group| group.name == name) else {
            anyhow::bail!("group {name} does not exist");
        };
        let description = description.trim();
        group.description = (!description.is_empty()).then(|| description.to_string());
        next.validate()?;
        Ok(next)
    }

    pub fn with_removed_source(&self, component: &str) -> anyhow::Result<Self> {
        let mut next = self.clone();
        let before = next.sources.len();
        next.sources.retain(|item| item.component != component);
        if next.sources.len() == before {
            anyhow::bail!("component {component} does not exist");
        }
        next.validate()?;
        Ok(next)
    }

    /// 归一化：把新旧两种 target 写法收口成统一字段，并固定子存储名。
    fn normalize(&mut self) -> anyhow::Result<()> {
        for group in &mut self.groups {
            group.name = group.name.trim().to_string();
            group.description = group
                .description
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
        }
        for source in &mut self.sources {
            source.group = source
                .group
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
        }
        // 手写配置里直接给了 source.group 时，自动补进分组列表（已声明的同名分组不重复加）。
        let mut known: BTreeSet<String> =
            self.groups.iter().map(|group| group.name.clone()).collect();
        for source in &self.sources {
            if let Some(group) = &source.group
                && known.insert(group.clone())
            {
                self.groups.push(SourceGroup {
                    name: group.clone(),
                    description: None,
                });
            }
        }
        for storage in &mut self.storage {
            storage.normalize()?;
        }
        for target in &mut self.targets {
            if let Some(images) = &target.docker_images {
                target.registry = images.push_registry.clone();
                target.download_registry = images.down_registry.clone();
                target.namespace = images.namespace.clone();
                target.username = images.username.clone();
                target.password = images.password.clone();
                target.ca_file = images.ca_file.clone();
                target.insecure = images.insecure;
                target.concurrency = images.concurrency;
            } else if !target.registry.trim().is_empty() {
                target.docker_images = Some(DockerImages {
                    push_registry: target.registry.clone(),
                    down_registry: target.download_registry.clone(),
                    namespace: target.namespace.clone(),
                    username: target.username.clone(),
                    password: target.password.clone(),
                    ca_file: target.ca_file.clone(),
                    insecure: target.insecure,
                    concurrency: target.concurrency,
                });
            }
            if let Some(storage) = &mut target.binary_packages {
                storage.name = target.name.clone();
                storage.normalize()?;
            }
        }
        Ok(())
    }

    fn validate(&self) -> anyhow::Result<()> {
        let mut group_names = BTreeSet::new();
        for group in &self.groups {
            if group.name.is_empty() {
                anyhow::bail!("[[groups]] needs name");
            }
            if !group_names.insert(group.name.clone()) {
                anyhow::bail!("duplicate group {}", group.name);
            }
        }
        let mut storage_names = BTreeSet::new();
        for storage in &self.storage {
            if storage.name.trim().is_empty() {
                anyhow::bail!("[[storage]] needs name");
            }
            if !storage_names.insert(storage.name.clone()) {
                anyhow::bail!("duplicate storage {}", storage.name);
            }
            Self::validate_storage(storage)?;
        }
        for target in &self.targets {
            if let Some(storage) = &target.binary_packages {
                if target.name.trim().is_empty() || storage.kind.trim().is_empty() {
                    anyhow::bail!("target binary_packages needs target name and kind");
                }
                if !storage_names.insert(storage.name.clone()) {
                    anyhow::bail!("duplicate storage {}", storage.name);
                }
                Self::validate_storage(storage)?;
            }
        }

        let mut components = BTreeSet::new();
        for source in &self.sources {
            if source.component.trim().is_empty()
                || source.repository.trim().is_empty()
                || (source.images && source.registry.trim().is_empty())
            {
                anyhow::bail!(
                    "[[sources]] needs component, repository (and registry when images = true)"
                );
            }
            if !components.insert(source.component.clone()) {
                anyhow::bail!("duplicate component {}", source.component);
            }
            if let Some(group) = source.group.as_deref()
                && !group_names.contains(group)
            {
                anyhow::bail!("source {}: unknown group {group}", source.component);
            }
            if let Some(names) = source.storage.as_deref() {
                if names.is_empty() {
                    anyhow::bail!(
                        "source {}: storage is empty; drop the key to use all storages",
                        source.component
                    );
                }
                for name in names {
                    if !storage_names.contains(name) {
                        anyhow::bail!("source {}: unknown storage {name}", source.component);
                    }
                }
            }
            if source.releases && storage_names.is_empty() {
                anyhow::bail!(
                    "source {}: releases = true but no storage registered (add [targets.storage])",
                    source.component
                );
            }
            // 轮询每分钟都会查一次 Release；未认证的 GitHub API 只有 60 次/小时。
            if source.releases && self.github.token.as_deref().unwrap_or("").is_empty() {
                anyhow::bail!(
                    "source {}: releases = true needs [github] token (api rate limit)",
                    source.component
                );
            }
        }
        let mut names = BTreeSet::new();
        for target in &self.targets {
            if target.name.trim().is_empty() || target.registry.trim().is_empty() {
                anyhow::bail!("[[targets]] needs name and registry");
            }
            if !names.insert(target.name.clone()) {
                anyhow::bail!("duplicate target {}", target.name);
            }
            if target.ca_file.is_some() && target.insecure {
                anyhow::bail!(
                    "target {}: ca_file and insecure are mutually exclusive",
                    target.name
                );
            }
            if target.concurrency == 0 {
                anyhow::bail!("target {}: concurrency must be >= 1", target.name);
            }
        }
        if let Some(credentials) = &self.credentials {
            if credentials.required_roles.is_empty() {
                anyhow::bail!("[credentials] required_roles is empty; drop the key to use admin");
            }
            if credentials.listen_addr.trim().is_empty() {
                anyhow::bail!("[credentials] listen_addr is empty");
            }
            if credentials.file.as_os_str().is_empty() {
                anyhow::bail!(
                    "[credentials] file must point at the cred.toml from the join command"
                );
            }
        }
        if let Some(pattern) = self.poller.tag_regex.as_deref() {
            regex::Regex::new(pattern)
                .map_err(|err| anyhow::anyhow!("[poller] tag_regex {pattern:?}: {err}"))?;
        }
        if let Some(names) = self.poller.targets.as_deref() {
            for name in names {
                if self.target(name).is_none() {
                    anyhow::bail!("[poller] targets: unknown target {name}");
                }
            }
            if names.is_empty() {
                anyhow::bail!("[poller] targets is empty; drop the key to use all targets");
            }
        }
        Ok(())
    }

    pub fn source(&self, component: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.component == component)
    }

    pub fn target(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }

    pub fn storage(&self, name: &str) -> Option<&Storage> {
        self.storage
            .iter()
            .find(|storage| storage.name == name)
            .or_else(|| {
                self.targets
                    .iter()
                    .filter_map(|target| target.binary_packages.as_ref())
                    .find(|storage| storage.name == name)
            })
    }

    /// 所有对象存储：顶层 `[[storage]]` + 各 target 的 `[targets.binary_packages]`。
    pub fn storages(&self) -> impl Iterator<Item = &Storage> {
        self.storage.iter().chain(
            self.targets
                .iter()
                .filter_map(|target| target.binary_packages.as_ref()),
        )
    }

    fn validate_storage(storage: &Storage) -> anyhow::Result<()> {
        if storage.kind.trim().is_empty() {
            anyhow::bail!("storage {}: needs kind or push_endpoint", storage.name);
        }
        match storage.kind.as_str() {
            kind @ ("cos" | "oss") => {
                if storage.region.trim().is_empty() || storage.bucket.trim().is_empty() {
                    anyhow::bail!("storage {}: {kind} needs region and bucket", storage.name);
                }
                if storage.secret_id.as_deref().unwrap_or("").is_empty()
                    || storage.secret_key.as_deref().unwrap_or("").is_empty()
                {
                    anyhow::bail!(
                        "storage {}: {kind} needs secret_id and secret_key",
                        storage.name
                    );
                }
            }
            "s3" => {
                if storage.bucket.trim().is_empty() {
                    anyhow::bail!("storage {}: s3 needs bucket", storage.name);
                }
                if storage.secret_id.as_deref().unwrap_or("").is_empty()
                    || storage.secret_key.as_deref().unwrap_or("").is_empty()
                {
                    anyhow::bail!(
                        "storage {}: s3 needs secret_id and secret_key",
                        storage.name
                    );
                }
            }
            other => anyhow::bail!(
                "storage {}: unsupported kind {other} (supports cos, oss and s3)",
                storage.name
            ),
        }
        Ok(())
    }
}

struct UrlHints<'a> {
    kind: &'a str,
    region: &'a str,
    bucket: &'a str,
}

struct ParsedStorageUrl {
    kind: String,
    region: String,
    bucket: String,
    prefix: String,
    root: String,
    path_style: bool,
}

/// 解析对象根地址（`host[/path]`，协议由实现固定使用 `https`）。
///
/// 已知云域名（COS / OSS / AWS S3）从 host 推导 bucket 与 region；
/// 其它 endpoint 按 S3 path-style 解释：首段是 bucket，其余是 prefix；
/// 给了 bucket hint（down_endpoint）时也接受自定义虚拟主机 + 仅 prefix 的路径。
fn parse_storage_url(raw: &str, hints: UrlHints<'_>) -> anyhow::Result<ParsedStorageUrl> {
    let raw = raw.trim();
    if raw.is_empty() {
        anyhow::bail!("empty endpoint");
    }
    // 协议属于实现细节：配置里只写 host/path，就算带了 scheme 也忽略，固定走 https。
    let rest = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    if rest.is_empty() {
        anyhow::bail!("missing host");
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, format!("/{tail}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        anyhow::bail!("missing host");
    }
    let root = format!("https://{authority}");
    let host = authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .to_ascii_lowercase();
    let prefix_from_path = path.trim_matches('/').to_string();
    let labels: Vec<&str> = host.split('.').collect();

    // 腾讯 COS：<bucket>.cos.<region>.myqcloud.com
    if host.ends_with(".myqcloud.com")
        && let Some(index) = labels.iter().position(|label| *label == "cos")
    {
        if index == 0 {
            anyhow::bail!("COS url must put bucket in host: <bucket>.cos.<region>.myqcloud.com");
        }
        let bucket = labels[..index].join(".");
        let region = labels
            .get(index + 1)
            .filter(|label| !label.starts_with("myqcloud"))
            .copied()
            .unwrap_or_default();
        if region.is_empty() {
            anyhow::bail!(
                "COS url is missing region (expected <bucket>.cos.<region>.myqcloud.com)"
            );
        }
        return Ok(ParsedStorageUrl {
            kind: "cos".to_string(),
            region: region.to_string(),
            bucket,
            prefix: prefix_from_path,
            root,
            path_style: false,
        });
    }

    // 阿里 OSS：<bucket>.oss-<region>.aliyuncs.com
    if host.ends_with(".aliyuncs.com")
        && let Some(index) = labels.iter().position(|label| label.starts_with("oss-"))
    {
        if index == 0 {
            anyhow::bail!("OSS url must put bucket in host: <bucket>.oss-<region>.aliyuncs.com");
        }
        let bucket = labels[..index].join(".");
        let region = labels[index]
            .trim_start_matches("oss-")
            .trim_end_matches("-internal")
            .to_string();
        if region.is_empty() {
            anyhow::bail!(
                "OSS url is missing region (expected <bucket>.oss-<region>.aliyuncs.com)"
            );
        }
        return Ok(ParsedStorageUrl {
            kind: "oss".to_string(),
            region,
            bucket,
            prefix: prefix_from_path,
            root,
            path_style: false,
        });
    }

    // AWS S3：<bucket>.s3.<region>.amazonaws.com 或 s3.<region>.amazonaws.com/<bucket>
    if (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"))
        && let Some(index) = labels.iter().position(|label| *label == "s3")
    {
        let region = labels[index + 1..]
            .iter()
            .find(|label| !label.starts_with("amazonaws") && !label.starts_with("dualstack"))
            .copied()
            .unwrap_or("us-east-1")
            .to_string();
        if index == 0 {
            if prefix_from_path.is_empty() {
                anyhow::bail!("S3 path-style url requires /<bucket>[/<prefix>]");
            }
            let (bucket, prefix) = match prefix_from_path.split_once('/') {
                Some((bucket, rest)) => (bucket.to_string(), rest.trim_matches('/').to_string()),
                None => (prefix_from_path, String::new()),
            };
            return Ok(ParsedStorageUrl {
                kind: "s3".to_string(),
                region,
                bucket,
                prefix,
                root,
                path_style: true,
            });
        }
        return Ok(ParsedStorageUrl {
            kind: "s3".to_string(),
            region,
            bucket: labels[..index].join("."),
            prefix: prefix_from_path,
            root,
            path_style: false,
        });
    }

    // 其它 endpoint：S3 兼容（MinIO 等）。
    let kind = if !hints.kind.is_empty() {
        hints.kind.to_string()
    } else {
        "s3".to_string()
    };
    let region = if !hints.region.is_empty() {
        hints.region.to_string()
    } else {
        "us-east-1".to_string()
    };
    let (bucket, prefix, path_style) = if !hints.bucket.is_empty() {
        if prefix_from_path.is_empty() {
            (hints.bucket.to_string(), String::new(), false)
        } else {
            let (first, rest) = match prefix_from_path.split_once('/') {
                Some((first, rest)) => (first, rest.trim_matches('/').to_string()),
                None => (prefix_from_path.as_str(), String::new()),
            };
            if first == hints.bucket {
                (hints.bucket.to_string(), rest, true)
            } else {
                (hints.bucket.to_string(), prefix_from_path.clone(), false)
            }
        }
    } else {
        if prefix_from_path.is_empty() {
            anyhow::bail!("custom endpoint requires /<bucket>[/<prefix>] in url");
        }
        let (bucket, prefix) = match prefix_from_path.split_once('/') {
            Some((bucket, rest)) => (bucket.to_string(), rest.trim_matches('/').to_string()),
            None => (prefix_from_path, String::new()),
        };
        (bucket, prefix, true)
    };
    Ok(ParsedStorageUrl {
        kind,
        region,
        bucket,
        prefix,
        root,
        path_style,
    })
}

/// 密钥字典：先读密钥文件，再用进程环境变量覆盖（环境优先，与 evidence 同口径）。
///
/// 没配 `WIST_HUB_SEC_FILE` 时走 orion 的默认落点（`~/.galaxy/sec_value.yml`）；
/// 本机没有这个文件也能跑（只用到环境变量时），但**绝不会静默把凭据当空串**：
/// 展开阶段发现变量未定义会直接失败并点名。
fn secret_dict() -> anyhow::Result<EnvDict> {
    let mut dict = match std::env::var_os(SEC_FILE_ENV).filter(|path| !path.is_empty()) {
        Some(path) => load_sec_file(Path::new(&path))?,
        None => load_sec_dict().unwrap_or_default(),
    };
    for (key, value) in std::env::vars() {
        dict.insert(key, ValueType::from(value.as_str()));
    }
    Ok(dict)
}

fn load_sec_file(path: &Path) -> anyhow::Result<EnvDict> {
    if !path.exists() {
        anyhow::bail!(
            "secrets file not found: {} ({SEC_FILE_ENV})",
            path.display()
        );
    }
    let space = load_secfile_by(path.to_path_buf(), SecFileFmt::Yaml)
        .map_err(|err| anyhow::anyhow!("failed to load secrets {}: {err}", path.display()))?;
    let mut dict = EnvDict::new();
    for (key, value) in space.no_sec() {
        dict.insert(key, value);
    }
    Ok(dict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_base_url_gets_a_scheme_when_only_a_host_is_given() {
        let config = Config::parse_with(
            r#"
[open]
public_base_url = "hub.dev.wist.lab"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let open = config.open.expect("open");
        assert_eq!(open.base_url().as_deref(), Some("https://hub.dev.wist.lab"));

        let explicit = Config::parse_with(
            r#"
[open]
public_base_url = "http://127.0.0.1:19301/"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        assert_eq!(
            explicit.open.expect("open").base_url().as_deref(),
            Some("http://127.0.0.1:19301")
        );
    }

    fn sample() -> &'static str {
        r#"
[server]
listen_addr = "127.0.0.1:0"

[[sources]]
component = "wist-field-api"
registry = "ghcr.io"
repository = "dayu-sec/wist-field-api"

[[targets]]
name = "tcr"
registry = "dy-sec.tencentcloudcr.com"
namespace = "cloud"
username = "u"
password = "p"
"#
    }

    #[test]
    fn credentials_need_at_least_one_role() {
        let raw = r#"
[credentials]
file = "cred.toml"
required_roles = []
"#;
        let err = Config::parse_with(raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("required_roles"), "{err}");
    }

    #[test]
    fn credentials_default_to_admin_and_3103() {
        let config = Config::parse_with(
            r#"
[credentials]
file = "cred.toml"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let credentials = config.credentials.expect("credentials");
        assert_eq!(credentials.listen_addr, "0.0.0.0:3103");
        assert_eq!(credentials.required_roles, vec!["admin".to_string()]);
        assert!(credentials.store_path.is_none());
        assert!(credentials.secrets_store_path.is_none());
        assert!(credentials.secrets_key_path.is_none());
    }

    #[test]
    fn credentials_parse_trust_anchors() {
        let config = Config::parse_with(
            r#"
[credentials]
file = "cred.toml"

[[credentials.trust_anchors]]
file = "/certs/public/web-ca.crt.pem"
hosts = ["hub.example.com"]
id = "hub-web-ca"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let credentials = config.credentials.expect("credentials");
        assert_eq!(credentials.trust_anchors.len(), 1);
        let anchor = &credentials.trust_anchors[0];
        assert_eq!(anchor.file, PathBuf::from("/certs/public/web-ca.crt.pem"));
        assert_eq!(anchor.hosts, vec!["hub.example.com"]);
        assert_eq!(anchor.id.as_deref(), Some("hub-web-ca"));
    }

    #[test]
    fn credentials_parse_secret_store_paths() {
        let config = Config::parse_with(
            r#"
[credentials]
file = "cred.toml"
secrets_store_path = "state/secrets.json"
secrets_key_path = "state/secret.key"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let credentials = config.credentials.expect("credentials");
        assert_eq!(
            credentials.secrets_store_path,
            Some(PathBuf::from("state/secrets.json"))
        );
        assert_eq!(
            credentials.secrets_key_path,
            Some(PathBuf::from("state/secret.key"))
        );
    }

    #[test]
    fn target_repository_is_namespace_plus_leaf() {
        let config = Config::parse_with(sample(), &EnvDict::new()).expect("config");
        let source = config.source("wist-field-api").expect("source");
        let target = config.target("tcr").expect("target");
        assert_eq!(target.repository_for(source), "cloud/wist-field-api");
        assert_eq!(source.image(), "ghcr.io/dayu-sec/wist-field-api");
    }

    #[test]
    fn groups_parse_descriptions_and_backfill_source_groups() {
        let config = Config::parse_with(
            r#"
[[groups]]
name = " team-a "
description = " dayu-sec 的源 "

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"
group = "team-b"
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let team_a = config
            .groups
            .iter()
            .find(|group| group.name == "team-a")
            .expect("team-a");
        assert_eq!(team_a.description.as_deref(), Some("dayu-sec 的源"));
        let team_b = config
            .groups
            .iter()
            .find(|group| group.name == "team-b")
            .expect("team-b backfilled from source.group");
        assert_eq!(team_b.description, None);

        let err = Config::parse_with(
            r#"
[[groups]]
name = "team-a"

[[groups]]
name = "team-a"
description = "dup"
"#,
            &EnvDict::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate group"), "{err}");

        let err = Config::parse_with(
            r#"
[[groups]]
name = "   "
"#,
            &EnvDict::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("needs name"), "{err}");
    }

    fn with_storage(raw: &str) -> String {
        format!(
            r#"
[[storage]]
name = "tx-cos"
kind = "cos"
region = "ap-hongkong"
bucket = "github-1347593047"
prefix = "wist-hub"
secret_id = "AKIDtest"
secret_key = "secret"

{raw}
"#
        )
    }

    #[test]
    fn cos_storage_builds_the_documented_key() {
        let config = Config::parse_with(&with_storage(sample()), &EnvDict::new()).expect("config");
        let storage = config.storage("tx-cos").expect("storage");
        assert_eq!(
            storage.key("demo", "v1.2.3", "agent.tar.gz"),
            "wist-hub/demo/v1.2.3/agent.tar.gz"
        );
    }

    #[test]
    fn cos_storage_requires_credentials() {
        let raw = with_storage(sample()).replace("secret_key = \"secret\"\n", "");
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(
            err.to_string().contains("secret_id and secret_key"),
            "{err}"
        );
    }

    #[test]
    fn oss_storage_uses_the_same_credentials_and_key_layout() {
        let raw = with_storage(sample())
            .replace(r#"kind = "cos""#, r#"kind = "oss""#)
            .replace("name = \"tx-cos\"", "name = \"ali-oss\"");
        let config = Config::parse_with(&raw, &EnvDict::new()).expect("config");
        let storage = config.storage("ali-oss").expect("storage");
        assert_eq!(storage.kind, "oss");
        assert_eq!(
            storage.key("demo", "v1.2.3", "agent.tar.gz"),
            "wist-hub/demo/v1.2.3/agent.tar.gz"
        );
    }

    #[test]
    fn s3_storage_uses_the_same_credentials_and_key_layout() {
        let raw = with_storage(sample())
            .replace(r#"kind = "cos""#, r#"kind = "s3""#)
            .replace("name = \"tx-cos\"", "name = \"s3-binaries\"")
            .replace("region = \"ap-hongkong\"", "region = \"ap-east-1\"");
        let config = Config::parse_with(&raw, &EnvDict::new()).expect("config");
        let storage = config.storage("s3-binaries").expect("storage");
        assert_eq!(storage.kind, "s3");
        assert_eq!(
            storage.key("demo", "v1.2.3", "agent.tar.gz"),
            "wist-hub/demo/v1.2.3/agent.tar.gz"
        );
        assert_eq!(
            storage.public_endpoint(),
            "https://github-1347593047.s3.ap-east-1.amazonaws.com"
        );
    }

    #[test]
    fn public_endpoint_prefers_the_download_endpoint() {
        let raw = with_storage(sample())
            .replace(r#"kind = "cos""#, r#"kind = "s3""#)
            .replace(
                "secret_key = \"secret\"",
                "secret_key = \"secret\"\ndownload_endpoint = \"https://dl.example.com\"",
            );
        let config = Config::parse_with(&raw, &EnvDict::new()).expect("config");
        let storage = config.storage("tx-cos").expect("storage");
        assert_eq!(storage.public_endpoint(), "https://dl.example.com");
    }

    #[test]
    fn target_image_registry_can_differ_from_push_registry() {
        let raw = sample().replace(
            "namespace = \"cloud\"",
            "namespace = \"cloud\"\ndown_registry = \"pull.example.com\"",
        );
        let config = Config::parse_with(&raw, &EnvDict::new()).expect("config");
        let target = config.target("tcr").expect("target");
        assert_eq!(target.registry, "dy-sec.tencentcloudcr.com");
        assert_eq!(target.image_registry(), "pull.example.com");
    }

    #[test]
    fn an_unknown_storage_kind_is_rejected() {
        let raw = with_storage(sample()).replace(r#"kind = "cos""#, r#"kind = "gcs""#);
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(
            err.to_string().contains("supports cos, oss and s3"),
            "{err}"
        );
    }

    #[test]
    fn target_declares_docker_images_and_binary_packages_as_siblings() {
        let raw = r#"
[server]
token = "t"

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"

[[targets]]
name = "txc-cn"

[targets.docker_images]
push_registry = "push.example.com"
down_registry = "pull.example.com"
namespace = "cloud"

[targets.binary_packages]
kind = "s3"
endpoint = "https://s3.internal:9000"
download_endpoint = "https://dl.example.com"
region = "ap-east-1"
bucket = "wist-hub-binaries"
prefix = "wist-hub"
secret_id = "ak"
secret_key = "sk"
"#;
        let config = Config::parse_with(raw, &EnvDict::new()).expect("config");
        let target = config.target("txc-cn").expect("target");
        assert_eq!(target.registry, "push.example.com");
        assert_eq!(target.image_registry(), "pull.example.com");
        assert_eq!(target.namespace.as_deref(), Some("cloud"));
        let storage = config.storage("txc-cn").expect("binary packages storage");
        assert_eq!(storage.kind, "s3");
        assert_eq!(storage.public_endpoint(), "https://dl.example.com");
    }

    #[test]
    fn targets_overlay_file_is_merged_on_load() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-config-overlay-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let overlay = dir.join("wist-hub-ctrl.d");
        std::fs::create_dir_all(&overlay).expect("overlay dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "t"

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"
"#,
        )
        .expect("write main config");
        std::fs::write(
            overlay.join("targets.toml"),
            r#"
[[targets]]
name = "txc-cn"

[targets.docker_images]
registry = "push.example.com"
download_registry = "pull.example.com"
namespace = "cloud"

[targets.binary_packages]
kind = "s3"
endpoint = "https://s3.internal:9000"
download_endpoint = "https://dl.example.com"
region = "ap-east-1"
bucket = "wist-hub-binaries"
prefix = "wist-hub"
secret_id = "ak"
secret_key = "sk"
"#,
        )
        .expect("write targets overlay");

        let config = Config::load(&config_path).expect("load config");
        assert!(config.source("demo").is_some());
        let target = config.target("txc-cn").expect("target from overlay");
        assert_eq!(target.registry, "push.example.com");
        assert_eq!(target.image_registry(), "pull.example.com");
        let storage = config.storage("txc-cn").expect("binary packages storage");
        assert_eq!(storage.kind, "s3");
        assert_eq!(storage.public_endpoint(), "https://dl.example.com");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn target_binary_packages_can_be_declared_with_push_and_down_endpoints() {
        let raw = r#"
[server]
token = "t"

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"

[[targets]]
name = "txc-cn"
registry = "push.example.com"

[targets.binary_packages]
push_endpoint = "https://wist-hub-binaries.s3.ap-east-1.amazonaws.com/wist-hub"
down_endpoint = "https://dl.example.com/files"
secret_id = "ak"
secret_key = "sk"
"#;
        let config = Config::parse_with(raw, &EnvDict::new()).expect("config");
        let storage = config.storage("txc-cn").expect("storage");
        assert_eq!(storage.kind, "s3");
        assert_eq!(storage.region, "ap-east-1");
        assert_eq!(storage.bucket, "wist-hub-binaries");
        assert_eq!(storage.prefix, "wist-hub");
        assert_eq!(storage.public_endpoint(), "https://dl.example.com");
        assert_eq!(
            storage.download_key("wist-hub/demo/v1/a.tar.gz"),
            "files/demo/v1/a.tar.gz"
        );
        assert_eq!(storage.download_path_style, Some(false));
    }

    #[test]
    fn a_source_can_disable_images_for_binary_only_repos() {
        let config = Config::parse_with(
            r#"
[github]
token = "t"

[[storage]]
name = "binaries"
kind = "s3"
bucket = "b"
secret_id = "a"
secret_key = "b"

[[sources]]
component = "wist-agentd"
repository = "dayu-sec/wist-agentd"
images = false
releases = true
"#,
            &EnvDict::new(),
        )
        .expect("config");
        let source = config.source("wist-agentd").expect("source");
        assert!(!source.images);
        assert!(source.releases);
        assert_eq!(source.registry, "");
    }

    #[test]
    fn read_endpoint_may_point_to_another_bucket_and_region() {
        let raw = r#"
[[targets]]
name = "txc-cn"

[targets.docker_images]
push_registry = "dy-sec.tencentcloudcr.com"

[targets.binary_packages]
push_endpoint = "github-1347593047.cos.ap-hongkong.myqcloud.com/wist-hub"
down_endpoint = "https://wist-1347593047.cos.ap-guangzhou.myqcloud.com/wist-hub"
secret_id = "ak"
secret_key = "sk"
"#;
        let config = Config::parse_with(raw, &EnvDict::new()).expect("config");
        let storage = config.storage("txc-cn").expect("storage");
        assert_eq!(storage.kind, "cos");
        assert_eq!(storage.region, "ap-hongkong");
        assert_eq!(storage.bucket, "github-1347593047");
        assert_eq!(storage.prefix, "wist-hub");
        assert_eq!(storage.read_bucket(), "wist-1347593047");
        assert_eq!(storage.read_region(), "ap-guangzhou");
        assert_eq!(
            storage.public_endpoint(),
            "https://wist-1347593047.cos.ap-guangzhou.myqcloud.com"
        );
        assert_eq!(
            storage.download_key("wist-hub/demo/v1/a.tar.gz"),
            "wist-hub/demo/v1/a.tar.gz"
        );
    }

    #[test]
    fn object_storage_urls_derive_provider_bucket_and_region() {
        let cases = [
            (
                "https://wist-1347593047.cos.ap-guangzhou.myqcloud.com/wist-hub",
                "cos",
                "ap-guangzhou",
                "wist-1347593047",
                "https://wist-1347593047.cos.ap-guangzhou.myqcloud.com",
            ),
            (
                "https://wist-hub-artifacts.oss-cn-hongkong.aliyuncs.com/wist-hub",
                "oss",
                "cn-hongkong",
                "wist-hub-artifacts",
                "https://wist-hub-artifacts.oss-cn-hongkong.aliyuncs.com",
            ),
            (
                "https://minio.example.com/wist-hub-binaries/wist-hub",
                "s3",
                "us-east-1",
                "wist-hub-binaries",
                "https://minio.example.com",
            ),
        ];
        for (url, kind, region, bucket, endpoint) in cases {
            let raw = format!(
                r#"
[[targets]]
name = "t"
registry = "push.example.com"

[targets.binary_packages]
push_endpoint = "{url}"
secret_id = "ak"
secret_key = "sk"
"#
            );
            let config = Config::parse_with(&raw, &EnvDict::new()).expect(url);
            let storage = config.storage("t").expect("storage");
            assert_eq!(storage.kind, kind, "{url}");
            assert_eq!(storage.region, region, "{url}");
            assert_eq!(storage.bucket, bucket, "{url}");
            assert_eq!(storage.prefix, "wist-hub", "{url}");
            assert_eq!(storage.public_endpoint(), endpoint, "{url}");
        }
    }

    #[test]
    fn target_storage_is_named_after_the_target() {
        let raw = r#"
[server]
token = "t"

[github]
token = "ghp_test"

[[sources]]
component = "demo"
registry = "ghcr.io"
repository = "dayu-sec/demo"
releases = true
storage = ["txc"]

[[targets]]
name = "txc"
registry = "example.invalid"
username = "u"
password = "p"

[targets.storage]
kind = "cos"
region = "ap-guangzhou"
bucket = "wist-1347593047"
prefix = "wist-hub"
secret_id = "ak"
secret_key = "sk"
"#;
        let config = Config::parse_with(raw, &EnvDict::new()).expect("config");
        let storage = config.storage("txc").expect("target storage");
        assert_eq!(storage.kind, "cos");
        assert_eq!(storage.bucket, "wist-1347593047");
        assert_eq!(config.storages().count(), 1);
        assert_eq!(
            storage.public_endpoint(),
            "https://wist-1347593047.cos.ap-guangzhou.myqcloud.com"
        );
    }

    #[test]
    fn a_target_storage_name_cannot_collide_with_a_global_storage() {
        let raw = r#"
[server]
token = "t"

[[storage]]
name = "txc"
kind = "cos"
region = "ap-guangzhou"
bucket = "b"
secret_id = "ak"
secret_key = "sk"

[[targets]]
name = "txc"
registry = "example.invalid"

[targets.storage]
kind = "cos"
region = "ap-guangzhou"
bucket = "b2"
secret_id = "ak"
secret_key = "sk"
"#;
        let err = Config::parse_with(raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("duplicate storage txc"), "{err}");
    }

    #[test]
    fn releases_require_a_github_token() {
        let raw = with_storage(sample()).replace(
            "repository = \"dayu-sec/wist-field-api\"",
            "repository = \"dayu-sec/wist-field-api\"\nreleases = true",
        );
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("[github] token"), "{err}");
    }

    #[test]
    fn a_source_cannot_reference_an_unknown_storage() {
        let raw = with_storage(sample()).replace(
            "repository = \"dayu-sec/wist-field-api\"",
            "repository = \"dayu-sec/wist-field-api\"\nreleases = true\nstorage = [\"nope\"]",
        );
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("unknown storage nope"), "{err}");
    }

    #[test]
    fn a_missing_secret_is_named() {
        let err = Config::parse_with("token = \"${SEC_WIST_HUB_TEST_MISSING}\"", &EnvDict::new())
            .unwrap_err();
        assert!(err.to_string().contains("SEC_WIST_HUB_TEST_MISSING"));
    }

    /// 密钥文件的键（orion 统一成 `SEC_` 前缀、全大写）能被 `${...}` 展开。
    #[test]
    fn secrets_can_come_from_the_sec_dict() {
        let mut dict = EnvDict::new();
        dict.insert("SEC_TCR_PASSWORD", ValueType::from("s3cret"));
        let raw = sample().replace("password = \"p\"", "password = \"${SEC_TCR_PASSWORD}\"");
        let config = Config::parse_with(&raw, &dict).expect("config");
        assert_eq!(
            config.target("tcr").expect("target").password.as_deref(),
            Some("s3cret")
        );
    }

    /// 密钥文件：键会被 orion 规范成 `SEC_` 前缀 + 全大写，配置里用 `${SEC_...}` 引用。
    #[test]
    fn a_secret_file_is_loaded_and_keys_are_normalized() {
        let dir = std::env::temp_dir().join(format!("wist-hub-sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sec-value.yml");
        std::fs::write(&path, "tcr_password: from-file\n").expect("write");
        let dict = load_sec_file(&path).expect("load");
        let raw = sample().replace("password = \"p\"", "password = \"${SEC_TCR_PASSWORD}\"");
        let config = Config::parse_with(&raw, &dict).expect("config");
        assert_eq!(
            config.target("tcr").expect("target").password.as_deref(),
            Some("from-file")
        );
        std::fs::remove_file(&path).ok();
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn insecure_and_ca_file_are_mutually_exclusive() {
        let raw = sample().replace(
            r#"namespace = "cloud""#,
            "namespace = \"cloud\"\ninsecure = true\nca_file = \"/tmp/ca.pem\"",
        );
        assert!(Config::parse_with(&raw, &EnvDict::new()).is_err());
    }

    #[test]
    fn duplicate_targets_are_rejected() {
        let raw = format!(
            "{}\n{}",
            sample(),
            r#"
[[targets]]
name = "tcr"
registry = "other.example"
"#
        );
        assert!(Config::parse_with(&raw, &EnvDict::new()).is_err());
    }
}

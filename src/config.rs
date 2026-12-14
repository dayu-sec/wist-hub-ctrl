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
/// 角色决定哪个面可用，`resources.components` 决定能拿哪些组件。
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

/// 一个对象存储端点（P1：腾讯 COS / 阿里 OSS）。
///
/// 推荐作为 target 的子表使用：`[targets.storage]`，名称自动取 target 名；
/// 顶层 `[[storage]]` 保留为全局/兼容写法。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Storage {
    /// 顶层存储必填；target 子表可省略（归一化时取 target 名）。
    #[serde(default)]
    pub name: String,
    /// `cos` / `oss`（P1）。
    pub kind: String,
    pub region: String,
    pub bucket: String,
    /// 对象 key 前缀；空 = 直接 `<component>/<version>/<file>`。
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub secret_id: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    /// 测试 / 私有化用：替代 `https://<bucket>.cos.<region>.myqcloud.com`。
    #[serde(default)]
    pub endpoint: Option<String>,
}

impl Storage {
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
    pub fn public_endpoint(&self) -> String {
        if let Some(endpoint) = self
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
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

/// 一个可被分发的组件（= 源镜像仓库）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Source {
    /// 组件名 = 目标仓库最后一段的来源，也 CLI 里 `--component` 的取值。
    pub component: String,
    /// `ghcr.io`
    pub registry: String,
    /// `dayu-sec/wist-field-api`
    pub repository: String,
    /// 私有包的凭据（Basic）。公开包可以省略。
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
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

/// 一个分发目标（一朵云 / 一个私有 Harbor）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Target {
    pub name: String,
    /// `dy-sec.tencentcloudcr.com`
    pub registry: String,
    /// `cloud`（TCR）/ `<project>`（Harbor）；留空表示目标仓库名与源相同。
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 该云配套的对象存储（腾讯 S3 = COS，阿里 S3 = OSS）。
    #[serde(default)]
    pub storage: Option<Storage>,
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

fn default_concurrency() -> usize {
    4
}

impl Target {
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
    /// 除了主配置，还会合并主配置同级的 `<配置名>.d/*.toml`（运行期新增的源）。
    /// 覆盖层只接受 `[[sources]]`：它是 `wist-hub-web` 写出来的，不碰主配置、
    /// 不把凭据写进主文件。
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
            files.sort();
            for file in files {
                let raw = std::fs::read_to_string(&file)
                    .map_err(|err| anyhow::anyhow!("read {}: {err}", file.display()))?;
                let fragment = Self::parse_raw(&raw, &dict)
                    .map_err(|err| anyhow::anyhow!("overlay source {}: {err}", file.display()))?;
                config.sources.extend(fragment.sources);
            }
        }

        config.normalize();
        config.validate()?;
        Ok(config)
    }

    /// 用给定字典展开并解析（测试，以及「配置内容来自别处」的场景）。
    pub fn parse_with(raw: &str, dict: &EnvDict) -> anyhow::Result<Self> {
        let mut config = Self::parse_raw(raw, dict)?;
        config.normalize();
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

    /// 归一化：target 子存储的 name 固定取 target 名。
    fn normalize(&mut self) {
        for target in &mut self.targets {
            if let Some(storage) = &mut target.storage {
                storage.name = target.name.clone();
            }
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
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
            if let Some(storage) = &target.storage {
                if target.name.trim().is_empty() || storage.kind.trim().is_empty() {
                    anyhow::bail!("target storage needs target name and kind");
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
                || source.registry.trim().is_empty()
                || source.repository.trim().is_empty()
            {
                anyhow::bail!("[[sources]] needs component, registry and repository");
            }
            if !components.insert(source.component.clone()) {
                anyhow::bail!("duplicate component {}", source.component);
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
                    .filter_map(|target| target.storage.as_ref())
                    .find(|storage| storage.name == name)
            })
    }

    /// 所有对象存储：顶层 `[[storage]]` + 各 target 的 `[targets.storage]`。
    pub fn storages(&self) -> impl Iterator<Item = &Storage> {
        self.storage.iter().chain(
            self.targets
                .iter()
                .filter_map(|target| target.storage.as_ref()),
        )
    }

    fn validate_storage(storage: &Storage) -> anyhow::Result<()> {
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
            other => anyhow::bail!(
                "storage {}: unsupported kind {other} (P1 supports cos and oss)",
                storage.name
            ),
        }
        Ok(())
    }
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
    }

    #[test]
    fn target_repository_is_namespace_plus_leaf() {
        let config = Config::parse_with(sample(), &EnvDict::new()).expect("config");
        let source = config.source("wist-field-api").expect("source");
        let target = config.target("tcr").expect("target");
        assert_eq!(target.repository_for(source), "cloud/wist-field-api");
        assert_eq!(source.image(), "ghcr.io/dayu-sec/wist-field-api");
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
    fn an_unknown_storage_kind_is_rejected() {
        let raw = with_storage(sample()).replace(r#"kind = "cos""#, r#"kind = "s3""#);
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("P1 supports cos and oss"), "{err}");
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

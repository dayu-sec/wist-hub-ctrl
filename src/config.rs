//! 配置：源（allowlist）、目标（多云 registry）、账本、管理面。
//!
//! 三条纪律（与设计稿 §4/§9 对应）：
//!
//! 1. **源是白名单**：只有 `[[sources]]` 里登记过的组件能被分发，传别的直接 400；
//! 2. **凭据只从密钥文件/环境来**：与 `wist-evidence` / `wist-center` 同一套口径 ——
//!    `${SEC_XXX}` 先查 `WARP_HUB_SEC_FILE` 指向的 YAML（缺省 `~/.galaxy/sec_value.yml`），
//!    再用进程环境变量覆盖；展开后仍含占位符就报错（fail-closed，绝不把 `${...}` 当字面值用）；
//! 3. **目标命名空间显式**：`namespace` + 源仓库的最后一段（`dayu-sec/wist-field-api`
//!    → `<namespace>/wist-field-api`），不靠猜前缀。

use std::collections::BTreeSet;
use std::path::Path;

use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};

/// 密钥文件路径的环境变量名（与 `WIST_EVIDENCE_SEC_FILE` 同一个用法）。
const SEC_FILE_ENV: &str = "WARP_HUB_SEC_FILE";

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub ledger: LedgerConfig,
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub targets: Vec<Target>,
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
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| anyhow::anyhow!("read config {}: {err}", path.display()))?;
        let dict = secret_dict()?;
        Self::parse_with(&raw, &dict)
    }

    /// 用给定字典展开并解析（测试，以及「配置内容来自别处」的场景）。
    pub fn parse_with(raw: &str, dict: &EnvDict) -> anyhow::Result<Self> {
        let expanded: String = raw.to_string().env_eval(dict);
        if expanded.needs_env_eval() {
            anyhow::bail!(
                "unresolved variable(s) in config: {}",
                expanded.list_env_vars().join(", ")
            );
        }
        let config: Config =
            toml::from_str(&expanded).map_err(|err| anyhow::anyhow!("parse config: {err}"))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let mut components = BTreeSet::new();
        for source in &self.sources {
            if source.component.trim().is_empty() || source.repository.trim().is_empty() {
                anyhow::bail!("[[sources]] needs component and repository");
            }
            if !components.insert(source.component.clone()) {
                anyhow::bail!("duplicate component {}", source.component);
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
        Ok(())
    }

    pub fn source(&self, component: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.component == component)
    }

    pub fn target(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }
}

/// 密钥字典：先读密钥文件，再用进程环境变量覆盖（环境优先，与 evidence 同口径）。
///
/// 没配 `WARP_HUB_SEC_FILE` 时走 orion 的默认落点（`~/.galaxy/sec_value.yml`）；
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
    fn target_repository_is_namespace_plus_leaf() {
        let config = Config::parse_with(sample(), &EnvDict::new()).expect("config");
        let source = config.source("wist-field-api").expect("source");
        let target = config.target("tcr").expect("target");
        assert_eq!(target.repository_for(source), "cloud/wist-field-api");
        assert_eq!(source.image(), "ghcr.io/dayu-sec/wist-field-api");
    }

    #[test]
    fn a_missing_secret_is_named() {
        let err = Config::parse_with("token = \"${SEC_WARP_HUB_TEST_MISSING}\"", &EnvDict::new())
            .unwrap_err();
        assert!(err.to_string().contains("SEC_WARP_HUB_TEST_MISSING"));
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
        let dir = std::env::temp_dir().join(format!("warp-hub-sec-{}", std::process::id()));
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

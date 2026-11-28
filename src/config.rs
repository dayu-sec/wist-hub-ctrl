//! 配置：源（allowlist）、目标（多云 registry）、账本、管理面。
//!
//! 三条纪律（与设计稿 §4/§9 对应）：
//!
//! 1. **源是白名单**：只有 `[[sources]]` 里登记过的组件能被分发，传别的直接 400；
//! 2. **凭据只从环境/密钥文件来**：配置里写 `${VAR}`，加载期展开；变量缺失直接报错
//!    （空凭据导致的 401 比「变量名拼错」难查得多）；
//! 3. **目标命名空间显式**：`namespace` + 源仓库的最后一段（`dayu-sec/wist-field-api`
//!    → `<namespace>/wist-field-api`），不靠猜前缀。

use std::collections::BTreeSet;
use std::path::Path;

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
    /// 读文件 + 展开 `${VAR}` + 解析。
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| anyhow::anyhow!("read config {}: {err}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let expanded = expand_env(raw)?;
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

/// 把 `${VAR}` 换成环境变量；未定义就报错并点名。
///
/// 不做 `$${}` 转义：配置里没有需要字面 `${` 的地方，少一个可选项少一种配置事故。
pub fn expand_env(input: &str) -> anyhow::Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            anyhow::bail!(
                "unterminated ${{…}} near: {}",
                &rest[start..start + 20.min(rest.len())]
            );
        };
        let name = &after[..end];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            anyhow::bail!("invalid environment variable name: ${{{name}}}");
        }
        let value = std::env::var(name)
            .map_err(|_| anyhow::anyhow!("environment variable {name} is not set"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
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
        let config = Config::parse(sample()).expect("config");
        let source = config.source("wist-field-api").expect("source");
        let target = config.target("tcr").expect("target");
        assert_eq!(target.repository_for(source), "cloud/wist-field-api");
        assert_eq!(source.image(), "ghcr.io/dayu-sec/wist-field-api");
    }

    #[test]
    fn a_missing_environment_variable_is_named() {
        let err = expand_env("token = ${WARP_HUB_TEST_MISSING_VAR}").unwrap_err();
        assert!(err.to_string().contains("WARP_HUB_TEST_MISSING_VAR"));
    }

    #[test]
    fn insecure_and_ca_file_are_mutually_exclusive() {
        let raw = sample().replace(
            r#"namespace = "cloud""#,
            "namespace = \"cloud\"\ninsecure = true\nca_file = \"/tmp/ca.pem\"",
        );
        assert!(Config::parse(&raw).is_err());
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
        assert!(Config::parse(&raw).is_err());
    }
}

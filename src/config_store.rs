//! 运行期配置：内存快照 + 覆盖层持久化。
//!
//! 为什么要可写：`wist-hub-web` 的「添加源」不能只改内存 —— 进程重启就丢了。
//! 但直接改写主配置也不合适（主文件可能由部署工具管理、含 `${SEC_…}` 引用）。
//!
//! 所以写 **`<配置名>.d/<component>.toml`** 覆盖层（主配置同级目录）：
//!
//! - 一个源一个文件，新增/删除都是文件级操作；
//! - `Config::load` 启动时把它合并回来（同一覆盖层也承载现场的 `targets.toml` 数据文件）；
//! - 文件权限 0600（里面可能有人手写的凭据引用）。
//!
//! 写盘成功之后才替换内存快照：校验失败 / IO 失败时，运行中的配置不变。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::config::{Config, Source, SourceGroup, overlay_dir};

#[derive(Debug)]
pub enum SourceAddError {
    /// 来源不存在。
    NotFound(String),
    /// 组件名已存在。
    Conflict(String),
    /// 字段不合法 / 引用不存在的 storage 等。
    Invalid(String),
    /// 覆盖层写盘失败。
    Persist(String),
}

impl std::fmt::Display for SourceAddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message)
            | Self::Conflict(message)
            | Self::Invalid(message)
            | Self::Persist(message) => {
                write!(f, "{message}")
            }
        }
    }
}

impl std::error::Error for SourceAddError {}

pub struct ConfigStore {
    /// 主配置路径；`None` = 纯内存（测试）。
    path: Option<PathBuf>,
    current: RwLock<Arc<Config>>,
}

impl ConfigStore {
    pub fn new(path: PathBuf, config: Config) -> Self {
        Self {
            path: Some(path),
            current: RwLock::new(Arc::new(config)),
        }
    }

    /// 测试用：不落盘。
    pub fn in_memory(config: Config) -> Self {
        Self {
            path: None,
            current: RwLock::new(Arc::new(config)),
        }
    }

    pub fn current(&self) -> Arc<Config> {
        self.current.read().expect("config store poisoned").clone()
    }

    /// 新增一个源：校验 → 写覆盖层 → 替换内存快照。
    pub fn add_source(&self, source: Source) -> Result<Arc<Config>, SourceAddError> {
        validate_component_name(&source.component)?;
        let mut guard = self.current.write().expect("config store poisoned");
        let config = (**guard).clone();
        if config.source(&source.component).is_some() {
            return Err(SourceAddError::Conflict(format!(
                "component {} already exists",
                source.component
            )));
        }
        let next = config
            .with_added_source(source.clone())
            .map_err(|err| SourceAddError::Invalid(err.to_string()))?;

        if let Some(path) = &self.path {
            persist_source(path, &source)
                .map_err(|err| SourceAddError::Persist(format!("write overlay: {err}")))?;
        }

        let next = Arc::new(next);
        *guard = next.clone();
        Ok(next)
    }

    /// 修改已有源：校验 → 写覆盖层（`<component>.toml`）→ 替换内存快照。
    ///
    /// 允许重命名：按 `original_component` 找到原源，若新名字变化则给旧名字写
    /// tombstone，避免重启后主配置 / `sources.toml` 里的旧源又冒出来。
    pub fn update_source(
        &self,
        original_component: &str,
        source: Source,
    ) -> Result<Arc<Config>, SourceAddError> {
        validate_component_name(&source.component)?;
        let mut guard = self.current.write().expect("config store poisoned");
        let config = (**guard).clone();
        if config.source(original_component).is_none() {
            return Err(SourceAddError::NotFound(format!(
                "component {original_component} does not exist"
            )));
        }
        if original_component != source.component && config.source(&source.component).is_some() {
            return Err(SourceAddError::Conflict(format!(
                "component {} already exists",
                source.component
            )));
        }
        let next = config
            .with_updated_source(original_component, source.clone())
            .map_err(|err| SourceAddError::Invalid(err.to_string()))?;

        if let Some(path) = &self.path {
            persist_update(path, original_component, &source)
                .map_err(|err| SourceAddError::Persist(format!("write overlay: {err}")))?;
        }

        let next = Arc::new(next);
        *guard = next.clone();
        Ok(next)
    }

    /// 新建一个源分组：校验 → 写 `groups.toml` → 替换内存快照。
    pub fn add_group(&self, name: &str, description: &str) -> Result<Arc<Config>, SourceAddError> {
        let name = name.trim();
        validate_group_name(name)?;
        let mut guard = self.current.write().expect("config store poisoned");
        let config = (**guard).clone();
        if config.groups.iter().any(|group| group.name == name) {
            return Err(SourceAddError::Conflict(format!(
                "group {name} already exists"
            )));
        }
        let next = config
            .with_added_group(name, description)
            .map_err(|err| SourceAddError::Invalid(err.to_string()))?;

        if let Some(path) = &self.path {
            persist_groups(path, &next.groups)
                .map_err(|err| SourceAddError::Persist(format!("write overlay: {err}")))?;
        }

        let next = Arc::new(next);
        *guard = next.clone();
        Ok(next)
    }

    /// 修改已有分组的说明（空串 = 清除）。
    pub fn update_group_description(
        &self,
        name: &str,
        description: &str,
    ) -> Result<Arc<Config>, SourceAddError> {
        let name = name.trim();
        validate_group_name(name)?;
        let mut guard = self.current.write().expect("config store poisoned");
        let config = (**guard).clone();
        if !config.groups.iter().any(|group| group.name == name) {
            return Err(SourceAddError::NotFound(format!(
                "group {name} does not exist"
            )));
        }
        let next = config
            .with_updated_group_description(name, description)
            .map_err(|err| SourceAddError::Invalid(err.to_string()))?;

        if let Some(path) = &self.path {
            persist_groups(path, &next.groups)
                .map_err(|err| SourceAddError::Persist(format!("write overlay: {err}")))?;
        }

        let next = Arc::new(next);
        *guard = next.clone();
        Ok(next)
    }

    /// 删除已有源：校验 → 写 tombstone（`removed_sources`）→ 替换内存快照。
    pub fn remove_source(&self, component: &str) -> Result<Arc<Config>, SourceAddError> {
        validate_component_name(component)?;
        let mut guard = self.current.write().expect("config store poisoned");
        let config = (**guard).clone();
        if config.source(component).is_none() {
            return Err(SourceAddError::NotFound(format!(
                "component {component} does not exist"
            )));
        }
        let next = config
            .with_removed_source(component)
            .map_err(|err| SourceAddError::Invalid(err.to_string()))?;

        if let Some(path) = &self.path {
            persist_removed_source(path, component)
                .map_err(|err| SourceAddError::Persist(format!("write overlay: {err}")))?;
        }

        let next = Arc::new(next);
        *guard = next.clone();
        Ok(next)
    }
}

fn validate_component_name(name: &str) -> Result<(), SourceAddError> {
    if name.is_empty() || name.len() > 128 {
        return Err(SourceAddError::Invalid(
            "component must be 1..=128 characters".to_string(),
        ));
    }
    if name.starts_with('.') || name == "." || name == ".." {
        return Err(SourceAddError::Invalid(
            "component cannot start with '.' or be a path segment".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(SourceAddError::Invalid(
            "component may only contain ASCII letters, digits, '-', '_' and '.'".to_string(),
        ));
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "sources" | "targets" | "groups"
    ) {
        return Err(SourceAddError::Invalid(format!(
            "component {name} is reserved for overlay data files"
        )));
    }
    Ok(())
}

fn validate_group_name(name: &str) -> Result<(), SourceAddError> {
    if name.is_empty() || name.chars().count() > 64 {
        return Err(SourceAddError::Invalid(
            "group name must be 1..=64 characters".to_string(),
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(SourceAddError::Invalid(
            "group name cannot contain control characters".to_string(),
        ));
    }
    Ok(())
}

fn persist_groups(config_path: &Path, groups: &[SourceGroup]) -> std::io::Result<()> {
    let dir = overlay_dir(config_path);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join("groups.toml");
    let tmp = dir.join(".groups.toml.tmp");
    let fragment = GroupsFragment {
        groups: groups
            .iter()
            .map(|group| GroupRecord {
                name: &group.name,
                description: group.description.as_deref().unwrap_or(""),
            })
            .collect(),
    };
    let text = toml::to_string(&fragment).map_err(std::io::Error::other)?;
    write_secure(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, &file)?;
    Ok(())
}

fn persist_update(
    config_path: &Path,
    original_component: &str,
    source: &Source,
) -> std::io::Result<()> {
    persist_source(config_path, source)?;
    if original_component != source.component {
        persist_removed_source(config_path, original_component)?;
    }
    Ok(())
}

fn persist_source(config_path: &Path, source: &Source) -> std::io::Result<()> {
    let dir = overlay_dir(config_path);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("{}.toml", source.component));
    let tmp = dir.join(format!(".{}.toml.tmp", source.component));

    let fragment = SourceFragment {
        sources: vec![SourceRecord {
            component: &source.component,
            group: source.group.as_deref(),
            registry: &source.registry,
            repository: &source.repository,
            username: source.username.as_deref(),
            password: source.password.as_deref(),
            images: source.images,
            releases: source.releases,
            storage: source.storage.as_deref(),
        }],
    };
    let text = toml::to_string(&fragment).map_err(std::io::Error::other)?;
    write_secure(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, &file)?;
    Ok(())
}

/// 重命名源时为旧名字落 tombstone；加载覆盖层时按 `removed_sources` 过滤掉旧项。
fn persist_removed_source(config_path: &Path, component: &str) -> std::io::Result<()> {
    let dir = overlay_dir(config_path);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("{component}.toml"));
    let tmp = dir.join(format!(".{component}.toml.tmp"));
    let fragment = RemovedSourcesFragment {
        removed_sources: vec![component],
    };
    let text = toml::to_string(&fragment).map_err(std::io::Error::other)?;
    write_secure(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, &file)?;
    Ok(())
}

#[cfg(unix)]
fn write_secure(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)
}

#[cfg(not(unix))]
fn write_secure(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}

#[derive(serde::Serialize)]
struct SourceFragment<'a> {
    sources: Vec<SourceRecord<'a>>,
}

#[derive(serde::Serialize)]
struct GroupsFragment<'a> {
    groups: Vec<GroupRecord<'a>>,
}

#[derive(serde::Serialize)]
struct GroupRecord<'a> {
    name: &'a str,
    description: &'a str,
}

#[derive(serde::Serialize)]
struct RemovedSourcesFragment<'a> {
    removed_sources: Vec<&'a str>,
}

#[derive(serde::Serialize)]
struct SourceRecord<'a> {
    component: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    registry: &'a str,
    repository: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
    images: bool,
    #[serde(skip_serializing_if = "is_false")]
    releases: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage: Option<&'a [String]>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use orion_variate::vars::EnvDict;

    fn base_config() -> Config {
        Config::parse_with(
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
            &EnvDict::new(),
        )
        .expect("config")
    }

    fn source(component: &str) -> Source {
        Source {
            component: component.to_string(),
            group: None,
            registry: "ghcr.io".to_string(),
            repository: format!("dayu-sec/{component}"),
            username: None,
            password: None,
            images: true,
            releases: false,
            storage: None,
        }
    }

    #[test]
    fn a_new_source_is_visible_immediately_and_reloaded_from_the_overlay() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        )
        .expect("write config");

        let store = ConfigStore::new(config_path.clone(), base_config());
        store.add_source(source("added")).expect("add source");
        assert!(store.current().source("added").is_some());

        let overlay = overlay_dir(&config_path).join("added.toml");
        assert!(
            overlay.is_file(),
            "overlay file missing: {}",
            overlay.display()
        );
        let text = std::fs::read_to_string(&overlay).expect("read overlay");
        assert!(text.contains("[[sources]]"), "{text}");
        assert!(text.contains("component = \"added\""), "{text}");

        let reloaded = Config::load(&config_path).expect("reload config");
        assert!(reloaded.source("added").is_some());
        assert!(reloaded.source("existing").is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn groups_overlay_merges_descriptions_and_legacy_files_keep_main_description() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-groups-merge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[groups]]
name = "declared"
description = "main description"
"#,
        )
        .expect("write config");
        let overlay = overlay_dir(&config_path);
        std::fs::create_dir_all(&overlay).expect("overlay dir");

        // 旧版 groups.toml（没有 description 字段）不应清掉主配置里的说明。
        std::fs::write(
            overlay.join("groups.toml"),
            r#"
[[groups]]
name = "declared"

[[groups]]
name = "team-b"
"#,
        )
        .expect("write legacy overlay");
        let loaded = Config::load(&config_path).expect("load legacy overlay");
        let declared = loaded
            .groups
            .iter()
            .find(|group| group.name == "declared")
            .expect("declared");
        assert_eq!(declared.description.as_deref(), Some("main description"));
        let team_b = loaded
            .groups
            .iter()
            .find(|group| group.name == "team-b")
            .expect("team-b");
        assert_eq!(team_b.description, None);

        // 显式写空说明可以清掉主配置说明。
        std::fs::write(
            overlay.join("groups.toml"),
            r#"
[[groups]]
name = "declared"
description = ""
"#,
        )
        .expect("write cleared overlay");
        let loaded = Config::load(&config_path).expect("load cleared overlay");
        let declared = loaded
            .groups
            .iter()
            .find(|group| group.name == "declared")
            .expect("declared");
        assert_eq!(declared.description, None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adding_a_group_persists_an_empty_group_and_rejects_duplicates() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-groups-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[groups]]
name = "declared"
"#,
        )
        .expect("write config");

        let loaded = Config::load(&config_path).expect("config with groups");
        let store = ConfigStore::new(config_path.clone(), loaded);
        let config = store
            .add_group(" team-a ", " dayu-sec 的源 ")
            .expect("add group");
        let team_a = config
            .groups
            .iter()
            .find(|group| group.name == "team-a")
            .expect("team-a");
        assert_eq!(team_a.description.as_deref(), Some("dayu-sec 的源"));

        let overlay = overlay_dir(&config_path).join("groups.toml");
        let text = std::fs::read_to_string(&overlay).expect("read groups overlay");
        assert!(text.contains("name = \"team-a\""), "{text}");
        assert!(text.contains("description = \"dayu-sec 的源\""), "{text}");

        let reloaded = Config::load(&config_path).expect("reload config");
        let team_a = reloaded
            .groups
            .iter()
            .find(|group| group.name == "team-a")
            .expect("empty group should survive reload");
        assert_eq!(team_a.description.as_deref(), Some("dayu-sec 的源"));
        // 主配置已声明的分组与 groups.toml 重复时不应当成重复分组报错。
        assert!(reloaded.groups.iter().any(|group| group.name == "declared"));

        let updated = store
            .update_group_description("team-a", "更新后的说明")
            .expect("update description");
        let team_a = updated
            .groups
            .iter()
            .find(|group| group.name == "team-a")
            .expect("team-a");
        assert_eq!(team_a.description.as_deref(), Some("更新后的说明"));

        let cleared = store
            .update_group_description("team-a", "   ")
            .expect("clear description");
        let team_a = cleared
            .groups
            .iter()
            .find(|group| group.name == "team-a")
            .expect("team-a");
        assert_eq!(team_a.description, None);
        let reloaded = Config::load(&config_path).expect("reload cleared");
        assert_eq!(
            reloaded
                .groups
                .iter()
                .find(|group| group.name == "team-a")
                .and_then(|group| group.description.clone()),
            None
        );

        let err = store.add_group("team-a", "").expect_err("duplicate group");
        assert!(matches!(err, SourceAddError::Conflict(_)), "{err:?}");
        let err = store.add_group("   ", "").expect_err("blank group");
        assert!(matches!(err, SourceAddError::Invalid(_)), "{err:?}");
        assert!(matches!(
            store
                .update_group_description("missing", "x")
                .expect_err("missing group"),
            SourceAddError::NotFound(_)
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn updating_a_source_is_visible_and_reloaded_from_the_overlay() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-update-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"
"#,
        )
        .expect("write config");

        let store = ConfigStore::new(config_path.clone(), base_config());
        store.add_group("team-a", "").expect("add group");
        let mut updated = source("existing");
        updated.images = false;
        updated.group = Some("team-a".to_string());
        store
            .update_source("existing", updated)
            .expect("update source");
        let current = store.current();
        assert!(!current.source("existing").expect("source").images);

        let reloaded = Config::load(&config_path).expect("reload config");
        let source = reloaded.source("existing").expect("source");
        assert!(!source.images);
        assert_eq!(source.group.as_deref(), Some("team-a"));
        let overlay = std::fs::read_to_string(overlay_dir(&config_path).join("existing.toml"))
            .expect("read overlay");
        assert!(overlay.contains("group = \"team-a\""), "{overlay}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn renaming_a_source_persists_new_name_and_hides_the_old_one() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-rename-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        )
        .expect("write config");

        let store = ConfigStore::new(config_path.clone(), base_config());
        let renamed = source("renamed");
        store
            .update_source("existing", renamed)
            .expect("rename source");
        let current = store.current();
        assert!(current.source("existing").is_none());
        assert_eq!(
            current.source("renamed").expect("renamed").repository,
            "dayu-sec/renamed"
        );

        let tombstone = std::fs::read_to_string(overlay_dir(&config_path).join("existing.toml"))
            .expect("read tombstone");
        assert!(tombstone.contains("removed_sources"), "{tombstone}");
        assert!(tombstone.contains("existing"), "{tombstone}");

        let reloaded = Config::load(&config_path).expect("reload config");
        assert!(reloaded.source("existing").is_none());
        assert!(reloaded.source("renamed").is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn removing_a_source_persists_a_tombstone_and_hides_it_on_reload() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-remove-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        )
        .expect("write config");

        let store = ConfigStore::new(config_path.clone(), base_config());
        store.remove_source("existing").expect("remove source");
        assert!(store.current().source("existing").is_none());

        let tombstone = std::fs::read_to_string(overlay_dir(&config_path).join("existing.toml"))
            .expect("read tombstone");
        assert!(tombstone.contains("removed_sources"), "{tombstone}");

        let reloaded = Config::load(&config_path).expect("reload config");
        assert!(reloaded.source("existing").is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_removed_runtime_source_stays_hidden_after_reload_and_can_be_added_again() {
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-store-remove-runtime-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let config_path = dir.join("wist-hub-ctrl.toml");
        std::fs::write(
            &config_path,
            r#"
[server]
token = "test-token"

[[sources]]
component = "existing"
registry = "ghcr.io"
repository = "dayu-sec/existing"

[[targets]]
name = "tcr"
registry = "example.invalid"
namespace = "cloud"
"#,
        )
        .expect("write config");

        let store = ConfigStore::new(config_path.clone(), base_config());
        store.add_source(source("added")).expect("add source");
        store.remove_source("added").expect("remove runtime source");
        assert!(store.current().source("added").is_none());
        assert!(store.current().source("existing").is_some());

        // 删除覆盖层里新增的源会覆盖掉同名的 `[[sources]]` 文件，重启后不会再冒出来。
        let reloaded = Config::load(&config_path).expect("reload config");
        assert!(reloaded.source("added").is_none());
        assert!(reloaded.source("existing").is_some());

        // 重新添加同名源时覆盖 tombstone，重启后恢复可见。
        let mut readded = source("added");
        readded.repository = "dayu-sec/added-v2".to_string();
        store.add_source(readded).expect("re-add source");
        let reloaded = Config::load(&config_path).expect("reload config");
        let added = reloaded.source("added").expect("re-added source");
        assert_eq!(added.repository, "dayu-sec/added-v2");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn removing_an_unknown_or_unsafe_source_is_rejected() {
        let store = ConfigStore::in_memory(base_config());
        let err = store
            .remove_source("missing")
            .expect_err("unknown component");
        assert!(matches!(err, SourceAddError::NotFound(_)), "{err}");

        for unsafe_name in ["../escape", "sources", "with/slash"] {
            let err = store
                .remove_source(unsafe_name)
                .expect_err("unsafe component name");
            assert!(matches!(err, SourceAddError::Invalid(_)), "{err}");
        }

        store.remove_source("existing").expect("remove existing");
        let err = store
            .remove_source("existing")
            .expect_err("already removed");
        assert!(matches!(err, SourceAddError::NotFound(_)), "{err}");
    }

    #[test]
    fn duplicate_and_unsafe_components_are_rejected() {
        let store = ConfigStore::in_memory(base_config());
        let err = store.add_source(source("existing")).expect_err("duplicate");
        assert!(matches!(err, SourceAddError::Conflict(_)), "{err}");

        let err = store.add_source(source("../escape")).expect_err("unsafe");
        assert!(matches!(err, SourceAddError::Invalid(_)), "{err}");

        for reserved in ["sources", "targets", "Sources"] {
            let err = store
                .add_source(source(reserved))
                .expect_err("reserved overlay filename");
            assert!(matches!(err, SourceAddError::Invalid(_)), "{err}");
        }
    }
}

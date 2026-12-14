//! 管理面访问凭据（`wist-cred`）：本服务是验证方（X）。
//!
//! 两个面，两个职责：
//!
//! | 面 | 做什么 |
//! |---|---|
//! | mTLS 收数监听（`[credentials] listen_addr`，默认 `3103`） | 收 cred 推来的 `{digest, subject, roles, expires_at, signature}`，只落 sha256 |
//! | 管理面 `/api/*` | 校验 `Authorization: Bearer wcr_…` → 摘要 → 角色 → 401 / 403 |
//!
//! **材料只读 `cred.toml`**：identity（服务器证书 / 私钥 / 客户端 CA）与 verify（audience /
//! 签发方白名单 / 签名要求 / 角色词汇表）都由接入命令写入。主配置里只写一句
//! `[credentials] file = <那个文件>`，不把里面的值再抄一遍 —— 抄一遍就一定会漂。
//!
//! 与 `wist-center` / `wist-field-api` 是同一套做法：启动期就把 TLS 建好，
//! 证书缺失 / 链不对就**拒绝启动**，不会出现「管理面只认凭据、凭据 listener 起不来」的半启用状态。
//!
//! 摘要表是验证侧私有状态：不进 PG、不给业务读，换库 / 备份不影响认证。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use serde::Deserialize;
use wist_cred_peer::{Config as PeerConfig, Peer};

use crate::config::CredentialsConfig;

/// `cred.toml`（接入命令落的文件，与材料同目录）。
///
/// 相对路径按**该文件所在目录**解 —— 接入命令就是按这个约定写的。
#[derive(Debug, Deserialize)]
struct CredFile {
    identity: IdentitySection,
    #[serde(default)]
    verify: VerifySection,
}

#[derive(Debug, Deserialize)]
struct IdentitySection {
    /// 由 CA-S 签的服务器证书。
    cert: PathBuf,
    /// 本机生成的私钥（0600）。
    key: PathBuf,
    /// CA-I 公开证书：用来验 cred 出示的客户端证书。
    client_ca: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
struct VerifySection {
    /// 本服务的名字；凭据的 `audience` 不等于它就拒。
    #[serde(default)]
    audience: String,
    /// 签发方身份白名单（客户端证书的 `id`），通常就是 `wist-cred`。
    #[serde(default)]
    allowed_issuers: Vec<String>,
    /// 记录必须带签发方 Ed25519 签名。
    #[serde(default)]
    require_signature: bool,
    /// 签发方公钥（一行一把，轮换期可两把）。
    #[serde(default)]
    issuer_public_key_file: Option<PathBuf>,
    /// 本服务认的角色词汇表（cred 侧只能在里面选）。
    #[serde(default)]
    roles: Vec<String>,
}

/// 装配好的凭据运行时。
pub struct CredentialRuntime {
    peer: Arc<Peer>,
    listen: SocketAddr,
    /// 生产路径必须就绪（启动期构建）；`None` 只出现在只验 token、不起收数口的单测里。
    tls: Option<rustls::ServerConfig>,
    /// 进管理面需要的角色（本服务自己的决定，不来自 cred.toml）。
    required_roles: Vec<String>,
}

impl std::fmt::Debug for CredentialRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRuntime")
            .field("audience", &self.peer.config().audience)
            .field("listen", &self.listen)
            .field("registered", &self.peer.registered())
            .field("required_roles", &self.required_roles)
            .finish()
    }
}

impl CredentialRuntime {
    /// 校验一次 bearer token：`Ok` 带主体、角色与资源范围。
    ///
    /// **不在这里判角色**：管理面与开放面认的角色不同，角色检查由各自中间件做。
    /// 摘要表读失败（磁盘 / 权限）**不是**「令牌不对」：返回 [`VerifyError::StoreUnavailable`]，
    /// 调用方应该报 500，而不是让所有人重新签发 token。
    pub fn verify(&self, token: &str) -> Result<Caller, VerifyError> {
        let credential = match self.peer.verify(token) {
            Ok(credential) => credential,
            Err(err) => {
                if matches!(err, wist_auth::credential::CredentialError::Store(_)) {
                    log::error!("event=HubCredentialStore code={} {err:?}", err.code());
                    return Err(VerifyError::StoreUnavailable);
                }
                // 对外不区分原因（不做 token 枚举接口），日志里保留具体码便于排障。
                log::debug!("event=HubCredentialRejected code={}", err.code());
                return Err(VerifyError::Invalid);
            }
        };
        log::info!(
            "event=HubAuthGranted subject={} credential_id={} roles={:?}",
            credential.subject,
            credential.credential_id,
            credential.roles,
        );
        Ok(Caller {
            subject: credential.subject.clone(),
            roles: credential.roles.clone(),
            resources: credential.resources.clone(),
        })
    }

    /// 管理面：在 [`verify`](Self::verify) 之上再要求管理角色。
    pub fn verify_admin(&self, token: &str) -> Result<Caller, VerifyError> {
        let caller = self.verify(token)?;
        if !caller.has_any_role(&self.required_roles) {
            log::warn!(
                "event=HubForbidden subject={} roles={:?} required={:?}",
                caller.subject,
                caller.roles,
                self.required_roles,
            );
            return Err(VerifyError::RoleRequired);
        }
        Ok(caller)
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// cred 侧登记的认证系统名（凭据的 `audience`）。
    pub fn audience(&self) -> &str {
        &self.peer.config().audience
    }

    /// 本服务认的角色词汇表（来自 `cred.toml` 的 `[verify].roles`）。
    pub fn known_roles(&self) -> &[String] {
        &self.peer.config().known_roles
    }

    /// 当前能通过认证的 token 条数。
    pub fn registered(&self) -> usize {
        self.peer.registered()
    }

    /// 测试用：只验 token，不起收数口（没有证书材料）。
    #[cfg(test)]
    pub(crate) fn for_tests(peer: Arc<Peer>, required_roles: Vec<String>) -> Self {
        Self {
            peer,
            listen: "127.0.0.1:0".parse().expect("listen"),
            tls: None,
            required_roles,
        }
    }
}

/// 一次请求的调用方（**服务端算出来的**身份，不是客户端自述）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub subject: String,
    pub roles: Vec<String>,
    /// 签发方给的资源范围（`kind → 值列表`），由 cred 在签发时声明。
    ///
    /// 开放面用它收窄可见组件：`resources["components"]`。
    pub resources: std::collections::BTreeMap<String, Vec<String>>,
}

impl Caller {
    /// 命中任意一个角色即可。
    pub fn has_any_role(&self, roles: &[String]) -> bool {
        self.roles
            .iter()
            .any(|role| roles.iter().any(|want| want == role))
    }

    /// 开放面能看的组件。
    ///
    /// **零信任默认拒绝**：没有 `resources.components` 的下载凭据一律不放行——
    /// “不写范围＝全部”会让漏配直接变成过度授权。管理角色可越过范围。
    pub fn component_scope(&self, component: &str, admin_roles: &[String]) -> ComponentScope {
        if self.has_any_role(admin_roles) {
            return ComponentScope::Allowed;
        }
        match self.resources.get("components") {
            None => ComponentScope::ScopeRequired,
            Some(components) if components.is_empty() => ComponentScope::ScopeRequired,
            Some(components) if components.iter().any(|item| item == component) => {
                ComponentScope::Allowed
            }
            Some(_) => ComponentScope::Denied,
        }
    }
}

/// 开放面的组件可见性判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentScope {
    Allowed,
    /// 凭据没有声明 `resources.components`：属于签发疏漏，不是“看不见”。
    ScopeRequired,
    /// 声明了范围，但不包含这个组件。
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// 没带对 token：不认识 / 过期 / 撤销 / audience 不符。
    Invalid,
    /// token 本身有效，但角色不够（对外 403）。
    RoleRequired,
    /// 摘要表读不了（磁盘 / 权限）—— 服务端故障，不是「令牌不对」。
    StoreUnavailable,
}

/// 按 `[credentials]` 装配。材料不成立 → 启动期直接失败（fail-fast）。
pub fn build(config: &CredentialsConfig) -> anyhow::Result<CredentialRuntime> {
    let text = std::fs::read_to_string(&config.file)
        .with_context(|| format!("read credentials.file {}", config.file.display()))?;
    let cred: CredFile = toml::from_str(&text)
        .with_context(|| format!("parse credentials.file {}", config.file.display()))?;

    let base = config.file.parent().unwrap_or_else(|| Path::new("."));
    let cert = resolve(base, &cred.identity.cert);
    let key = resolve(base, &cred.identity.key);
    let client_ca = resolve(base, &cred.identity.client_ca);

    if cred.verify.audience.trim().is_empty() {
        bail!(
            "{}: [verify].audience is missing (re-run the join command)",
            config.file.display()
        );
    }
    if cred.verify.allowed_issuers.is_empty() {
        bail!(
            "{}: [verify].allowed_issuers is empty — nothing could ever push credentials",
            config.file.display()
        );
    }
    if cred.verify.roles.is_empty() {
        bail!(
            "{}: [verify].roles is empty — every role would be dropped",
            config.file.display()
        );
    }
    for required in &config.required_roles {
        if !cred.verify.roles.iter().any(|role| role == required) {
            bail!(
                "credentials.required_roles contains {required:?}, which is not listed in \
                 [verify].roles of {}",
                config.file.display()
            );
        }
    }

    let mut peer_config = PeerConfig::new(cred.verify.audience.clone(), store_path(config, base))
        .known_roles(cred.verify.roles.clone())
        .require_signature(cred.verify.require_signature);
    for (role, seconds) in &config.max_ttl_by_role {
        peer_config = peer_config.max_ttl(role.clone(), *seconds);
    }
    for issuer in &cred.verify.allowed_issuers {
        peer_config = peer_config.allow_issuer(issuer.clone());
    }
    if let Some(path) = &cred.verify.issuer_public_key_file {
        let path = resolve(base, path);
        for key in load_issuer_keys(&path, cred.verify.require_signature)? {
            peer_config = peer_config.issuer_public_key(key);
        }
    } else if cred.verify.require_signature {
        bail!(
            "{}: [verify].require_signature = true but issuer_public_key_file is missing",
            config.file.display()
        );
    }

    let listen: SocketAddr = config
        .listen_addr
        .parse()
        .with_context(|| format!("credentials.listen_addr {:?}", config.listen_addr))?;

    // 严格 mTLS：cred 必须出示 CA-I 签的客户端证书，否则连不上来。
    // 这里在启动期建好，证书缺失 / 链不对直接失败，不留半启用状态。
    let client_ca_pem = std::fs::read_to_string(&client_ca)
        .with_context(|| format!("read client CA {}", client_ca.display()))?;
    let tls = wist_pki::tls::server_config_mtls(&cert, &key, &client_ca_pem, false)
        .map_err(|err| anyhow::anyhow!("credentials TLS: {err}"))?;

    let peer =
        Peer::open(peer_config).map_err(|err| anyhow::anyhow!("open credential store: {err}"))?;
    if peer.rejected_on_load() > 0 {
        // 非 0 意味着磁盘上的授权记录被改过（或签名密钥换过），已被丢弃。
        log::error!(
            "credentials: {} authorization record(s) were rejected on load",
            peer.rejected_on_load()
        );
    }
    if peer.registered() == 0 {
        log::warn!(
            "credentials: no credential registered for audience {:?}; \
             check the peer endpoint registered in wist-cred and that it can reach {}",
            peer.config().audience,
            listen
        );
    }

    Ok(CredentialRuntime {
        peer,
        listen,
        tls: Some(tls),
        required_roles: config.required_roles.clone(),
    })
}

/// 起收数监听（mTLS）。与业务监听并行跑；挂了只影响「新凭据推不进来」，
/// 已登记的摘要仍然有效，所以记错误而不是把进程带下去。
pub fn spawn_listener(runtime: Arc<CredentialRuntime>) {
    let listen = runtime.listen;
    let peer = Arc::clone(&runtime.peer);
    let tls = runtime.tls.clone();
    tokio::spawn(async move {
        let Some(tls) = tls else {
            log::error!("credentials listener on {listen} has no TLS materials");
            return;
        };
        if let Err(err) = wist_cred_peer::serve_router(peer.router(), listen, tls).await {
            log::error!("credentials listener on {listen} stopped: {err}");
        }
    });
    log::info!(
        "credentials listener on {listen} (mTLS, audience {:?})",
        runtime.peer.config().audience
    );
}

fn store_path(config: &CredentialsConfig, base: &Path) -> PathBuf {
    match &config.store_path {
        Some(path) => resolve(base, path),
        None => base.join("credentials.json"),
    }
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// 读签发方公钥：一行一把（轮换期可同时信任新旧两把）。
fn load_issuer_keys(path: &Path, required: bool) -> anyhow::Result<Vec<Vec<u8>>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if !required => {
            log::warn!(
                "credentials: issuer public key {} is not readable ({err}); \
                 signature verification is disabled, so this is not fatal",
                path.display()
            );
            return Ok(Vec::new());
        }
        Err(err) => return Err(anyhow::anyhow!("read {}: {err}", path.display())),
    };
    let keys = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            wist_auth::signing::parse_public_key_hex(line)
                .map_err(|err| anyhow::anyhow!("{}: {err}", path.display()))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    if keys.is_empty() && required {
        bail!("{} contains no public key", path.display());
    }
    Ok(keys)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use super::*;
    use wist_auth::credential::CredentialEntry;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wist-hub-cred-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    pub(crate) fn peer(tag: &str) -> Arc<Peer> {
        let config = PeerConfig::new("wist-hub", temp_dir(tag).join("credentials.json"))
            .allow_issuer("wist-cred")
            .known_roles(["admin", "read", "download"]);
        Peer::open(config).expect("open peer")
    }

    fn identity() -> wist_pki::PeerIdentity {
        wist_pki::PeerIdentity {
            id: "wist-cred".to_string(),
            uri: None,
            cn: Some("wist-cred".to_string()),
            fingerprint_sha256: "00".repeat(32),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
        }
    }

    pub(crate) fn entry(token: &str, subject: &str, roles: &[&str]) -> CredentialEntry {
        let now = chrono::Utc::now().timestamp();
        CredentialEntry {
            credential_id: format!("cred-{subject}"),
            digest: format!("sha256:{}", wist_auth::sha256_hex(token)),
            subject: subject.to_string(),
            roles: roles.iter().map(|role| role.to_string()).collect(),
            resources: Default::default(),
            audience: "wist-hub".to_string(),
            issued_at: now,
            expires_at: now + 3600,
            revision: 1,
            revoked_at: None,
            signature: None,
        }
    }

    /// 带 `resources.components` 的凭据（开放面用）。
    pub(crate) fn scoped_entry(
        token: &str,
        subject: &str,
        roles: &[&str],
        components: &[&str],
    ) -> CredentialEntry {
        let mut entry = entry(token, subject, roles);
        entry.resources.insert(
            "components".to_string(),
            components.iter().map(|item| item.to_string()).collect(),
        );
        entry
    }

    pub(crate) async fn register(peer: &Arc<Peer>, entry: CredentialEntry) {
        let mut request = Request::builder()
            .method("POST")
            .uri(wist_cred_peer::DEFAULT_BASE_PATH)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&entry).expect("json")))
            .expect("request");
        request.extensions_mut().insert(identity());
        let response = peer.router().oneshot(request).await.expect("register");
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn runtime(peer: Arc<Peer>) -> CredentialRuntime {
        CredentialRuntime::for_tests(peer, vec!["admin".to_string()])
    }

    #[tokio::test]
    async fn an_admin_credential_authenticates() {
        let peer = peer("admin");
        register(&peer, entry("wcr-admin", "ci-deploy", &["admin"])).await;
        let caller = runtime(peer).verify("wcr-admin").expect("verify");
        assert_eq!(caller.subject, "ci-deploy");
        assert_eq!(caller.roles, vec!["admin".to_string()]);
    }

    #[tokio::test]
    async fn a_read_credential_is_authenticated_but_forbidden() {
        let peer = peer("read");
        register(&peer, entry("wcr-read", "dashboard", &["read"])).await;
        let runtime = runtime(peer);
        // verify 只看凭据本身（角色由各个面自己判）；verify_admin 才是管理面的门。
        assert_eq!(
            runtime.verify("wcr-read").expect("authenticated").roles,
            vec!["read".to_string()]
        );
        assert_eq!(
            runtime.verify_admin("wcr-read"),
            Err(VerifyError::RoleRequired)
        );
    }

    #[tokio::test]
    async fn an_unknown_token_is_invalid() {
        assert_eq!(
            runtime(peer("unknown")).verify("wcr-nobody"),
            Err(VerifyError::Invalid)
        );
    }

    #[tokio::test]
    async fn expired_and_revoked_tokens_are_invalid() {
        let expired_peer = peer("expired");
        let mut expired = entry("wcr-expired", "expired", &["admin"]);
        let now = chrono::Utc::now().timestamp();
        expired.issued_at = now - 7_200;
        expired.expires_at = now - 3_600;
        register(&expired_peer, expired).await;
        assert_eq!(
            runtime(expired_peer).verify("wcr-expired"),
            Err(VerifyError::Invalid)
        );

        let revoked_peer = peer("revoked");
        register(&revoked_peer, entry("wcr-revoked", "revoked", &["admin"])).await;
        let mut request = Request::builder()
            .method("POST")
            .uri(format!(
                "{}/cred-revoked/revoke",
                wist_cred_peer::DEFAULT_BASE_PATH
            ))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"revision":2}"#))
            .expect("request");
        request.extensions_mut().insert(identity());
        let response = revoked_peer
            .router()
            .oneshot(request)
            .await
            .expect("revoke");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            runtime(revoked_peer).verify("wcr-revoked"),
            Err(VerifyError::Invalid)
        );
    }
}

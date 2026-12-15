//! `wist-hub-ctrl` 命令行入口：`plan` / `sync` / `status` / `poll` / `serve`。
//!
//! 发版主路径是 `sync`（P0 只依赖 CLI）；`serve` 提供 `/healthz` 与管理面，
//! 并在 `[poller] enabled = true` 时后台轮询源 registry 的新 tag。

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use wist_hub_ctrl::config::Config;
use wist_hub_ctrl::config_store::ConfigStore;
use wist_hub_ctrl::ledger::{Ledger, MemoryLedger};
use wist_hub_ctrl::sync::{self, SyncRequest};

#[derive(Parser, Debug)]
#[command(name = "wist-hub-ctrl", version, about = "制品与镜像分发控制面")]
struct Cli {
    /// 配置文件路径（也接受 `WIST_HUB_CONFIG`）。
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// 只算不搬：每个目标差多少层、tag 现在指哪儿。
    Plan {
        #[arg(long)]
        component: String,
        #[arg(long)]
        tag: String,
        /// 只算这些目标（可重复）；缺省全部。
        #[arg(long)]
        target: Vec<String>,
    },
    /// 执行分发：先 blob（HEAD 跳过），再子 manifest，最后 tag。
    Sync {
        #[arg(long)]
        component: String,
        #[arg(long)]
        tag: String,
        #[arg(long)]
        target: Vec<String>,
        /// 允许覆盖「源 tag 被移动」与「目标同 tag 不同 digest」。
        #[arg(long)]
        force: bool,
        /// 记进账本的触发者。
        #[arg(long, default_value = "cli")]
        actor: String,
    },
    /// 最近的分发记录。
    Status {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// 把一个 tag 的 GitHub Release 资产同步到对象存储（P1：腾讯 COS / 阿里 OSS）。
    Package {
        #[arg(long)]
        component: String,
        #[arg(long)]
        tag: String,
        /// 只推这些 storage（target 名）；缺省按源配置 / 全部。
        #[arg(long)]
        storage: Vec<String>,
    },
    /// 跑一轮轮询（发现新 tag 并触发分发）：给 systemd timer 或手工验证用。
    Poll,
    /// 起管理面（`/healthz`、`/metrics`、`/api/*`）；`[poller] enabled` 时同时跑轮询。
    Serve,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let path = cli
        .config
        .or_else(|| std::env::var_os("WIST_HUB_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("wist-hub-ctrl.toml"));
    let config = Config::load(&path)?;
    let ledger = build_ledger(&config).await?;
    let store = Arc::new(ConfigStore::new(path, config));

    match cli.command {
        Command::Plan {
            component,
            tag,
            target,
        } => {
            let config = store.current();
            let report = run_sync(
                config.as_ref(),
                ledger.as_ref(),
                component,
                tag,
                target,
                false,
                true,
                "plan",
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Sync {
            component,
            tag,
            target,
            force,
            actor,
        } => {
            let config = store.current();
            let report = run_sync(
                config.as_ref(),
                ledger.as_ref(),
                component,
                tag,
                target,
                force,
                false,
                &actor,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.all_ok() {
                std::process::exit(2);
            }
        }
        Command::Status { limit } => {
            let runs = ledger.recent(limit).await?;
            println!("{}", serde_json::to_string_pretty(&runs)?);
        }
        Command::Package {
            component,
            tag,
            storage,
        } => {
            let config = store.current();
            let source = config
                .source(&component)
                .ok_or_else(|| anyhow::anyhow!("component {component} is not in [[sources]]"))?;
            let only = (!storage.is_empty()).then_some(storage);
            let report = wist_hub_ctrl::packages::sync_tag_with_actor(
                config.as_ref(),
                ledger.as_ref(),
                source,
                &tag,
                only.as_deref(),
                "cli",
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.failed > 0 {
                std::process::exit(2);
            }
        }
        Command::Poll => {
            let config = store.current();
            let report = wist_hub_ctrl::poller::run_round(config.as_ref(), ledger.as_ref()).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Serve => serve(store, ledger).await?,
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sync(
    config: &Config,
    ledger: &dyn Ledger,
    component: String,
    tag: String,
    target: Vec<String>,
    force: bool,
    dry_run: bool,
    actor: &str,
) -> anyhow::Result<sync::SyncReport> {
    let request = SyncRequest {
        component,
        tag,
        targets: (!target.is_empty()).then_some(target),
        force,
        dry_run,
        actor: actor.to_string(),
    };
    sync::run(config, ledger, request).await
}

async fn serve(store: Arc<ConfigStore>, ledger: Arc<dyn Ledger>) -> anyhow::Result<()> {
    let config = store.current();
    // 凭据服务在启动期装配（材料缺失 / 链不对直接拒启），收数 listener 随进程跑。
    let credentials = match config.credentials.as_ref() {
        Some(credentials_config) => {
            let runtime = Arc::new(wist_hub_ctrl::credentials::build(credentials_config)?);
            wist_hub_ctrl::credentials::spawn_listener(runtime.clone());
            Some(runtime)
        }
        None => None,
    };
    let break_glass = config
        .server
        .token
        .as_deref()
        .is_some_and(|token| !token.is_empty());
    if credentials.is_none() && !break_glass {
        anyhow::bail!(
            "管理面不允许无鉴权：配 [credentials]（wist-cred 的 cred.toml）或 [server] token"
        );
    }
    // 开放面的令牌**只来自 cred**，不接受 break-glass，也不自己配置令牌。
    // 配了地址但还没接入 cred 时：不启动 listener（没有可验证的令牌），但保留 [open]
    // 里的对外基址——页面要能显示真实地址而不是占位符。
    if config.open.is_some() && credentials.is_none() {
        log::warn!(
            "open surface configured but disabled: no [credentials] — tokens must come from wist-cred"
        );
    }
    if let (Some(open), Some(runtime)) = (config.open.as_ref(), credentials.as_deref()) {
        let known = runtime.known_roles();
        for role in &open.required_roles {
            if !known.iter().any(|item| item == role) {
                anyhow::bail!(
                    "[open].required_roles 含 {role:?}，但 cred.toml 的 [verify].roles 没有它 \
                     （重新跑 join.sh --roles … 或在 cred 侧补登记）"
                );
            }
        }
    }
    if credentials.is_some() && break_glass {
        log::warn!("[server] token 作为 break-glass 仍可用；日常入口应该走 wist-cred 凭据 token");
    }
    let listen_addr = config.server.listen_addr.clone();
    if !listen_addr.starts_with("127.0.0.1") && !listen_addr.starts_with("[::1]") {
        log::warn!("management API on {listen_addr}: make sure it is VPN/internal only");
    }
    if config.poller.enabled {
        tokio::spawn(wist_hub_ctrl::poller::serve(store.clone(), ledger.clone()));
    }
    let open_listen = credentials
        .as_ref()
        .and_then(|_| config.open.as_ref())
        .map(|open| open.listen_addr.clone());
    let state = wist_hub_ctrl::http::AppState {
        config: store,
        ledger,
        credentials,

        jobs: Arc::new(wist_hub_ctrl::jobs::SyncJobs::new()),
    };

    let admin_app = wist_hub_ctrl::http::admin_router(state.clone());
    let admin_listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    log::info!(
        "wist-hub-ctrl {} management API on {listen_addr}",
        env!("CARGO_PKG_VERSION")
    );
    let mut handles = vec![tokio::spawn(async move {
        axum::serve(admin_listener, admin_app).await
    })];

    if let Some(open_listen) = open_listen {
        let open_app = wist_hub_ctrl::http::open_router(state);
        let open_listener = tokio::net::TcpListener::bind(&open_listen).await?;
        log::info!("open API on {open_listen}");
        handles.push(tokio::spawn(async move {
            axum::serve(open_listener, open_app).await
        }));
    }

    tokio::signal::ctrl_c().await?;
    log::info!("shutting down");
    for handle in handles {
        handle.abort();
    }
    Ok(())
}

async fn build_ledger(config: &Config) -> anyhow::Result<Arc<dyn Ledger>> {
    match config.ledger.database_url.as_deref() {
        Some(url) if !url.is_empty() => build_pg_ledger(url).await,
        _ => {
            log::warn!("no [ledger] database_url: memory ledger (history is lost on restart)");
            Ok(Arc::new(MemoryLedger::new()))
        }
    }
}

#[cfg(feature = "pg")]
async fn build_pg_ledger(url: &str) -> anyhow::Result<Arc<dyn Ledger>> {
    use wist_hub_ctrl::ledger::PgLedger;
    let ledger = PgLedger::connect(url).await?;
    ledger.migrate().await?;
    log::info!("ledger: postgres");
    Ok(Arc::new(ledger))
}

#[cfg(not(feature = "pg"))]
async fn build_pg_ledger(_url: &str) -> anyhow::Result<Arc<dyn Ledger>> {
    anyhow::bail!("this build has no `pg` feature: rebuild with --features pg or drop database_url")
}

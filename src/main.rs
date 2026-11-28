//! `warp-hub-ctrl` 命令行入口：`plan` / `sync` / `status` / `serve`。
//!
//! 发版主路径是 `sync`（P0 只依赖 CLI）；`serve` 提供 `/healthz` 与管理面，
//! 给栈里的健康检查与后续的 `warp-hub-web` 用。

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use warp_hub_ctrl::config::Config;
use warp_hub_ctrl::ledger::{Ledger, MemoryLedger};
use warp_hub_ctrl::sync::{self, SyncRequest};

#[derive(Parser, Debug)]
#[command(name = "warp-hub-ctrl", version, about = "制品与镜像分发控制面")]
struct Cli {
    /// 配置文件路径（也接受 `WARP_HUB_CONFIG`）。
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
    /// 起管理面（`/healthz`、`/metrics`、`/api/*`）。
    Serve,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let path = cli
        .config
        .or_else(|| std::env::var_os("WARP_HUB_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("warp-hub-ctrl.toml"));
    let config = Config::load(&path)?;
    let ledger = build_ledger(&config).await?;

    match cli.command {
        Command::Plan {
            component,
            tag,
            target,
        } => {
            let report = run_sync(
                &config,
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
            let report = run_sync(
                &config,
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
        Command::Serve => serve(config, ledger).await?,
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

async fn serve(config: Config, ledger: Arc<dyn Ledger>) -> anyhow::Result<()> {
    let token = config.server.token.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "[server] token 必须配置：管理面不允许无鉴权（见设计稿 §9）。\
             本地联调可临时设一个任意串。"
        )
    })?;
    let _ = token;
    let listen_addr = config.server.listen_addr.clone();
    if !listen_addr.starts_with("127.0.0.1") && !listen_addr.starts_with("[::1]") {
        log::warn!("management API on {listen_addr}: make sure it is VPN/internal only");
    }
    let state = warp_hub_ctrl::http::AppState {
        config: Arc::new(config),
        ledger,
    };
    let app = warp_hub_ctrl::http::router(state);
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    log::info!(
        "warp-hub-ctrl {} listening on {listen_addr}",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    log::info!("shutting down");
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
    use warp_hub_ctrl::ledger::PgLedger;
    let ledger = PgLedger::connect(url).await?;
    ledger.migrate().await?;
    log::info!("ledger: postgres");
    Ok(Arc::new(ledger))
}

#[cfg(not(feature = "pg"))]
async fn build_pg_ledger(_url: &str) -> anyhow::Result<Arc<dyn Ledger>> {
    anyhow::bail!("this build has no `pg` feature: rebuild with --features pg or drop database_url")
}

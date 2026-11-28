# 制品与镜像分发（`warp-hub` 套件）：需求与方案

> 状态：**需求 + 方案**（2026-11-28 起）。**本文随 `warp-hub-ctrl` 仓走**，不再放在 `wist-design`。
> 实现：`warp-hub-ctrl` v0.1.0（P0 已跑通真实分发，见 §17）。
>
> 触发事件：2026-11-28 发版，`wist-field-api:v0.8.0-alpha` 的 CI→TCR 推送两次卡死
> （构建 2 分钟完成，`pushing layers` 之后 28 分钟零进展，30 分钟超时被掐）。
> 同一时段 `wist-evidence` 的 Release 把 TCR 推成功 —— 不是 TCR 挂了，是**某条 runner 出口**
> 到 TCR 的上传通道不可用，而这个通道由 CI 独占，失败后只能整轮重跑。
>
> 相关（在 `wist-design` 仓）：
> [软件身份与判据](https://github.com/dayu-sec/wist-design/blob/main/doc/design/foundation/software-identity.md)、
> [跨仓 issue 清单](https://github.com/dayu-sec/wist-design/blob/main/doc/design/foundation/cross-repo-issues.md)。

---

## 1. 问题

今天的做法是**每个组件仓在自己的 release workflow 里直接推两个仓库**（ghcr + 腾讯云 TCR）。
它带来四个结构性缺陷：

| 缺陷 | 表现 |
|---|---|
| **重复** | 每个仓各写一遍登录 / 多架构构建 / 推送 / 重试；改一处口径要改 N 个仓 |
| **目标写死** | 想加阿里 ACR / 华为 SWR / 客户自建 Harbor，就得逐个仓改 workflow |
| **不可续传** | 一次推 40MB 卡住，30 分钟超时后**整轮重来**（重编二进制 + 重推所有层） |
| **没有账本** | 「某版本在哪个云已就绪、digest 是否一致」只能靠人肉拉一把试试 |

而且 CI 推 TCR 与「CI 产出制品」是两件事，绑在一条 30 分钟超时的 job 里，互相牵连。

## 2. 目标与非目标

**目标**

1. **一处分发，多云端点**：同一个版本一次操作分发到任意多个 registry（TCR / ACR / SWR / Harbor / ECR）。
2. **可续传、可重入**：断在任意一层，重跑只补缺的层；不重编、不整轮重来。
3. **只用 digest 判等**：所有端点的内容必须与源 digest 一致；tag 只是入口，不是事实。
4. **有账本**：`(组件, 版本, 目标)` 一行，状态、源/目标 digest、字节数、耗时、错误可查。
5. **不依赖 docker daemon**：直接走 OCI Distribution API，服务是单二进制。

**非目标（本阶段不做）**

- ❌ 不做构建（制品仍由 CI 产出到 ghcr / GitHub Release）。
- ❌ 不做签名与验签（P2 接 cosign；先把「搬得稳」做出来）。
- ❌ 不做漏洞扫描 / 软件成分分析（归 `wist-software-kb` 那一侧）。
- ❌ 不做站点的 pull-through 缓存代理（P2）。
- ❌ 不做调度、不做部署（站点仍由 `gops` / 栈仓负责）。

## 3. 角色与场景

| 角色 | 场景 |
|---|---|
| 发布者 | 打完 tag 后一条命令：把这个版本分发到「国内两朵云 + 一个客户私有 Harbor」，并看到每个端点是否就绪 |
| 运维 | 某朵云推送失败（配额 / 限流 / 网络），只重试那一朵；其他端点不动 |
| 站点 | 从离自己最近的云拉镜像；站点不需要知道 GitHub / ghcr 的存在 |
| 审计 | 「v0.8.0-alpha 在各云的 digest 是否一致」一眼可查，不一致能定位到是哪一次同步、哪一层失败 |

## 4. 功能需求

### 4.1 源（source）

| 编号 | 需求 | 验收 |
|---|---|---|
| FR-1 | 支持把 **镜像 tag 固化为 digest**（`ghcr.io/<org>/<repo>:<tag>` → `sha256:…`），后续一切以 digest 为准 | 同一 tag 被重新推送（tag 漂移）时，账本明确报 `source_tag_moved` |
| FR-2 | 支持 **GitHub Release assets**（tar.gz / 校验文件）作为第二类制品 | 能列出并对指定 tag 的全部 assets 建立分发计划 |
| FR-3 | 源仓库必须有 **allowlist**（服务只认配置里列出的 `owner/repo`） | 传未登记仓库直接 400，不发任何上游请求 |

### 4.2 目标（target）

| 编号 | 需求 | 验收 |
|---|---|---|
| FR-4 | 目标是一组**具名端点**（`name` + `registry` + `namespace`），可任意增减 | 配置文件加一个 ACR 端点后，无需改代码即可分发 |
| FR-5 | 每个目标独立配置：凭据引用、并发数、重试策略、是否默认参与 | 一个目标不可用不影响其它目标完成 |
| FR-6 | 目标凭据**只从密钥文件 / 环境变量读**，允许 `${SEC_…}` 引用；任何日志不得出现明文 | 日志与 `/api/sync` 响应里 grep 不到凭据 |

### 4.3 传输（transport）

| 编号 | 需求 | 验收 |
|---|---|---|
| FR-7 | 遍历 OCI **image index**：每个平台 manifest、以及 attestation（`unknown/unknown`）都要搬 | 目标端 `imagetools inspect` 的 manifest 数与源一致 |
| FR-8 | blob 级幂等：目标 `HEAD /v2/<repo>/blobs/<digest>` 存在即跳过 | 重复分发同一 digest，零 blob 上传 |
| FR-9 | blob 上传流式（`POST uploads` → `PATCH` → `PUT ?digest=`），不在本地落盘整包 | 分发 1 GB 镜像时进程 RSS 不随镜像大小增长 |
| FR-10 | tag **最后写**：只有该 index 引用的全部 blob 都确认存在，才 `PUT manifests/<tag>` | 任意时刻中断，目标端点都不会出现「tag 在、层缺」的不可用镜像 |
| FR-11 | 断点续传靠**账本**，不靠内存：同一次 sync 重跑只补 `pending/failed` 的 blob | kill -9 后重跑，已完成层不重传（日志可见） |
| FR-12 | 已存在的 tag **不覆盖**（digest 不同时拒绝）；`--force` 才允许改写，并记审计 | 误发把旧版本降级的操作被挡住 |

### 4.4 触发与账本

| 编号 | 需求 | 验收 |
|---|---|---|
| FR-13 | 触发方式三选一（可同时开）：CLI、`POST /api/sync`、定时轮询（发现新 tag） | 打 tag 后 5 分钟内账本出现 `pending → running` |
| FR-14 | 账本按 `(component, version, target)` 唯一，状态机 `pending → running → ok/failed/skipped` | 服务重启后状态不丢、不重复跑 |
| FR-15 | 每次 sync 记录：源 digest、目标 digest、字节数、blob 数、耗时、触发者、错误码与最后一层 | 失败时能直接回答「卡在哪一层、什么错」 |
| FR-16 | 支持按组件/版本/目标/状态查询与重试：`GET /api/syncs`、`POST /api/syncs/{id}/retry` | 单目标重试不影响其它目标 |

### 4.5 健康与观测

| 编号 | 需求 |
|---|---|
| FR-17 | `GET /healthz`：进程存活 + 各目标 registry 的 `GET /v2/` 可达性（带缓存，不打爆上游） |
| FR-18 | 指标：`hub_sync_total{component,target,result}`、`hub_blob_bytes_total`、`hub_blob_attempts_total`、`hub_sync_duration_seconds` |
| FR-19 | 结构化日志（JSON），一次 sync 一个 `sync_id` 贯穿；凭据脱敏 |

## 5. 多云端差异

| 云端 | 仓库形态 | 凭据（P0：固定凭据） | 已知坑 |
|---|---|---|---|
| 腾讯云 TCR | `dy-sec.tencentcloudcr.com/cloud/<repo>` | 访问凭证（用户名 + 密码） | 上传偶发卡死（本次事故）；对 tag 覆盖/删除有审计要求 |
| 阿里云 ACR | `<region>.cr.aliyuncs.com/<ns>/<repo>` | 固定密码（个人/企业版） | 个人版有仓库数与拉取频率限制 |
| 华为云 SWR | `swr.<region>.myhuaweicloud.com/<org>/<repo>` | AK/SK 或长期登录指令 | 组织/命名空间需预建 |
| 自建 Harbor | `harbor.<site>/<project>/<repo>` | robot account（最小权限） | 自签名证书 → 需要 per-target `ca_file` |
| AWS ECR | `<acct>.dkr.ecr.<region>.amazonaws.com/<repo>` | STS（12 小时过期） | **P1**：需要换取临时 token，P0 不承诺支持 |

> 结论：P0 把「固定用户名/密码 + 可选 CA + 可选 insecure（仅内网）」做成通用配置；
> 需要换取临时凭据的云（ECR / 部分 ACR）作为 **P1 的凭据插件**，接口先留出来。

## 6. 数据模型

```text
sync_run      (id, component, version, source_ref, source_digest, trigger, actor,
               started_at, finished_at, state, error_code, message)
sync_target   (sync_id, target, state, target_digest, blobs_total, blobs_done,
               bytes_total, bytes_done, attempts, last_error, updated_at)
blob_ledger   (sync_id, target, digest, size, state, attempts, last_error)
```

- `state` 全部是闭集字符串（`pending/running/ok/failed/skipped`），便于前端与查询。
- 账本落 **PostgreSQL**（单库，平台级账本；不跟客户走）。测试用内存实现（与 `wist-evidence`
  同一做法：契约测试不需要 PG，SQL 路径由真机测试覆盖）。

## 7. 接口

```text
# CLI（发版主路径）
warp-hub-ctrl plan  --component wist-field-api --tag v0.8.0-alpha
warp-hub-ctrl sync  --component wist-field-api --tag v0.8.0-alpha [--target tcr] [--force]
warp-hub-ctrl status --component wist-field-api --tag v0.8.0-alpha

# HTTP（管理面，cred 令牌 / mTLS）
GET  /healthz
GET  /api/targets
POST /api/syncs            {component, tag, targets?, force?}
GET  /api/syncs?component=&version=&state=
GET  /api/syncs/{id}
POST /api/syncs/{id}/retry {targets?}

# P1：制品的站点下载面（Release assets）
GET  /artifacts/{component}/{version}/{file}
```

## 8. 可靠性

| 关注点 | 要求 |
|---|---|
| 重试 | 单 blob 指数退避（1s→30s，上限 8 次），失败不影响同批其它 blob；整 sync 失败可重入 |
| 限速 | 每目标可配「并发 blob 数」与「每秒字节上限」，避免把站点出口/云端配额打满 |
| 超时 | 连接 10s、单 blob 无数据 60s 视为卡死并重连（本次事故的直接对策：**不能无限等**） |
| 一致性 | 完成后校验：目标 index digest == 源 index digest；不等则标 `failed(mismatch)` |
| 并发 | 同一 `(component, version, target)` 串行；不同目标并行 |
| 恢复 | 进程重启后把 `running` 视为 `pending` 重跑（幂等靠 FR-8/FR-10） |

## 9. 安全

- 管理面鉴权：cred 令牌（`wcr_…`，与 field 侧同一套 `wist-cred-peer`）或 mTLS；**不允许无鉴权**。
- 只搬不执行：服务不跑镜像、不执行仓里的任何脚本；不解析 Dockerfile。
- 凭据最小权限：每个目标一条只对该 namespace 有 push 的凭据。
- 审计：谁在什么时候把哪个版本推到哪个目标（`sync_run.actor`）。

## 10. 非功能指标

| 指标 | 目标 |
|---|---|
| 单镜像（≤ 200 MB、2 平台）分发到 3 个目标 | ≤ 5 分钟（正常网络；HK → 国内云以实测基线为准） |
| 卡死检测 | 单 blob 60s 无进展即重连，不出现「28 分钟零进展」 |
| 断点重跑 | 已完成层 0 重传 |
| 账本写入 | 每次状态变化 1 次 upsert，不写流水 |

## 11. 部署与配置

- 单二进制 + systemd 或容器；**不需要 docker daemon、不需要特权的 BPF/网络能力**。
- 配置 TOML：`[[sources]]`（allowlist）、`[[targets]]`、`[ledger]`、`[auth]`、`[poller]`。
- 密钥走 `${SEC_…}`（`WARP_HUB_SEC_FILE`），与其它服务同一套。

### 11.1 运行主机：**香港（HK）**（已落地）

选 HK 的理由：它是少数能**同时**「快速出 GitHub、稳定进国内云 registry」的位置。
GitHub 托管 runner 不满足前者与后者同时成立——那正是 2026-11-28 事故的根因。

因此这台主机有下面这些硬要求：

| 项 | 要求 |
|---|---|
| 出网 | `api.github.com`、`github.com`（Release assets）、`ghcr.io`，以及每个目标云 registry；**只出不进**（不开放公网入站） |
| 管理面 | 只在内网 / VPN 内暴露；或干脆只跑 CLI（P0 允许 `warp-hub-ctrl` 仅本地命令行） |
| 凭据 | GitHub token（读 packages + releases）、TCR / ACR / SWR 各自的 **push** 凭据；只从密钥文件读 |
| 磁盘 | 账本在 PG（同主机或内网）；本地只放日志与临时文件；P0 不在本地落整镜像（流式转发） |
| 时钟 | NTP 必须开：TLS 验证与云端临时 token 都靠时钟 |
| 观测 | 本机 Prometheus 抓取 `/metrics`，或由计算区远端抓取（单向） |

**跨境注意**：HK → 国内 TCR 是跨境链路，P0 落地时先实测基线（拉取/推送吞吐、到每朵云的首字节时间），
把结果写进本文档；若某朵云跨境不可用，则给它单独配「就近中转」目标（见下）。

**可选目标（P1）**：HK 主机自身可以跑一个 Harbor 作为「境外/非大陆站点」的分发端点，
与各云 registry 并列，站点按网络位置自选。

## 12. 仓与职责

三个仓，各自发版：

| 仓 | 职责 | 不做什么 |
|---|---|---|
| **`warp-hub-ctrl`** | 同步引擎 + CLI + 管理 API + PG 账本 + `/metrics` | 不构建镜像、不做 UI |
| **`warp-hub-web`** | 只读控制台：目标状态、每次 sync 的逐层进度、失败原因与重试入口 | 不直连 registry、不持任何云端凭据（只跟 ctrl 说话） |
| **`warp-hub-stack`** | 部署：`gops` 栈（ctrl + PG + web + 反向代理），镜像 tag 与密钥落点 | 不包含业务逻辑 |

各自的技术口径：

- `warp-hub-ctrl`：Rust 单二进制（`clap` CLI + `axum` 管理面），`sqlx` 走运行时绑定；
  复用 `wist-artifact`（digest / 命名 / 来源读取）；**不依赖 docker daemon**。
- `warp-hub-web`：React + Vite（与 `wist-field-web` 同一套栈），令牌走 `wist-cred-peer` 同一契约。
- `warp-hub-stack`：由 `gops` 生成与维护，`sys/setting/vars.yml` 里维护三个镜像 tag。

## 13. 分期

| 阶段 | 内容 | 完成判据 |
|---|---|---|
| **P0** ✅ | 镜像同步（index + blob + tag）、账本（PG / 内存）、CLI、`POST /api/syncs`、`/healthz`、固定凭据目标 | 已达成：`wist-field-api:v0.8.0-alpha` 在 HK 主机分发到 TCR，digest 一致；断点续传经测试覆盖 |
| **P1** | Release assets 下载与站点下载面、定时轮询、按目标重试、凭据插件（ECR/ACR）、web 控制台 | 站点从 hub 拿 agentd 安装包，不再直连 GitHub |
| **P2** | pull-through 缓存、cosign 验签、旧版本 GC、按站点策略「只同步白名单版本」 | 站点可在断外网时从缓存取任意已同步版本 |

## 14. 与现有 CI 的关系

- CI **只产源**：镜像推 ghcr、二进制进 GitHub Release。
- **TCR（及其它目标云）的推送从各仓 release workflow 移除或降级为 best-effort**，
  统一由 hub 负责 —— 否则同一个 tag 有两个写入方，账本就不再是事实。
- 迁移顺序：hub P0 可用 → 抽掉 field 三仓的 TCR 步骤 → 其余仓跟进。
  （2026-11-29：field 三仓的 `Sync TCR` 已可由 hub 替代，可直接停用。）

## 15. 开放问题

| # | 问题 | 决定 |
|---|---|---|
| 1 | 仓名 | **`warp-hub-ctrl` / `warp-hub-web` / `warp-hub-stack`**（2026-11-28 定） |
| 2 | 部署位置 | **香港主机**（见 §11.1） |
| 3 | 账本用 PG 还是 jsonl | **PostgreSQL 单库**（测试用内存实现） |
| 4 | 是否需要「分发前验签」 | P2；P0 只校验 digest 与 Release checksums |
| 5 | 站点是否要「hub 直连拉」而不是走云 registry | P2 再议（pull-through） |
| 6 | 是否需要为老版本回填（把历史 tag 一次性搬到新云） | P1 提供 `backfill` 子命令 |

## 16. 验收（P0）

- [ ] `warp-hub-ctrl sync --component wist-field-api --tag v0.8.0-alpha --target tcr` 成功，
      `GET /api/syncs` 显示 `ok`，`target_digest == source_digest`；
- [ ] 同步到一半 `kill -9`，重跑后已完成层零重传，最终仍 `ok`；
- [ ] 把目标凭据改错 → 只有该目标 `failed(auth)`，其它目标 `ok`，错误里不带凭据明文；
- [ ] 目标已存在同 tag 不同 digest → 默认拒绝（`tag_exists`），`--force` 才覆盖并留审计；
- [ ] 源 tag 被移动（digest 变化）→ 账本标 `source_tag_moved`，不静默分发新内容；
- [ ] **在 HK 主机上实测并记录基线**：ghcr 拉取吞吐、到 TCR 的首字节时间与推送吞吐、
      到每个其它目标云的同样两项（数据写回本节所在文档，作为后续容量与告警阀值的依据）。

## 17. 实现现状（2026-11-29）

P0 已实现并**跑通真实分发**（`warp-hub-ctrl` v0.1.0，`main`）：

| 项 | 事实 |
|---|---|
| 真实分发 | 在 HK 主机（`hk-dev-wist-gateway-01`）把 `wist-field-api:v0.8.0-alpha` 推到 TCR：TCR 已有 13/15 层（CI 卡死前推上去的），本次补 2 层（58.7 MB），几十秒完成；`target_digest == source_digest`，本机 `docker pull` 复核一致 |
| 认证 | ghcr 与 TCR（Harbor）都要 **Bearer token 交换**（`WWW-Authenticate: Bearer realm=…,service=…`）；直接发 Basic 永远 401。客户端按 `scope=repository:<repo>:<actions>` 换 token 并缓存（TTL = `expires_in`-30s，上限 10 分钟），401 时清缓存重试一次 |
| 超时 | 连接 10s / 读 **300s**。60s 会把「跨境拉 30 MB 但仍在进展」误杀成故障（实测每次掐在 60s、重试 4 次全白跑） |
| 部署形态 | HK 主机 `/root/warp-hub`（release 二进制 + `.warp/sec-value.yml`，0600）；账本仍是内存，PG 待接 |
| 位置验证 | 同一镜像在 Mac（国内）跑不动、在 HK 几十秒 —— 反向印证 §11.1 的部署位置决策 |
| 已知缺口 | PG 账本未接；HK 上的代码是 tar 拷贝（无 `.git`）；`warp-hub-web` / `warp-hub-stack` 仅立项 |

# 制品与镜像分发（`wist-hub` 套件）：需求与方案

> 状态：**需求 + 方案**（2026-11-28 起）。**本文随 `wist-hub-ctrl` 仓走**，不再放在 `wist-design`。
> 实现：`wist-hub-ctrl` v0.1.0（P0 已跑通真实分发，见 §17）；P1 定时轮询（§4.6）、
> 腾讯 COS / 阿里 OSS 包同步已实现（待真机验证）。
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
6. **订阅即分发**（2026-11-29 增补）：订阅的 GitHub 项目产出新制品（镜像 / Release 包）后，
   分钟级同步到已登记的云端点。**P1 先支持腾讯云（TCR + COS）与阿里云（ACR + OSS）**，
   AWS ECR / S3、华为 SWR、自建 Harbor 后置；加一朵云只是加一条配置，站点不需要知道 GitHub 的存在（见 §4.7）。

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
| 订阅者 | 在清单里登记一个 GitHub 项目，声明要镜像 + Release 包、发到哪几朵云（P1：TCR / ACR）；之后不用盯发版 |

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
| FR-13 | 触发方式三选一（可同时开）：CLI、`POST /api/syncs`、定时轮询（发现新 tag；默认 60s，见 §4.6） | 打 tag 后 5 分钟内账本出现 `pending → running` |
| FR-14 | 账本按 `(component, version, target)` 唯一，状态机 `pending → running → ok/failed/skipped` | 服务重启后状态不丢、不重复跑 |
| FR-15 | 每次 sync 记录：源 digest、目标 digest、字节数、blob 数、耗时、触发者、错误码与最后一层 | 失败时能直接回答「卡在哪一层、什么错」 |
| FR-16 | 支持按组件/版本/目标/状态查询与重试：`GET /api/syncs`、`POST /api/syncs/{id}/retry` | 单目标重试不影响其它目标 |

### 4.5 健康与观测

| 编号 | 需求 |
|---|---|
| FR-17 | `GET /healthz`：进程存活 + 各目标 registry 的 `GET /v2/` 可达性（带缓存，不打爆上游） |
| FR-18 | 指标：`hub_sync_total{component,target,result}`、`hub_blob_bytes_total`、`hub_blob_attempts_total`、`hub_sync_duration_seconds` |
| FR-19 | 结构化日志（JSON），一次 sync 一个 `sync_id` 贯穿；凭据脱敏 |

### 4.6 触发机制：轮询优先（2026-11-29 定）

GitHub 有推送机制（webhook），但它**不作为默认触发**——因为 HK 主机是「只出不进」（§11.1）：

| 触发 | 及时性 | 与「只出不进」 | 取舍 |
|---|---|---|---|
| **轮询**（已实现） | = `interval_secs`（默认 60s） | ✅ 纯出站 | 只读 `GET /v2/<repo>/tags/list`；不碰 GitHub REST，不用管配额与 token |
| GitHub webhook | 秒级 | ❌ 需要公网可达的接收端点 | 事件可用 `registry_package` / `push`（带 `refs/tags/…`）/ `release`；要开窄入站、验 `X-Hub-Signature-256`、按 `X-GitHub-Delivery` 幂等 |
| 边缘中继 | 秒级 | ✅ 中继收 webhook，HK 长轮询取 | 多一个组件与运维面；P2 再议 |

轮询的判据（实现见 `src/poller.rs`）：

1. **只看 `tags/list`**：ghcr / Harbor / TCR 都实现了 OCI Distribution 的这一条读接口；
2. **去重靠账本**：`(component, version)` 最近一次 run 是 `ok` 且源 digest 未变 → 跳过；
3. **失败不自动重试**：上一次是 `failed` 就等人工 `sync` / `retry`。否则「源 tag 被移动」
   这类失败会每轮重复，且第二轮会把漂移后的 digest 当成基线，等于**静默接受**漂移；
4. **`running` 只在超时后重跑**：超过 `stale_running_secs`（默认 1h）才当作上次进程崩溃
   留下的（对应 §8「恢复」），避免和在跑的 CLI 撞车；
5. **每轮有预算**：`max_per_round`（默认 5）限制自动触发次数，首次接入不会一口气推完历史 tag；
6. **最新优先**：`latest_only`（默认开）按 semver 只搬最新一个，`-alpha` / `-beta` 照常分发（§4.7 FR-21）。

如果以后确实要秒级，再按「窄入站」方案接 webhook：只放 `api.github.com/meta` 的 `hooks` 段、
只开 `/webhooks/github` 一条路径、HMAC 校验 + delivery 去重；并且**保留低频轮询对账**——
GitHub webhook 不保证重投（失败只能手工 redeliver），漏一条就是永久漏发。

**验收（P1）**：打一个新 tag 后 `2 × interval_secs` 内账本出现新 run；第二轮不重复分发；
源 tag 被移动后只出现一条 `source_tag_moved`，之后不再自动重试。

### 4.7 订阅的 GitHub 项目 → 最新制品 → 多云端（2026-11-29 增补）

**需求一句话**：把**订阅的 GitHub 项目**产出的**最新制品**（容器镜像 + Release 包）
在分钟级内同步到订阅项声明的**多个云端点**。**P1 只覆盖腾讯云（镜像 → TCR，包 → COS）与
阿里云（镜像 → ACR，包 → OSS）**；AWS / 华为 / 自建 Harbor 后置。云端点是一组可增删的配置，不写死在代码里。

| 编号 | 需求 | 验收 |
|---|---|---|
| FR-20 | **订阅是显式清单**：每个订阅项 = `owner/repo` + 制品类型（`image` / `release`）+ 目标集合（如 `["txc-cn","ali-cn"]`）；未订阅项目一律 400，不发任何上游请求（与 FR-3 同一条 allowlist） | 传未订阅项目 → 400，日志里没有对它的任何上游请求 |
| FR-21 | **「最新」有明确定义（已实现）**：镜像按 semver 排序（`-alpha` / `-beta` 参与比较且**照常分发**；非 semver 回退字典序），Release 按 `published_at`；`latest_only`（**默认开**）时每个订阅项只搬 semver 最大的、尚无 `ok` 记录的那个；关掉后按版本从新到旧、受 `max_per_round` 约束 | 一次推 3 个 tag，自动分发只搬最新那个；旧 tag 不自动补（回填关掉 `latest_only` 或走 `backfill`） |
| FR-22 | **两类制品同一套账本**：容器镜像（OCI index + blob）与 GitHub Release 包（assets + `checksums.txt`）都以 `(component, version, target)` 记账；包与镜像用同一份触发与去重纪律 | 同一版本的镜像与包都能在 `GET /api/syncs` 里查到 |
| FR-23 | **P1 目标只承诺腾讯云 + 阿里云**：镜像 → TCR（`dy-sec.tencentcloudcr.com/cloud/<repo>`）与 ACR（`<region>.cr.aliyuncs.com/<ns>/<repo>`），都走固定凭据；AWS ECR / SWR / Harbor 保留在同一套配置模型里，P2 再接 | 同一版本在 TCR 与 ACR 的 digest 一致；加云不改代码 |
| FR-24 | **非 OCI 的「包」放对象存储（2026-11-29 定）**：registry 只放 OCI 制品；Release 包（tar.gz / checksums）落对象存储，**P1 只做阿里 OSS 与腾讯 COS**（AWS S3 / S3 兼容端点后置），bucket + prefix 显式配置 | 包能被站点从对象存储直接下载；账本记录对象 key 与 checksum |
| FR-25 | **及时性**：新 tag / 新 Release 在 `2 × interval_secs`（默认 120s）内进入账本；失败不自动重试（§4.6） | 打 tag 后 2 分钟内 `GET /api/syncs` 能看到新 run |
| FR-26 | **AWS ECR（P2，暂不承诺）**：私有仓库需预建（push 不会自动创建）；凭据是 12h 的临时 token，需凭据插件续期；区域/账号显式配置 | P2 验收：推 ECR 成功且 digest 一致、token 自动续 |

**与现状的差距（不要把「计划」当成「已有」）**：

- 轮询已实现，已加 `latest_only` + semver 排序（默认只搬最新，`-alpha` / `-beta` 照常）；
- **Release 包 → target 的对象存储（腾讯 COS / 阿里 OSS）已实现**（`[targets.storage]` + 源上的 `releases`；
  目标端 HEAD 幂等、流式上传；测试覆盖，**真机待验证**）；
- 阿里云 ACR 目标只是配置支持（`[[targets]]` 加一条即可），**还没在 HK 主机上实测**；
- AWS ECR / S3、华为 SWR、自建 Harbor：**P2**，不在 P1 承诺范围；
- 「订阅清单」目前是 `[[sources]]`（含 `releases` / `storage`）+ `[poller] tag_regex`；
  还没有独立的「制品类型」结构（开 `releases = true` 就算订阅了包）。

**对象存储端点（P1：腾讯 COS / 阿里 OSS 已实现；推荐挂在 target 下）**：

```toml
[github]
api = "https://api.github.com"
token = "${SEC_GITHUB_TOKEN}"   # releases = true 时必须（未认证 API 只有 60 次/小时）

[[targets]]
name = "txc-cn"
registry = "dy-sec.tencentcloudcr.com"
namespace = "cloud"
username = "${SEC_TCR_USERNAME}"
password = "${SEC_TCR_PASSWORD}"

# 腾讯的「S3」就是 COS：作为 txc-cn 这个 target 的子项
[targets.storage]
kind = "cos"
region = "ap-guangzhou"
bucket = "wist-1347593047"
prefix = "wist-hub"          # 对象 key = <prefix>/<component>/<version>/<file>
secret_id = "${SEC_TX_COS_SECRET_ID}"
secret_key = "${SEC_TX_COS_SECRET_KEY}"

# 阿里云同理：ACR + OSS（作为 ali-cn target 的子项）
# [[targets]]
# name = "ali-cn"
# ...
# [targets.storage]
# kind = "oss"
# ...
```

顶层 `[[storage]]` 仍兼容（全局存储，`/api/storages` 里 `target = null`），但推荐挂在 target 下。

订阅项上开包同步：

```toml
[[sources]]
component = "wist-field-api"
registry = "ghcr.io"
repository = "dayu-sec/wist-field-api"
releases = true
storage = ["txc-cn"]         # 选 target 的包存储；省略 = 全部 target 存储
```

- `releases = true` 要求配 `[github] token` 和至少一个 target storage：轮询每分钟都会查一次 API，
  未认证的 60 次/小时不够用（配置校验会直接拦）。
- 只搬 `state = uploaded` 的 asset；`checksums.txt` 当普通资产一样搬。
- 幂等靠目标端 `HEAD` + 大小一致；上传是流式（不在本地落包）。
- `kind = "cos"` 用 v5 签名，`kind = "oss"` 用 V4 签名（`OSS4-HMAC-SHA256`）；
  Canonical URI 总是带 bucket（即使请求走虚拟主机风格的 `/<key>`）。
- 账本记 `(component, version, storage, key, size, sha256)` 到 `hub_object`（只写不读）。
- 站点下载面已提供 API：`GET /api/components/{component}/downloads`（镜像引用 + 包签名 URL）与
  `GET /api/downloads/{component}/{version}/{file}`（302）；公开下载域名 / 独立下载令牌还没做。

## 5. 多云端差异

| 云端 | 仓库形态 | 凭据（P0：固定凭据） | 已知坑 |
|---|---|---|---|
| 腾讯云 TCR | `dy-sec.tencentcloudcr.com/cloud/<repo>` | 访问凭证（用户名 + 密码） | 上传偶发卡死（本次事故）；对 tag 覆盖/删除有审计要求 |
| 阿里云 ACR | `<region>.cr.aliyuncs.com/<ns>/<repo>` | 固定密码（个人/企业版） | 个人版有仓库数与拉取频率限制 |
| 华为云 SWR | `swr.<region>.myhuaweicloud.com/<org>/<repo>` | AK/SK 或长期登录指令 | 组织/命名空间需预建 |
| 自建 Harbor | `harbor.<site>/<project>/<repo>` | robot account（最小权限） | 自签名证书 → 需要 per-target `ca_file` |
| AWS ECR | `<acct>.dkr.ecr.<region>.amazonaws.com/<repo>` | STS（12 小时过期） | 私有仓库**必须预建**（push 不会自动创建）；**P2**：需要凭据插件换取临时 token |

> 结论：P0 把「固定用户名/密码 + 可选 CA + 可选 insecure（仅内网）」做成通用配置；
> **P1 只承诺腾讯云 TCR 与阿里云 ACR**（都是固定凭据）。需要换取临时凭据的云（AWS ECR / 部分 ACR）
> 作为 **P2 的凭据插件**，接口先留出来。每朵云都是 `[[targets]]` 里的一条，加云不改代码（FR-4 / FR-23）。

## 6. 数据模型

```text
hub_run    (id, component, version, source_ref, source_digest, state, actor,
            error_code, message, started_at, finished_at)
hub_target (run_id, target, state, target_digest, blobs_total, blobs_done,
            bytes_total, bytes_done, error, updated_at)
hub_blob   (run_id, target, digest, size, state, attempts, updated_at)
# 已实现（migration 0002）：Release 包 → 对象存储
hub_object (component, version, storage, key, size, sha256, state, updated_at)
```

- `state` 全部是闭集字符串（`pending/running/ok/failed/skipped`），便于前端与查询。
- 账本落 **PostgreSQL**（单库，平台级账本；不跟客户走）。测试用内存实现（与 `wist-evidence`
  同一做法：契约测试不需要 PG，SQL 路径由真机测试覆盖）。

## 7. 接口

```text
# CLI（发版主路径）
wist-hub-ctrl plan    --component wist-field-api --tag v0.8.0-alpha
wist-hub-ctrl sync    --component wist-field-api --tag v0.8.0-alpha [--target tcr] [--force]
wist-hub-ctrl status  --limit 20
wist-hub-ctrl package --component wist-field-api --tag v0.8.0-alpha [--storage tx-cos]
wist-hub-ctrl poll

# HTTP：管理面（控制台专用，admin 角色）
GET  /livez                     # 匿名，仅 {"status":"ok"}（编排探活）
GET  /healthz                   # 要令牌：版本 / 账本 / 轮询 / 凭据计数
GET  /metrics                   # 要令牌
GET  /api/meta                  # 管理接口清单（WEB 接口自检页的数据源）
GET  /api/targets
GET  /api/storages              # 对象存储端点 / 桶 / 前缀（不回声凭据）
POST /api/syncs            {component, tag, targets?, force?}
GET  /api/syncs?component=&version=&state=
GET  /api/syncs/{id}
POST /api/sources          {repo}   # owner/repo 或 GitHub URL；镜像/组件名/Release 开关自动推导
GET  /api/sources/{component}/artifacts   # best-effort：ghcr tags + GitHub Releases/assets
GET  /api/components
GET  /api/components/{component}/downloads?version=&target=
GET  /api/downloads/{component}/{version}/{file}?storage=   # 302 现签 URL
POST /api/syncs/{id}/retry {targets?}

# HTTP：开放面（站点 / 安装脚本，download 角色）
GET  /open/v1/openapi.json                                     # 公开 OpenAPI（无令牌）
GET  /api/openapi.json                                        # 控制台同源公开 OpenAPI（无令牌）
GET  /open/v1/meta
GET  /open/v1/components/{component}/downloads?version=&target=
GET  /open/v1/download/{component}/{version}/{file}?storage=   # 302 现签 URL
```

- **已实现（P1）**：`/livez`、`/healthz`、`/api/targets`、`/api/syncs`、`/api/syncs/{id}`、
  `POST /api/sources`、`/api/components`、下载面，以及开放面 `/open/v1/*`。
  `POST /api/syncs*` 仍是规划。
- **管理面与开放面分开**：两个监听、两套角色；管理路由不会出现在开放口上。
  令牌都来自 `wist-cred`（同一摘要表），开放面不另配站点令牌。
- `POST /api/sources` 把新源写到主配置同级的 `<配置名>.d/<component>.toml`（0600）并热更新内存快照；
  最简请求体是 `{"repo":"owner/repo"}`：组件名取仓库名、镜像取 `ghcr.io/owner/repo`，
  Release 包在配了 `[github] token` + target 下的 `[targets.storage]` 时自动开启。见 §17「源管理」。
- `GET /api/sources/{component}/artifacts`：源详情页的只读探测（registry `tags/list` +
  GitHub Releases/assets）；两边独立失败，错误分别落在 `image.error` / `release_error`。
- **下载地址**：管理面 `GET /api/components` / `GET /api/components/{component}/downloads` /
  `GET /api/downloads/{component}/{version}/{file}`；开放面同一份数据在
  `GET /open/v1/components/{component}/downloads` / `GET /open/v1/download/{component}/{version}/{file}`。
  返回镜像引用与 COS/OSS 预签名 GET URL；
  `version` 省略取最近一次 run 或 `hub_object` 最新版本；预签名 URL 有效期由服务端固定 300s。
  稳定链接是 302，预签名 URL 过期前可直接下载。见 §17「下载面」。

## 8. 可靠性

| 关注点 | 要求 |
|---|---|
| 重试 | 单 blob 指数退避（1s→30s，上限 8 次），失败不影响同批其它 blob；整 sync 失败可重入 |
| 限速 | 每目标可配「并发 blob 数」与「每秒字节上限」，避免把站点出口/云端配额打满 |
| 超时 | 连接 10s、单次读 300s 上限，卡住就断并重连（本次事故的直接对策：**不能无限等**；60s 会把「跨境慢但仍在进展」的层误杀，见 §17） |
| 一致性 | 完成后校验：目标 index digest == 源 index digest；不等则标 `failed(mismatch)` |
| 并发 | 同一 `(component, version, target)` 串行；不同目标并行 |
| 恢复 | 进程重启后把 `running` 视为 `pending` 重跑（幂等靠 FR-8/FR-10）；轮询另加 `stale_running_secs` 窗口，避免和在跑的 CLI 撞车（§4.6） |

## 9. 安全（零信任）

- **零信任**：管理面与开放面都是逐请求验凭据；绑定内网 IP / 防火墙只是纵深防御，
  不参与授权判断。唯一匿名路由是 `/livez`（零信息量）。
- 鉴权在路由层中间件（默认拒绝），不在 handler 里：新增路由忘标注也受保护。
- 管理面鉴权：cred 令牌（`wcr_…`，`admin` 角色）或 break-glass；**不允许无鉴权**。
  实现口径：`[credentials] file = <cred.toml>`（cred 通过 mTLS 推摘要，ctrl 只存 sha256）；
  未带 token → 401，token 无效 / 过期 / 撤销 → 401，角色不够 → **403**；
- 开放面鉴权：同一份 `[credentials]`，只检查角色 `download`（当前不按 `resources.components`
  限制组件范围）。break-glass **不接受**在开放面。
- 只搬不执行：服务不跑镜像、不执行仓里的任何脚本；不解析 Dockerfile。
- 凭据最小权限：每个目标一条只对该 namespace 有 push 的凭据。
- 审计：谁在什么时候把哪个版本推到哪个目标（`sync_run.actor`）。

## 10. 非功能指标

| 指标 | 目标 |
|---|---|
| 单镜像（≤ 200 MB、2 平台）分发到 3 个目标 | ≤ 5 分钟（正常网络；HK → 国内云以实测基线为准） |
| 卡死检测 | 单 blob 读超时 300s 即断开重连，不出现「28 分钟零进展」（60s 会把跨境慢层误杀，见 §17） |
| 断点重跑 | 已完成层 0 重传 |
| 账本写入 | 每次状态变化 1 次 upsert，不写流水 |

## 11. 部署与配置

- 单二进制 + systemd 或容器；**不需要 docker daemon、不需要特权的 BPF/网络能力**。
- 配置 TOML：`[server]`、`[ledger]`、`[poller]`、`[github]`、`[[sources]]`（allowlist）、`[[targets]]`（含子表
  `[targets.storage]`）、`[credentials]`（wist-cred 验证方：`file` / `listen_addr` / `store_path` /
  `required_roles`）；顶层 `[[storage]]` 只作为全局/兼容写法保留。
  `[poller]` 字段：`enabled` / `interval_secs` / `tag_regex` / `latest_only` / `max_per_round` /
  `targets` / `stale_running_secs`（见 §4.6）。
- 密钥走 `${SEC_…}`（`WIST_HUB_SEC_FILE`），与其它服务同一套。

### 11.1 运行主机：**香港（HK）**（已落地）

选 HK 的理由：它是少数能**同时**「快速出 GitHub、稳定进国内云 registry」的位置。
GitHub 托管 runner 不满足前者与后者同时成立——那正是 2026-11-28 事故的根因。

因此这台主机有下面这些硬要求：

| 项 | 要求 |
|---|---|
| 出网 | `api.github.com`、`github.com`（Release assets）、`ghcr.io`，以及每个目标云 registry；**只出不进**（不开放公网入站） |
| 管理面 | 只在内网 / VPN 内暴露；或干脆只跑 CLI（P0 允许 `wist-hub-ctrl` 仅本地命令行） |
| 凭据 | GitHub token（读 packages + releases）、TCR / ACR 的 **push** 凭据（P2 再补 SWR / ECR）；包落地另需对象存储凭据（OSS / COS）；只从密钥文件读 |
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
| **`wist-hub-ctrl`** | 同步引擎 + CLI + 管理 API + PG 账本 + `/metrics` | 不构建镜像、不做 UI |
| **`wist-hub-web`** | 只读控制台：目标状态、每次 sync 的逐层进度、失败原因（重试在 ctrl 侧触发） | 不直连 registry、不持任何云端凭据（只跟 ctrl 说话） |
| **`wist-hub-stack`** | 部署：`gops` 栈（ctrl + PG + web + 反向代理），镜像 tag 与密钥落点 | 不包含业务逻辑 |

各自的技术口径：

- `wist-hub-ctrl`：Rust 单二进制（`clap` CLI + `axum` 管理面），`sqlx` 走运行时绑定；
  复用 `wist-artifact`（digest / 命名 / 来源读取）；**不依赖 docker daemon**。
- `wist-hub-web`：React + Vite（与 `wist-field-web` 同一套外壳 / 主题）；P1 用 ctrl 的 `[server] token` 做管理面鉴权，
  后续可换成 `wist-cred` 签发的令牌（入口与 401 广播不变）。
- `wist-hub-stack`：由 `gops` 生成与维护，`sys/setting/vars.yml` 里维护三个镜像 tag。

## 13. 分期

| 阶段 | 内容 | 完成判据 |
|---|---|---|
| **P0** ✅ | 镜像同步（index + blob + tag）、账本（PG / 内存）、CLI、`POST /api/syncs`、`/healthz`、固定凭据目标 | 已达成：`wist-field-api:v0.8.0-alpha` 在 HK 主机分发到 TCR，digest 一致；断点续传经测试覆盖 |
| **P1** | **定时轮询 ✅（2026-11-29）**、**`latest_only` + semver ✅（2026-11-29）**、**Release 包 → 腾讯 COS ✅（待真机）**、**阿里 OSS ✅（2026-12-01，待真机）**、**web 控制台 ✅（2026-12-01）**、**运行期添加源 ✅（2026-12-01）**、**下载面 ✅（2026-12-01）**、ACR 实测、按目标重试 | 站点从 hub 拿 agentd 安装包，不再直连 GitHub；TCR 与 ACR 上同一版本 digest 一致 |
| **P2** | pull-through 缓存、cosign 验签、旧版本 GC、按站点策略「只同步白名单版本」；AWS ECR / S3、华为 SWR、自建 Harbor 目标与凭据插件 | 站点可在断外网时从缓存取任意已同步版本；新增一朵云只改配置 |

## 14. 与现有 CI 的关系

- CI **只产源**：镜像推 ghcr、二进制进 GitHub Release。
- **TCR（及其它目标云）的推送从各仓 release workflow 移除或降级为 best-effort**，
  统一由 hub 负责 —— 否则同一个 tag 有两个写入方，账本就不再是事实。
- 迁移顺序：hub P0 可用 → 抽掉 field 三仓的 TCR 步骤 → 其余仓跟进。
  （2026-11-29：field 三仓的 `Sync TCR` 已可由 hub 替代，可直接停用。）

## 15. 开放问题

| # | 问题 | 决定 |
|---|---|---|
| 1 | 仓名 | **`wist-hub-ctrl` / `wist-hub-web` / `wist-hub-stack`**（2026-11-28 定） |
| 2 | 部署位置 | **香港主机**（见 §11.1） |
| 3 | 账本用 PG 还是 jsonl | **PostgreSQL 单库**（测试用内存实现） |
| 4 | 是否需要「分发前验签」 | P2；P0 只校验 digest 与 Release checksums |
| 5 | 站点是否要「hub 直连拉」而不是走云 registry | P2 再议（pull-through） |
| 6 | 是否需要为老版本回填（把历史 tag 一次性搬到新云） | P1 提供 `backfill` 子命令 |
| 7 | 触发机制：轮询还是 GitHub webhook | **轮询优先**（2026-11-29）：HK 只出不进；webhook 仅在需要秒级时按「窄入站」方案接入（§4.6） |
| 8 | 非 OCI 的「包」放哪：各云对象存储还是打成 ORAS 推 registry | **对象存储**（2026-11-29 定）；**P1 只做阿里 OSS / 腾讯 COS**，AWS S3 与 S3 兼容端点后置（FR-24） |
| 9 | 「最新」按什么排序：semver 还是 GitHub API 时间 | **semver**（2026-11-29 定）：不额外依赖 GitHub REST；非 semver 仓库回退字典序 |
| 10 | ECR 的仓库名：`<namespace>/<leaf>` 还是裸 `<leaf>` | **P2 再定**（P1 不做 AWS）；当前配置只能拼前缀（省略 `namespace` = 沿用源仓 `owner/repo`） |
| 11 | prerelease（`-alpha` / `-beta`）要不要自动分发 | **要**（2026-11-29 定）：按 semver 规则参与排序，照常自动分发（FR-21） |

## 16. 验收（P0）

- [ ] `wist-hub-ctrl sync --component wist-field-api --tag v0.8.0-alpha --target tcr` 成功，
      `GET /api/syncs` 显示 `ok`，`target_digest == source_digest`；
- [ ] 同步到一半 `kill -9`，重跑后已完成层零重传，最终仍 `ok`；
- [ ] 把目标凭据改错 → 只有该目标 `failed(auth)`，其它目标 `ok`，错误里不带凭据明文；
- [ ] 目标已存在同 tag 不同 digest → 默认拒绝（`tag_exists`），`--force` 才覆盖并留审计；
- [ ] 源 tag 被移动（digest 变化）→ 账本标 `source_tag_moved`，不静默分发新内容；
- [ ] **在 HK 主机上实测并记录基线**：ghcr 拉取吞吐、到 TCR 的首字节时间与推送吞吐、
      到每个其它目标云的同样两项（数据写回本节所在文档，作为后续容量与告警阀值的依据）。

## 17. 实现现状（2026-11-29）

P0 已实现并**跑通真实分发**（`wist-hub-ctrl` v0.1.0，`main`）：

| 项 | 事实 |
|---|---|
| 真实分发 | 在 HK 主机（`hk-dev-wist-gateway-01`）把 `wist-field-api:v0.8.0-alpha` 推到 TCR：TCR 已有 13/15 层（CI 卡死前推上去的），本次补 2 层（58.7 MB），几十秒完成；`target_digest == source_digest`，本机 `docker pull` 复核一致 |
| 认证 | ghcr 与 TCR（Harbor）都要 **Bearer token 交换**（`WWW-Authenticate: Bearer realm=…,service=…`）；直接发 Basic 永远 401。客户端按 `scope=repository:<repo>:<actions>` 换 token 并缓存（TTL = `expires_in`-30s，上限 10 分钟），401 时清缓存重试一次 |
| 超时 | 连接 10s / 读 **300s**。60s 会把「跨境拉 30 MB 但仍在进展」误杀成故障（实测每次掐在 60s、重试 4 次全白跑） |
| 部署形态 | HK 主机 `/root/wist-hub`（release 二进制 + `.warp/sec-value.yml`，0600）；账本仍是内存，PG 待接 |
| 位置验证 | 同一镜像在 Mac（国内）跑不动、在 HK 几十秒 —— 反向印证 §11.1 的部署位置决策 |
| 触发（2026-11-29） | `[poller]` 轮询已实现：默认 60s 一次 `tags/list`，账本去重、失败不自动重试、每轮有预算；`latest_only` 默认开（semver 排序，`-alpha` / `-beta` 照常分发）；`poll` 子命令可跑单轮。webhook 未做（理由见 §4.6） |
| 包（2026-11-29） | `package` 子命令 + 轮询钩子：`[github]` 读 Release 资产 → 对象存储；目标端 `HEAD` + 大小幂等、流式上传、`hub_object` 审计。已用假 GitHub / 假 COS 做端到端测试；**HK 真机与真实桶仍待验证**（需要 `SEC_TX_COS_SECRET_ID/KEY`） |
| OSS（2026-12-01） | `kind = oss`：阿里云 V4 签名（`OSS4-HMAC-SHA256`），Canonical URI 带 bucket；与 COS 共用 key 布局与 `hub_object` 审计。假 OSS 端到端测试 + 官方规范化请求哈希回归；**真实桶待验证**（需要 `SEC_ALI_OSS_ACCESS_KEY_ID/SECRET`） |
| Web（2026-12-01） | `wist-hub-web`：React + Vite 只读控制台（与 `wist-field-web` 同一套外壳与主题）。页面：总览（组件 × 云矩阵）、同步记录、同步详情（逐目标 / 逐层进度）、目标与源。数据只来自管理面；新增 `GET /api/syncs/{id}`（run + targets + blobs），账本同步补读方法。令牌为 `[server] token`，`sessionStorage` 存储、`401` 回入口 |
| 源管理（2026-12-01） | 「订阅的源 → 添加源」调用 `POST /api/sources`：写主配置同级的 `<配置名>.d/<component>.toml`（0600）覆盖层 + 热更新内存快照；轮询每轮取快照，新源下一轮参与。重复 409、字段 / storage 校验 400、未鉴权 401；写盘失败回滚（内存不变） |
| 下载面（2026-12-01） | `GET /api/components`、`GET /api/components/{component}/downloads`、`GET /api/downloads/{component}/{version}/{file}`。镜像引用（源 + 各目标，状态/digest 来自最近 run）+ `hub_object` 里的包；COS v5 / OSS V4 预签名 GET，默认 300s；稳定链接 302。**OSS 预签名真机未验证** |
| 存储地址（2026-12-01） | `GET /api/storages`：`target/name/kind/region/bucket/prefix/endpoint/has_credentials`；包项带 `provider/region/endpoint/bucket/prefix` 与 `access_token`（短期预签名 URL）。**不下发 secret_id/secret_key** |
| 存储归属 target（2026-12-03） | 对象存储从全局 `[[storage]]` 改为 target 子表 `[targets.storage]`——一朵云（target）配自己的对象存储（腾讯 = COS）。存储名自动取 target 名，`Source.storage` 写的也是 target 名。顶层 `[[storage]]` 保留为全局/兼容写法（`/api/storages` 里 `target = null`） |
| 管理面凭据（2026-12-05） | 接入 `wist-cred`：`[credentials] file` 指向接入命令落的 `cred.toml`，cred 通过 mTLS 推送摘要（只存 sha256），管理面按 `Authorization: Bearer wcr_…` 验 token + 角色；`read` 角色 403，`[server] token` 降为 break-glass；`/healthz` 回报 `credentials.audience/registered` |
| 接口自检（2026-12-01） | `GET /api/meta` 自述接口清单（方法 / 路径 / 说明 / 鉴权 / 探测方式 / 外部）。Web 定期在浏览器里探测：内部 30s、外部 5min；写接口与 `/api/downloads/...` 不自动探测；4xx 无数据类按可达处理 |
| 已知缺口 | PG 账本未接（栈已包含 PG，现场接上即可）；HK 上的代码是 tar 拷贝（无 `.git`）；`wist-hub-stack` 0.1.0 已建立（ctrl + PG + web + 反代），镜像 tag 待首次 CI 发布；Release 包 → COS / OSS 已实现但**真机未验证**；ACR 实测未完成；AWS / SWR / Harbor 为 P2 |

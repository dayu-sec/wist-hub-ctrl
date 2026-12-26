# CHANGELOG

## [0.12.0-alpha] - 2026-12-26

### 新增：安全资源订阅（wist-cred-peer 0.9）

- 依赖升级：`wist-cred-peer 0.9`（含 0.8 安全资源订阅 / 0.9 集合定义表接口）、`wist-auth 0.5`。
- `[credentials]` 新增可选 `secrets_store_path` / `secrets_key_path`：启用后以订阅者身份
  接收 cred 推送的安全资源密文信封（缺省与 `credentials.json` 同目录的 `secrets.json` /
  `secret.key`，私钥不存在时自动生成 0600）；密文落盘、明文只在内存，重启重新解密。
- `/healthz` 的 `credentials` 新增 `secrets_enabled` / `secret_items` / `secret_unreadable` /
  `secret_kid` / `secret_public_key`，cred 心跳据此自动登记订阅者公钥。
- 摘要表 / 私钥 / 密文缓存都在 `data/ctrl` 持久目录；`secrets.json` 非空而 `secret.key`
  缺失时启动失败（避免静默换钥使旧密文全部解不开）。
- 文档：示例与 README 注明 `max_ttl_by_role` 为可选；缺省不截断 cred 签发的有效期。

## [0.11.0-alpha] - 2026-12-21

### 新增：向 cred 导出信任证书

- 新增 `[credentials.trust_anchors]` 配置（`file` / 可选 `hosts` / 可选 `id`）：
  把本服务的 CA 或证书文件配置给 `wist-cred-peer`，由 cred 通过
  `GET /api/v1/internal/trust-anchors` 主动拉取（不再依赖人工上传）。
- 依赖升级：`wist-cred-peer 0.7`（信任证书导出端点与 `TrustAnchorFile`）。

## [0.10.0-alpha] - 2026-12-21

### 新增（wist-cred trust bundle / P-384）

- 接入 `wist-cred` trust bundle 与 issuer keyset：启动期加载 `trust-bundle-signing.pub` /
  `issuer-root.pub`，bundle 落盘在 `store_path` 同目录的 `trust-bundle.json`，支持 root-signed keyset 自动轮换。
- 签发方授权记录签名支持 Ed25519 与 ECDSA P-384 双格式，接入命令下发的 P-384 公钥可直接验签。
- `/healthz` 的 `credentials` 增加 `trust_bundle_supported` / `root_rotation_supported` /
  `trust_bundle_revision` / `issuer_keys_generation` / `supported_signature_algorithms`，
  便于确认信任锚与推送状态。
- 依赖升级：`wist-cred-peer 0.6`、`wist-auth 0.4`。

## [0.9.0-alpha] - 2026-12-16

### 新增（源分组与说明）

- 源支持归属分组（`group`），`[[groups]]` 支持可空分组与分组说明；`/api/targets` 返回带说明的分组列表。
- 新增 `POST /api/groups` 新建分组、`PUT /api/groups/{name}` 修改分组说明；添加 / 修改源时校验分组必须已存在。
- 分组与说明持久化到 `<配置名>.d/groups.toml`，重载保留空组与说明，兼容旧版覆盖层。

## [0.8.0-alpha] - 2026-12-15

### 变更（开放面鉴权与公开契约）

- 开放面只检查角色，不再按 `resources.components` 限制组件范围。
- 新增匿名可读的 OpenAPI 3.1 契约：`GET /api/openapi.json` 与 `GET /open/v1/openapi.json`，
  供 AI / 客户端生成器阅读。

## [0.7.0-alpha] - 2026-12-15

### 变更

- 目标 tag 已存在且 digest 不同、未显式 `--force` 时改为跳过（不再标记失败）；同步结果保留原目标 digest，并提示需 `--force` 覆盖。
- 发布流水线暂时只推 ghcr，不推 TCR。
- 补充后台同步、源删除、tombstone 重载与自检令牌来源测试。

## [0.6.0-alpha] - 2026-12-15

### 新增（后台同步与源删除）

- 手动镜像 / Release 包同步改为后台异步任务：`POST /api/syncs` 与
  `POST /api/sources/{component}/packages/sync` 立即返回 `202 + job`，通过
  `GET /api/syncs/jobs/{id}` 查询状态与结果，长任务不再阻塞浏览器或反代。
- 新增 `DELETE /api/sources/{component}?confirm=<component>`：校验确认名后删除源并写 tombstone，
  重启后不会复活；只删除订阅配置，不删除已分发产物与历史账本。
- 自检响应新增 `token_source`，明确区分页面填写的 API token 与当前登录令牌；补充有效 / 无效
  token 与组件范围验证。

### 变更

- Release 包同步报告返回 `run_id`；后台任务状态保留近期 128 条并保留运行中任务。

## [0.5.0-alpha] - 2026-12-15

### 新增（源 / 目标配置与手动分发）

- `[[sources]]` / `[[targets]]` 拆分到 `wist-hub-ctrl.d/sources.toml` 与 `targets.toml` 现场数据文件：
  升级 / localize 不覆盖，首次只生成种子；`<component>.toml` 继续承载 Web 运行期修改。
- 源支持 `images = false`（纯 Release 包项目），并支持修改仓库、镜像 / Release 开关、凭据、存储
  与重命名（旧名字写 tombstone，重启后不会复活）。
- 新增手动同步接口：`POST /api/syncs`（镜像）与 `POST /api/sources/{component}/packages/sync`
  （Release 包）；Release 包同步写入账本（run / target / blob），与镜像分发通过 `source_ref` 区分。
- 对象存储支持 `push_endpoint` / `down_endpoint`（固定 https，自动推导 COS / OSS / S3 桶、地域与
  前缀），可分别配置写入与开放下载地址；新增 S3 兼容端点支持与独立 `down_registry`。
- 下载接口返回的镜像 tag / Release 按 alpha / beta / stable 通道挑选最近 3 个版本；OpenAPI 文档
  精简，移除冗长的 target 落点提示。

### 变更（轮询与账本）

- 纯 Release 包源（或镜像探测失败且开启 `releases`）直接轮询 GitHub Releases 并同步包；
  同 digest 且上次成功时不重复写 run。
- 修复源 JSON 的重复 `images` 字段；`sources` / `targets` 保留为覆盖层文件名，禁止用作组件名。

## [0.4.0-alpha] - 2026-12-14

### 变更（套件更名为 wist-hub）

- 仓库、二进制、镜像、配置路径、环境变量与文案统一由 `warp-hub` 改名为 `wist-hub`：
  二进制 / 配置为 `wist-hub-ctrl` / `wist-hub-ctrl.toml`，环境变量为 `WIST_HUB_CONFIG` /
  `WIST_HUB_SEC_FILE`，路径为 `/etc/wist-hub` 与 `/var/lib/wist-hub`，指标为 `wist_hub_*`，
  自检占位组件为 `__wist_hub_self_check__`。
- GitHub 仓库地址改为 `https://github.com/dayu-sec/wist-hub-ctrl`，示例配置改名为
  `wist-hub-ctrl.example.toml`。
- 凭据 audience 改为 `wist-hub`（需在 wist-cred 中登记同名认证系统）。

## [0.3.0-alpha] - 2026-12-14

### 新增（按 target 选地址 / 推荐地址）

- 下载接口新增可选 `target` 参数（开放面 `/open/v1/components/{component}/downloads`
  与管理面同路径）：
  - target 是有限的“云 × 大区”目录：`txc-cn` / `txc-hk` / `ali-cn` / `ali-hk` /
    `aws-cn` / `aws-hk`，不按城市拆；
  - 指定 target 时只返回该 target 的镜像与它对应 storage 下的包，并额外返回
    `recommended`（该 target 的 image + 全部 packages）；
  - 目录内但当前 hub 未配置 → `404 target_not_configured`；未知 → `404 target_not_found`；
  - OpenAPI 的 `target` 枚举由目录 + 当前配置动态生成，控制台接口文档直接展示可选集合。

### 变更（预签名 URL 有效期服务端化）

- 移除下载接口与稳定下载入口的 `expires` 查询参数；预签名 URL 固定由服务端签发 300s，
  响应保留 `expires_in` / `expires_at` 表示实际过期时间。

## [0.2.0-alpha] - 2026-12-13

### 变更（公开面与管理面分离）

- 路由分成两个监听：管理面 `/api/*`（控制台专用，admin 角色）与开放面 `/open/v1/*`
  （站点 / 安装脚本，`download` 角色）；两边路由**互不互通**：管理路由打在开放口是 404，
  反之一样。
- 开放面令牌**只来自 wist-cred**（同一块摘要表，不引入第二套凭据）：角色 `download`，
  且必须声明 `resources.components`；没声明 → 403 `component_scope_required`，
  不在范围内 → 404（不区分“不存在”与“无权”）。
- `[open]` 配置：`listen_addr`（默认 `0.0.0.0:19301`）/ `required_roles` / `allow_admin` /
  `public_base_url`。启用 `[open]` 必须有 `[credentials]`（启动期校验）。
- 新增 `[credentials].max_ttl_by_role`：cred 签多长由签发方提议，**用多久算有效由本服务裁**。

### 变更（零信任）

- 鉴权从 10 个 handler 里移到**路由层中间件**（默认拒绝）：新增路由忘标注也受保护。
- `/livez` 成为唯一匿名路由，且**只回 `{"status":"ok"}`**；`/healthz`（含版本 / 计数 /
  轮询 / 凭据状态）与 `/metrics` 现在**要令牌**。
- 开放面**不接受** break-glass 口令（它只属于管理面的应急入口）。
- `/api/meta` 只列管理接口，并附开放面的展示视图；开放面自述在 `/open/v1/meta`。

### 新增（接口展示与验证，对齐 `doc/api-display`）

- 服务端输出 **OpenAPI 3.1**（开放面）：`GET /api/api-status` 一次性返回探活结果 + spec；
  控制台只渲染，不维护第二份路径表。spec 里的路径由一致性测试钉住。
- **被动探活**（服务端发起，不依赖浏览器）：`listener / 路由`（`/open/v1/version`）、
  **鉴权闸**（不带令牌 → 401）、**对外 TLS**（系统信任链 + 主机名；没配地址 →
  `not_configured`，`http://` → `unavailable`）。
- **主动自检**：`POST /api/api-self-check { token? }` —— 只收令牌、不接受 URL / 方法；
  固定调用 meta / downloads / 无令牌基线 / listener，返回 `expect / http_status / ok /
  latency_ms / detail`（`ok: null` = 跳过），响应体截断 4KB。
- 新增匿名 `GET /open/v1/version`（只回服务名 / 版本 / 面名），供探活确认 listener 与路由。

### 新增（开放面入口与探活）

- `[open].public_base_url` 允许只写主机名（`hub.dev.wist.lab`），运行时按 `https://` 补；
  末尾 `/` 归一。
- `[open].probe_ca_file`：对外 TLS 探活的额外信任锚（自签 / 私有 CA 的入口用），
  **只信这一把 CA**，不是“接受任意证书”。

- `/api/api-status` 信封补 `required_role`（文档字段名；`required_roles` 仍保留）。
- 对外 TLS 探活读叶证书到期时间（openssl，只读元数据）：≤30 天 → `warning`，
  过期 → `unavailable`；信任判定仍只看系统根 + `probe_ca_file`。
- 自检补「不存在的组件 → 404」一项：证明鉴权已过、路由也通。

### 兼容性

- 外部如果直接用 `/api/components...` 拿包，需要迁到 `/open/v1/...`（管理面那三个接口保留给控制台）。
- 容器健康检查从 `/healthz` 改为 `/livez`。

## 0.1.0-alpha · 2026-12-13

### 新增（管理面接入 `wist-cred`）

- `[credentials]`：`file = <cred.toml>` / `listen_addr`（默认 `0.0.0.0:3103`）/ `store_path` /
  `required_roles`（默认 `["admin"]`）。cred.toml 的 `[identity]` + `[verify]` 是唯一来源，
  不在主配置里二次抄写；材料缺失 / 链不对启动期直接失败。
- 管理面 `Authorization: Bearer wcr_…`：摘要 → 角色 → 401 / 403；`read` 角色可认证但进不了管理面。
- `[server] token` 降为 break-glass（命中打 warn）；`[credentials]` 与 token 至少要配一个。
- `/healthz` 新增 `credentials: { enabled, audience, registered }`；摘要表只存 sha256、不进 PG。

### 调整（对象存储归属 target）

- 对象存储从全局 `[[storage]]` 改为 target 子表 `[targets.storage]`：一朵云（target）
  配自己的对象存储（腾讯 = COS，阿里 = OSS）。存储名自动取 target 名，`Source.storage`
  与下载面的 `storage` 字段写的也是 target 名。
- 顶层 `[[storage]]` 保留为全局 / 兼容写法（`GET /api/storages` 里 `target = null`）；
  与 target 存储重名会在加载时拒绝。
- `GET /api/targets` 的每个 target 新增 `storage`（`name/target/kind/region/bucket/prefix/endpoint/has_credentials`，
  不含凭据），`GET /api/storages` 补 `target` 字段。

### 调整（运行期源的覆盖层目录）

- 覆盖层从 `<config>.d/sources/<component>.toml` 改为**主配置同级**的
  `<配置名>.d/<component>.toml`；推荐布局 `conf/sync-hub.toml` + `conf/sync-hub.d/`。
- 文件内容不变（`[[sources]]` 片段），旧的运行期文件需要移到新目录；启动时自动合并。

### 新增（P1：对象存储地址）

- `GET /api/storages`：`kind / region / bucket / prefix / endpoint / has_credentials`；
  不回声 `secret_id` / `secret_key`。
- 下载面包项新增 `provider / region / endpoint / bucket / prefix` 与
  `access_token_type="presigned_url"` + `access_token`（短期预签名 URL）。

### 修复（P1：Release tag 与镜像 tag 的 `v` 前缀差异）

- `Github::release_by_tag` 精确 tag 404 后回退试一次另一形式（`0.39.0-alpha` ↔ `v0.39.0-alpha`）；
  对象 key / `hub_object.version` 仍用传入的镜像 tag，下载面按同一 version 能查到。
- 覆盖 `warp-parse` 这类 ghcr 不带 `v`、GitHub Release 带 `v` 的仓库。

### 新增（P1：接口清单）

- `GET /api/meta`：自述接口清单（方法 / 路径 / 说明 / 是否鉴权 / 探测方式 / 是否外部），
  供 `wist-hub-web` 的「接口自检」页渲染，避免文档与实现各写一份。

### 新增（P1：组件下载地址）

- `GET /api/components`：配置里的源 + 最近一次分发。
- `GET /api/components/{component}/downloads?version=&expires=`：镜像引用（源 + 各目标）+
  `hub_object` 里的包（COS v5 / OSS V4 预签名 GET URL）；`version` 省略取最近 run / 最新对象。
- `GET /api/downloads/{component}/{version}/{file}?storage=&expires=`：302 到现签 URL。
  `expires` 默认 300s（30–3600）；三个接口都要求管理面 token。
- 账本新增 `objects(component, version)` 读方法（内存 + PG）；内存对象快照补 `updated_at`。
- COS / OSS 客户端新增 `presign_get`；OSS 预签名**真机未验证**。

### 新增（P1：源详情与制品探测）

- `GET /api/sources/{component}/artifacts`：registry `tags/list`（semver 排序取最新 30）+ GitHub Releases
  （最近 10 个）及其 assets；两边独立失败，错误分别落在 `image.error` / `release_error`。
- `/api/targets` 的 source 信息补全 `registry` / `repository` / `releases` / `storage` / `has_credentials`，
  供 Web 源详情页展示（仍不回声凭据）。

### 新增（P1：运行期添加源）

- `POST /api/sources`：校验 → 写主配置同级的 `<配置名>.d/<component>.toml`（0600）覆盖层 → 热更新内存快照。
  最简请求体 `{repo}`：组件名取仓库名、镜像取 `ghcr.io/owner/repo`，Release 包在配了
  `[github] token` + target 下的 `[targets.storage]` 时自动开启；分字段写法仍保留。
- `Config::load` 启动时合并覆盖层；不直接改写主配置，失败时运行中的配置不变。
- 配置快照改为 `ConfigStore`（`Arc<Config>` + 读写锁）；poll / sync / 管理面每轮取快照，
  新源下一轮轮询就生效，不需要重启。
- 重复组件 409 `source_exists`，字段 / storage 校验失败 400 `invalid_source`，写盘失败 500 `config_write_failed`。

### 新增（P1：管理面单次同步详情）

- `GET /api/syncs/{id}`：返回 `run` + 每个 target 的快照（digest / 层 / 字节 / 错误）+ 逐层状态
  （`hub_target` / `hub_blob`），供 `wist-hub-web` 详情页使用。
- 账本新增读方法 `run` / `targets` / `blobs`（内存与 PG 同步）；内存实现现在也保留 blob 的
  `size / state / attempts / updated_at`。

### 新增（P1：Release 包 → 阿里 OSS）

- `[[storage]] kind = "oss"`：阿里云 OSS 的 V4 签名（`OSS4-HMAC-SHA256`），
  与 COS 共用 `secret_id` / `secret_key`（即 AccessKey ID / Secret）与 `<prefix>/<component>/<version>/<file>` 的 key 布局。
- 目标端 `HEAD` + 大小一致跳过、流式上传、失败只影响单个资产；`hub_object` 审计不变。
- 存储客户端收口到 `ObjectStore`（`cos` / `oss` 两个分支），后续加 S3 只多一条分支。
- 契约测试：对着假 OSS 验 V4 签名、上传与第二轮零 PUT；另用官方文档的规范化请求哈希做单元回归。

### 新增（P1：Release 包 → 腾讯 COS）

- `wist-hub-ctrl package --component X --tag vY [--storage name]`：从 GitHub Release 拉资产，
  流式传到 `[[storage]]`；P1 只实现 `kind = "cos"`。
- 轮询钩子：源上 `releases = true` 时，镜像同步后自动跑同一个 tag 的包同步。
- 幂等看目标端（COS `HEAD` + 大小一致就跳过）；账本新增 `hub_object`（migration 0002）。
- 配置：`[github]`（api / token）、`[[storage]]`（cos：region / bucket / prefix /
  secret_id / secret_key）；源上 `releases` / `storage`。

### 新增（P1：定时轮询）

- **`[poller]`**：`serve` 时后台按 `interval_secs`（默认 60s）读源 registry 的
  `GET /v2/<repo>/tags/list`，发现新 tag 自动触发分发；新增 `poll` 子命令跑单轮。
- **去重靠账本**（`Ledger::latest`）：`ok` 且源 digest 未变 → 跳过；`failed` → 不自动重试
  （等人工 `sync` / `retry`，避免把 tag 漂移当成新基线而静默接受）；`running` 超过
  `stale_running_secs`（默认 1h）才当崩溃遗留重跑。
- **「最新制品」**：`latest_only`（默认开）每个订阅项只搬 semver 最大的那个 tag；
  `v1.10.0` > `v1.9.0`，`-alpha` / `-beta` 按 semver 规则参与比较并照常分发；
  非 semver tag 回退字典序。关掉后按版本从新到旧、受 `max_per_round` 约束（回填用）。
- **范围与节奏**：`tag_regex`（搜索式 regex）、`max_per_round`（默认 5）、`targets`。
- 为什么不接 GitHub webhook：HK 主机「只出不进」（设计稿 §4.6）；
  需要秒级时再按窄入站方案接入，并保留低频轮询对账。

## 0.1.0 · 2026-11-28

### 新增（P0：镜像分发 + 账本 + CLI）

从 2026-11-28 的发版事故（CI→TCR 推送卡死 28 分钟 ×2）抽出来的独立服务：CI 只产源，
分发由 `wist-hub-ctrl` 做。

- **源**：ghcr 镜像 tag → digest；展开 OCI index（多平台 + attestation），
  子 manifest 与 blob 全搬。源仓必须在 `[[sources]]` allowlist 里。
- **目标**：任意 OCI Distribution registry（TCR / ACR / SWR / Harbor），
  每个目标独立凭据（Basic）、可选 CA / `insecure`、并发度。
- **传输**：blob 先 `HEAD` 跳过已有层，缺的流式上传（`POST uploads` → `PATCH` → `PUT ?digest=`），
  本地不落整镜像；单 blob 4 次指数退避，连接 10s / 读 60s 上限（**不无限等**）。
- **顺序**：所有 blob → 子 manifest（按 digest）→ 最后写 tag；写后校验 digest，不一致按失败。
- **幂等**：重跑零上传；断点续传以目标端 `HEAD` 为事实来源（账本丢行也不漏层）。
- **防呆**：同 `(组件, 版本)` 源 digest 变化 → `source_tag_moved` 拒绝；目标同 tag 不同 digest →
  默认拒绝，`--force` 才覆盖。
- **账本**：PG（`hub_run` / `hub_target` / `hub_blob`），记录源/目标 digest、blob 计数、字节、错误；
  没配 PG 时退化为内存账本（只用于本地联调）。
- **CLI**：`plan`（只算不搬）、`sync`、`status`；`serve` 提供 `/healthz`、`/metrics`、
  `/api/syncs`、`/api/targets`（管理面要求 `[server] token`）。
- **密钥**走 `sec-value.yml`（`WIST_HUB_SEC_FILE`，缺省 `~/.galaxy/sec_value.yml`）：
  与 `wist-evidence` / `wist-center` 同一套 `orion-sec` / `orion-variate` 口径 ——
  `${SEC_...}` 先查文件、环境变量覆盖，展开后仍含占位符就启动失败并点名；
  文件里的键会被规范成 `SEC_` 前缀 + 全大写（`tcr_password` 等价于 `SEC_TCR_PASSWORD`）。

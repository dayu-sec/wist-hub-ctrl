# wist-hub-ctrl

`wist-hub` 套件的**控制面**：把 CI 产出的镜像从 ghcr 分发到一个或多个云 registry。

> 需求与方案：[`docs/artifact-and-image-distribution.md`](docs/artifact-and-image-distribution.md)
> （问题、目标、多云差异、账本、分期、实现现状）。
> 触发背景：2026-11-28 发版时 `wist-field-api:v0.8.0-alpha` 的 CI→TCR 推送两次卡死
> （构建 2 分钟完成、`pushing layers` 之后 28 分钟零进展）。CI 独占这条通道，失败只能整轮重跑。

## 一句话

**CI 只产源；分发由这里做。** 一次 `sync` 把某个 tag 推到所有目标云，按 blob 断点续传，
只用 digest 判等，tag 最后写。

## 当前覆盖

| 能力 | 状态 |
|---|---|
| 源：ghcr 镜像 tag → digest、index 树（多平台 + attestation） | ✅ |
| 目标：任意 OCI Distribution registry（P1 实测 TCR / ACR；SWR / Harbor / ECR 配置支持） | ✅ |
| blob 级幂等（目标 `HEAD` 跳过）、流式上传（不在本地落整镜像） | ✅ |
| tag 最后写；digest 不一致按失败 | ✅ |
| 账本：PG（`hub_run` / `hub_target` / `hub_blob` / `hub_object`） | ✅ |
| 管理面「接口可用性」：`GET /api/api-status`（探活 + OpenAPI）、`POST /api/api-self-check`（固定列表回环自检） | ✅ |
| CLI：`plan` / `sync` / `status` / `package` / `poll`；`serve` 起**两个监听**：管理面（`/livez`、`/healthz`、`/metrics`、`/api/syncs`、`/api/syncs/{id}`、`/api/targets`、`/api/storages`、`/api/meta`、`POST /api/sources`、`GET /api/sources/{component}/artifacts`、`GET /api/components`、`GET /api/components/{component}/downloads`、`GET /api/downloads/{component}/{version}/{file}`）与开放面（`/open/v1/meta`、`/open/v1/components/{component}/downloads`、`/open/v1/download/{component}/{version}/{file}`） | ✅ |
| 源 tag 被移动 / 目标 tag 冲突 → 默认拒绝，`--force` 才覆盖 | ✅ |
| **定时轮询**（`[poller]`，默认 60s 查 `tags/list`，账本去重） | ✅ |
| **「最新制品」**（`latest_only` + semver 排序，`-alpha` / `-beta` 照常分发） | ✅ |
| **Release 包 → target.storage（腾讯 COS / 阿里 OSS）**（源上的 `releases`；HEAD 幂等） | ✅（OSS 待真机实测） |
| ACR 实测 | ⬜ P1（设计稿 §4.7） |
| web 控制台（`wist-hub-web`：总览矩阵 / 同步记录 / 详情 / 目标与源） | ✅ |
| AWS ECR / S3、华为 SWR、自建 Harbor | ⬜ P2 |
| pull-through 缓存、cosign 验签、旧版本 GC | ⬜ P2 |

## 添加源（运行期）

`wist-hub-web` 的「订阅的源 → 添加源」调用 `POST /api/sources`，把新源写到**覆盖层**：

```text
<配置名>.d/<component>.toml     # 0600；与主配置同级
```

例如：

```text
wist-hub/conf/sync-hub.toml
wist-hub/conf/sync-hub.d/warp-parse.toml
```

- 不直接改写主配置（主文件可能由部署工具管理、含 `${SEC_…}` 引用）；
- 写盘成功后才替换内存快照，校验 / IO 失败时运行中的配置不变；
- `Config::load` 启动时合并该目录，**重启后仍在**；一个源一个文件，删除文件即移除；
- 轮询每轮取一次配置快照，新源下一轮就参与发现，不用重启；
- 覆盖层只合并 `[[sources]]`；目标云仍在 `[[targets]]` 里手工维护。

请求体（只填仓库地址）：

```json
{ "repo": "https://github.com/dayu-sec/wist-field-api" }
```

ctrl 自动推导：

| 字段 | 规则 |
|---|---|
| `component` | 仓库名（`wist-field-api`） |
| `group` | 可选分组名（Web 按组展示 / 筛选，留空 = 未分组） |
| `registry` / `repository` | `ghcr.io` / `owner/repo` |
| `images` | 是否有容器镜像（默认 `true`）；纯二进制项目设 `images = false`，只同步 Release 包 |
| `releases` | 配了 `[github] token` + 至少一个 target storage 时自动开；否则只同步镜像并在 `notes` 里说明 |
| `storage` | 省略 = 全部 |

`owner/repo`、`https://github.com/owner/repo`、`git@github.com:owner/repo.git` 都接受。
分字段写法（`component` / `registry` / `repository` / `releases` / `storage` / 凭据）仍保留给高级用法；
凭据请用 `${SEC_…}` 引用。重复组件回 409 `source_exists`，字段 / storage 校验失败回 400 `invalid_source`。

源详情页用 `GET /api/sources/{component}/artifacts` 做 best-effort 探测：

- 镜像：源 registry 的 `tags/list`，按 semver 排序后按 alpha / beta / stable 通道挑，最多 3 个版本；
- 包：GitHub Releases/assets，同样按通道挑，最多 3 个版本（探测最近 30 个）；
- 两边独立失败，错误写进各自的 `error` / `release_error`，不影响另一个；
- 只读，不触发同步、不写账本。

## 接口自检

`GET /api/meta` 由 ctrl 自述**管理面**接口清单，`wist-hub-web` 的「接口自检」页直接渲染，
不在前端维护第二份；开放面是另一份契约，自述在 `GET /open/v1/meta`（同一个人看得到，
但**不是同一张表**：管理接口不会出现在开放面的清单里）。

WEB 会定期在浏览器里真实请求这些只看不写的接口：

- 探活由**服务端**发起（listener / 鉴权闸 / 对外 TLS）；TLS 会读叶证书到期时间，
  ≤30 天报 `warning`；
- 内部接口每 **30s**；GitHub / registry 外部接口每 **5 分钟**；
- `POST /api/sources` 与需要具体文件的 `GET /api/downloads/...` 不自动探测；
- 4xx 里的「无数据」类响应（`version_required` / `run_not_found` / `artifact_not_found` /
  `source_not_found`）按可达处理；`401` / `5xx` 算失败。

## 下载地址（API）

两个面都说这件事，但受众不同：

- **管理面**（`/api/components...`）：控制台展示，令牌是 admin；
- **开放面**（`/open/v1/...`）：站点 / 安装脚本用，令牌是 cred 签发的 `download` 角色
  （当前只检查角色，不按 `resources.components` 限制组件范围）。两边返回同一份数据，
  只是稳定下载链接指向各自的面。
- **公开接口契约**：`GET /api/openapi.json`（控制台同源）与 `GET /open/v1/openapi.json`（开放面）
  无需令牌，返回与「接口清单」页一致的 OpenAPI 3.1 JSON，供 AI / 客户端生成器阅读。

```text
GET /open/v1/components/{component}/downloads?version=&target=
     → { component, version, expires_in,
         images:   [{ target, reference, state, digest }],
         packages: [{ storage, key, file, size, sha256, state, download_path, url, expires_at }],
         recommended?: { target, image, packages } }   # 仅指定 target 时出现

GET /open/v1/download/{component}/{version}/{file}?storage=
     → 302 Location: <现签的 GET URL>
```

管理面对应的是 `/api/components`、`/api/components/{component}/downloads`、
`/api/downloads/{component}/{version}/{file}`。

- `version` 省略：取账本里该组件最近一次 run，再退到 `hub_object` 的最新版本；都没有回 400 `version_required`。
- `target` 是有限的“云 × 大区”目录（不按城市拆）：`txc-cn` / `txc-hk` / `ali-cn` / `ali-hk` / `aws-cn` / `aws-hk`。当前 hub 实际配置了哪些以 `[[targets]]` 为准；目录内但未配置回 404 `target_not_configured`，完全未知回 404 `target_not_found`。
- `target` 省略：返回 `source` + 全部已配置 target（目录 / 发现用途）。指定 target（`[[targets]].name`）时只返回该目标的镜像，以及该目标 `[targets.storage]` 下的包。安装脚本应显式指定 target，不要把全量列表交给下载者自己挑。
- `recommended`：指定 target 时出现，是该 target 的推荐地址投影 —— `image` 是唯一镜像地址；`packages` 可能多个（不同平台/文件），全部保留，由调用方按文件选择。`target` 省略时不出现该字段。
- `images`：源镜像 + 各目标云 image reference（`registry/repository:version`），`state`/`digest` 来自该版本最近一次 run。
- `packages`：`hub_object` 里 `ok` / `skipped` 的对象；`url` 是 COS / OSS 的**预签名 GET URL**，`download_path` 是稳定链接（每次访问重新签名）。
- 预签名 URL 有效期由服务端固定为 300s（不接受客户端输入）；响应里的 `expires_in` / `expires_at` 是实际生效值。
- 三个接口都要求令牌（见下面「管理面鉴权」）；预签名 `url` 本身在过期前可直接下载，不需要令牌。
- 签名算法：COS v5、OSS V4；**OSS 预签名尚未在真实桶上验证**。

### 对象存储地址与访问令牌

```text
GET /api/storages
     → { storages: [{ name, target, kind, region, bucket, prefix, endpoint, has_credentials }] }
```

- 推荐挂在 target 下：`target` 是所属云，`name` 默认等于 target 名；顶层 `[[storage]]` 的
  `target` 为 `null`（兼容写法）。

- 配置只需关心两个对象根地址：`push_endpoint`（写入，含 bucket 与 prefix）与 `down_endpoint`
  （开放下载，空 = 同 `push_endpoint`）。地址只写 `host/path`，协议由实现固定使用 `https`；
  `down_endpoint` 可以指向另一个桶 / 地域（跨地域复制后只读），预签名按读取侧自己的 bucket / region 签；
  `kind` / `region` / `bucket` / `prefix` 从 URL 推导（AWS S3 / COS / OSS 虚拟主机地址，
  或自定义 S3 端点的 path-style `<endpoint>/<bucket>/<prefix>`）。旧的分字段写法仍兼容。
- **访问令牌是 `packages[].access_token`**：一个短期的预签名 URL（`access_token_type = "presigned_url"`），
  `url` 是同一个值；过期时间见 `expires_at`。
- **不下发 `secret_id` / `secret_key`**。需要长期 AK/SK 的客户端，请在云上单独申请只读凭据；
  hub 只发短期签名，避免把长期密钥散到站点。
- 腾讯云的对象存储就是 **COS**（`kind = "cos"`），阿里云是 **OSS**（`kind = "oss"`）；
  `s3` 只预留给未来的 AWS S3 / 其他 S3 兼容端点（P2），不用于腾讯。

## 快速开始

```bash
cp wist-hub-ctrl.example.toml wist-hub-ctrl.toml   # 填 ${...} 对应的环境变量
export WIST_HUB_DB_URL='postgres://hub:hub@127.0.0.1:5432/wist_hub'
export WIST_HUB_ADMIN_TOKEN='change-me'
export TCR_USERNAME=... TCR_PASSWORD=...

# 只算不搬：每个目标差多少层、tag 现在指哪儿
wist-hub-ctrl plan  --component wist-field-api --tag v0.8.0-alpha

# 执行分发（先 blob → 子 manifest → 最后 tag）
wist-hub-ctrl sync  --component wist-field-api --tag v0.8.0-alpha

# 只推一个云
wist-hub-ctrl sync  --component wist-field-api --tag v0.8.0-alpha --target txc-cn

# 最近记录
wist-hub-ctrl status --limit 20

# 把一个 tag 的 GitHub Release 资产同步到 target 存储（默认全部 target 存储）
wist-hub-ctrl package --component wist-field-api --tag v0.8.0-alpha

# 只推一个存储（可重复）
wist-hub-ctrl package --component wist-field-api --tag v0.8.0-alpha --storage tx-cos

# 跑一轮轮询（发现新 tag 并触发分发；给 systemd timer / 手工验证）
wist-hub-ctrl poll

# 管理面（`/healthz` 给编排，`/api/*` 给 wist-hub-web）
# `[poller] enabled = true` 时同时跑后台轮询
wist-hub-ctrl serve
```

## 配置口径（三条）

1. **源是白名单**：只有 `[[sources]]` 里登记过的组件能分发。
2. **凭据只从密钥文件/环境来**：与 `wist-evidence` / `wist-center` 同一套口径；
   变量缺失在加载期直接报错并点名（不会静默成空串）。
3. **目标命名空间显式**：`namespace` + 源仓最后一段（`dayu-sec/wist-field-api` → `cloud/wist-field-api`）。

## 密钥：`sec-value.yml`（与其它服务同一套）

配置里写 `${SEC_XXX}`；加载顺序：

1. `WIST_HUB_SEC_FILE` 指向的 YAML；没配时走 orion 的默认落点 `~/.galaxy/sec_value.yml`；
2. 进程环境变量**覆盖**文件里的同名键；
3. 展开后仍含 `${...}` → 启动失败并列出变量名（fail-closed）。

密钥文件的键会被规范化成 `SEC_` 前缀 + 全大写，所以下面两种写法等价：

```yaml
# /etc/wist-hub/sec-value.yml（0600）
SEC_WIST_HUB_DB_URL: postgres://wist_hub:...@pg:5432/wist_hub
SEC_WIST_HUB_ADMIN_TOKEN: change-me
SEC_TCR_USERNAME: "100000000001"
SEC_TCR_PASSWORD: "..."
SEC_GITHUB_TOKEN: "ghp_..."      # 私有镜源 read:packages + Release contents:read
# 包 → 腾讯 COS / 阿里 OSS（P1）
SEC_TX_COS_SECRET_ID: "AKID..."
SEC_TX_COS_SECRET_KEY: "..."
SEC_ALI_OSS_ACCESS_KEY_ID: "LTAI..."
SEC_ALI_OSS_ACCESS_KEY_SECRET: "..."
```

```yaml
# 也可以写成小写/不带前缀
wist_hub_admin_token: change-me
tcr_username: "100000000001"
tcr_password: "..."
```

> 不要把这些值写进 `wist-hub-ctrl.toml`、`.env.example` 或任何入库文件；
> 栈里由 `gops` 把 `sec-value.yml` 挂到 `/etc/wist-hub/`（镜像里已设 `WIST_HUB_SEC_FILE`）。

## 可靠性（为什么不会"卡 28 分钟"）

- 连接 10s、单次读 300s 上限：卡住就断，不无限等（60s 会把跨境慢层误杀，见设计稿 §17）；
- 单 blob 指数退避重试（1s→8s，4 次）；每次重试都重新开源的流；
- 断点续传的事实来源是**目标端 HEAD**：重跑只补缺层，账本丢行也不影响正确性；
- tag 在全部 blob 与子 manifest 到位后才写，中断不会留下"tag 在、层缺"；
- 同一 `(组件, 版本)` 的源 digest 变了 → 默认拒绝（`source_tag_moved`），不静默分发新内容。

## 测试

```bash
cargo test                 # 进程内两个假 registry：index 树、tag 最后写、幂等、断点续传、tag 冲突
cargo test --no-default-features   # 内存账本（不依赖 PG）
```

## 管理面鉴权（`wist-cred`）

`wist-hub-ctrl` 是 wist-cred 的**验证方（X）**：cred 签发 token 并通过 mTLS 推送摘要，
ctrl 只存 sha256，两个面都按摘要验 token。机制与 `wist-center` / `wist-field-api` 一致。

**零信任**：网络位置不产生任何权限——绑定内网 IP / 防火墙白名单只是纵深防御，
每个请求都要带凭据；唯一匿名路由是 `/livez`（只回 `{"status":"ok"}`）。

```toml
[credentials]
# 接入命令落的 cred.toml（identity + verify 都在里面）；不要把这些值再抄一遍。
file = "./identity/hub/cred/cred.toml"
# cred 推送摘要的 mTLS 监听。
listen_addr = "0.0.0.0:3103"
# 省略 = cred.toml 同目录的 credentials.json。
# 相对路径按 cred.toml 所在目录解。
# store_path = "credentials.json"
# 进管理面需要的角色（命中一个即可）。
required_roles = ["admin"]
# 角色 → 有效期上限（秒）：可选，缺省不设上限（完全按 cred 签发的 expires_at）。
# 配了会按 issued_at + 上限在验证侧截断，即使 cred 签得更长也会提前失效（多角色取最小）。
# max_ttl_by_role = { admin = 86400, download = 2592000 }
# 安全资源（cred 推送的密文信封）：启用后本服务可被 cred 选作订阅者。
# 缺省 = store_path 同目录的 secrets.json / secret.key（私钥不存在时自动生成，0600）。
# 相对路径按 cred.toml 所在目录解；secrets.json 非空而 secret.key 缺失会拒绝启动。
# secrets_store_path = "secrets.json"
# secrets_key_path = "secret.key"

# 开放面：站点 / 安装脚本。令牌同样来自 cred，这里不存任何令牌。
[open]
listen_addr = "0.0.0.0:19301"
# 凭据必须带 download 角色（当前只检查角色，不按 resources.components 限制组件范围）。
required_roles = ["download"]
# 管理角色也能用开放面（控制台展示下载地址需要）。
allow_admin = true
# 对外基址（只写主机名也行，运行时补 https://）；不配时只返回相对路径。
# public_base_url = "https://dl.example.com"
# 对外 TLS 探活的额外信任锚：自签 / 私有 CA 的入口只信这一把（不是「接受任意证书」）。
# probe_ca_file = "/certs/public/web-ca.crt.pem"
```

在 wist-hub 主机、栈根目录跑接入命令（地址由 cred 侧登记，不接受命令行参数）：

```bash
curl -fsSLk 'https://cred.example.com:4444/enroll/wot_…/join.sh' \
  | bash -s -- --insecure --dir './identity/hub/cred' --roles admin,read,download
```

- cred 侧登记的本服务名（`audience`）必须与 `cred.toml` 的 `[verify].audience` 一致；
  收数地址是 `https://<wist-hub 主机>:3103/api/v1/internal/credentials`。
- 接入命令同时下发 `trust-bundle-signing.pub` / `issuer-root.pub`（P-384），这两个公钥在启动期加载；
  首次接入或重新接入后需重启一次 ctrl。之后 cred 会推送 trust bundle / issuer keyset
  （落盘在 `store_path` 同目录的 `trust-bundle.json`）；签发方签名支持 Ed25519 与 ECDSA P-384。
- 启动期就把 TLS 建好：证书缺失 / 链不对**拒绝启动**，不留“只认凭据但 listener 起不来”的半启用状态。
- 摘要表只落 sha256，不进 PG；撤销后重启不会复活。
- 安全资源（`wist-cred-peer 0.9`）：启动期按 `secrets_store_path` / `secrets_key_path`
  装配订阅侧存储（缺省与 `credentials.json` 同目录）；凭据密文信封落盘、解密后明文只在内存，
  `/healthz` 上报 `secret_public_key` 供 cred 自动登记订阅者公钥。宿主读取用
  `CredentialRuntime::secret_value(collection, key)`（不落日志、不回显）。
- `[server] token` 降级为 **break-glass**：只在**管理面**可用（命中打 `warn`），开放面不接受。
- 状态语义：没带 token → 401 `missing_token`；token 不认识 / 过期 / 撤销 → 401 `invalid_token`；
  认证通过但角色不够 → **403**（`admin_role_required` / `open_role_required`）；
  摘要表读不了 → 500。
- `/healthz` 的 `credentials` 字段（`enabled` / `audience` / `registered` /
  `trust_bundle_supported` / `root_rotation_supported` / `trust_bundle_revision` /
  `issuer_keys_generation` / `supported_signature_algorithms` / `secrets_enabled` /
  `secret_items` / `secret_unreadable` / `secret_kid` / `secret_public_key`）用来确认推送与信任锚是否真到了；
  `registered = 0` 先查 cred 侧的对端登记与收数地址。

## 安全

- **零信任**：管理面与开放面都是逐请求验凭据；网络位置（回环 / 内网 / VPN）不参与授权判断。
  唯一匿名路由是 `/livez`（零信息量）；`/healthz` 与 `/metrics` 也要令牌。
- 管理面必须配 `[credentials]` 或 `[server] token`（两者都没有时 `serve` 拒绝启动）；
  开放面启用时必须配 `[credentials]`（令牌只来自 wist-cred）。
- 支持 `admin` / `read` / `download` 角色；`read` 能认证但进不了管理面（403），
  `download` 只能进开放面且必须声明组件范围。
- 鉴权在**路由层中间件**（默认拒绝），不在 handler 里；新增路由忘了标注也是受保护的。
- `targets[].insecure` 只给内网自签用，日志会 warn；优先用 `ca_file`；
- 不跑镜像、不执行仓里的脚本；只做 Digest 搬运。

## 后续

- `wist-hub-web`：只读控制台（目标状态、逐层进度、失败原因）。
- `wist-hub-stack`：`gops` 栈（ctrl + PG + web + 反代）已建立（0.1.0），
  见 `../wist-hub-stack/README.md`；镜像由各仓 CI 推送，栈只发部署包。
- P1：ACR 实测、站点下载面、按目标重试。

## 轮询（默认触发方式）

为什么不做 GitHub webhook：HK 主机只出不进，webhook 需要公网可达的接收端点（设计稿 §4.6）。

```toml
[poller]
enabled = true            # serve 时后台轮询
interval_secs = 60        # 低于 10 按 10 算
tag_regex = "^v[0-9]"     # 可选；搜索式 regex
latest_only = true        # 每个订阅项只搬 semver 最大的那个（含 alpha/beta）
max_per_round = 5         # latest_only=false 时每轮最多搬几个
# targets = ["txc-cn"]    # 可选；缺省全部分发
stale_running_secs = 3600 # running 超过这个时间当崩溃遗留重跑
```

纪律：账本去重（`ok` 且源 digest 未变就跳过）；**失败不自动重试**（等人工 `sync` / `retry`，
避免静默接受 tag 漂移）；`running` 超过 `stale_running_secs` 才当崩溃遗留重跑。

「最新」按 semver 排序（`v1.10.0` > `v1.9.0`；`v1.11.0-beta` 也照常分发），解析不了的 tag 按字典序排在后面。
需要回填历史版本时设 `latest_only = false` 并调大 `max_per_round`。

## 包（GitHub Release → target 的对象存储，P1：腾讯 COS / 阿里 OSS）

```toml
[github]
api = "https://api.github.com"
token = "${SEC_GITHUB_TOKEN}"   # releases = true 时必须（未认证 API 只有 60 次/小时）

[[sources]]
component = "wist-field-api"
registry = "ghcr.io"
repository = "dayu-sec/wist-field-api"
releases = true
storage = ["txc-cn", "ali-cn"]   # 选 target 的包存储；省略 = 全部 target 存储

# 腾讯云 target：镜像去 TCR，包落 COS
[[targets]]
name = "txc-cn"

[targets.docker_images]
push_registry = "dy-sec.tencentcloudcr.com"
down_registry = ""
namespace = "cloud"
username = "${SEC_TCR_USERNAME}"
password = "${SEC_TCR_PASSWORD}"

[targets.binary_packages]
kind = "cos"
region = "ap-guangzhou"
bucket = "wist-1347593047"
prefix = "wist-hub"
secret_id = "${SEC_TX_COS_SECRET_ID}"
secret_key = "${SEC_TX_COS_SECRET_KEY}"

# 阿里云 target：镜像去 ACR，包落 OSS
# [[targets]]
# name = "ali-cn"
# push_registry = "cn-hangzhou.cr.aliyuncs.com"
# down_registry = ""
# namespace = "dayu"
# username = "${SEC_ACR_USERNAME}"
# password = "${SEC_ACR_PASSWORD}"
#
# [targets.binary_packages]
# kind = "oss"
# region = "cn-hangzhou"
# bucket = "wist-hub-artifacts"
# prefix = "wist-hub"
# secret_id = "${SEC_ALI_OSS_ACCESS_KEY_ID}"
# secret_key = "${SEC_ALI_OSS_ACCESS_KEY_SECRET}"
```

对象 key = `<prefix>/<component>/<version>/<file>`；幂等靠目标端 `HEAD` + 大小一致，上传是流式。
轮询时源上 `releases = true` 就会自动跑；手工跑用 `wist-hub-ctrl package --component … --tag …`。
顶层 `[[storage]]` 仍兼容（全局存储），但推荐把存储挂在 target 下。

> tag 匹配：精确 tag 优先；镜像 tag 与 Release tag 只差一个 `v` 前缀时自动回退
> （例如 ghcr 的 `0.39.0-alpha` ↔ GitHub Release 的 `v0.39.0-alpha`）。
> 对象 key / 账本 version 仍用**传入的镜像 tag**，保证和 `/downloads?version=` 对得上。
`kind` 目前支持 `cos`（v5 签名）与 `oss`（V4 签名）；AWS S3 等后置（P2）。

# warp-hub-ctrl

`warp-hub` 套件的**控制面**：把 CI 产出的镜像从 ghcr 分发到一个或多个云 registry。

> 设计稿：[`wist-design/doc/design/foundation/artifact-and-image-distribution.md`](https://github.com/dayu-sec/wist-design/blob/main/doc/design/foundation/artifact-and-image-distribution.md)（需求、多云端差异、账本、分期）。
> 触发背景：2026-11-28 发版时 `wist-field-api:v0.8.0-alpha` 的 CI→TCR 推送两次卡死
> （构建 2 分钟完成、`pushing layers` 之后 28 分钟零进展）。CI 独占这条通道，失败只能整轮重跑。

## 一句话

**CI 只产源；分发由这里做。** 一次 `sync` 把某个 tag 推到所有目标云，按 blob 断点续传，
只用 digest 判等，tag 最后写。

## 当前覆盖（P0）

| 能力 | 状态 |
|---|---|
| 源：ghcr 镜像 tag → digest、index 树（多平台 + attestation） | ✅ |
| 目标：任意 OCI Distribution registry（TCR / ACR / SWR / Harbor），固定凭据 | ✅ |
| blob 级幂等（目标 `HEAD` 跳过）、流式上传（不在本地落整镜像） | ✅ |
| tag 最后写；digest 不一致按失败 | ✅ |
| 账本：PG（`hub_run` / `hub_target` / `hub_blob`） | ✅ |
| CLI：`plan` / `sync` / `status`；`serve`（`/healthz`、`/metrics`、`/api/syncs`、`/api/targets`） | ✅ |
| 源 tag 被移动 / 目标 tag 冲突 → 默认拒绝，`--force` 才覆盖 | ✅ |
| Release assets（tar.gz）分发、定时轮询、web 控制台、ECR 临时凭据 | ⬜ P1 |
| pull-through 缓存、cosign 验签、旧版本 GC | ⬜ P2 |

## 快速开始

```bash
cp warp-hub-ctrl.example.toml warp-hub-ctrl.toml   # 填 ${...} 对应的环境变量
export WARP_HUB_DB_URL='postgres://hub:hub@127.0.0.1:5432/warp_hub'
export WARP_HUB_ADMIN_TOKEN='change-me'
export TCR_USERNAME=... TCR_PASSWORD=...

# 只算不搬：每个目标差多少层、tag 现在指哪儿
warp-hub-ctrl plan  --component wist-field-api --tag v0.8.0-alpha

# 执行分发（先 blob → 子 manifest → 最后 tag）
warp-hub-ctrl sync  --component wist-field-api --tag v0.8.0-alpha

# 只推一个云
warp-hub-ctrl sync  --component wist-field-api --tag v0.8.0-alpha --target tcr

# 最近记录
warp-hub-ctrl status --limit 20

# 管理面（`/healthz` 给编排，`/api/*` 给 warp-hub-web）
warp-hub-ctrl serve
```

## 配置口径（三条）

1. **源是白名单**：只有 `[[sources]]` 里登记过的组件能分发。
2. **凭据只从密钥文件/环境来**：与 `wist-evidence` / `wist-center` 同一套口径；
   变量缺失在加载期直接报错并点名（不会静默成空串）。
3. **目标命名空间显式**：`namespace` + 源仓最后一段（`dayu-sec/wist-field-api` → `cloud/wist-field-api`）。

## 密钥：`sec-value.yml`（与其它服务同一套）

配置里写 `${SEC_XXX}`；加载顺序：

1. `WARP_HUB_SEC_FILE` 指向的 YAML；没配时走 orion 的默认落点 `~/.galaxy/sec_value.yml`；
2. 进程环境变量**覆盖**文件里的同名键；
3. 展开后仍含 `${...}` → 启动失败并列出变量名（fail-closed）。

密钥文件的键会被规范化成 `SEC_` 前缀 + 全大写，所以下面两种写法等价：

```yaml
# /etc/warp-hub/sec-value.yml（0600）
SEC_WARP_HUB_DB_URL: postgres://warp_hub:...@pg:5432/warp_hub
SEC_WARP_HUB_ADMIN_TOKEN: change-me
SEC_TCR_USERNAME: "100000000001"
SEC_TCR_PASSWORD: "..."
SEC_GITHUB_TOKEN: "ghp_..."      # 私有镜源的 read:packages
```

```yaml
# 也可以写成小写/不带前缀
warp_hub_admin_token: change-me
tcr_username: "100000000001"
tcr_password: "..."
```

> 不要把这些值写进 `warp-hub-ctrl.toml`、`.env.example` 或任何入库文件；
> 栈里由 `gops` 把 `sec-value.yml` 挂到 `/etc/warp-hub/`（镜像里已设 `WARP_HUB_SEC_FILE`）。

## 可靠性（为什么不会"卡 28 分钟"）

- 连接 10s、单次读 60s 上限：卡住就断，不无限等；
- 单 blob 指数退避重试（1s→8s，4 次）；每次重试都重新开源的流；
- 断点续传的事实来源是**目标端 HEAD**：重跑只补缺层，账本丢行也不影响正确性；
- tag 在全部 blob 与子 manifest 到位后才写，中断不会留下"tag 在、层缺"；
- 同一 `(组件, 版本)` 的源 digest 变了 → 默认拒绝（`source_tag_moved`），不静默分发新内容。

## 测试

```bash
cargo test                 # 进程内两个假 registry：index 树、tag 最后写、幂等、断点续传、tag 冲突
cargo test --no-default-features   # 内存账本（不依赖 PG）
```

## 安全

- 管理面必须配 `[server] token`（`serve` 没有它拒绝启动），默认只绑回环；
- `targets[].insecure` 只给内网自签用，日志会 warn；优先用 `ca_file`；
- 不跑镜像、不执行仓里的脚本；只做 Digest 搬运。

## 后续

- `warp-hub-web`：只读控制台（目标状态、逐层进度、失败原因）。
- `warp-hub-stack`：`gops` 栈（ctrl + PG + web + 反代）。
- P1：Release assets、定时轮询新 tag、按目标重试、ECR/ACR 凭据插件。

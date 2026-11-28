# CHANGELOG

## 0.1.0 · 2026-11-28

### 新增（P0：镜像分发 + 账本 + CLI）

从 2026-11-28 的发版事故（CI→TCR 推送卡死 28 分钟 ×2）抽出来的独立服务：CI 只产源，
分发由 `warp-hub-ctrl` 做。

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
- **密钥**走 `sec-value.yml`（`WARP_HUB_SEC_FILE`，缺省 `~/.galaxy/sec_value.yml`）：
  与 `wist-evidence` / `wist-center` 同一套 `orion-sec` / `orion-variate` 口径 ——
  `${SEC_...}` 先查文件、环境变量覆盖，展开后仍含占位符就启动失败并点名；
  文件里的键会被规范成 `SEC_` 前缀 + 全大写（`tcr_password` 等价于 `SEC_TCR_PASSWORD`）。

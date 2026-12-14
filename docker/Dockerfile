# ===========================================================================
# wist-hub-ctrl — 运行镜像（多架构）
#
# 与 `wist-gateway` 同一套做法：**二进制由 release 流水线按平台原生编译**，
# build context（本目录）按 `amd64/` `arm64/` 提供，镜像只负责打包，不在里面编译。
#
# 为什么不在镜像里编译：buildx 多架构会把 arm64 丢给 QEMU，sqlx 这种
# 重依赖能编到 40 分钟以上，而且构建机没有外网时 apt / crates.io 都会挂。
# ===========================================================================
FROM ubuntu:24.04

ARG TARGETARCH

LABEL org.opencontainers.image.source="https://github.com/dayu-sec/wist-hub-ctrl"
LABEL org.opencontainers.image.description="Artifact and image distribution: ghcr → multi-cloud registries"
LABEL org.opencontainers.image.licenses="Apache-2.0"

# 运行时需要：根证书（各云 registry 的 TLS）、静态 busybox（编排健康检查）、
# openssl（对外 TLS 探活读入口证书的到期时间；只读元数据，不参与信任判定）。
# uid 固定 10001：stack 里的配置与 sec-value.yml 按这个 uid 授权。
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates busybox-static openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin wist

# 预编译二进制（build context 按架构提供：amd64/wist-hub-ctrl、arm64/wist-hub-ctrl）
COPY ${TARGETARCH}/wist-hub-ctrl /usr/local/bin/wist-hub-ctrl

# 配置与密钥**不进镜像**：由 stack 挂载到 /etc/wist-hub。
ENV WIST_HUB_CONFIG=/etc/wist-hub/wist-hub-ctrl.toml \
    WIST_HUB_SEC_FILE=/etc/wist-hub/sec-value.yml

USER 10001:10001

# 管理面 / healthz（默认只绑回环；真实监听地址由配置决定）。
EXPOSE 19300

# 健康检查由编排（compose）按实际端口定义；镜像里只提供 /bin/busybox。
ENTRYPOINT ["wist-hub-ctrl"]
CMD ["serve"]

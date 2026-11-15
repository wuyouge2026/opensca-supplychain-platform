# 信创 / ARM64 适配现状与真机验证清单

> 更新：2026-11-15　适用：麒麟 V10 / 统信 UOS / openEuler（aarch64）
> 本文只记录**已核对的事实**与**明确未验证的缺口**。写"支持 ARM64"之前，请先看第 3 节。

## 1. 结论速览

| 项 | 状态 | 依据 |
|---|---|---|
| 镜像多架构构建 | ✅ 配置就绪 | `Dockerfile` 用 `--platform=$BUILDPLATFORM` 构建、按 `TARGETARCH` 分支下载工具（Dockerfile:241-244） |
| CI 双架构 | ✅ 配置就绪 | `.github/workflows/ci.yml` `platforms: linux/amd64,linux/arm64` |
| 基础镜像 arm64 可用 | ✅ 是 | `node:22-alpine/slim`、`python:3.13-slim`、`maven:3.9.9-eclipse-temurin-21`、`eclipse-temurin:21-jre`、`mysql:8.4`、`redis:7-alpine`、`nginx:1.27-alpine`、`minio` 均为官方多架构镜像 |
| 扫描器二进制的 arm64 构件 | ✅ 映射正确 | trivy `Linux-ARM64`、osv-scanner `linux_arm64`（Dockerfile:241-244）；am64 专用预置件仅用于 amd64 分支 |
| 信创一键安装脚本 | ⚠️ 已修但**未在真机跑过** | `scripts/install_xinchuang.sh`（见第 2 节修复记录） |
| 麒麟/UOS 真机验证 | ❌ **未做** | 无可用测试机 |

**一句话结论**：构建侧支持 ARM64 是真的（配置与构件命名都核对过），但"在麒麟/UOS 实机上装起来跑通"**没有验证过**。对外表述请写成"支持 ARM64 架构构建，已在 x86 环境验证，待国产 OS 真机验证"。

## 2. 2026-11-15 修复：安装脚本原本**跑不通**

`scripts/install_xinchuang.sh` 对着当前 `docker-compose.yml` 有 4 个硬缺陷（已修）：

| 缺陷 | 后果 | 修复 |
|---|---|---|
| 只生成 `POSTGRES_PASSWORD` | 平台用的是 **MySQL**；`MYSQL_ROOT_PASSWORD`/`MYSQL_PASSWORD` 是 `:?` fail-closed，`docker compose up` 直接报 required 退出 | 改为生成 compose 要求的全部 8 个必填变量 |
| 拉 `postgres:16-alpine` | 白拉一个 300MB+ 镜像，真正需要的 mysql 反而没预热 | 改为 mysql:8.4 / redis:7-alpine / minio / nginx:1.27-alpine |
| 写 `PLATFORM=linux/arm64` | compose 里**没有任何消费者**，等于没设平台 | 改为 `DOCKER_DEFAULT_PLATFORM`（compose 会读它） |
| 默认口令 `opensca_secret_2026`、时间戳 JWT | 弱口令长期留在 `.env` | 改为 `openssl rand -hex 24`（回退 python3 / urandom）现场生成，`.env` 以 `umask 177` + `chmod 600` 落盘 |

守卫：`tests/test_service_hardening.py::test_xinchuang_install_script_covers_all_required_env`
—— 解析 compose 的 `:?` 变量集合，断言脚本逐个生成，并禁止弱默认值与 postgres 镜像。

## 3. 未验证缺口（必须有真机才能关闭）

| # | 缺口 | 验证方法 | 风险点 |
|---|---|---|---|
| 1 | **麒麟 V10 SP3 / 统信 UOS 20 ARM64 实机安装** | 真机执行 `sudo bash scripts/install_xinchuang.sh`，观察 6 个阶段全部通过 | 国产内核的 cgroup v1/v2 差异、docker-ce 源适配 |
| 2 | 镜像内 **arm64 wheel 完整性** | 真机上 `docker compose build api worker beat`，确认 `pip install` 阶段无 "no matching distribution" | `onnxruntime`（AI 检测，`ai` extra）与 `torch`（不装）在 aarch64 上的轮子版本；缺轮子时应在构建期显式失败，而不是运行期静默降级 |
| 3 | 扫描器二进制在 arm64 上的**实际可执行** | `docker exec opensca-api trivy --version` / `osv-scanner --version` | 下载的构件是否匹配 musl/glibc、`jelly`/`semgrep` 是否有 arm64 版 |
| 4 | 国产 OS 上的 **Docker 版本**（常为 18.09/19.03） | `docker compose version` | 老版本不支持 `docker compose`（v2 插件）语法，需回落 `docker-compose`（v1）或升级 |
| 5 | 离线环境（无外网）部署 | 用离线包 + `docker save/load` 预置镜像 | 构建期联网拉 trivy/osv 会失败，需走 `BUILD_MODE=offline` 分支 |
| 6 | 国密 TLS / 商用密码合规 | 由客户环境决定 | 当前 nginx/Java 未启用 SM2/SM3/SM4；需要单独评估 |

## 4. 复现命令（在 x86 开发机上先跑通构建）

```bash
# 双架构构建（需要 buildx + QEMU 仿真）
docker buildx create --use --name osca-builder
docker buildx build --platform linux/amd64,linux/arm64 -t opensca-scanner:dev .
```

> 注意：**仿真构建通过 ≠ 真机可用**。QEMU 只验证"能否构建出镜像"，验证不了内核参数、systemd 集成、国产 OS 的 docker 版本差异。

## 5. 真机验收清单（建议直接作为交付测试项）

- [ ] `uname -m` = aarch64，`/etc/os-release` 为麒麟/UOS/openEuler
- [ ] `bash scripts/install_xinchuang.sh` 六阶段无 ERROR
- [ ] `docker compose ps` 中 mysql/redis/minio/api/spring-api/worker/beat/web/rulehub 均 running（healthy）
- [ ] `.env` 权限为 `600`，其中 8 个必填变量均非空且与默认值不同
- [ ] `curl -fsS http://localhost/api/health` 返回 ok（经 nginx 前门）
- [ ] 登录后能创建项目、提交一次扫描、看到报告（覆盖 Java↔Python 回调链路）
- [ ] `docker exec opensca-api trivy --version` 与 `osv-scanner --version` 可执行
- [ ] 断网重启一次，服务仍能起来（离线场景）

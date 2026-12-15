# 离线部署包依赖清单

> 生成时间：2026-06-30  
> 适用版本：v3.0  
> 用途：无互联网环境下的全量离线部署

---

## 1. Docker 镜像

### 1.1 必须预拉取的公共镜像（4 个）

| # | 镜像全名 | Tag | 来源 Registry | 用途 | 大小（估算）|
|---|---------|-----|-------------|------|------------|
| 1 | `public.ecr.aws/docker/library/mysql` | `8.4` | AWS ECR Public | SpringBoot 业务数据库 | ~600MB |
| 2 | `public.ecr.aws/docker/library/redis` | `7-alpine` | AWS ECR Public | 消息队列 / 缓存 | ~35MB |
| 3 | `quay.io/minio/minio` | `RELEASE.2024-12-18T13-15-44Z` | Quay.io | 对象存储 | ~300MB |
| 4 | `public.ecr.aws/docker/library/nginx` | `1.27-alpine` | AWS ECR Public | Web 前端反向代理 | ~25MB |

**合计约：960MB**

### 1.2 本地构建镜像时依赖的基础镜像（5 个）

构建 `opensca-scanner:latest`（根 Dockerfile）时需要：

| # | 镜像全名 | Tag | 用途 | 大小（估算）|
|---|---------|-----|------|------------|
| 5 | `public.ecr.aws/docker/library/python` | `3.13-slim` | 后端运行环境 | ~150MB |
| 6 | `public.ecr.aws/docker/library/node` | `22-alpine` | 前端构建 | ~130MB |

构建 `spring-api`（spring-api/Dockerfile）时需要：

| # | 镜像全名 | Tag | 用途 | 大小（估算）|
|---|---------|-----|------|------------|
| 7 | `public.ecr.aws/docker/library/maven` | `3.9.9-eclipse-temurin-21` | SpringBoot 构建 | ~700MB |
| 8 | `public.ecr.aws/docker/library/eclipse-temurin` | `21-jre` | SpringBoot 运行环境 | ~200MB |

**合计约：1.18GB**

### 1.3 可选扫描工具镜像（2 个）

| # | 镜像全名 | Tag | 用途 | 大小（估算）|
|---|---------|-----|------|------------|
| 9 | `aboutcode/scancode-toolkit` | `latest` | 代码克隆检测 Phase 1 | ~2GB |
| 10 | `aquasec/trivy` | `latest` | Trivy 容器镜像扫描备选 | ~100MB |

**合计约：2.1GB**

> **Docker 镜像总预拉取量：8 个必需 + 2 个可选 ≈ 4.2GB（含可选约 6.3GB）**

---

## 2. Python 依赖

### 2.1 核心运行依赖（来自 pyproject.toml + Dockerfile）

| 包名 | 版本要求 | 用途 | 来源 |
|------|---------|------|------|
| `celery` | >=5.4 | 分布式任务队列 | PyPI |
| `httpx` | >=0.27 | HTTP 客户端 | PyPI |
| `jinja2` | >=3.0 | HTML 模板引擎 | PyPI |
| `minio` | >=7.2 | MinIO 对象存储 SDK | PyPI |
| `numpy` | >=1.26 | AI 模型数值计算 | PyPI |
| `pydantic` | >=2.0,<3.0 | 数据模型验证 | PyPI |
| `pydantic-settings` | >=2.0 | 配置管理 | PyPI |
| `python-multipart` | >=0.0.9 | 文件上传解析 | PyPI |
| `pyyaml` | >=6.0 | YAML 配置解析 | PyPI |
| `redis` | >=5.0 | Redis 客户端 | PyPI |
| `requests` | >=2.31 | HTTP 客户端 | PyPI |
| `rich` | >=13.0 | CLI 输出美化 | PyPI |
| `typer` | >=0.12 | CLI 框架 | PyPI |
| `fastapi` | — | Web 框架 | PyPI |
| `uvicorn[standard]` | — | ASGI 服务器 | PyPI |
| `psycopg2-binary` | >=2.9 | PostgreSQL 驱动 | PyPI |
| `python-docx` | — | Word 报告生成 | PyPI |
| `docxtpl` | — | Word 模板引擎 | PyPI |
| `pyyaml` | >=6.0 | YAML 配置 | PyPI |
| `semgrep` | — | SAST 引擎（可选）| PyPI |

**合计：20 个包，约 250MB（含传递依赖）**

### 2.2 PDF 报告可选依赖

| 包名 | 用途 |
|------|------|
| `playwright` | HTML→PDF 渲染，需额外下载浏览器二进制（~300MB）|

### 2.3 AI 模型训练可选依赖（fine-tune）

| 包名 | 用途 | 大小（估算）|
|------|------|------------|
| `torch` | 深度学习框架 | ~800MB |
| `transformers` | HuggingFace 模型库 | ~50MB |
| `scikit-learn` | 机器学习 | ~30MB |
| `onnx` | 模型格式转换 | ~20MB |
| `onnxruntime` | ONNX 推理引擎 | ~30MB |
| `datasets` | 数据集加载 | ~20MB |

**合计：约 950MB（仅需在模型训练环境安装，生产环境可跳过）**

---

## 3. Node.js / 前端依赖

### 3.1 运行时依赖（来自 web/package.json）

| 包名 | 版本 | 用途 |
|------|------|------|
| `@emotion/react` | ^11.11.0 | CSS-in-JS |
| `@emotion/styled` | ^11.11.0 | 样式组件 |
| `@mui/icons-material` | ^5.15.0 | Material 图标 |
| `@mui/lab` | ^9.0.0-beta.5 | MUI 实验组件 |
| `@mui/material` | ^5.15.0 | MUI 核心组件 |
| `@tanstack/react-query` | ^5.101.0 | 数据请求管理 |
| `axios` | ^1.17.0 | HTTP 客户端 |
| `echarts` | ^6.1.0 | 图表库 |
| `echarts-for-react` | ^3.0.6 | ECharts React 封装 |
| `react` | ^18.2.0 | UI 框架 |
| `react-dom` | ^18.2.0 | DOM 渲染 |
| `react-router-dom` | ^6.20.0 | 路由 |

### 3.2 开发依赖（构建时需要）

| 包名 | 版本 | 用途 |
|------|------|------|
| `@vitejs/plugin-react` | ^4.2.0 | Vite React 插件 |
| `vite` | ^5.0.0 | 构建工具 |
| `vitest` | ^4.1.8 | 测试框架 |
| `@playwright/test` | ^1.60.0 | E2E 测试 |
| `@testing-library/react` | ^16.3.2 | 组件测试 |
| `jsdom` | ^29.1.1 | DOM 模拟 |

**npm ci 安装后约为 300MB（含 node_modules）**

---

## 4. SpringBoot / Maven 依赖

### 4.1 JVM 运行环境

| 组件 | 版本 | 用途 |
|------|------|------|
| Eclipse Temurin JDK 21 | 21 | 编译环境 |
| Eclipse Temurin JRE 21 | 21 | 运行环境 |
| Apache Maven | 3.9.9 | 构建工具 |

### 4.2 Maven 核心依赖（来自 pom.xml）

| 依赖 | 版本 | 用途 |
|------|------|------|
| `spring-boot-starter-web` | 3.3.5 | Web 框架 |
| `spring-boot-starter-jdbc` | 3.3.5 | 数据库访问 |
| `spring-boot-starter-data-redis` | 3.3.5 | Redis 缓存 |
| `mysql-connector-j` | — | MySQL JDBC 驱动 |
| `flyway-mysql` | — | 数据库迁移 |
| `minio` | 8.5.13 | 对象存储 SDK |
| `spring-security-crypto` | — | 密码加密 |
| `jjwt-api/jjwt-impl/jjwt-jackson` | 0.12.6 | JWT 认证 |

**Maven 依赖下载约 200MB（含传递依赖）**

---

## 5. 外部扫描工具 CLI

| 工具 | 版本 | 获取方式 | 预期路径 | 架构 | 大小 |
|------|------|---------|---------|------|------|
| **OpenSCA CLI** | 最新 | 源码编译或预编译二进制 | `docker/cli/opensca-cli` | amd64/arm64 | ~50MB |
| **Trivy** | 0.74.0 | 官方镜像抽二进制（`docker create` + `docker cp`）或 GitHub Releases 预编译 | `/usr/local/bin/trivy` | amd64/arm64 | 二进制约 161MB（release tar 约 48MB） |
| **OSV-Scanner** | 2.6.0 | 仓库内 LFS 预置件 / GitHub Releases 预编译 | `/usr/local/bin/osv-scanner` | amd64/arm64 | 约 55MB（57,524,384 B） |
| **Semgrep** | 1.177.0 | pip 安装（版本已在 Dockerfile 固定）| `/usr/local/bin/semgrep` | amd64/arm64 | ~30MB |
| **binwalk** | 最新 | pip 或 apt 安装 | `/usr/local/bin/binwalk` | amd64/arm64 | ~5MB |
| **Jelly** | 0.13.0 | 本地源码在容器内编译（预置件）或 `npm install -g @cs-au-dk/jelly@0.13.0`；需 Node ≥22 | `/opt/jelly/bin/jelly` | amd64/arm64 | ~165MB（含自带 node 运行时约 125MB） |

**合计：约 465MB（按实测二进制/依赖体积；Jelly 一项含 node 运行时）**

---

## 6. 配置文件与数据文件

| 文件 | 大小 | 说明 | 是否必需 |
|------|------|------|---------|
| `config.json` | 2.4KB | 扫描引擎配置 | ✅ 必需 |
| `VERSION` | 8B | 版本号文件 | ✅ 必需 |
| `.env` | 1.8KB | 环境变量（可基于 .env.example 生成）| ✅ 必需 |
| `nginx.conf` | 5.3KB | Nginx 反向代理配置 | ✅ 必需 |
| `docker/cli/opensca-cli` | 184B | **当前为占位脚本，需替换为真正 Linux 二进制** | ⚠️ 必须替换 |
| `rules/cn_vuln_db.json` | — | 国内漏洞库 | ✅ 必需 |
| `rules/malicious_packages.json` | — | 恶意包列表 | ✅ 必需 |
| `rules/source_risk_domains.json` | — | 来源风险域名 | ✅ 必需 |
| `rules/license_db.json` | — | 许可证数据库 | ✅ 必需 |
| `core/compliance/compliance_baselines.json` | — | 行业合规基线 | ✅ 必需 |
| `core/engines/fingerprint_db.json` | — | 代码克隆指纹库 | ✅ 必需 |

### 6.1 AI Copilot 对话历史（可选）

仅 `spring-api` 读取；未设置时均使用默认值，**不配置也能正常启动**。

| 环境变量 | 默认值 | 说明 |
|------|--------|------|
| `OPENSCA_COPILOT_RETENTION_DAYS` | `30` | 对话历史留存天数；**`0` = 关闭历史**（不落库，等价于"关闭即清"） |
| `OPENSCA_COPILOT_MAX_MESSAGES` | `200` | 单个会话的消息条数上限（达到后需新建对话） |
| `OPENSCA_COPILOT_PURGE_CRON` | `0 30 3 * * *` | 到期会话清理任务 cron（跨租户全局清理，每天 03:30） |

> 对话历史**仅本人可见**，只存消息文本不存上下文快照；到期会话由定时任务删除，删除会话同时级联删除消息。

### 6.2 AI 修复建议草稿（可选）

仅 `spring-api` 读取；未设置时均使用默认值。**草稿与业务数据物理隔离**：该功能的写操作只落
`remediation_draft` 与 `audit_log`，不会修改风险发现、复核记录或报告。

| 环境变量 | 默认值 | 说明 |
|------|--------|------|
| `OPENSCA_REMEDIATION_ENABLED` | `true` | 总开关；`false` 时生成与读写一律拒绝（前端隐藏入口） |
| `OPENSCA_REMEDIATION_MAX_CONTENT_CHARS` | `20000` | 单份草稿正文的字符上限（模型返回超长时截断并告警） |
| `OPENSCA_REMEDIATION_MAX_COMMENT_CHARS` | `1000` | 审核/编辑意见的字符上限 |
| `OPENSCA_REMEDIATION_RATE_LIMIT_PER_MINUTE` | `10` | 每用户每分钟最多生成几次（生成消耗大模型额度） |

> 生成依赖大模型：未在「AI 大模型配置」中启用 LLM 时，生成接口返回 **503 且不产生任何草稿记录**。

---

## 7. AI 模型文件（可选）

| 模型 | 预期路径 | 大小 | 用途 |
|------|---------|------|------|
| `chinese-roberta-wwm-ext` | `$OPENSCA_MODEL_DIR` | ~400MB | AI 恶意包检测 |
| fine-tuned 模型 | `$OPENSCA_FINE_TUNED_DIR` | ~100MB | 微调模型 |

---

## 8. 数据库初始化脚本

| 脚本 | 用途 | 说明 |
|------|------|------|
| `scripts/init-db.sql` | 创建 MySQL 数据库表结构 + 初始用户 | 首次部署时自动执行 |
| `flyway` 迁移脚本 | SpringBoot 自动执行 | 位于 spring-api 资源目录 |

---

## 9. 构建与部署脚本

| 脚本 | 用途 |
|------|------|
| `scripts/build.sh` | 一键构建所有 Docker 镜像 |
| `scripts/install.sh` | 常规安装脚本 |
| `scripts/install_xinchuang.sh` | 信创环境 ARM64 安装脚本 |
| `scripts/docker-entrypoint.sh` | Docker 容器入口脚本 |
| `scripts/backup.sh` | 数据备份 |
| `scripts/load-test.sh` | 负载测试 |
| `scripts/prepare-offline-package.sh` | **离线部署包准备脚本（新增）** — 一键拉取 Docker 镜像 + pip wheel + npm 缓存 + Maven 缓存 + 外部工具下载 |

---

---

## 10. 缺失清单（必须补齐）

以下组件在离线部署前 **必须准备**，当前为缺失或仅占位状态：

| # | 缺失项 | 缺失说明 | 处理方案 | 优先级 | 状态 |
|---|--------|---------|---------|--------|------|
| 🔴 1 | **OpenSCA CLI Linux 二进制** | `docker/cli/opensca-cli` 原为占位脚本 | ✅ **已替换** 为智能引导脚本：自动检测架构、支持环境变量覆盖、GitHub 自动下载 | **P0 已修复** | ✅ |
| 🔴 2 | **Docker 镜像离线包** | 8+ 个基础镜像需要预拉取并打包为 tar | `scripts/prepare-offline-package.sh` 一键拉取 + 导出 + 生成加载脚本 | **P0 脚本已就绪** | ✅ |
| 🟡 3 | **Python 依赖离线包** | 20+ pip 包需在有网环境 `pip download` | `scripts/prepare-offline-package.sh` 含 wheel 下载 + `install-python-deps.sh` | **P1 脚本已就绪** | ✅ |
| 🟡 4 | **npm 依赖离线包** | 18+ npm 包需离线缓存 | `scripts/prepare-offline-package.sh` 含 node_modules 打包 + 解压脚本 | **P1 脚本已就绪** | ✅ |
| 🟡 5 | **Maven 依赖缓存** | spring-api 构建需 Maven 仓库 | `scripts/prepare-offline-package.sh` 含 `mvn dependency:go-offline` | **P1 脚本已就绪** | ✅ |
| 🔵 6 | **AI 模型文件** | chinese-roberta-wwm-ext 约 400MB | HuggingFace 下载后放入指定目录 | **P2 可选** | ⏳ |
| 🔵 7 | **scancode-toolkit 镜像** | 代码克隆 Phase 1 可选依赖，约 2GB | `prepare-offline-package.sh` 含可选镜像下载 | **P2 可选** | ✅ |
| 🔵 8 | **Trivy/OSV-Scanner 二进制** | 可选外部扫描工具 | 版本**唯一来源是 Dockerfile 的 ARG**；`prepare-offline-package.sh` 按 ARG 下载，或 `python scripts/verify-engine-versions.py --stage-prebuilt` 产出 `prebuilt/` 预置件 | **P2 可选** | ✅ |

---

## 11. 离线部署包总容量预估

| 类别 | 最小值（必需） | 最大值（含可选） |
|------|--------------|----------------|
| Docker 基础镜像 | 2.1 GB | 4.2 GB |
| Python pip 包 | 250 MB | 1.2 GB（含 AI 训练）|
| npm 包 | 300 MB | 300 MB |
| Maven 依赖 | 200 MB | 200 MB |
| 外部 CLI 工具 | 275 MB | 535 MB |
| 配置文件/数据 | 10 MB | 10 MB |
| AI 模型 | — | 500 MB |
| **合计** | **~2.9 GB** | **~6.6 GB** |

### 离线部署包建议结构

```
opensca-offline-deployment/
├── docker-images/                # Docker 镜像 tar 包
│   ├── mysql-8.4.tar
│   ├── redis-7-alpine.tar
│   ├── minio.tar
│   ├── nginx-1.27-alpine.tar
│   ├── python-3.13-slim.tar
│   ├── node-22-alpine.tar
│   ├── maven-3.9.9-jdk21.tar
│   └── eclipse-temurin-21-jre.tar
├── python-packages/              # pip wheel 包
│   ├── requirements.txt
│   └── packages/*.whl
├── npm-cache/                    # npm 离线缓存
├── maven-repo/                   # Maven 仓库离线缓存
├── tools/                        # CLI 二进制
│   ├── opensca-cli-linux-amd64
│   ├── trivy-0.74.0-linux-amd64.tar.gz
│   ├── osv-scanner-linux-amd64
│   └── semgrep (pip 包中)
├── ai-models/                    # AI 模型（可选）
│   └── chinese-roberta-wwm-ext/
├── scripts/                      # 离线安装脚本
│   ├── load-images.sh            # docker load 所有镜像
│   ├── install-python-deps.sh    # 离线安装 pip 依赖
│   ├── build-images.sh           # 本地构建 opensca-scanner + spring-api
│   └── deploy.sh                 # docker compose up -d
└── README.md                     # 离线部署说明
```

---

## 12. 离线库包（libpack）契约与已知坑

> 适用范围：`OPENSCA_LIBPACK_ROOT` 指向的「当前生效版本」目录（compose 默认把卷 `libpack` 挂在 `/opt/opensca/libpack`）。
> 现场核对入口：**系统设置 → 规则库 / 特征库版本**（`GET /api/system/libpack`，仅管理员）。升级完先看这一页，再判成败。

### 12.1 目录契约

```
<卷根>/
├── current -> 2026.09.18-3        # 相对软链，指向当前生效的版本目录
├── 2026.09.18-3/                  # 版本目录（由 apply 脚本落地）
│   ├── manifest.json              # 清单（必需，文件名必须就叫 manifest.json）
│   ├── trivy/                     # trivy 漏洞库（trivy.db）
│   ├── osv/                       # OSV 离线数据
│   ├── platform/                  # 平台规则：cn_vuln_db.json / license_db.json /
│   │                              # malicious_packages.json / source_risk_domains.json / sast/
│   ├── semgrep/rules/             # SAST 规则
│   └── license-snapshot.json      # 许可证快照
└── apply-history.log              # 谁、什么时候、切到哪一版（审计；页面会显示最后 5 行）
```

`manifest.json` 字段：`packageVersion`、`generatedAt`、`components[]`（每项 `name` / `path` / `version` / `dataDate`，可选 `sha256`——**给了 sha256 就强校验，没给只告警不拦**）。

### 12.2 五个已知坑（均为实测踩到）

| # | 现象 | 原因 | 处理 |
|---|------|------|------|
| 1 | 页面显示「未安装离线库包」，但卷里明明有版本目录 | `current` 是**绝对路径**软链（`current -> /libpack/2026.09.18-1`），而卷挂在 `/opt/opensca/libpack` → 容器内链是断的 | 已修：`scripts/apply-libpack.sh` 的 apply 与 `--rollback` 都改为**相对软链**。存量环境执行 `ln -sfn <版本目录名> /opt/opensca/libpack/current`，并在 `apply-history.log` 追加一行 `REPAIR` |
| 2 | 链是好的，页面仍说「未安装」 | 版本目录里的清单名不是 `manifest.json`（收集器产出的是 `libpack-manifest.json`） | 组装包时保证包根有 `manifest.json`；页面诊断会列出「长得像清单」的候选文件 |
| 3 | 页面说「未安装」，但 api 容器里 `ls /opt/opensca/libpack` 正常 | `spring-api` 容器**没挂** libpack 卷（原先只有 api / worker / beat 挂了） | 已修：compose 给 `spring-api` 加 `- libpack:/opt/opensca/libpack:ro` |
| 4 | apply 报 `cp: cannot create regular file ...: Permission denied` 或 `preserving times ...: Operation not permitted` | 在容器里用**非 root** 用户跑脚本，而卷内历史目录属 root | 用 `--user 0` 跑（脚本会把新版本目录 chown 给容器用户 `999:999`） |
| 5 | apply 报 `cp: cannot copy a directory into itself`，或把内容写回源目录 | 清单里的 `packageVersion` 与**已存在的版本目录重名**（典型：直接拿现有版本目录当包） | 用一个**新**的 packageVersion，别复用已存在的版本号 |

### 12.3 应用与验证

```bash
# 应用（外网收包 → 内网导入后执行；必须在能写卷的容器里、以 root 运行）
# 包目录：内含 manifest.json 与该清单声明的全部数据
docker run --rm --user 0 --entrypoint sh \
  -v "$PWD/scripts:/s:ro" -v opensca_libpack:/libpack \
  -e LIBROOT=/libpack -e LIBPACK_ACTOR=ops opensca-scanner:latest \
  /s/apply-libpack.sh /libpack/<包目录>

# 回滚到上一版（按目录时间挑上一版）
#   ... 同样的 docker run，脚本参数换成 --rollback
```

```bash
# 验证：不进容器，直接问接口
curl -s -H "Authorization: Bearer <管理员令牌>" \
  http://127.0.0.1:8080/api/system/libpack
```

判定标准：`exists=true` + `packageVersion` 是本次包版本 + `components[]` 的 `dataDate` 与预期一致 + 每项 `present=true`；
再到「系统设置 → 规则库 / 特征库版本」对照**磁盘实测**（体积/文件数/最新修改时间）——若某库 `present=false` 或声明值与实测值明显不符，说明包不完整或文件被手工替换过。

补充两点：

- 引擎只在**每次扫描时**读取规则/库，因此 apply 之后**不需要重启容器**（要强制刷新缓存可重启扫描容器）。
- 联网/断网由 `OPENSCA_NETWORK_MODE` 决定：`online` 时 trivy/osv 仍走联网自更新，libpack 主要供 `platform/` 规则与许可证快照；`offline` 时四个取数口全部切到 libpack。

### 12.5 SPDX 全量许可证清单（策略配置的数据底座）

`opensca_scanner/rules/spdx-license-list.json` 是 SPDX 官方许可证清单的离线快照：

| 字段 | 说明 |
|---|---|
| `licenseListVersion` | 快照对应的 SPDX 清单版本（如 `3.29.0`），交付时用于说明"规则依据哪一版" |
| `generatedFrom` / `generatedAt` | 来源 URL 与抓取日期，便于复核与再生成 |
| `licenses[]` | `{id, name, deprecated, osiApproved}`；`deprecated=true` 的是已被 SPDX 标注废弃的简写（如 `GPL-3.0`） |

- 抓取方式：`Invoke-WebRequest https://spdx.org/licenses/licenses.json`（当前 740 条 / 约 109KB），**只需在联网环境生成一次**，之后随包交付。
- 与策略判定的关系：许可证策略（V11 `license_policy`）里配置的是 **SPDX ID**；本清单用于校验"用户填的 ID 是否真实存在"以及给出候选，避免拼错 ID 后规则**静默不生效**（不命中的规则会掉到兜底档，而兜底是"需审查"，看起来像"谨慎"，实际是配置没起作用）。
- 更新通道：文件很小（<150KB），**随镜像走**即可；如需在不重建镜像的前提下更新规则/清单，仍走 libpack 的 `platform/` 目录（复用 §12 的 manifest 校验与原子切换）。
---

### 12.6 二进制指纹库（L1 哈希 + L2 签名）的分发与更新

指纹库是**数据**，且生产级规模会有几十 MB 以上（数千组件、几十万文件哈希），因此走 libpack
而不是跟镜像走：复用 §12 已有的一套（校验先行 → 原子切换 → 应用历史 → 版本可见性）。

**完整链路（三条命令）**：

```bash
# ① 生成目标清单（真实来源：PyPI 下载排行 + Spring Boot BOM + 人工维护的 npm 平台子包）
python scripts/gen_binary_fingerprint_targets.py --pypi-top 2000 --spring-bom 3.3.3 \
    --out scripts/binary-fingerprint-targets.full.json

# ② 分批采集（可重复跑：--merge-into 增量合并；--require-native 跳过纯 Python 包省带宽）
python scripts/collect_binary_fingerprints.py --targets scripts/binary-fingerprint-targets.full.json \
    --only maven --out artifacts/binary-fingerprints/binary-fingerprints.json \
    --merge-into artifacts/binary-fingerprints/binary-fingerprints.json
python scripts/collect_binary_fingerprints.py --targets scripts/binary-fingerprint-targets.full.json \
    --only pypi --limit 500 --require-native --out artifacts/binary-fingerprints/binary-fingerprints.json \
    --merge-into artifacts/binary-fingerprints/binary-fingerprints.json

# ③ 打包 + 校验（校验不过不落地）
python scripts/pack_binary_fingerprints_libpack.py \
    --db artifacts/binary-fingerprints/binary-fingerprints.json \
    --out dist/libpack-binary-fingerprints --package-version 2026.09.20-1
scripts/apply-libpack.sh dist/libpack-binary-fingerprints --dry-run
```

**两个必须知道的坑**：

1. **不能把指纹库单独 apply**：`apply` 会把 `current` 指到**这个包**；如果包里只有指纹库，
   引擎就看不到同一个 libpack 里的许可证快照等其它 payload。指纹库要与其它 payload **合成一个完整包**
   再 apply（把 `platform/binary-fingerprints/` 并进现有包目录，并把对应条目并入 `manifest.json`）。
2. **`--dry-run` 现在无副作用**（不写 `apply-history.log`、不切 `current`）——早期版本干跑会写历史，
   在只读卷上直接失败，已修。

**扫描器读取优先级**：`OPENSCA_BINARY_FINGERPRINT_DB`（libpack 路径）> 仓库内种子样本
`rules/binary-fingerprints.seed.json`。接口返回里会带 `attribution.index.records`，
可据此确认"本次结论是哪一版库算出来的"（实测：种子 89 条 / libpack 侧载 167 条，行为符合预期）。

**实测成本模型（用于排全量跑批）**：

| 项目 | 实测值 | 说明 |
|---|---|---|
| 目标筛查 | ≈1 个目标/秒 | 含元数据解析；`--require-native` 时纯 Python 包**不下载** |
| PyPI 命中率 | ≈19%（500 → 94 条） | 大量包是纯 Python，本来就没有二进制 |
| Maven BOM 命中率 | ≈45%（105 → 47 条） | `*-starter-*` 这类聚合 POM 包里没有字节码 |
| 产出体积 | 167 条 / 7520 个指纹文件 ≈ 1.8MB JSON | 归档缓存约 450MB（`.cache/` 不入库） |
| 推算：3000 条记录 | ≈1.5 万个候选、4–5 小时、数 GB 下载 | 属批处理任务，不在一次会话里跑 |

---

## 13. 数据备份与恢复（MySQL + MinIO）

> 一句话：`bash scripts/backup.sh` 一次导出 MySQL 逻辑转储 + MinIO 对象快照；
> 但**备份脚本「跑成功」≠「能恢复」**，交付前必须做一次恢复演练（见 §13.4）。

### 13.1 备份什么、放哪

| 内容 | 形式 | 说明 |
|---|---|---|
| MySQL（业务主库） | `backups/<时间戳>/mysql_<库名>.sql.gz` | `mysqldump --single-transaction --routines --triggers --no-tablespaces` |
| MinIO 对象存储 | `backups/<时间戳>/minio_data.tar.gz` | 报告 / SBOM / 证据包 / 上传件 |
| 执行日志 | `backups/backup.log` | 每次追加，含开始结束时间与**退出码** |

不备份（可重新生成）：`trivy-cache` / `libpack` / `opensca-output` 卷、容器镜像。

### 13.2 怎么跑

```bash
bash scripts/backup.sh              # 全部（默认）
bash scripts/backup.sh mysql        # 只备份数据库
bash scripts/backup.sh minio        # 只备份对象存储
bash scripts/backup.sh prune        # 只按 KEEP_BACKUPS 清理已标记成功的旧备份
```

约定（这些都是踩过坑之后定的）：

- **脚本不持任何口令**：库名/账号/口令由 mysql 容器自身环境提供，容器内用 `MYSQL_PWD` 传给 `mysqldump`，不进命令行、不进 `ps`、不进仓库。
- **失败即非 0**：服务未运行、产物为空、缺 `CREATE TABLE`、压缩包损坏都以非 0 退出——否则定时任务里「备份失败」会被当成「备份成功」。
- **保留最近成功份数**：`KEEP_BACKUPS`（默认 7 个带 `.complete` 的成功备份），仅在成功备份后清理更早的时间戳目录；失败时保留全部旧备份。预检会按 `max(2× 上次成功备份大小, MIN_FREE_MB 默认 2048)` 校验磁盘空间。完整语义见 `docs/ops/backup-restore.md`。
- 产物目录 `backups/` **已加入 `.gitignore`**：转储含 `sys_user.password_hash` 与全部业务数据，绝不能入库。
- 不挂宿主机目录、不写死容器名：容器名由 compose 决定（`opensca-mysql`/`opensca-minio`），脚本按 service 名动态解析。

### 13.3 每日定时备份

**Windows + Docker Desktop（当前部署）**：计划任务 `OpenSCA-Daily-Backup`，工作日（周一~周五）11:00 调用 `scripts/backup-daily.ps1`
（包装器在运行时解析 Git Bash 路径、透传退出码、日志按 UTF-8 落盘）。

```powershell
Get-ScheduledTaskInfo -TaskName 'OpenSCA-Daily-Backup'   # 看上次结果 / 下次时间
Start-ScheduledTask  -TaskName 'OpenSCA-Daily-Backup'    # 手动触发
Unregister-ScheduledTask -TaskName 'OpenSCA-Daily-Backup' -Confirm:$false
```

注意：任务以**交互式登录**方式运行（Docker Desktop 引擎依赖用户会话）。到点若无人登录会由
`StartWhenAvailable` 补跑，但补跑时引擎是否就绪取决于 Docker Desktop 是否已启动。

**Linux / 信创服务器**：改用 cron（脚本本身与平台无关）：

```cron
30 3 * * * cd /opt/opensca && KEEP_BACKUPS=7 bash scripts/backup.sh >> backups/cron.log 2>&1
```

### 13.4 恢复与「交付检查单」

```bash
# MySQL：导入目标库（目标库需已存在）
gzip -dc backups/<时间戳>/mysql_<库名>.sql.gz \
  | docker compose exec -T mysql sh -c 'MYSQL_PWD=$MYSQL_PASSWORD mysql -u$MYSQL_USER $MYSQL_DATABASE'

# MinIO：解回对象存储卷
docker run --rm -i --volumes-from <minio容器ID> --entrypoint tar \
  public.ecr.aws/docker/library/nginx:1.27-alpine xzf - -C /data \
  < backups/<时间戳>/minio_data.tar.gz
```

**必做**：拿最新备份到一个**临时** MySQL 里真导一次，核对结构与数据量（不要只在生产库上"演练"）：

```bash
docker run -d --name restore-check -e MYSQL_ROOT_PASSWORD=restoretest \
  -e MYSQL_DATABASE=opensca public.ecr.aws/docker/library/mysql:8.4
gzip -dc backups/<时间戳>/mysql_<库名>.sql.gz \
  | docker exec -i -e MYSQL_PWD=restoretest restore-check mysql -uroot opensca
docker exec -e MYSQL_PWD=restoretest restore-check mysql -uroot -N opensca -e "
  SELECT CONCAT('表数量=', COUNT(*)) FROM information_schema.tables WHERE table_schema = DATABASE();
  SELECT CONCAT('finding=', COUNT(*)) FROM finding;"
docker rm -f restore-check
```

判定标准：表数量与当前 Flyway 版本一致（V1–V7 共 22 张），`finding` 等关键表行数与线上一致 → 备份可用；
不一致或导入报错 → 本次备份不可交付，先修备份再谈其他。
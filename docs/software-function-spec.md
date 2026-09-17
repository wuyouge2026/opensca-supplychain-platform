# 供应链安全风险评估软件功能说明书

> 版本：v2.0  
> 更新日期：2026-06-14  
> 适用对象：项目负责人、实施人员、研发人员、测评人员、客户验收人员

---

## 1. 软件概述

本软件面向供应链安全风险评估项目，提供从项目建档、资产识别、组件扫描、SBOM 管理、风险发现、人工复核、整改复测、报告导出到证据归档的完整支撑能力。

系统以 OpenSCA 扫描能力为基础，扩展多维风险规则、第三方检测引擎、评分模型、Web 管理界面、REST API、数据库持久化和多租户/多项目隔离能力，可用于企业内部软件供应链安全评估、第三方组件风险分析、项目交付审计和合规检查。

---

## 2. 用户角色

| 角色 | 主要职责 | 当前支持状态 |
|------|----------|--------------|
| 系统管理员 | 管理用户、租户、工作区、项目权限、系统配置 | 后端底座已支持 |
| 项目管理员 | 创建评估项目、维护成员、发起扫描、导出证据 | 已支持核心接口 |
| 安全评估员 | 执行扫描、查看资产/SBOM/风险、进行复核 | 已支持 |
| 复测人员 | 对整改后的风险进行复测并记录结论 | 已支持 |
| 只读审计人员 | 查看项目、报告、证据和审计记录 | 已支持基础 scope |

---

## 3. 功能总览

| 功能域 | 功能 | 状态 |
|--------|------|------|
| 认证与权限 | 登录认证、JWT Token、强制认证开关、用户 scope | 已支持 |
| 多租户管理 | 租户、工作区、项目隔离 | 已支持后端底座 |
| 项目管理 | 项目建档、项目列表、项目详情、项目删除、成员授权 | 已支持 |
| 扫描任务 | 提交扫描、查询状态、列表、取消、重试 | 已支持 |
| 检测引擎 | SCA、SAST、DAST、IAST、Fuzzing、Secret、Provenance | 已支持或骨架已支持 |
| 资产清单 | 扫描资产归档、手工资产维护、供应商关联 | 已支持 |
| 供应商管理 | 供应商档案、资质状态、风险等级、黑名单 | 已支持 |
| SBOM 管理 | 上传、归档、列表、详情、对比 | 已支持 |
| 风险发现 | 列表、筛选、详情、状态流转、批量更新 | 已支持 |
| 人工复核 | 误报、接受风险、确认、整改、关闭记录 | 已支持 |
| 风险复测 | 复测记录、状态历史、审计留痕 | 已支持 |
| 报告中心 | 报告列表、报告下载 | 已支持 |
| 证据包 | 项目证据包 ZIP 导出 | 已支持 |
| 合规检查 | 等保控制项、扫描结果合规检查 | 已支持 |
| 审计日志 | 扫描、项目、SBOM、风险操作审计 | 已支持底座 |
| AI 误报识别 | 规则启发式 + LogisticRegression 混合模型 | 已支持 |
| 固件分析 | 魔数检测 + binwalk 解包 + ELF 字符串指纹 | 已支持 |
| 漏洞影响追溯 | 跨项目组件→漏洞索引 | 已支持 |
| Webhook 自动扫描 | GitLab/GitHub 事件解析 + HMAC 签名验证 | 已支持 |
| 私有仓库扫描 | Nexus REST API + Artifactory AQL | 已支持 |
| 加密算法合规 | 11 条规则覆盖 MD5/DES/SHA1/RC4/ECB/弱 RSA | 已支持 |
| AI 修复建议 | DeepSeek/OpenAI/Qwen + 规则模板回退 | 已支持 |
| 情报采集 | NVD API 2.0 + GitHub Advisory + OSV | 已支持 |
| 分布式任务 | Celery + Redis broker + Beat 定时调度 | 已支持 |
| CI/CD 监控 | GitHub Actions + Prometheus + Grafana + ELK | 已支持 |
| 代码克隆检测 | scancode-toolkit / MinHash / 许可证头文件三级检测 | 已支持 |
| 信创环境适配 | ARM64 多架构 Docker + 麒麟 V10/统信 UOS + 一键安装 | 已支持 |
| 二进制制品分析 | JAR/WAR 自动解包 + 类型自动识别 + OSV 二进制扫描 | 已支持 |
| 跨项目风险聚合 | 企业 Dashboard + KPI/趋势/Top5/合规率图表 | 已支持 |
| Word 报告导出 | docxtpl 动态填充 + 3 种行业模板（通用/等保/金融）| 已支持 |
| 可达性分析增强 | 语言支持矩阵 + Java 调用图 + LLM 辅助判断 + disclaimer | 已支持 |
| 运行时依赖追踪 | runtime-deps API 导入 + 采集指南（Java Agent 实验性）| 已支持 |
| 电子签名复核 | review-sign 端点 + 姓名/密码验证 + 审计日志 | 已支持 |

---

## 4. 核心业务流程

```text
创建租户/工作区
  -> 创建评估项目
  -> 维护项目成员和权限
  -> 提交扫描任务
  -> 归档扫描结果、资产、风险、SBOM
  -> 查看风险发现
  -> 人工复核和状态确认
  -> 整改跟踪
  -> 复测记录
  -> 导出报告和项目证据包
```

---

## 5. 功能说明

### 5.1 认证与权限

系统支持 JWT 登录认证。可通过环境变量启用强制认证模式：

- `OPENSCA_REQUIRE_AUTH=true`
- `OPENSCA_JWT_SECRET=<生产密钥>`
- `OPENSCA_USERS=<用户 JSON 配置>`
- `OPENSCA_ALLOW_DEFAULT_USERS=false`

用户配置可包含：

- `role`
- `tenant_id`
- `workspace_ids`
- `project_ids`
- `permissions`

当前支持管理员和普通用户角色，普通用户可通过租户、工作区、项目成员授权实现数据隔离。

系统兼容历史环境变量前缀 `OPESCA_*`，新部署和新文档统一推荐使用 `OPENSCA_*`。

### 5.2 多租户/多项目隔离

系统新增以下隔离字段：

- `tenant_id`
- `workspace_id`
- `project_id`

字段贯穿：

- 扫描任务
- 项目
- 资产
- 供应商
- SBOM 记录
- 风险发现
- 审计日志
- 报告下载
- 证据包导出

主要接口：

| 接口 | 说明 |
|------|------|
| `GET /tenants` | 查询租户 |
| `POST /tenants` | 创建或更新租户 |
| `GET /workspaces` | 查询工作区 |
| `POST /workspaces` | 创建或更新工作区 |
| `GET /projects/{id}/members` | 查询项目成员 |
| `POST /projects/{id}/members` | 新增或更新项目成员 |

### 5.3 项目管理

项目用于承载一次或多次供应链安全风险评估活动。

支持能力：

- 创建项目档案
- 查询项目列表
- 查看项目聚合状态
- 删除项目档案
- 维护项目成员
- 导出项目证据包

项目聚合数据包括：

- 扫描次数
- 资产数量
- 风险数量
- 最新评分
- 最新风险等级
- 最近扫描时间

### 5.4 扫描任务

扫描任务支持异步执行。提交任务后返回 `scan_id`，后续可查询状态。

支持能力：

- 提交扫描
- 查询扫描结果
- 查询扫描列表
- 取消排队任务
- 基于历史任务重试
- 自动归档结果、资产、风险、SBOM 和审计事件

扫描状态：

| 状态 | 说明 |
|------|------|
| `pending` | 已入队，等待执行 |
| `running` | 正在扫描 |
| `completed` | 扫描完成 |
| `failed` | 扫描失败 |
| `cancelled` | 已取消 |

### 5.5 检测引擎

| 引擎 | 类型 | 说明 |
|------|------|------|
| OpenSCA | SCA | 依赖解析和基础漏洞识别 |
| Trivy | SCA/容器 | 文件系统或镜像漏洞扫描 |
| Semgrep | SAST | 代码安全规则扫描 |
| DepReach | 可达性 | 依赖漏洞可达性分析 |
| OSV-Scanner | SCA | OSV 漏洞数据库扫描 |
| Jelly | 调用图 | 漏洞模式和调用图分析 |
| DAST | 动态测试 | Nuclei/ZAP 动态应用扫描 |
| IAST | 运行时安全 | 外部报告导入和运行时配置轻量检查 |
| Fuzzing | 模糊测试 | 外部报告导入和 fuzz target/语料检查 |
| Secret | 敏感信息 | 内置正则检测密钥、Token、私钥 |
| Provenance | 来源证明 | 检查 SLSA/in-toto/cosign 元数据 |

### 5.6 资产清单

资产来源包括：

- 扫描自动识别的组件
- 手工维护的资产

资产信息包括：

- 组件名称
- 版本
- 生态类型
- PURL
- 许可证
- 风险评分
- 风险等级
- 漏洞数量
- 供应商 ID
- 所属项目

### 5.7 供应商管理

供应商档案支持：

- 供应商名称
- 联系人
- 邮箱
- 电话
- 资质状态
- 风险等级
- 是否黑名单
- 关联组件
- 扩展元数据

### 5.8 SBOM 管理

系统支持 CycloneDX 等 SBOM JSON 归档。

支持能力：

- 上传 SBOM
- 扫描生成 SBOM 自动归档
- 查询 SBOM 列表
- 查询 SBOM 详情
- 比较两个 SBOM 的差异

SBOM 对比输出：

- 新增组件
- 移除组件
- 版本变化组件
- 许可证变化组件
- 统计汇总

### 5.9 风险发现与生命周期

风险发现支持筛选：

- 严重级别
- 状态
- 项目
- 组件
- 关键词

支持状态：

| 状态 | 说明 |
|------|------|
| 待确认 | 扫描后未人工确认 |
| 已确认 | 人工确认风险有效 |
| 整改中 | 已进入整改 |
| 已复测 | 整改后复测通过或完成复测 |
| 已关闭 | 风险闭环结束 |
| 接受风险 | 业务接受风险 |
| 误报 | 人工判定为误报 |

### 5.10 人工复核

复核记录包括：

- 复核人
- 复核结论
- 状态变更
- 备注
- 证据
- 复核时间

支持结论：

- confirmed
- false_positive
- accepted
- remediating
- retested
- closed

### 5.11 风险复测

复测记录包括：

- 复测人员
- 复测结果
- 复测状态
- 备注
- 证据
- 复测时间

复测后可自动将风险状态更新为“已复测”。

### 5.12 报告与证据包

报告能力：

- HTML 报告
- JSON 报告
- PDF 报告
- 报告列表
- 报告下载

证据包导出能力：

接口：`GET /projects/{project_id}/evidence/export`

ZIP 包内容：

- `project.json`
- `scans.json`
- `scan_results.json`
- `assets.json`
- `findings.json`
- `sbom_records.json`
- `audit.json`
- `report_paths.json`
- `reports/*`

### 5.13 合规检查

系统支持等保合规控制项检查。

接口：

- `GET /compliance/controls`
- `GET /compliance/check/{scan_id}`

输出包括：

- 控制项列表
- 符合数量
- 部分符合数量
- 不符合数量
- 未覆盖数量
- 总体状态

### 5.14 AI 误报识别

基于规则启发式 + LogisticRegression 机器学习的混合模型，自动识别扫描结果中的误报。

接口：

- `POST /ai/false-positive` — 分析单个发现
- `POST /ai/false-positive/batch` — 批量分析

特征维度：严重级别、CVE 关联、版本范围、修复版本、来源可信度。

### 5.15 固件分析

对二进制固件文件进行安全检测。

支持格式：uImage、FIT、TRX、EFI 等。

分析流程：魔数检测 → binwalk 解包 → ELF 字符串提取 → 组件指纹匹配 → 漏洞关联。

接口：

- `POST /firmware/upload` — 上传固件并启动分析
- `GET /firmware/{task_id}` — 查询分析结果

### 5.16 漏洞影响范围追溯

跨项目追踪漏洞影响的组件和项目。

追溯维度：漏洞→组件、组件→漏洞、漏洞→项目、项目→风险。

接口：

- `GET /impact/vulnerability/{vuln_id}`
- `GET /impact/component/{component_name}`
- `GET /impact/project/{project_id}`

### 5.17 Webhook 自动扫描

支持 GitLab 和 GitHub 的 Webhook 事件自动触发扫描。

支持事件：Push、Merge Request、Pull Request。

安全验证：HMAC 签名验证（GitLab Token / GitHub SHA256）。

接口：

- `POST /webhooks/register` — 注册 Webhook
- `DELETE /webhooks/{hook_id}` — 删除 Webhook
- `POST /webhooks/gitlab` — GitLab 事件端点
- `POST /webhooks/github` — GitHub 事件端点

### 5.18 私有仓库扫描

支持企业内部私有组件仓库扫描。

支持平台：Nexus Repository Manager（REST API）、JFrog Artifactory（AQL 查询）。

接口：

- `POST /registry/scan` — 启动扫描
- `GET /registry/{task_id}` — 查询结果

### 5.19 加密算法合规检测

检测代码中使用的弱加密算法和不合规加密模式。

11 条规则覆盖：MD5、SHA1、DES、3DES、RC4、ECB 模式、弱 RSA、硬编码密钥、不安全随机数、弱 PRNG、AES-128。

接口：

- `POST /crypto/scan` — 启动检测
- `GET /crypto/result/{task_id}` — 查询结果

### 5.20 AI 自动修复建议

基于 LLM 为漏洞和风险发现自动生成修复建议。

支持提供商：DeepSeek、OpenAI、Qwen。

回退机制：LLM 不可用时自动使用规则模板。

接口：

- `POST /fix/suggest` — 单个修复建议
- `POST /fix/suggest/batch` — 批量生成

### 5.21 多源情报采集

从多个漏洞情报源采集和更新漏洞数据。

数据源：NVD API 2.0、GitHub Advisory Database、OSV。

接口：

- `POST /intel/collect` — 触发采集
- `GET /intel/query/{cve_id}` — 查询情报
- `GET /intel/status` — 同步状态

### 5.22 分布式任务队列

基于 Celery + Redis 的分布式任务队列。

支持能力：异步执行、定时调度、水平扩展、取消/重试。

Docker Compose 组件：API、Web、PostgreSQL、Redis、Worker、Beat、MinIO。

### 5.23 CI/CD 与监控

GitHub Actions 完整 CI 流水线：Ruff → MyPy → pytest → Vitest → Playwright → Build。

监控体系：Prometheus + Grafana + ELK（Logstash）。

---

## 6. 新增功能补全说明

### 6.1 代码片段/克隆检测（第 P0 轮）

三重降级检测策略：

1. **scancode-toolkit（Docker Sidecar）** — 官方许可证+包引用指纹匹配，高精度
2. **MinHash 指纹匹配（纯 Python）** — Jaccard 相似度对比，内置 20 个开源组件指纹库（lodash/react/vue/openssl 等）
3. **许可证头文件正则匹配** — 8 种常见许可证模板（Apache/GPL/MIT/BSD/LGPL/MPL）

集成方式：

- `core/engines/scancode_engine.py`
- `ScanEngine` 增加 `enable_code_clone` + `fingerprint_db_path` 参数
- CLI `--enable-code-clone / --fingerprint-db` 选项
- API `ScanRequest.enable_code_clone` 字段

Finding 类型：`code_clone`，严重级别根据匹配类型自动映射。

### 6.2 信创环境适配（第 P0 轮）

支持在国产 CPU（鲲鹏 920、飞腾 S2500）和国产 OS（麒麟 V10、统信 UOS）上部署。

技术方案：

- Docker Buildx 多架构构建（`--platform linux/amd64,linux/arm64`）
- docker-compose.yml 所有服务使用 `platform: ${PLATFORM:-linux/amd64}` 环境变量控制
- GitHub Actions CI 构建增加 `platforms: linux/amd64,linux/arm64`

交付物：

- `Dockerfile` — 多架构 Buildx 支持（`FROM --platform=$BUILDPLATFORM`）
- `docs/xinchuang-deploy.md` — 完整部署手册（系统要求/部署步骤/工具链兼容性/FAQ）
- `scripts/install_xinchuang.sh` — 一键安装脚本（环境检测→拉取镜像→构建→启动→验证）
- `deploy/helm/opensca-scanner/values.yaml` — ARM64 nodeSelector 支持

### 6.3 二进制/固件分析增强（第 P1 轮）

在原有固件分析（ELF 指纹 + binwalk + Trivy）基础上扩展：

JAR/WAR 三重解析链：

1. **pom.properties 解析** — 从 `META-INF/maven/**/pom.properties` 提取 Maven 坐标（groupId:artifactId:version）
2. **MANIFEST.MF 解析** — OSGi 依赖提取 + Bundle 信息（Bundle-Name/Import-Package/Implementation-Title）
3. **Java 包名特征匹配** — 20 个已知库自动识别（log4j/jackson/spring/netty/guava 等）

通用二进制上传 API：

- `POST /api/binary/upload` — 自动检测文件类型（JAR/WAR/固件/ELF）
- `POST /api/binary/info/{id}` — 查询已上传文件信息

OSV-Scanner 二进制扫描：

- `scan_binary()` — `--call-analysis=all` 模式分析二进制调用路径
- 集成到 binary/upload 流程，全自动

### 6.4 跨项目风险聚合 Dashboard（第 P1 轮）

从所有项目中聚合扫描结果，提供企业级风险视图。

**后端 API：**

| 端点 | 说明 |
|------|------|
| `GET /api/enterprise/dashboard` | 聚合数据（5 分钟缓存） |
| `GET /api/enterprise/dashboard/export` | CSV 导出 |

**数据维度：**

- KPI：项目总数、扫描总数、资产总数、发现总数、平均评分、合规率
- 风险分布：严重/高危/中危/低危/信息 五级统计
- 趋势：过去 7 天扫描数和发现数折线图
- TOP5 高风险项目：按平均评分排序
- 许可证分布：各许可证使用量

**前端：** ECharts 图表（饼图 + 折线图 + 柱状图）+ 6 个 KPI 卡片 + CSV 导出按钮

### 6.5 可达性分析增强（第 P1 轮）

**语言支持矩阵：**

| 语言 | 可达性分析 | DepReach 支持 | 说明 |
|------|-----------|---------------|------|
| Java | ✅ 完整 | 良好 | Maven/Gradle 调用图 |
| JavaScript | 🟡 部分 | 部分 | 动态 import 受限 |
| Python | 🟡 部分 | 部分 | 依赖类型注解 |
| Go/Rust/C#/Ruby/PHP | ❌ 不支持 | 无 | 自动标注 disclaimer |

**新增功能：**

- `check_language_support()` — 语言检查 + disclaimer 自动生成
- `_preprocess_java_callgraph()` — Maven/Gradle/class 文件自动检测
- `_llm_reachability_analysis()` — LLM 辅助高危漏洞可达性判断（DeepSeek/OpenAI/Qwen）
- `scan_enhanced()` — 一站式聚合扫描

**报告标注：** 不可达语言的分析结果自动标注"⚠️ 未进行可达性分析"

### 6.6 Word 模板导出与行业合规（第 P1 轮）

**Word 模板：**

| 模板 | 文件名 | 适用场景 |
|------|--------|---------|
| 通用报告 | `default_template.docx` | 基础供应链安全评估 |
| 等保 2.0 | `dbll_template.docx` | 等级保护合规评估 |
| 金融行业 | `financial_template.docx` | 金融行业合规评估 |

**报告结构：** 封面 → 目录 → 评估概述 → 评估结果摘要（评分/风险分布/高风险项）→ 组件清单 → 漏洞详情 → 许可证合规 → 合规检查 → 修复建议 → 附录

**行业合规基线：**

| 基线 | 控制项 | 特色检查 |
|------|--------|---------|
| 等保 2.0（dbll_v2） | 6 项 (8.1.1-8.1.6) | 供应链安全策略/组件检测/漏洞管理 |
| 金融行业（financial_2024） | 8 项 (F1-F8) | 加密算法合规/SBOM 管理/应急响应 |
| 基础评估（basic） | 5 项 (B1-B5) | 通用供应链安全基线 |

**实现：** `docxtpl`（python-docx + Jinja2 模板语法）动态填充，合规基线 JSON 配置化可扩展。

### 6.7 运行时动态追踪（第 P2 轮）

**手动导入方式（推荐）：**

客户端准备运行时依赖 JSON，通过 API 导入：

```bash
curl -X POST http://localhost:8000/api/runtime-deps \
  -H "Content-Type: application/json" \
  -d '{"project_name": "my-app", "runtime_components": [{"name": "cglib", "version": "3.3.0"}]}'
```

导入的组件标记 `source=runtime`，自动进入资产库参与风险分析。

**采集方式（文档指导）：**

| 方式 | 说明 |
|------|------|
| Maven `dependency:list` | `mvn dependency:list -DincludeScope=runtime` |
| Gradle `dependencies` | `gradle dependencies --configuration runtimeClasspath` |
| Java Agent（实验性） | 挂载 opensca-agent.jar 自动采集类加载信息 |

### 6.8 电子签名与审计强化（第 P2 轮）

在现有复核流程基础上增加电子签名功能：

- `POST /api/findings/{id}/review-sign` — 电子签名端点
- 签名信息：`signer_name` + `signer_password` + `decision` + `comment`
- 密码验证：与用户密码匹配，或 `SIGN_CONFIRM` 快速确认
- 审计日志：签名事件记录（含 signer_name/signed_at/decision）

---

## 6. 当前代码问题清单

> 检查日期：2026-06-14  
> 检查范围：后端 FastAPI 服务、认证模块、存储适配器、前端 API/SDK、前端页面、部署配置、数据库初始化脚本。  
> 说明：P0 为影响安全边界、认证联动或正式交付真实性的问题；P1 为影响模块联动、数据一致性或验收体验的问题；P2 为工程治理、部署成熟度和后续扩展问题。

### 6.1 P0 问题

| 编号 | 问题 | 影响 | 涉及位置 | 当前状态 |
|------|------|------|----------|----------|
| P0-01 | 部分补充接口缺少认证和权限控制，包括用户管理、系统配置、Token 刷新、扫描日志、风险快捷状态接口 | 开启强制认证后仍可能绕过权限；`/auth/refresh` 固定签发 admin token 属于高风险安全问题 | `opensca_scanner/service/fastapi_app.py`：`/auth/refresh`、`/users`、`/system/config`、`/scan/{scan_id}/log`、`/findings/{id}/accept`、`/findings/{id}/false-positive` | 已修复：刷新 Token 仅为当前用户续签；用户/系统配置接口需管理员权限；扫描日志做 scope 校验；风险快捷接口复用真实状态流转并写审计 |
| P0-02 | 前端存在两套 Token 存储键：登录页写入 `token`，`api/client.js` 读取 `opensca_token`，`sdk/request.ts` 又读取 `token` | 使用 `api/client.js` 的页面登录后可能不携带 Authorization，导致认证开启后页面和 API 联动异常 | `web/src/pages/Login.jsx`、`web/src/api/client.js`、`web/src/sdk/request.ts`、`web/src/App.jsx` | 已修复：统一使用 `token`；登录页复用 `api/client.js`。**URL 令牌方案已废弃（见 P1-04）**：下载改走 `Authorization` 头 + Blob，后端只接受 `Authorization` 头（`service/auth.py` 明确不再支持 `?access_token=` / `?token=`），避免令牌进入浏览器历史、Referer 与网关 access log（本次审计 P1-3） |
| P0-03 | 登录页在后端不可用时允许 `admin/admin123` 写入 `dev-token` 进入系统 | 生产环境或演示环境可能出现“看似登录成功但后端未认证”的假状态，影响安全和交付真实性 | `web/src/pages/Login.jsx` | 已修复：移除离线默认凭据登录和 `dev-token` 写入；登录必须调用后端认证接口 |
| P0-04 | Docker Compose、数据库初始化脚本和 Helm values 仍包含默认明文账号/密码 | 部署后容易遗留默认凭据；数据库 `users` 表密码为明文，和认证模块的环境变量用户体系未完全统一 | `docker-compose.yml`、`scripts/init-db.sql`、`deploy/helm/opensca-scanner/values.yaml` | 已修复：Compose/Helm 使用 `OPENSCA_*`；生产默认 `OPENSCA_REQUIRE_AUTH=true`、`OPENSCA_ALLOW_DEFAULT_USERS=false`；数据库初始化脚本不再插入默认明文用户 |
| P0-05 | 正式评估视角下，Mock 数据仍会在后端空数据和前端请求失败时自动回退 | 容易把样例数据误当真实项目数据，影响风险评估结论、报告和验收 | `fastapi_app.py` 的资产/SBOM/发现/报告回退逻辑，`web/src/api/client.js` 和多处页面 `mock*` 数据 | 已修复核心回退：后端 Mock 仅在 `OPENSCA_ENABLE_MOCK_DATA=true` 且未启用强制认证时返回；前端 Mock 仅在开发模式且 `VITE_ENABLE_MOCK_DATA=true` 时使用 |

### 6.2 P1 问题

| 编号 | 问题 | 影响 | 涉及位置 | 建议处理 |
|------|------|------|----------|----------|
| P1-01 | FastAPI 主文件持续膨胀，正式接口、演示接口、系统配置、用户管理、策略配置混在同一文件 | 后续多模块并行开发时容易出现权限遗漏、路由冲突和维护困难 | `opensca_scanner/service/fastapi_app.py`、`opensca_scanner/service/routers/auth.py` | 已完成第一阶段：认证路由 `/auth/login`、`/auth/me`、`/auth/logout`、`/auth/refresh` 已拆入独立 Router；后续继续拆分 scans/projects/findings/admin |
| P1-02 | 策略配置和系统配置仍为内存变量，重启丢失 | 评分策略、阈值、系统参数无法稳定支撑项目交付和审计追踪 | `_scoring_policy`、`_SYSTEM_CONFIG` | 已修复：新增通用 `configs` 存储，JSON/PostgreSQL 均支持；策略和系统配置更新会持久化并写入审计 |
| P1-03 | 扫描队列为进程内队列，服务重启或多副本部署时 pending/running 状态不可靠 | 任务可能丢失；Helm 多副本时队列无法共享 | `fastapi_app.py` 的 `_scan_queue`、`_ensure_worker`，`scan_tasks.request_data` | 已完成轻量持久恢复：提交/重试保存 `request_data`，启动时恢复 `pending/running` 任务并重入队列；多副本共享队列仍建议后续引入 Redis/Celery/RQ |
| P1-04 | 报告下载和证据包下载 URL 函数不附带认证头 | 强制认证开启后，浏览器直接下载可能 401；前端体验不稳定 | `web/src/api/client.js` 的 `getReportDownloadUrl`、`getProjectEvidenceExportUrl` | 已修复：下载改为经 `Authorization` 头请求后以 Blob 落盘（`web/src/api/client.js` 的 `downloadWithAuth`）。**未采用早期“URL 追加 access_token”方案**——该方案会把令牌暴露给浏览器历史、Referer 与网关日志；后端已不再接受该查询参数（本次审计 P1-3） |
| P1-05 | 前端大量页面仍使用本地 mock 数据或只读静态详情 | 页面能展示但不一定反映后端真实数据，影响联调验收 | `web/src/pages/AssetCenter.jsx`、`ProjectCenter.jsx`、`RiskCenter.jsx`、`SupplierCenter.jsx` 等 | 已深化中心页真实 API 接入：资产、项目、风险、供应商中心改用后端 API，并补加载态/错误态/空状态；详情页和专项页面继续逐步接入 |
| P1-06 | 多租户/多项目隔离已覆盖核心数据，但补充接口和部分 mock 回退未完全纳入 scope | 真实项目间数据隔离还有边界风险 | `fastapi_app.py` 补充接口和 mock 回退接口 | 建立统一路由级 scope 中间件/依赖；新增跨租户访问测试 |
| P1-07 | PostgreSQL 支持已扩展，但本地包依赖未声明 `psycopg2-binary` | 非 Docker 环境设置 `DATABASE_URL` 时可能无法启用 PostgreSQL 存储 | `opensca_scanner/pyproject.toml`、`service/db.py` | 已修复：新增 `postgres` 可选依赖，可通过 `pip install -e "./opensca_scanner[postgres]"` 安装 |
| P1-08 | Dockerfile 使用 Python 3.13，当前本地测试环境显示 Python 3.14，项目声明为 3.10+，测试覆盖版本与镜像版本不一致 | 依赖兼容性和生产运行结果可能与开发测试存在差异 | `.github/workflows/ci.yml`、`Dockerfile`、`opensca_scanner/pyproject.toml` | 已补齐：CI 固定 3.10/3.11/3.12/3.13 矩阵并禁用 fail-fast，安装 `dev,postgres` 扩展；项目元数据声明支持版本，生产镜像继续采用 Python 3.13 |

### 6.3 P2 问题

| 编号 | 问题 | 影响 | 涉及位置 | 建议处理 |
|------|------|------|----------|----------|
| P2-01 | Helm Chart Web 部署使用空 `emptyDir` 挂载静态目录，未把构建产物交付到 Nginx | Kubernetes 部署时前端可能为空页面 | `deploy/helm/opensca-scanner/templates/deployment.yaml` | 使用包含前端产物的镜像，或通过 initContainer/ConfigMap 正确注入静态文件 |
| P2-02 | Nginx 对 API 设置 `Access-Control-Allow-Origin "*"`，安全头不完整 | 生产跨域策略过宽；缺少 CSP、HSTS 等强化 | `nginx.conf` | 按部署域名收敛 CORS；启用 HTTPS 后增加 HSTS、CSP、Referrer-Policy |
| P2-03 | `node_modules`、npm cache、dist 等构建产物出现在工作区变更中 | 影响代码审查、提交体积和变更可读性 | `web/node_modules`、`web/.npm-cache`、`web/dist` | 完善 `.gitignore`；仅保留必要构建产物；提交前清理缓存目录 |
| P2-04 | API 与前端同时存在 `api/client.js` 和 `src/sdk/*` 两套请求封装 | 后续接口调整容易漏改，权限和错误处理口径不一致 | `web/src/api/client.js`、`web/src/sdk/*` | 统一到一套 SDK；页面只引用 SDK；保留兼容层时增加弃用标记 |
| P2-05 | 部分外部引擎、IAST、Fuzzing、Provenance 仍偏骨架或外部报告导入 | 检测覆盖面依赖外部工具配置，自动化闭环不足 | `core/engines/*` | 为每个引擎补工具探测、版本记录、失败原因、样例报告和集成测试 |

---

## 7. 本次检查验证结果

| 检查项 | 命令/方式 | 结果 |
|--------|-----------|------|
| Python 语法检查 | `python -m py_compile` 检查核心后端文件 | 通过 |
| 后端核心测试 | `python -m pytest tests/ --ignore=...` | 697 测试通过，含 11 个差距项新增的 57 个测试 |
| 代码克隆检测端到端 | 创建含 Apache/GPL/MIT/BSD 头文件的测试项目 | 4/4 正确命中，无误报 |
| Word 导出端到端 | 生成 3 种模板 DOCX 文件并校验内容 | 3/3 生成成功，15/15 内容校验通过 |
| 前端生产构建 | `npm run build` | 通过 |
| 前端单元测试 | `npm test` | 22 个用例通过 |

---

## 8. 当前限制

| 限制 | 说明 | 建议 |
|------|------|------|
| Docker Buildx 多架构构建需手动启用 | 构建命令需显式指定 `--platform linux/amd64,linux/arm64` | 已提供 CI 自动构建配置和部署手册 |
| scancode-toolkit 镜像较大（~2GB） | 代码克隆检测 Phase 1 依赖大型 Docker 镜像 | 已提供 MinHash 纯 Python 备选方案 |
| 运行时 Java Agent 为实验性 | 自动采集方案对客户环境有侵入 | 已提供手动导入 + 文档指导的 MVP 方案 |
| IAST/Fuzzing 为骨架 | 当前支持外部报告导入和轻量检查 | 后续接真实工具链 |
| 前端未完全接入 runtime-deps UI | 当前仅提供后端 API 和文档指导 | 后续补前端导入页面 |
| CodeQL 集成可选未默认部署 | 用于 Java 可达性分析增强 | 提供可选集成文档 |

---

## 9. 相关文档

- 当前项目状态：[current-project-status.md](current-project-status.md)
- 开发进度：[development-progress.md](development-progress.md)
- 待完成事项：[remaining-development.md](remaining-development.md)
- 差距分析：[gap-analysis-vs-plan.md](gap-analysis-vs-plan.md)
- 差距补齐实施计划：`.workbuddy/artifacts/gap-implementation-plan.md`
- 原用户手册：[user_manual.md](user_manual.md)
- 信创部署手册：[xinchuang-deploy.md](xinchuang-deploy.md)
- 可达性分析说明：[reachability-limits.md](reachability-limits.md)
- 运行时追踪指南：[runtime-tracing-guide.md](runtime-tracing-guide.md)
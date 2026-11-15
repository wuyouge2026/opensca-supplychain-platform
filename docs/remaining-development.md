# 供应链安全风险评估服务 — 待完成开发项总结

> ## ⚠️ 2026-11-15 状态刷新（**本节为最新事实**）
>
> 下方 2026-06-14 正文保留作追溯：其中"待完成/完成率 96%"等数字与条目已过期。
> 环境搭建与回归基线见 [development-environment.md](./development-environment.md)。
>
> ### 历史清单中**已经完成**的项
>
> | 历史条目 | 现状 |
> |---|---|
> | 持久任务队列（Redis/Celery/RQ） | 已落地：celery worker / beat / training-worker + Redis |
> | 证据包 | 已落地：`/projects/{id}/evidence/export` 输出 ZIP（项目/扫描/资产/风险/SBOM/审计） |
> | DOCX 正式报告 | 已落地：docxtpl 模板（通用/等保/金融）+ 检查表 / 综合 / 客户三类报告 |
> | SBOM 对比 | 已落地：`/sbom/compare`（added/removed/changed/license_changed） |
> | 客户独立表 + 管理评估 | 已落地：Flyway V20–V22（customer / 报告归属 / 检查字段） |
> | 复测记录闭环 | 已落地：`finding_retest` + 复测执行化（复用原任务引擎开关） |
> | 等保 2.0 映射 | 已落地：`compliance/` 基线 + 报告层对照表 |
> | 前端登录页 / 项目权限过滤 | 已落地：登录态服务端校验、`ProtectedRoute`、导航角色过滤 |
> | 规则/特征库分发（RuleHub） | 已落地：独立服务 + worker 定时更新 + 端口/凭据加固 |
> | 评分可配置 | 已落地：`weights.yaml` 承载组合分/组件分系数与维度权重 |
>
> ### 仍然待完成（按建议优先级）
>
> | # | 事项 | 现状与缺口 | 前置条件 |
> |---|---|---|---|
> | 1 | **IAST / Fuzzing 真实接入** | 仍未接 Contrast/Pinpoint、AFL++/libFuzzer；2026-11-15 已把"可用性"改成说真话（无报告→退化启发式并标注 heuristic + 记降级），剩余工作是真接工具链 | 需目标运行环境 / 容器化 PoC |
> | 2 | **细粒度 RBAC 矩阵** | 已有 `project_members` 与 tenant/workspace scope 底座；成员角色未覆盖全部动作，缺审批链路 | 需业务确认权限矩阵 |
> | 3 | **Java 集成测试** | 已加 Testcontainers + MySQL 8 集成测试（3 例：跨租户计数、别家资产不可见、真实 Flyway 迁移），**无 Docker 时自动 skip**；CI 若具备 Docker 才会真正执行 | 需 CI 提供 Docker |
> | 4 | **前端质量门禁** | ~~无~~ → 已完成：ESLint 9 + `tsc --noEmit` + 覆盖率阈值，`npm run verify` 串联；存量 65 处未使用变量用 suppressions 抑制（`npm run lint:prune` 清理），8 条 hooks 依赖告警保留 | 待接入 CI |
> | 5 | **信创真机验证** | ARM64 镜像与部署文档已具备，缺麒麟/统信真机回归 | 需国产 OS 测试机 |
> | 6 | **AI 模型微调** | 推理链路（ONNX）就绪，模型未微调时如实上报"不可用"；恶意包数据集需从 OSV/GitHub Advisory 采集清洗 | 需 GPU + 标注数据 |
> | 7 | **misconfig 前端开关** | ✅ 已完成（2026-11-15）：表单复选框 → multipart → `ScanFlags.misconfig` → `ScannerTaskRequest.enable_misconfig_check` → Python 引擎，并有跨语言一致性守卫防漏接 | — |
> | 8 | **文档持续同步机制** | 本文与 `current-project-status.md` 均为快照式更新，无自动校验 | 可考虑 CI 断言关键数字（测试数/表数） |
>
> ### 本轮已修掉的工程质量问题（历史清单里没有、但值得记住）
>
> - 引擎编排"设计一套、跑另一套"（Stage 抽象曾是死代码，无并发）→ 已接线。
> - 租户隔离守卫因硬编码路径**空跑变绿** → 已修，并加"扫不到源码就失败"的防回归用例。
> - `AssetService` 相关子查询跨租户计数 → 已补租户谓词（含参数顺序断言）。
> - rulehub 弱默认凭据、其端口全网卡暴露 → 已改 fail-closed + 回环绑定。
> - 前端 DT 控制台外链硬编码 `localhost:8083` → 改 `VITE_DTRACK_URL` 注入。
> - 扫描期 `mvn compile`、LLM 无条件外发 → 均改为显式开关 / 默认拒绝。
>
> ---
>
> 以下为 2026-06-14 历史内容（**仅供追溯**）：

---

> 版本：v2.0 | 更新日期：2026-06-14  
> 基准：《供应链安全风险评估服务 —— 差距落地实施计划》+ 技术开发方案补齐（Task #6-16）

---

## 0. 2026-06-14 项目交付能力复核结论

当前系统已经具备较完整的“供应链安全检测引擎”能力：CLI 扫描、规则管线、评分、报告、SBOM、等保合规、外部引擎集成、Web 展示均已成型。

但如果目标是支撑正式的“供应链安全风险评估项目”，下一阶段应从“继续堆检测能力”转向“评估项目交付闭环”。核心短板集中在：

| 类别 | 当前判断 | 后续方向 |
|------|----------|----------|
| 项目交付闭环 | 扫描能力强，但项目建档、复核、整改、复测、归档链路不足 | 建立项目/资产/SBOM/风险/整改/复测全生命周期 |
| 平台安全基线 | 已有 JWT/RBAC 雏形，但仍有默认密钥/默认账号，且部分接口未强制鉴权 | 去默认账号密码、密码哈希、接口级权限、项目级 RBAC |
| 任务调度 | API 后台线程 + 全局锁，批量扫描偏串行 | 引入任务队列、Worker、并发控制、取消/重试/进度 |
| 证据留痕 | 扫描摘要可持久化，完整证据链仍不足 | 持久化原始结果、报告版本、SBOM 快照、审计日志 |
| 前后端契约 | Web 已覆盖多个页面，但部分扫描参数与后端 Schema 未对齐 | 统一 API Schema，补齐外部引擎/报告模板/DAST 参数 |

> 下一阶段主线建议：把产品定位从“扫描器”升级为“供应链安全评估项目交付系统”。

### 本轮完成状态

| 类别 | 本轮状态 | 后续剩余 |
|------|----------|----------|
| 多租户/多项目隔离 | ✅ 完成后端底座：租户、工作区、项目成员、scope 字段、API 过滤和写入校验 | 补完整权限矩阵、登录页、前端租户/成员管理 |
| SBOM 对比 | ✅ 完成后端：added/removed/changed/license_changed | 补文件上传 UI、版本选择 UI、签名校验展示 |
| 证据包导出 | ✅ 完成后端 ZIP：项目/扫描/结果/资产/风险/SBOM/审计/报告路径 | 补 DOCX 报告、证据附件上传、规则版本快照 |
| 风险复测 | ✅ 完成后端：retests、状态历史、审计 | 补复测工作台、审批字段、派单联动 |
| IAST | ✅ 完成插件骨架：外部报告导入 + 内置调试配置检查 | 接真实 IAST 工具或探针平台 |
| Fuzzing | ✅ 完成插件骨架：外部报告导入 + fuzz target/语料检查 | 接 AFL++/libFuzzer 容器化 PoC |
| 更多检测引擎 2 个 | ✅ 完成 Secret + Provenance | 增强规则、误报抑制、策略配置 |

---

## 一、总体状态

| 阶段 | 任务数 | 已完成 | 待完成 | 完成率 |
|------|--------|--------|--------|--------|
| 阶段一：补齐评估核心能力 | 6 | 6 | 0 | **100%** |
| 阶段二：AI 深度集成 | 4 | 4**\*** | 0† | **100%**（代码基建） |
| 阶段三：合规与生态适配 | 4 | 3 | 1 | **75%** |
| 技术开发方案补齐（Task #6-16） | 11 | 11 | 0 | **100%** |
| **合计** | **25** | **24** | **1**†† | **96%** |

> **\*** 阶段二代码已完成，但 AI 模型需 GPU + 数据集微调后方可实际生效  
> † 部分功能需 LLM API key 方可启用  
> †† 信创适配需要国产操作系统硬件环境

---

## 二、下一阶段交付闭环任务（建议新增）

### 2.1 P0 — 评估项目交付底座

| # | 任务 | 当前问题 | 建议验收标准 | 优先级 |
|---|------|----------|--------------|--------|
| P0-1 | 项目制数据模型 | ✅ 收尾完成：`/projects` 支持项目建档/查询/删除，并与扫描聚合合并展示 | 下一步补客户独立表、复测记录、项目级权限 | P0 |
| P0-2 | 资产与组件正式 CRUD | ✅ 收尾完成：`/assets` 支持手工资产增删改查，扫描资产优先真实归档，已预留 supplier_id | 下一步补组件归属详情页、供应商风险联动 | P0 |
| P0-3 | 风险发现生命周期 | ✅ 收尾完成：状态流转、批量状态更新、人工复核记录、审计留痕已具备 | 下一步补完整复核工作台、审批字段、派单联动 | P0 |
| P0-4 | 全量证据归档 | ✅ 收尾完成：完整 JSON、资产、风险、SBOM 生成快照/上传记录、审计事件已持久化 | 下一步补规则版本快照、证据附件包、报告版本管理 | P0 |
| P0-5 | 任务队列化 | ✅ 收尾完成：内存队列 + Worker + 排队位置 + 取消/重试；已取消队列任务被 worker 跳过 | 下一步替换为 Redis/Celery/RQ 等持久队列，补运行中取消 | P0 |
| P0-6 | 平台安全加固 | ✅ 收尾完成：支持强制认证、PBKDF2 哈希、默认用户禁用、前端 Bearer token 请求头 | 下一步补登录页、权限矩阵、项目级 RBAC | P0 |
| P0-7 | 前后端 API 契约对齐 | ✅ 收尾完成：ScanRequest 与前端 client 已覆盖 Web/CLI 外部引擎、DAST、报告模板、LLM、SBOM 签名、活跃度检测参数 | 下一步用 OpenAPI 驱动前端 client 校验 | P0 |

### 2.2 P1 — 评估报告与复核体验

| # | 任务 | 当前问题 | 建议验收标准 | 优先级 |
|---|------|----------|--------------|--------|
| P1-1 | SBOM 上传/存储/检索 | ✅ 第一批完成：`POST /sbom` 支持 CycloneDX JSON 上传、项目归档、列表/详情检索，扫描生成 SBOM 也进入记录表 | 下一步补版本差异对比、文件上传表单、签名校验 | P1 |
| P1-2 | 人工复核工作台 | ✅ 第一批完成：`POST /findings/{id}/review`、`PUT /findings/status` 支持误报、接受风险、整改/复测记录和批量操作 | 下一步补专用工作台 UI、审批人/审批状态、风险合并 | P1 |
| P1-3 | 正式交付报告 | HTML/JSON/PDF 已有，项目交付常需 Word 和证据附件 | 支持 DOCX/Word、整改清单、复测结论、证据附件包导出 | P1 |
| P1-4 | 供应商管理 | ✅ 第一批完成：`/suppliers` 支持供应商档案、资质状态、风险等级、黑名单、组件关联字段；资产已支持 supplier_id | 下一步补供应商画像页、黑名单策略联动、资质附件 | P1 |
| P1-5 | 合规配置化 | 等保映射已有，缺前端维护和项目化配置 | 支持合规检查项导入/导出、启停、项目范围配置 | P1 |

### 2.3 P2 — 企业集成与扩展检测

| # | 任务 | 当前问题 | 建议验收标准 | 优先级 |
|---|------|----------|--------------|--------|
| P2-1 | Jira/禅道/Webhook 闭环 | 已有对接代码，需和风险生命周期打通 | 高危风险可一键派单，外部状态可回写或记录同步结果 | P2 |
| P2-2 | HTTPS/密钥管理 | Nginx/Compose 已有，生产安全配置仍需补齐 | 支持 HTTPS、密钥环境变量、敏感配置不落库明文 | P2 |
| P2-3 | IAST 集成 | ✅ 骨架已实现，支持外部报告导入和轻量检查 | 下一步接真实 IAST 工具链或探针平台 | P2 |
| P2-4 | Fuzzing 集成 | ✅ 骨架已实现，支持外部报告导入和语料/入口检查 | 下一步接 AFL++/libFuzzer 容器化 PoC | P2 |
| P2-5 | 多租户/多项目隔离 | ✅ 后端底座已实现，scope 贯穿主要对象 | 下一步补前端管理和权限矩阵 | P2 |

---

## 三、原待完成任务详情

### 3.1 信创适配（任务 3.1）

**状态**：❌ 未开始  
**优先级**：P1 — 强烈建议  
**预计工作量**：1 人月  
**硬性依赖**：麒麟 V10 / 统信 UOS 测试机 + arm64 架构硬件

#### 需求清单

| # | 子项 | 说明 | 依赖 |
|---|------|------|------|
| 1 | 麒麟 V10 运行测试 | 在麒麟 V10 x86_64 上安装并运行 opensca-scanner + 5 个外部引擎 | 麒麟 V10 测试环境 |
| 2 | 统信 UOS 运行测试 | 在统信 UOS x86_64 上安装并运行全部功能 | 统信 UOS 测试环境 |
| 3 | arm64 架构适配 | 在 arm64（如鲲鹏/飞腾）上编译运行 opensca-scanner | arm64 服务器 |
| 4 | 外部引擎兼容性验证 | 5 个引擎在国产系统上逐一验证 | 测试环境 |
| 5 | Docker 多架构构建 | 构建 amd64 + arm64 双架构 Docker 镜像 | Docker Buildx |
| 6 | CI 国产系统测试 | 在 CI 流程中增加国产系统测试步骤 | CI 环境 |

#### 外部引擎兼容性预期

| 引擎 | 安装方式 | arm64 支持 | 预期兼容性 |
|------|---------|-----------|-----------|
| Trivy | 预编译二进制 | ✅ 官方支持 | 高 |
| Semgrep | pip install | ✅ Python 跨平台 | 高 |
| DepReach | pip install | ✅ Python 跨平台 | 中（依赖系统库） |
| OSV-Scanner | 预编译二进制 | ✅ 官方支持 | 高 |
| Jelly | Node.js | ✅ 跨平台 | 高 |

#### 已就绪的脚本

以下脚本已创建，待测试环境就绪后可直接使用：

| 脚本 | 用途 | 路径 |
|------|------|------|
| `scripts/install.sh` | 一键安装脚本 | ✅ 已存在 |
| `scripts/build.sh` | Python 包构建 | ✅ 已存在 |
| `Dockerfile` | 容器化部署框架 | 待创建多架构版本 |

---

### 3.2 AI 恶意包检测模型微调（任务 2.1）

**状态**：🟡 代码完成，需执行训练  
**前提条件**：NVIDIA GPU + 数据集

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `scripts/fine_tune/prepare_dataset.py` | 数据集准备脚本 |
| `scripts/fine_tune/train.py` | Transformer 微调训练 |
| `scripts/fine_tune/evaluate.py` | F1/Precision/Recall 评估 |
| `scripts/fine_tune/export_onnx.py` | ONNX 导出加速推理 |
| `core/nlp/detector.py` | ONNX 推理 + PyTorch 双模式推理 |

#### 前置条件对比

| 条件 | 要求 | 当前状态 |
|------|------|---------|
| GPU 硬件 | NVIDIA GPU，≥6GB 显存 | ❌ 待准备 |
| CUDA 环境 | CUDA 11.x+，PyTorch CUDA 版 | ❌ 待安装 |
| 恶意包数据集 | ≥500 个恶意包样本 | ❌ 待收集 |
| 正常包数据集 | ≥500 个正常包样本 | ❌ 待收集 |

#### 训练执行步骤

```bash
# 0. 安装依赖
pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu118
pip install transformers datasets onnx onnxruntime-gpu scikit-learn

# 1. 准备数据集
#    prepare_dataset.py 已提供模板格式，需替换为真实数据源
#    PyPI 恶意包: https://github.com/datejer/pypi-malware
#    npm 恶意包: GitHub Advisory Database
python scripts/fine_tune/prepare_dataset.py --output ./data/dataset.json

# 2. 执行微调（RTX 3060 ≈ 30 分钟）
python scripts/fine_tune/train.py \
  --model-name "hfl/chinese-roberta-wwm-ext" \
  --dataset-path ./data/dataset.json \
  --output-dir ./models/fine-tuned \
  --num-epochs 5 --batch-size 16

# 3. 导出 ONNX 加速推理
python scripts/fine_tune/export_onnx.py \
  --model-path ./models/fine-tuned

# 4. 验证生效
opensca-scanner scan ./my-project \
  --ai --ai-model-path ./models/fine-tuned
```

#### 验收指标

| 指标 | 目标值 | 当前基线 |
|------|--------|---------|
| 恶意包检测 F1 | ≥ 0.85 | ❌ 模型未训练 |
| 单次推理延迟（ONNX） | < 50ms | ✅ 代码已就绪 |
| 模型自动跳过（未训练时） | 不误报 | ✅ 已有 `is_fine_tuned` 检测 |

---

### 3.3 智能风险评估摘要模型微调（任务 2.2）

**状态**：🟡 代码完成，需执行训练  
**前提条件**：NVIDIA GPU + 标注数据

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `scripts/fine_tune/train_summarizer.py` | BART-base-chinese 微调 |
| `core/nlp/summarizer.py` | RiskSummarizer（模型 + 模板双模式） |

#### 执行步骤

```bash
python scripts/fine_tune/train_summarizer.py \
  --dataset-path ./data/summary_dataset.json \
  --output-dir ./models/summarizer
```

**注意**：当前 `RiskSummarizer` 在无模型时自动降级为规则模板模式，不影响正常功能。

---

### 3.4 LLM 辅助功能启用（任务 2.3 + 2.4）

**状态**：🟡 代码完成，需 API key  
**前提条件**：DeepSeek / OpenAI 兼容 API key

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `core/nlp/llm_extractor.py` | LLM 版本范围提取（带 SQLite 缓存） |
| `cli/entry.py` | `--enable-llm` / `--llm-api-key` / `--llm-endpoint` 参数 |
| `cli/scan_engine.py` | LLM 集成到版本提取流程 |
| `core/nlp/summarizer.py` | LLM 生成执行摘要 + TOP3 风险 |

#### 启用方式

```bash
opensca-scanner scan ./my-project \
  --enable-llm \
  --llm-api-key "sk-xxxxxxxx" \
  --llm-endpoint "https://api.deepseek.com/v1/chat/completions"
```

#### 成本估算

| 模型 | 每次调用 | 1000 次调用 |
|------|---------|------------|
| DeepSeek Chat | ~¥0.001 | ~¥1 |
| GPT-4o-mini | ~$0.00015 | ~$0.15 |

---

## 四、优先级建议

根据 2026-06-14 复核，后续优先级应调整为“先项目交付闭环，再模型/生态增强”：

| 优先级 | 任务 | 条件 | 预计投入 | 收益 |
|--------|------|------|---------|------|
| 🥇 | **项目制交付深化** | 客户表、复测表、复核工作台 | 1-2 周 | 形成更完整的评估项目闭环 |
| 🥇 | **持久任务队列 + 证据包** | Redis/Celery/RQ、证据附件包、规则版本快照 | 1-2 周 | 支撑多项目并发和审计追溯 |
| 🥇 | **项目级 RBAC + 登录页** | 权限矩阵、前端登录态页面、生产凭据策略 | 3-5 天 | 降低交付安全风险 |
| 🥈 | **SBOM 差异对比 + 正式报告导出** | SBOM 版本对比 + DOCX 模板 | 1-2 周 | 提升交付材料完整度 |
| 🥉 | **信创适配** | 国产 OS 测试机 | 1 人月 | 进入政企市场 |
| 🥉 | **AI 模型微调** | GPU + 数据集 | 1-2 天 | 提升恶意包检测准确率 |

原 AI/LLM 相关建议保留如下：

| 优先级 | 任务 | 条件 | 预计投入 | 收益 |
|--------|------|------|---------|------|
| 🥇 | **LLM 启用** | DeepSeek API key（免费额度即可） | 0 天 | 即时提升版本抽取准确率 |
| 🥇 | **AI 模型微调** | GPU + 数据集 | 1-2 天 | F1>0.85 恶意包检测 |
| 🥈 | **信创适配** | 国产 OS 测试机 | 1 人月 | 进入政企市场 |
| 🥉 | **摘要模型微调** | GPU + 标注数据 | 1 天 | 更精准的摘要 |

## 五、已知限制

1. **信创适配**：opensca-scanner 本身是 Python 应用，跨平台兼容性较好，主要风险在外部引擎的国产系统兼容性
2. **AI 模型数据**：恶意包数据集质量直接影响模型效果，建议优先从 OSV.dev + GitHub Advisory Database 等权威来源采集
3. **LLM 成本**：无预算限制的情况下建议使用 DeepSeek（性价比最高），也可改用本地部署的开源模型
4. **项目交付能力**：当前系统检测能力强于项目管理能力，正式交付前需补齐复核、整改、复测、归档、权限和证据链。

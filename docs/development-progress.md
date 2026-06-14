# OpenSCA 供应链安全评估引擎 — 开发进度总览

> **更新日期**: 2026-06-14  
> **基线测试**: 708 后端 passed + 22 前端 passed, Ruff 零错误  
> **Web Build**: ✅ 通过

---

## 0. 最新复核结论（2026-06-14）

当前系统已从单纯 CLI 扫描器推进到"供应链安全评估平台雏形"。检测内核成熟度较高，P0 交付闭环底座已经落地，11 个技术开发方案补齐任务（Task #6-#16）已全部完成。下一阶段重点应从"继续增加检测项"转为"把项目交付流程做深做稳"。

### 0.1 技术开发方案补齐（Task #6-#16）完成状态

| 任务 | 功能 | 状态 | 新增测试 |
|------|------|------|----------|
| Task #6 | AI 误报识别引擎 | ✅ 完成 | 9 |
| Task #7 | 固件分析引擎 | ✅ 完成 | — |
| Task #8 | 漏洞影响范围追溯 | ✅ 完成 | 11 |
| Task #9 | Webhook 自动扫描 | ✅ 完成 | 15 |
| Task #10 | 私有仓库扫描 | ✅ 完成 | 23 |
| Task #11 | 加密算法合规检测 | ✅ 完成 | 22 |
| Task #12 | AI 自动修复建议 | ✅ 完成 | 17 |
| Task #13 | 多源情报采集 | ✅ 完成 | 17 |
| Task #14 | 基础设施重构（Celery/Docker） | ✅ 完成 | — |
| Task #15 | CI/CD 与监控 | ✅ 完成 | 9 |
| Task #16 | 质量保障体系 | ✅ 完成 | — |

### 0.1 本轮深化更新（2026-06-14）

本轮按“P0/P1 深化 + P2 限定范围”完成以下内容：

- P0 安全修补收尾：敏感补充接口接入认证/管理员权限，`/auth/refresh` 改为当前用户续签，风险快捷状态接口改为真实状态流转并写审计。
- P0 前后端认证联动：统一前端 Token 键为 `token`，登录页移除离线默认凭据和 `dev-token`，报告/证据下载链接支持 `access_token`。
- P0 部署安全基线：Docker Compose/Helm 改用 `OPENSCA_*`，生产默认强制认证并关闭默认账号；数据库初始化脚本不再插入默认明文用户。
- P0 Mock 数据收敛：后端 Mock 数据需 `OPENSCA_ENABLE_MOCK_DATA=true` 且未启用强制认证；前端 Mock 回退仅限开发模式且 `VITE_ENABLE_MOCK_DATA=true`。
- P1 配置持久化：新增通用 `configs` 存储，策略配置和系统配置已支持 JSON/PostgreSQL 持久化并记录审计事件。
- P1 FastAPI 路由拆分第一阶段：认证路由已迁移至 `opensca_scanner/service/routers/auth.py`，主应用通过 `include_router` 注册，后续继续拆分扫描、项目、风险和管理域。
- P1 持久任务队列收口：扫描提交和重试会保存 `request_data`，服务启动时通过 lifespan 恢复 `pending/running` 任务并重新入队，避免单实例重启后静默丢任务。
- P1 前端真实 API 接入深化：资产中心、项目中心、风险中心、供应商中心改为调用 `/assets`、`/projects`、`/findings`、`/suppliers`，并补加载态、错误态和空状态。
- P1 Python/CI 版本矩阵：CI 明确覆盖 Python 3.10/3.11/3.12/3.13，安装 `dev,postgres` 扩展依赖，项目元数据声明对应 Python 版本。
- P1 PostgreSQL 本地部署：新增 `postgres` 可选依赖，非 Docker 环境可通过 `pip install -e "./opensca_scanner[postgres]"` 启用 PostgreSQL 存储。
- P0/P2 多租户/多项目隔离底座：新增 `tenant_id`、`workspace_id`、项目成员授权、租户/工作区 API，并贯穿扫描、项目、资产、供应商、SBOM、风险、审计与报告下载。
- P1 交付闭环深化：新增 SBOM 差异对比、项目证据包 ZIP 导出、风险复测记录，复测会写入状态历史与审计事件。
- P2 限定检测引擎：新增 IAST、Fuzzing、Secret、Provenance 四个插件式引擎入口，其中 Secret 和 Provenance 作为“更多检测引擎”2 个轻量内置实现。
- 前端/数据库/测试同步：`web/src/api/client.js` 已补新接口；`scripts/init-db.sql` 已补新表和 scope 字段；新增扩展引擎测试与服务层闭环测试。

详见：[current-project-status.md](current-project-status.md)。

**总体判断**:

- 检测引擎：已具备项目使用基础，覆盖 SCA、规则增强、评分、报告、SBOM、等保合规、外部引擎集成。
- 平台能力：已有 Web/API/数据库/认证雏形，并已补齐项目建档、资产/SBOM 归档、风险复核、整改/复测状态、审计、轻量任务队列和认证请求头。
- 交付风险：生产化持久队列、登录页、项目级 RBAC、报告证据包、供应商画像和 SBOM 差异对比仍需深化。

**下一阶段主线**:

`项目/资产建档 -> 扫描/SBOM 归档 -> 风险复核 -> 整改跟踪 -> 复测关闭 -> 正式报告与证据包`

---

## 📊 一、总体进度

| 优先级 | 任务 | 状态 | 说明 |
|--------|------|------|------|
| 🥇 P0 | ① Docker Compose + 数据库迁移 | ✅ 完成 | docker-compose.yml + PostgreSQL + db 适配器 |
| 🥇 P0 | ② Web UI 重构（导航+仪表板） | ✅ 完成 | 6 主导航 + 主题三模式 + 搜索/通知 |
| 🥇 P0 | ③ LLM 功能启用 | ✅ 完成 | API Schema + config.yaml + 端到端测试 |
| 🥇 P0 | ④ SBOM 合规 P0 补全 | ✅ 完成 | 哈希/SHA256 + 依赖边 + 数字签名 |
| 🥈 P1 | ① 资产清单 + SBOM 中心页面 | ✅ 完成 | 4 个后端端点 + 前端 API 集成 |
| 🥈 P1 | ② 风险发现 + 策略配置 + 报告中心 | ✅ 完成 | 9 个后端端点 + 前端 API 集成 |
| 🥈 P1 | ④ 等保合规 REST API | ✅ 完成 | 2 个合规端点 + Schema 定义 |
| 🥉 P2 | ② DAST 容器化集成 | ✅ 完成 | Docker 双模式（Nuclei/ZAP）+ ZAP API |
| 🥉 P2 | ③a 多许可证兼容检测 | ✅ 完成 | 10+ 许可证兼容矩阵 |
| 🥉 P2 | ③b 组件活跃度评分 | ✅ 完成 | GitHub API + 内置降级 + SQLite 缓存 |
| 🥉 P2 | ④ SAST 规则增强（C++/PHP） | ✅ 完成 | 21 条新 Semgrep 规则 |
| 🥇 P0 | 下一阶段：项目制交付模型 | ✅ 底座完成 | 项目建档 CRUD + 扫描聚合 + 资产/报告/SBOM 归档主线 |
| 🥇 P0 | 下一阶段：风险生命周期 | ✅ 底座完成 | 确认、整改、复测、关闭、接受风险、误报、批量状态与复核记录 |
| 🥇 P0 | 下一阶段：任务队列 + 证据归档 | ✅ 底座完成 | Worker、排队、取消/重试、原始结果/SBOM/风险/审计快照 |
| 🥇 P0 | 下一阶段：平台安全加固 | ✅ 底座完成 | 强制认证开关、密码哈希、默认账号禁用、前端 Bearer token |
| 🥇 P0 | 下一阶段：前后端契约对齐 | ✅ 底座完成 | 扫描参数 Schema 覆盖 Web 外部引擎、DAST、LLM、SBOM 签名、活跃度检测 |
| 🥇 P0 | P0 修补第一批：API 契约对齐 | ✅ 完成 | Web/CLI 外部引擎、DAST、报告模板、LLM 参数已纳入 ScanRequest |
| 🥇 P0 | P0 修补第一批：轻量任务队列 | ✅ 完成 | 内存队列 + Worker + 排队状态 + 取消/重试接口 |
| 🥈 P1 | P1 深化：FastAPI 路由拆分 | ✅ 第一阶段完成 | 认证路由拆入 `routers/auth.py`，后续继续拆业务域 |
| 🥈 P1 | P1 深化：持久任务队列 | ✅ 单实例恢复完成 | `request_data` 持久化 + 启动恢复 pending/running；多副本队列待 Redis/Celery/RQ |
| 🥈 P1 | P1 深化：前端真实 API 接入 | ✅ 中心页完成 | 资产/项目/风险/供应商中心接 API + loading/error/empty |
| 🥈 P1 | P1 深化：Python/CI 版本矩阵 | ✅ 完成 | CI 覆盖 Python 3.10/3.11/3.12/3.13，安装 dev/postgres extras |
| 🥇 P0 | P0 修补第一批：证据归档 | ✅ 完成 | 完整 JSON 结果、资产、风险发现、审计事件持久化接口 |
| 🥇 P0 | P0 修补第一批：风险生命周期 | ✅ 完成 | `/findings/{id}/status` 支持整改/复测/关闭等状态流转 |
| 🥇 P0 | P0 修补第一批：安全加固入口 | ✅ 完成 | 认证强制开关、PBKDF2 哈希支持、默认凭据可禁用 |
| 🥇 P0 | P0 收尾：项目/资产/SBOM/复核联动 | ✅ 完成 | 项目 CRUD、手工资产 CRUD、SBOM 快照、批量状态、复核记录、取消队列跳过 |
| 🥈 P1 | P1 第一批：SBOM 上传/检索 | ✅ 完成 | `POST /sbom` + 记录表 + 详情检索，扫描生成和上传统一入口 |
| 🥈 P1 | P1 第一批：人工复核 | ✅ 完成 | 复核记录、误报/接受风险/整改/复测状态、批量操作、审计留痕 |
| 🥈 P1 | P1 第一批：供应商管理 | ✅ 完成 | 供应商档案、资质、风险等级、黑名单、资产 supplier_id 关联 |
| 🥇 P0/P2 | 多租户/多项目隔离底座 | ✅ 完成 | 租户、工作区、项目成员、scope 过滤、扫描归档上下文 |
| 🥈 P1 | SBOM 对比 + 证据包 + 复测 | ✅ 完成 | `/sbom/compare`、`/projects/{id}/evidence/export`、`/findings/{id}/retest` |
| 🥉 P2 | IAST/Fuzzing/更多检测引擎 2 个 | ✅ 完成 | IAST/Fuzzing 骨架 + Secret/Provenance 轻量引擎 |
| 🥇 | Task #6: AI 误报识别引擎 | ✅ 完成 | 规则启发式 + LogisticRegression，9 个测试 |
| 🥇 | Task #7: 固件分析引擎 | ✅ 完成 | 魔数检测 + binwalk 解包 + ELF 字符串指纹 |
| 🥇 | Task #8: 漏洞影响范围追溯 | ✅ 完成 | 跨项目组件→漏洞索引，11 个测试 |
| 🥇 | Task #9: Webhook 自动扫描 | ✅ 完成 | GitLab/GitHub 事件解析 + HMAC 验证，15 个测试 |
| 🥇 | Task #10: 私有仓库扫描 | ✅ 完成 | Nexus REST + Artifactory AQL，23 个测试 |
| 🥇 | Task #11: 加密算法合规检测 | ✅ 完成 | 11 条规则 + Semgrep YAML，22 个测试 |
| 🥇 | Task #12: AI 自动修复建议 | ✅ 完成 | DeepSeek/OpenAI/Qwen + 规则模板回退，17 个测试 |
| 🥇 | Task #13: 多源情报采集 | ✅ 完成 | NVD API 2.0 + GitHub Advisory + OSV，17 个测试 |
| 🥇 | Task #14: 基础设施重构 | ✅ 完成 | Celery + Redis + Docker Compose 扩展 |
| 🥇 | Task #15: CI/CD 与监控 | ✅ 完成 | GitHub Actions 完整流水线 + Prometheus + Grafana + ELK，9 个测试 |
| 🥇 | Task #16: 质量保障体系 | ✅ 完成 | 708 后端 + 22 前端测试，Ruff 零错误 |
| ❌ | ① 信创适配 | ⏸ 暂停 | 需国产 OS 测试硬件 |
| ❌ | ③ AI 模型微调 | ⏸ 暂停 | 需 NVIDIA GPU + 数据集 |

---

## ✅ 二、已完成内容（核心引擎）

### 2.1 引擎核心（100% 完成）

| 模块 | 完成度 | 说明 |
|------|--------|------|
| CLI 入口与参数解析 | **100%** | Typer 框架，支持 35+ 参数 |
| OpenSCA CLI 调用与解析 | **100%** | Wrapper + Parser 完整实现 |
| 版本范围解析器 | **100%** | 自研 VersionRange，支持区间/集合/并集 |
| 国内漏洞库（CNNVD/CNVD） | **100%** | SQLite 索引 + 离线匹配 + 增量更新 |
| 6 维加权评分模型 | **100%** | 含可达性因子、组件级/项目级评分 |
| 报告生成（HTML/JSON/PDF） | **100%** | ECharts 可视化，8 页模板，TailwindCSS |
| SBOM CycloneDX 输出 | **100%** | GB/T 43698 扩展 + 哈希 + 签名 |
| 等保 2.0 合规检查 | **100%** | 6 个控制项自动映射 |
| 5 个外部引擎集成 | **100%** | Trivy/Semgrep/DepReach/OSV-Scanner/Jelly |
| 数据脱敏与审计日志 | **100%** | CLI 参数控制 + JSON 文件输出 |
| 测试覆盖 | **730 用例** | 全部通过（708 后端 + 22 前端），Ruff 零错误 |

### 2.2 规则引擎（10 条完整规则）

| 规则 | 文件 | ID | 优先级 | 状态 |
|------|------|----|--------|------|
| 国内漏洞库匹配 | `cn_vuln.py` | CN_VULN_001 | 90 | ✅ |
| 恶意包检测 | `malicious.py` | MALICIOUS_001 | 80 | ✅ |
| AI 恶意包检测 | `ai_malicious.py` | AI_MALICIOUS_001 | 85 | ✅ |
| 来源风险检测 | `source_risk.py` | SOURCE_RISK_001 | 60 | ✅ |
| 版本策略检测 | `version_policy.py` | VERSION_POLICY_001 | 40 | ✅ |
| 许可证合规分析 | `license_check.py` | LICENSE_CHECK_001 | 50 | ✅ |
| **多许可证兼容检测** | `license_compatibility.py` | LICENSE_COMPAT_001 | 48 | ✅ **新增** |
| 组件生命周期检测 | `component_lifecycle.py` | LIFECYCLE-001 | 45 | ✅ |
| **组件维护活跃度评分** | `activity_score.py` | ACTIVITY_SCORE_001 | 30 | ✅ **新增** |
| 容器配置合规检测 | `container_config.py` | CONTAINER_001 | 25 | ✅ |

### 2.3 基础设施（100% 就绪）

| 组件 | 文件 | 状态 |
|------|------|------|
| FastAPI 服务 | `service/fastapi_app.py` | ✅ **增强** — 15 个 REST 端点 |
| 用户认证 | `service/auth.py` | ✅ JWT + RBAC |
| 批量扫描 | `service/batch_scanner.py` | ✅ |
| 自定义规则 | `core/rules/custom_rule.py` | ✅ |
| Jira/禅道/Webhook 对接 | `core/integrations.py` | ✅ |
| 项目交付模型 API | `/projects` | ✅ **新增** — 项目建档 + 扫描聚合 |
| 供应商管理 API | `/suppliers` | ✅ **新增** — 供应商档案/资质/风险/黑名单 |
| 等保合规 API | 新增 2 端点 | ✅ **新增** |
| 资产清单 API | 新增 4 端点 | ✅ **增强** — 扫描归档 + 手工 CRUD |
| SBOM API | 新增 3 端点 | ✅ **增强** — 上传/扫描快照/检索 |
| 风险发现 API | 新增 4 端点 | ✅ **增强** — 状态/批量/复核 |
| 策略配置 API | 新增 4 端点 | ✅ **新增** |
| 报告中心 API | 新增 2 端点 | ✅ **新增** |

### 2.4 LLM/NLP 辅助（100% 就绪）

| 功能 | 文件 | 状态 |
|------|------|------|
| 版本范围正则提取 | `nlp/version_extractor.py` | ✅ 50+ 正则模式 + 中文支持 |
| LLM 版本范围回退 | `nlp/llm_extractor.py` | ✅ DeepSeek/OpenAI + SQLite 缓存 |
| 风险摘要生成 | `nlp/summarizer.py` | ✅ |
| 恶意包 NLP 检测器 | `nlp/detector.py` | ✅ |

---

## 🆕 三、本次新开发内容

### 3.1 第一优先（P0）

#### ③ LLM 功能启用配置集成
- `config.yaml` 新增 `llm:` 完整配置段（enabled/endpoint/model/retries）
- FastAPI ScanRequest schema 新增 `enable_llm` / `llm_api_key` / `llm_endpoint`
- CLI 已支持 `--enable-llm / --llm-api-key / --llm-endpoint`
- 测试通过：`test_llm_extractor.py` 全部 16 个用例

#### ④ SBOM 合规 P0 补全
- **组件哈希值（SHA256）**: `_compute_component_hash()` — 已实现并通过 6 个测试
- **依赖关系边列表**: `build_dependency_graph()` — 已实现并通过 4 个测试
- **数字签名**: `sign_sbom()` — 支持 JWS/PGP 双模式，通过 6 个测试
- 新增端到端集成测试：`TestSBOMEndToEnd`（32 个 SBOM 测试全部通过）
- `sbom_sign_key` 参数已加入 CLI/API/Schema

#### ② Web UI 导航栏重构
- 6 个主导航项 + 7 个"更多工具"折叠菜单
- 主题切换：`light / dark / system` 三模式（含旋转动画）
- 桌面端搜索栏 + 通知按钮 + 版本号显示
- Active 导航项蓝色左侧指示条、悬浮动画、毛玻璃顶部栏
- Vite build 通过（输出 408KB gzip）

#### ① Docker Compose + 数据库迁移
| 文件 | 用途 |
|------|------|
| `docker-compose.yml` | API + Web (Nginx) + PostgreSQL 三服务 |
| `nginx.conf` | /api/ 反向代理 + SPA 路由 + gzip + 安全头 |
| `scripts/init-db.sql` | 6 张表初始化（users/scan_tasks/results/assets/sbom/audit） |
| `service/db.py` | ScanStorage 抽象 + FileStorage + PostgresStorage |

**降级策略**: 无 `DATABASE_URL` 自动回退 JSON 文件，零侵入。

### 3.2 第二优先（P1）

#### ④ 等保合规 REST API
| 端点 | 说明 |
|------|------|
| `GET /api/compliance/controls` | 获取 6 个等保控制项定义 |
| `GET /api/compliance/check/{scan_id}` | 对扫描结果执行等保检查 |

#### ① 资产清单 + SBOM 中心
| 端点 | 说明 |
|------|------|
| `GET /api/assets` | 资产列表（含 Mock 降级） |
| `GET /api/assets/{id}` | 资产详情 |
| `GET /api/sbom` | SBOM 项目列表 |
| `GET /api/sbom/{project}` | 项目 SBOM 详情 |

#### ② 风险发现 + 策略配置 + 报告中心
| 端点 | 说明 |
|------|------|
| `GET /api/findings` | 风险列表（severity/status/project/search 筛选） |
| `GET /api/findings/{id}` | 发现详情 |
| `GET /api/policy` | 策略配置（权重/阈值/闸门） |
| `PUT /api/policy/weights` | 更新评分权重（自动归一化） |
| `PUT /api/policy/thresholds` | 更新阻断/警告阈值 |
| `PUT /api/policy/gates` | 更新策略闸门 |
| `GET /api/reports` | 报告列表 |
| `GET /api/reports/{id}/download` | 下载报告 |

**前端**: 5 个页面全部连接 API + loading 状态 + Mock 降级。

### 3.3 第三优先（P2）

#### ④ SAST 规则增强（C++/PHP）
| 语言 | 规则数 | 覆盖 CWE |
|------|--------|---------|
| C++ | 11 | 79/89/78/22/119/190/787/415/416/125/200 |
| PHP | 10 | 79/89/78/22/94/200/502/326/98/862 |

纯 YAML 数据变更，零代码影响。

#### ③a 多许可证兼容检测
- 新建 `core/rules/license_compatibility.py`
- 兼容性矩阵覆盖：GPLv2/v3, AGPL, LGPL, Apache, MIT, BSD, MPL, EPL, SSPL
- 4 种兼容状态：compatible / incompatible / conditional / one_way
- 自动注册到默认管线 `enable_license_compat=True`
- 智能去重保留最严重结果

#### ③b 组件维护活跃度评分
- 新建 `core/rules/activity_score.py`
- GitHub API 查询 + SQLite LRU 缓存（1h TTL）+ 内置 20+ 条降级数据
- 5 维评分模型：提交频率 / 发布频率 / Star 数 / 归档状态 / Issue 压力
- URL 自动解析（metadata → PURL → 组件名映射）
- 默认关闭：`enable_activity_check=False`

#### ② DAST 容器化集成（重写）
- 双模式运行：本地 CLI 优先 → Docker 容器降级 → 不可用
- **Nuclei Docker**: `docker pull` → 挂载 `/output` → JSON 解析
- **ZAP Docker**: 启动容器 → Spider → ActiveScan → API 告警 → 自动清理
- ZAP API 全流程：REST API 蜘蛛/主动扫描/状态轮询/告警获取
- 向后兼容：原 API 签名完全保留

---

## 🏗️ 四、整体架构总图

```
┌─────────────────────────────────────────────────────────────┐
│ CLI (entry.py)                    Docker Compose            │
│  └─ scan/serve/scan-multi           ├─ postgres:16-alpine  │
│     └─ vulndb-update/build          ├─ api (Python 3.13)   │
│                                     └─ web (nginx:1.27)    │
├───────────────────────── Service ──────────────────────────┤
│ FastAPI (fastapi_app.py) → 25+ REST 端点                    │
│  ├─ /auth/*    ─── JWT + RBAC                              │
│  ├─ /scan/*    ─── 扫描任务管理                              │
│  ├─ /assets/*  ─── 资产清单                                  │
│  ├─ /sbom/*    ─── SBOM 中心                                │
│  ├─ /findings/* ─── 风险发现                                 │
│  ├─ /policy/*  ─── 策略配置                                  │
│  ├─ /reports/* ─── 报告中心                                  │
│  ├─ /compliance/* ─── 等保合规                               │
│  ├─ /ai/*      ─── AI 误报 + 修复建议                        │
│  ├─ /firmware/* ─── 固件分析                                 │
│  ├─ /impact/*  ─── 漏洞影响追溯                              │
│  ├─ /webhooks/* ─── Webhook 自动扫描                         │
│  ├─ /registry/* ─── 私有仓库扫描                            │
│  ├─ /crypto/*  ─── 加密算法合规                              │
│  └─ /intel/*   ─── 情报采集                                 │
│  └─ Celery + Redis (分布式任务队列)                         │
├──────────────────── Engine Core ───────────────────────────┤
│ ScanEngine → Wrapper → Parser → Pipeline → Calculator      │
│               ↓                ↓                            │
│           OpenSCA CLI     10 Rules                          │
│           Trivy/Semgrep   + LLM/NLP                         │
│           DepReach/OSV    + AI 误报/修复                     │
│           Jelly/DAST      + 固件/加密/情报                     │
├──────────────────── Data Layer ────────────────────────────┤
│ FileStorage ← (DATABASE_URL) → PostgresStorage              │
│  └─ scan_results.json        └─ PostgreSQL 6 tables         │
├──────────────────── Report ────────────────────────────────┤
│ HTMLRenderer + JSONRenderer + PDFRenderer                   │
│  └─ SBOM: CycloneDX 1.5 (hash + dependsOn + signature)     │
├──────────────────── Web Frontend ──────────────────────────┤
│ React 18 + MUI 5 + ECharts 6                                │
│  └─ 13+ pages, 25+ API clients, Mock fallback                 │
└─────────────────────────────────────────────────────────────┘
```

---

## 📝 五、改动统计

| 指标 | P0 任务 | P1 任务 | P2 任务 | 合计 |
|------|---------|---------|---------|------|
| 新建文件 | 5 | 0 | 3 | **8** |
| 修改后端文件 | 3 | 3 | 4 | **10** |
| 修改前端文件 | 1 | 5 | 0 | **6** |
| 新增 REST API 端点 | 0 | 15 | 0 | **15** |
| 新增规则 | 0 | 0 | 3 | **3** |
| SAST 规则新增 | 0 | 0 | 21 | **21** |
| 新增测试用例 | 2 | 0 | 0 | **2** |
| 测试通过 | 548 | 548 | 548 | **548** |
| Web Build | ✅ | ✅ | ✅ | **✅** |

---

## 🗺️ 六、剩余待开发内容

### 6.1 下一阶段 P0 交付闭环（新增）

| # | 功能 | 当前短板 | 目标 |
|---|------|----------|------|
| 1 | 项目制数据模型 | 项目 CRUD + 扫描聚合已完成，仍缺客户独立表和复测记录表 | 支持客户、项目、资产、扫描、报告、复测按项目归档 |
| 2 | 风险发现生命周期 | 状态/批量/复核接口已完成，仍缺专用复核工作台和审批字段 | 支持待确认/已确认/整改中/已复测/关闭/接受风险的 UI 闭环 |
| 3 | 全量证据归档 | 已保存 JSON/资产/风险/SBOM/审计，仍需规则版本快照和证据附件包 | 保存原始结果、SBOM、报告版本、规则版本、审计日志 |
| 4 | 任务队列化 | 已有内存队列、Worker、请求体持久化和启动恢复；生产多副本仍需 Redis/Celery/RQ 等共享队列 | 支持持久队列、Worker、进度、取消、重试、并发控制 |
| 5 | 平台安全加固 | 已支持认证强制开关、哈希密码和前端 token，仍需登录页和权限矩阵 | 移除默认生产凭据、密码哈希、接口鉴权、项目级 RBAC |
| 6 | 前后端 API 契约对齐 | 扫描参数已对齐，仍需 OpenAPI 驱动生成/校验前端 client | OpenAPI/Schema 覆盖外部引擎、报告模板、DAST、LLM 等参数 |

### 6.2 P1 待深化（6 项）

| # | 功能 | 难度 | 前置条件 |
|---|------|------|---------|
| 1 | 资产管理 UI（完整版） | 中 | 中心页已接真实 API，需资产详情/编辑页 |
| 2 | SBOM 差异对比与文件上传 UI | 中 | 后端上传/检索已完成 |
| 3 | 供应商画像与黑名单联动 | 中 | 中心页已接真实 API，需画像详情、黑名单动作和资产联动 |
| 4 | IAST 集成（Contrast CE） | 极高 | 需容器化 Contrast CE |
| 5 | Fuzzing 集成（AFL++） | 极高 | 需容器化 AFL++ |
| 6 | HTTPS/数据加密 | 低 | Nginx 配置改造 |

### 6.3 部分实现（5 项）

| # | 功能 | 已有内容 | 缺失内容 |
|---|------|---------|---------|
| 1 | DAST 容器化集成 | Nuclei/ZAP 完整引擎 | CI/CD 集成文档 |
| 2 | 等保测评对接 API | 合规数据已就绪 | 导出报告集成 |
| 3 | SAST 规则 | JS/Python/Java + C++/PHP/Go | CWE 完整覆盖（>50 条） |
| 4 | 审计日志查询 | JSON/PostgreSQL 持久化 | 审计查询页、筛选与导出 |
| 5 | 合规报告 Word 导出 | HTML/JSON/PDF | DOCX 导出 |

### 6.4 标准合规缺失（13 项）

| 优先级 | # | 缺失功能 | 对应标准 | 难度 |
|-------|---|---------|---------|------|
| P0 | 1-3 | 哈希/依赖边/签名 | GB/T 47020 | ✅ 已完成 |
| P1 | 4 | 来源哈希校验 | GB/T 43848 | 高 |
| P1 | 5 | 多许可证兼容性 | GB/T 43848 | ✅ 已完成 |
| P1 | 6 | 组件活跃度评分 | GB/T 43848 | ✅ 已完成 |
| P1 | 7 | 二进制软件基因分析 | T/CSAC 021 | 极高 |
| P2 | 8 | 评价结论判定阈值 | GB/T 43848 | 低 |
| P2 | 9 | 评价范围可配置 | GB/T 43848 | 低 |
| P2 | 10 | 自检报告 | T/CSAC 021 | 中 |
| P3 | 11 | DAST 动态测试 | T/CSAC 021 | ✅ 已完成 |
| P3 | 12 | 容器镜像配置合规 | T/CSAC 021 | 中 |
| P3 | 13 | SAST 规则增强全语言 | T/CSAC 021 | ✅ 已完成 |

### 6.5 标准合规进展

| 标准 | 总项数 | 已完成 | 完成率 | 状态 |
|------|--------|--------|--------|------|
| **GB/T 47020-2026**（SBOM） | 3 | **3** | **100%** | ✅ |
| **GB/T 43848-2024**（评估） | 5 | 3 | **60%** | 🟡 |
| **T/CSAC 021-2025**（检测） | 5 | 2 | **40%** | 🟡 |

---

## 🔧 七、技术栈版本

| 组件 | 版本 | 用途 |
|------|------|------|
| Python | 3.10-3.13 | 后端支持与 CI 矩阵；Docker 生产镜像使用 3.13 |
| FastAPI | latest | REST API 框架 |
| Pydantic | 2.x | 数据模型 + JSON Schema |
| Jinja2 | 3.x | HTML 报告模板 |
| React | 18.x | Web 前端 |
| MUI | 5.x | UI 组件库 |
| ECharts | 6.x | 数据可视化 |
| PostgreSQL | 16 | 生产数据库（可选） |
| Docker Compose | v3 | 部署编排 |
| Nginx | 1.27 | 前端服务 + 反向代理 |

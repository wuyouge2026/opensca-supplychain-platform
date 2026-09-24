# 工具链升级方案（平台形态）

- 日期：2026-09-20
- 范围：本工作区「供应链安全评估平台」（`opensca/`，Docker Compose 微服务形态）
- 缘起：收到《单机离线软件供应链安全评估工具链升级方案（含 Word 报告）》，本方案将其**按平台形态重写**，剔除只对"单机"成立的前提，保留跨形态成立的能力主张。
- 配套文档：
  - 缺口深评：`reviews/tool-gap-assessment-2026-09-20.md`（zizmor / VEX / 二进制依赖分析）
  - 能力映射：`reviews/capability-mapping-2026-09-20.md`（七维度 → 现有代码）
- 不在本方案内：单机版部署形态、Windows 单机一键脚本、单机资源约束下的取舍。

---

## 0. 结论摘要

1. **原方案的 6 款候选工具，平台真正需要新增的只有 1 款**（zizmor），另有 2 项"形态升级"值得做（Gitleaks 式密钥检测替换自研正则、GuardDog 式 YARA 恶意包），其余 3 款（Syft/Grype/ScanCode/Cosign）平台已有等价或更深的能力。
2. **原方案后半部分的"七维度"里，2 项平台已具备**（SCA 结果去重、离线库更新机制——后者是 2026-09-18/20 刚落地的 libpack 链路），**1 项部分具备**（SBOM 签名），**4 项是真缺口**（VEX、二进制深度分析、许可证策略执行、供应链拓扑建模）。
3. **优先级建议**：P0 = VEX + CI/CD 工作流安全（zizmor）；P1 = 许可证策略执行 + 二进制深度 + 供应链拓扑；P2 = 密钥检测形态升级、恶意包 YARA 形态、SBOM 签名验证入口、离线库签名与告警。
4. **明确不做**：Dependency-Track（需第二套 PostgreSQL）、Falco/Tetragon（需 eBPF 内核能力）、Sigstore 完整版（需在线 Fulcio/Rekor）、任何 SaaS 依赖（Snyk/Socket.dev 等）。原方案这部分结论在平台形态下同样成立，但不是因为"单机资源不够"，而是因为**引入第二套数据面与控制面的收益不成比例**。

---

## 1. 现状基线（平台形态）

### 1.1 运行形态

9 个容器（`opensca/docker-compose.yml`）：`web`(nginx) / `spring-api`(JDK21) / `api`(扫描编排+引擎+AI 网关) / `worker` / `beat` / `training-worker` / `mysql` / `redis` / `minio`。

数据面：MySQL 8.4（业务库，Flyway V1–V7，21 张业务表）+ Redis（Celery broker/backend）+ MinIO（报告/SBOM/证据/上传件）+ 命名卷（`trivy-cache` / `libpack` / `opensca-output` / `opensca-data`）。

### 1.2 检测引擎（`opensca_scanner/opensca_scanner/core/engines/`，15 个文件）

| 引擎 | 能力 | 形态 |
|---|---|---|
| `trivy_engine.py` | 依赖/镜像漏洞、SBOM | 外部二进制 |
| `semgrep_engine.py` | SAST | 外部二进制 |
| `osvscanner_engine.py` | OSV 漏洞（含二进制模式） | 外部二进制 |
| `depreach_engine.py` | SCA + 可达性/调用图 | Python 模块 |
| `jelly_engine.py` | JS/TS 调用图 | Node 二进制 |
| `secret_engine.py` | 密钥/Token/私钥（正则，轻量） | 内置 |
| `scancode_engine.py` | 代码片段/克隆（scancode 镜像 → MinHash → 许可证头文件三级降级） | 混合 |
| `crypto_detector.py` | 弱算法/国密合规（CWE-327 等） | 内置 |
| `firmware_engine.py` | 固件解包（binwalk）+ **ELF 指纹** + **JAR/WAR 识别** | 混合 |
| `provenance_engine.py` | SLSA / in-toto / cosign 元数据检查 | 内置 |
| `dast_engine.py` / `iast_engine.py` / `fuzzing_engine.py` | DAST/IAST/Fuzzing（骨架，支持外部报告导入） | 外部工具 + 内置检查 |
| `private_registry.py` | 私仓扫描 | 内置 |

规则层：`core/rules/`（`cn_vuln.py` 国内漏洞库、`malicious.py`、`license_compatibility.py` SPDX 兼容矩阵、`version_policy.py`、`source_risk.py`、`component_lifecycle.py`、`activity_score.py`、`ai_malicious.py`、`container_config.py`、`custom_rule.py`）。
分析/编排：`core/aggregator/result_merger.py`（去重）、`core/analysis/vulnerability_impact.py`（影响分析）、`core/analysis/webhook_handler.py`（GitHub webhook 触发扫描，含 HMAC 验签）、`core/pipeline.py`、`core/scoring/`、`core/compliance/`、`core/intel/intel_collector.py`、`core/vulndb/`（SQLite 增量）。

### 1.3 服务与业务面

- Spring 后端 22 个包：`scan / finding / report / sbom / evidence / asset / project / supplier / compliance / binary / ai / audit / auth / enterprise / system / scanner / security ...`
- 前端 38 个页面（含资产中心、供应商中心、风险/复核/复测、SBOM 中心与对比、报告中心与预览、证据中心、合规中心、规则与自定义规则编辑、模型管理、企业 Dashboard、系统设置）
- 报告：`core/report/`（docx/html/json/pdf + CycloneDX + `gb_t_43698.py` 等国标模板），SBOM 支持签名（`report/sbom/cyclonedx_ext.py::sign_sbom`）

### 1.4 离线能力（已落地）

`libpack` 卷 + `scripts/apply-libpack.sh`（校验→版本目录→**相对软链**原子切换→审计历史）+ `GET /api/system/libpack` 与系统设置页「规则库/特征库版本」+ 资源路由 `core/runtime_mode.py`（`online/offline` 双模式）。当前生效版本 `2026.09.18-3`（trivy-db / osv-db / platform-rules / license-snapshot 四项均 present）。

---

## 2. 前提差异：单机版论断 → 平台形态下的变化

| 原方案前提 | 平台现状 | 对该论断的影响 |
|---|---|---|
| 无外网，库/规则必须离线 | 支持 `online`/`offline` 双模式；内网可全程 offline | **保留**：离线能力仍是硬需求，但已由 libpack 承载 |
| 不能跑 PostgreSQL + API Server（重型组件） | 平台本身就是 API 服务 + MySQL | **失效**：重型组件是现状，不是约束；"不推荐 XX 因为需 PG"的理由不成立 |
| 资源受限（4C/8G/50G） | Docker 部署，资源按需分配 | **失效**：改用"镜像体积/内存增量"口径评估新工具 |
| U 盘人工导入更新包 | libpack 卷 + 原子 apply + 审计历史 | **已实现**：只需把新工具的数据并入 libpack 清单 |
| 单机 shell 主控脚本编排 | Celery 队列 + 内部 API + 前端触发 | **失效**：新引擎应接入 `pipeline`/`scan_engine`，不另起脚本 |
| 报告要 Word | docx/html/json/pdf 四种 + 行业模板 | **已实现** |
| 数据不出本机 | 平台数据在自有 MySQL/MinIO；LLM 与情报采集是唯一外呼点且可关 | **保留**（合规口径需在交付说明里写清） |

**结论**：原方案里"选型结论"部分（6 款工具 + 七维度）大体可迁移，但"实现路径"部分（单机脚本、U 盘、单机架构图、资源约束下的取舍）在平台形态下应整体替换。

---

## 3. 六款候选工具：逐个采纳建议

| 候选 | 平台现状 | 判定 | 建议 |
|---|---|---|---|
| **zizmor**（CI/CD 工作流安全） | 只有 webhook 触发扫描（`webhook_handler.py`），**不分析 workflow 文件内容**；规则里无 GH Actions 专用规则 | **真缺口** | **P0 采纳**。新增 `core/engines/zizmor_engine.py`，产出 `cicd` 类 Finding。详见缺口评估 §1 |
| **Gitleaks**（密钥泄露） | `secret_engine.py` 自研正则（AWS key/私钥/GitHub token/通用 API key） | 等价物（较弱） | **P2**。先做规则覆盖率对比（用同一批样本对比召回），再决定是否替换或并行；若替换需保留现有 Finding 结构 |
| **GuardDog**（恶意包，YARA） | `rules/malicious.py` 规则库 + `rules/ai_malicious.py`（RoBERTa 模型） | 等价物（非 YARA） | **P2**。以"YARA 规则可离线更新"为价值点增量接入，产出并入现有 `malicious` 类 Finding |
| **Syft**（SBOM 生成） | Trivy 生成 + CycloneDX 扩展 + SBOM 中心/对比/上传 | 已有 | **不采纳**（增量仅"多生态格式"，价值低） |
| **Grype**（漏洞扫描） | Trivy + OSV + DepReach 三路 + 去重 + 跨引擎关联 | 已有且更深 | **不采纳**（只会增加告警与去重负担） |
| **ScanCode**（许可证） | `scancode_engine.py` 已在用（代码克隆 Phase 1，走 `aboutcode/scancode-toolkit` 镜像）+ `license_db` + SPDX 兼容矩阵 | 已有 | **不采纳新增**；原方案中"策略执行弱"的判断成立，改走 §4-⑤ |
| **Cosign**（签名验证） | `provenance_engine.py` 只**检查** SLSA/in-toto/cosign 元数据是否存在，不做真实验签 | 半缺口 | **P2**。若客户要求"验签"而非"有证明"，再引入 cosign 做离线 bundle 验签；当前先补"SBOM 签名验证入口"（见 §4-②） |

---

## 4. 七维度：采纳建议（逐条详情见能力映射文档）

| 维度 | 平台判定 | 建议动作 | 优先级 |
|---|---|---|---|
| ① VEX 可利用性 | **缺失** | finding 增加 VEX 状态 + justification、OpenVEX 导入导出、风险汇总剔除 NOT_AFFECTED | **P0** |
| ② SBOM 完整性保护 | 部分（已有签名，缺验证入口） | 补"SBOM 指纹/签名校验"接口与页面展示；不引入后量子签名工具 | P2 |
| ③ 二进制依赖分析 | 部分（`firmware_engine` 已有 ELF/JAR/WAR 识别） | 指纹库真实化 + DLL/PE 覆盖 + 二进制内开源片段识别 | **P1** |
| ④ SCA 精度与去重 | **已有**（`result_merger` 三档策略 + 跨引擎 CVE/GHSA 关联） | 可选增强：跨引擎置信度标注、未使用依赖剔除（Winnowing） | P2 |
| ⑤ 许可证策略执行 | 部分（有兼容矩阵，缺"策略即代码"） | Java 侧增加许可证策略（白/黑/需审查 + 义务清单），报告输出合规动作 | **P1** |
| ⑥ 离线库更新机制 | **已有**（libpack + apply + 版本页） | 补 manifest 签名校验 + 更新失败告警 | P2 |
| ⑦ 供应链风险建模 | 部分（有节点数据与评分，缺拓扑） | SBOM → 依赖图 + 节点风险评分 + 关键路径识别（新模块） | **P1** |

---

## 5. 分阶段路线（平台形态）

| 阶段 | 内容 | 交付物 | 粗估 |
|---|---|---|---|
| 一（P0） | VEX 状态模型 + OpenVEX 导入导出；zizmor 引擎接入 | Flyway V8 + `PUT /api/findings/{id}/vex` + Finding 详情/筛选；`zizmor_engine.py` + 开关 | 6–8 人日 |
| 二（P1） | 许可证策略执行；供应链拓扑（依赖图 + 关键路径） | `license_policy` 配置 + 策略判定；`supply_chain_graph` 模块 + 拓扑页 | 8–12 人日 |
| 三（P1/P2） | 二进制深度（指纹库 + DLL/PE + 二进制内片段识别） | 指纹库数据工程 + `binary_engine` 扩展 + 报告"二进制成分"章节 | 10–15 人日 |
| 四（P2） | 密钥检测形态评估、YARA 恶意包、SBOM 签名验证入口、libpack 签名与告警 | 对比报告 + 增量实现 | 5–8 人日 |

> 估时口径：开发 + 自测 + 至少一条端到端验证；不含数据源采集的外部等待时间。

---

## 6. 明确不做

1. **不引入 Dependency-Track**：平台已有 SBOM 中心 + 漏洞库 + 报告链路，引入等于并行第二套数据面。
2. **不引入 Falco/Tetragon**：需要 eBPF 与宿主机内核特权，与当前"容器内扫描"的边界冲突；运行时安全若要覆盖，优先走 IAST/DAST 现有骨架的真实化。
3. **不引入 Sigstore 完整版**：Fulcio/Rekor 需在线服务，与内网交付形态直接冲突。
4. **不重写报告链路**：原方案的"python-docx 生成 Word"建议，平台已用 `docxtpl` + 模板实现，无需替换。
5. **不做单机形态**（本轮范围外）：单机一键脚本、离线 tar 分发、Windows 单机部署。

---

## 7. 决策记录（2026-09-20 定稿）

| # | 决策点 | 已定结论 | 依据与后果 |
|---|---|---|---|
| D-1 | VEX 谁能标记 | **仅 ADMIN 可写**，USER 只读 | 复用现有 `AdminGuard`；当前角色模型实际只有 ADMIN/USER（`sys_role`/`sys_user_role` 表存在但未参与鉴权），不为此引入新角色。VEX 是对外结论，按最小权限处理 |
| D-2 | VEX 与 `finding_review` 合并还是并行 | **并行**，不合并 | 语义不同：review=研判过程，VEX=可利用性声明。合并会污染历史复核语义且需迁移存量数据；详情页并列展示、互相引用 |
| D-3 | zizmor 二进制是否列入离线包必备 | **不列入必备，列可选增强**；x86_64 走官方 release，ARM64 走源码交叉编译并在交付文档里写清 | 不阻塞交付；引擎在二进制缺失时自动跳过并告警（降级已设计），信创环境先只交 x86_64 |
| D-4 | 二进制指纹库数据来源 | **自建为主**：先用可离线获取的公开数据（Maven Central / npm / NuGet 索引导出）建最小可用指纹库（先覆盖 Top N 组件），**并显式输出未识别比例**；采购类数据源仅在客户明确要求且预算到位时评估 | 数据采购周期不可控，先把"可解释的覆盖"做出来；严禁拿伪随机指纹库充数 |
| D-5 | 拓扑输出形态 | **页面图为主 + 报告嵌图 + API** 三者都做 | 前端绘图栈现成（echarts / echarts-for-react）；验收主体是页面图，报告内嵌同一份图的静态版，API 供后续集成 |
| D-6 | VEX 报表是否强制双口径 | **强制双口径** | 报告必须同时给出"含豁免"与"不含豁免"两套数字，禁止只给降噪后的数——否则 VEX 就等于"合法地藏风险" |

> 决策影响回写点：§3（zizmor 离线策略）、§5（阶段一直接开工）、`reviews/tool-gap-assessment-2026-09-20.md`（§1.4 风险、§2.4 权限、§3.4 数据前提）、`reviews/capability-mapping-2026-09-20.md`（附录 B 启动前提）。
# P1 启动包：许可证策略执行 / 供应链拓扑 / 二进制深度

- 日期：2026-09-20
- 来源：`decisions/toolchain-upgrade-plan-2026-09-20.md` §4 与 `reviews/capability-mapping-2026-09-20.md`（七维度映射）
- 用途：把三个 P1 项拉到"可直接开工"——每项给出**现状证据 → 目标与验收 → 设计（数据/接口/UI）→ 任务拆分 → 依赖与风险**
- 前置已完成（本轮）：VEX 全链路（含附录双口径）、离线库版本可见性、zizmor 引擎、UI→Spring 开关打通

## 0. 总览与建议顺序

| # | 项目 | 判定 | 依赖 | 粗估 | 建议顺序 |
|---|---|---|---|---|---|
| ⑦ | 供应链拓扑（依赖图 + 节点评分 + 关键路径） | 部分（有节点与评分，缺拓扑） | 无外部依赖（数据已在库） | 6–9 人日 | **第 1 个做** |
| ⑤ | 许可证策略执行（策略即代码 + 义务清单） | 部分（有兼容矩阵，缺策略动作） | SPDX 全量清单（走 libpack） | 4–6 人日 | 第 2 个做（可与 ⑦ 并行写数据侧） |
| ③ | 二进制深度分析（指纹库 + DLL/PE + 归属） | 部分（有 ELF/JAR 识别，指纹库不真实） | **数据源决策 D-4** | 12–18 人日 | 等 D-4 结论 |

> 顺序理由：⑦ 只用库内已有数据、无外部等待，且它的"依赖图"正好是 ③ 的"组件↔二进制归属"的承载结构；⑤ 的数据落 libpack 与 ⑦ 的接口层互不冲突，可并行。

---

## 决策记录（2026-09-20 定稿）：D-4 二进制指纹库数据来源

③ 是三个 P1 项里唯一有外部数据依赖的，先把 D-4 钉死：

**结论：自建为主，分层推进；采购类数据源只在客户明确要求且有预算时评估。**

| 层 | 内容 | 数据来源 | 备注 |
|---|---|---|---|
| L1 | ELF/JAR 文件名 + 版本模式匹配（现有能力增强） | 公开元数据（Maven Central / npm 索引）导出 | 先覆盖 Top 500 组件，约 1 周可出数据 |
| L2 | 包坐标精确匹配（Maven SHA1 / NuGet SHA256） | 同上 + 官方索引 | 需下载构件算哈希，注意存储量与许可 |
| L3 | 二进制内开源片段识别（字符串级 MinHash） | 公开源码片段样本集 | 依赖 L1/L2 的组件清单做正样本 |

验收硬约束：

1. **必须显式输出未识别比例**，不得让“没查”看起来像“没问题”；
2. **禁止**用伪随机/构造指纹库充数（现状 `core/engines/fingerprint_db.json` 就是反面教材）；
3. 指纹库是数据文件，走 libpack `platform/binary-fingerprints/` 分发（复用 sha256 校验 + 版本可见性），不塞镜像。

与 ⑦ 的衔接（档 C 落点已就绪）：图模块的节点已支持 `source: "binary"`，二进制成分与源码依赖画进同一张图——“这个 .so 属于哪个组件”和源码依赖是同一视角。

---

## ⑦ 供应链风险建模：依赖拓扑（P1）

### 现状（证据）

| 已有 | 位置 |
|---|---|
| 节点数据：供应商/资产/项目/租户 | `supplier`/`asset`/`project`/`tenant` 表 + 前端供应商中心、资产中心、项目中心 |
| 节点评分：六维加权 | `core/scoring/calculator.py` + `weights.yaml`（漏洞密度/利用难度/许可证/来源/版本策略/恶意） |
| 维护活跃度与生命周期 | `core/rules/activity_score.py`、`core/rules/component_lifecycle.py` |
| 影响分析 | `core/analysis/vulnerability_impact.py` + `impact` 路由 |
| 聚合视图 | `enterprise` 包（企业 Dashboard：KPI/趋势/Top5/合规率）+ echarts 前端栈 |

**缺口**：没有依赖**拓扑图**。`depreach_engine.py` 里的 graph 是**调用图/可达性**（"漏洞函数是否被调用"），不是"组件-供应商-项目"的供应链节点图；因此无法回答"哪个节点风险最高""风险沿哪条链路传导""关键路径是哪条"。

### 目标与验收

1. 给定一个项目（或整租户），输出**依赖有向图**（直接/传递依赖），节点带风险评分；
2. 能指出**风险最高的传递路径**（关键路径）与最高风险节点；
3. 页面可下钻：节点 → 组件详情（现有组件/风险页）；
4. 报告可嵌图（静态版）。

验收样例：对含 3 层传递依赖的项目，标出最高风险路径，且路径上每个节点可点击下钻。

### 设计

**A. 图构建（扫描/分析侧）** — 新增 `core/analysis/supply_chain_graph.py`（纯 Python，输入组件清单/SBOM，输出图）：

```
输入：SBOM（CycloneDX）或 components[]（含 name/version/ecosystem/依赖关系）
处理：① 规范化坐标（复用 purl_normalizer）② 建有向图（节点=组件坐标，边=依赖）③ 节点评分（复用 scoring 权重）④ 关键路径（按节点分加权的最大/最长路径，或按风险传播模型）
输出：{nodes:[{id,name,version,ecosystem,score,severity,vulns,eol}], edges:[{from,to}], criticalPath:[ids], stats:{nodes,edges,maxDepth}}
```
- 为什么放 `core/analysis/`：与 `vulnerability_impact.py` 同类（跨模块分析），不属引擎（不调用外部工具）。
- 图数据从哪来：扫描产物里已有组件与其依赖（trivy/osv 的 SBOM），必要时用 `depreach` 的依赖解析补充传递关系。

**B. 平台侧（Java）** — 新增 `GET /api/projects/{id}/supply-chain-graph`、`GET /api/tenant/supply-chain-graph`：
- 输入：`project_id` 或当前租户；可选 `scanTaskId`（用哪次扫描的 SBOM）
- 输出：上面的图结构 + 关键路径
- 权限：租户范围（复用 `TenantScope`）
- 缓存：图较大，按 `scanTaskId` 缓存到 `scan_task.summary_json` 或独立表（先简单：不缓存，直接算）

**C. 前端** — 新增「供应链拓扑」页（`web/src/pages/SupplyChainGraph.jsx`）：
- echarts `graph`（力导布局）或 `sankey`：节点按风险分着色（复用 `RISK_COLORS`），关键路径高亮
- 点击节点 → 抽屉显示组件详情 + 跳转现有风险/资产详情
- 挂在导航「风险」分组下

**D. 报告** — 报告模板新增"供应链拓扑"章节（静态图 + 关键路径表）。图渲染在服务端做需要额外依赖 → **先用文字版**（关键路径 + Top 节点表），图留前端/HTML 附录（与 VEX 附录同一套路）。

### 任务拆分

| # | 任务 | 产出 | 估时 |
|---|---|---|---|
| T1 | `supply_chain_graph.py`：图构建 + 关键路径 | 模块 + 单测（造 3 层依赖样例） | 2 人日 |
| T2 | Java 接口（项目/租户两个口径） | Controller/Service + 单测 | 1.5 人日 |
| T3 | 前端拓扑页（echarts + 下钻） | 页面 + vitest | 2.5 人日 |
| T4 | 报告章节（文字版关键路径 + Top 节点） | 渲染器改动 | 1 人日 |
| T5 | 端到端验收（真实项目 + 截图留证） | 证据 | 0.5 人日 |

### 实现进展（2026-09-20）

- **T1 已完成**：`core/analysis/supply_chain_graph.py` + `tests/test_supply_chain_graph.py`（10/10）。
  建图（CycloneDX `components`/`dependencies` 或简化清单）、节点评分（严重级别加权，中文级别同样识别）、
  关键路径（累计风险最高、同分保留更长链路）、环与未解析引用如实计数、二进制成分同图。
  开发中抳到两个真缺陷并修掉：同一条发现被计两次（分数翻倍）、同分时关键链路被截断。
- **T2 的关键发现（影响后续拆分）**：平台 MySQL **不存依赖边**——`asset` 只有组件、`finding` 只有漏洞，
  依赖关系只存在于扫描产物的 SBOM 里。所以“图从哪来”有两条路线，需先定：
  - **路线 A（推荐）**：**落库依赖边**——新增 `component_edge(scan_task_id, project_id, from_ref, to_ref)`，
    在扫描回调 ingest 时与 SBOM 一起写入（解析器已有 CycloneDX dependencies）→ 图接口纯读库，
    不依赖 MinIO/跮服务，且天然带历史版本（可做依赖变化对比）；
  - 路线 B：**按需读 SBOM**——图接口从 MinIO 取最近一次 SBOM，交给扫描器的图算法算；实现快，
    但每次请求跮 MinIO + 跮服务，且看不到历史。

### 落地结果（2026-09-20 收口，T1–T4 全部完成）

| # | 状态 | 提交 / 证据 |
|---|---|---|
| T1 | 完成 | `feat(topology): 供应链依赖拓扑全链路（算法 / 内部接口 / 落库 / 边来源）` = `188120ab` |
| T2a/T2b | 完成 | 同上：内部图接口 + `component_edge` 落库 + 扫描回调 ingest 依赖边 |
| 边来源 | **按路线 A** | trivy `--format cyclonedx` 的 `dependencies` 段（与 SBOM 同源），落 `component_edge` |
| T3 | 完成 | `feat(topology): 供应链拓扑页与拓扑附录…` = `90500acc`：`web/src/pages/SupplyChainGraph.jsx`（统计 / 关键路径 / Top 节点 / ECharts 图 / notice 原样展示），路由与侧边栏已挂；vitest 全绿 |
| T4 | 完成（附录形态） | 同上：`TopologyAppendix.java` + `GET /projects/:id/supply-chain-graph/appendix`（HTML，仅管理员）+ 拓扑页「导出拓扑附录」按钮 |
| T5 | 部分 | 真实容器端到端：项目 30（3 节点 / 2 边）导出成功，关键路径 project→axios(31)，Top 节点 axios 31.0 / lodash 28.0，无令牌 401；**截图留证未做** |

T4 的形态说明（与原计划的差异）：按 §D 采纳"文字版 + 附录"，但**附录不塞进扫描主报告**，理由与 VEX 一致——
主报告由扫描服务在**扫描时**生成，而依赖拓扑是「回调落库 → 平台按需计算」的产物，两者时间上不可能一致；
塞进去就得把扫描引擎里 SBOM 构建整块前移到渲染之前，并改 DOCX 二进制模板，收益不抵风险。
若后续确实要求"主报告里必须有这一节"，最小改动是：把 `scan_engine` 的 SBOM 块移到渲染之前（约 40 行位移）
→ `Report.supply_chain_summary` 字段 → HTML 加一个 partial（`templates/evaluation/supply_chain.html`）
+ `json_renderer` 加一键；DOCX 因是 `.docx` 二进制模板，需要另找模板作者加 Jinja 占位。

### 风险

1. **SBOM 里的依赖关系可能不全**（部分生态缺传递依赖）→ 图上要显式标注"解析到的深度"，不要假装是全图；
2. 节点数很大时的渲染性能 → 默认只画 Top N 子树（并按需展开），而不是整图。

---

## ⑤ 许可证策略执行（P1）

### 现状（证据）

| 已有 | 位置 |
|---|---|
| 兼容性检测（SPDX 矩阵） | `core/rules/license_compatibility.py`（GPL 系×宽松、SSPL/AGPL×商业、copyleft 传染） |
| 许可证识别（三级取数） | `core/license_resolver.py`（libpack 快照 → 本地许可证文件 → 注册表元数据；拿不到就留空，**不猜不编**） |
| 数据 | `rules/license_db.json`（示例量级）、libpack 内 `license-snapshot.json`（可随离线包更新） |
| 规则与展示 | `core/rules/license_check.py`、前端合规中心 |

**缺口**：缺"策略即代码"那一层——没有组织级的 **白名单/黑名单/需人工审查** 与判定动作（approve / reject / conditional），也没有"使用该许可证需承担的义务"清单输出。这正是 ospac / LicenseGuard 补的能力。

### 目标与验收

1. 可配置策略：`allow` / `deny` / `review` 三档（支持按许可证 ID + 组织自定义）；
2. 扫描后产出判定结果：**通过 / 拒绝 / 需审查 + 理由**（含 copyleft 传染提示）；
3. 报告输出"许可证义务与结论"章节；
4. 未声明许可证的组件判为 **需审查**（绝不默认通过）。

验收样例：含 GPL-3.0 依赖的项目按策略给出"拒绝"并说明义务；未声明许可证的组件给出"需审查"。

### 设计

**A. 策略存储（Java）** — 复用 V7 的 KV 表最省事，但策略是结构化集合，建议独立表：

```sql
CREATE TABLE license_policy (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  license_id VARCHAR(64) NOT NULL,        -- SPDX ID；'*' 表示兜底
  action VARCHAR(16) NOT NULL,            -- ALLOW / DENY / REVIEW
  obligation TEXT NULL,                   -- 义务说明（如"须开源衍生作品"）
  note VARCHAR(500) NULL,
  updated_by VARCHAR(120) NULL,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uk_policy (tenant_id, license_id)
);
```
（迁移编号顺延 V9；同批给 rollback）

**B. 判定服务（Java）** — `LicensePolicyService.evaluate(projectId)`：
- 输入：项目下组件+许可证（来自 finding/资产，或扫描产物里的 license 字段）
- 逻辑：按策略表匹配（精确 → `*` 兜底 → 默认 REVIEW）；结合 `license_compatibility` 已产出的冲突发现
- 输出：`[{component, license, action, reason, matchedRule}]` + 汇总（通过/拒绝/需审查计数）

**C. 前端** — 系统设置新增「许可证策略」配置卡（增删改 + 导入默认模板）；项目/报告页展示判定汇总。

**D. 数据侧** — `rules/license_db.json` 从示例量级换成 **SPDX 全量清单**，通过 libpack 的 `platform/` 分发（复用 apply 与版本可见性）✓ 不需要改代码，只需数据 + 文档。

### 任务拆分

| # | 任务 | 产出 | 估时 |
|---|---|---|---|
| T1 | V9 迁移（`license_policy` + rollback） | SQL | 0.5 人日 |
| T2 | `LicensePolicyService` + 接口（CRUD + evaluate） | Java + 单测 | 2 人日 |
| T3 | 前端策略配置卡 + 判定展示 | 页面/组件 + vitest | 1.5 人日 |
| T4 | 报告"许可证义务与结论"章节 | 渲染器 | 1 人日 |
| T5 | SPDX 全量清单进 libpack | 数据 + 文档 | 0.5 人日 |

### 风险

1. **策略误判比漏判更糟**：`DENY` 必须给出义务/理由，且判定结果要能追溯到命中哪条规则（`matchedRule`）；
2. SPDX ID 归一化（双许可表达式 `MIT OR Apache-2.0`）→ 需要表达式解析，先支持 `OR`/`AND` 的保守处理（无法确定时判 REVIEW）。

---

## ③ 二进制依赖深度（P1，**依赖决策 D-4**）

### 现状（证据）

| 已有 | 位置 |
|---|---|
| 固件魔数（bin/img/ubi）+ binwalk 解包 | `core/engines/firmware_engine.py` |
| **ELF 指纹匹配**、JAR/WAR 魔数与 JAR 内特征识别 | 同上（`ELF_MAGIC` / `JAR_MAGIC`） |
| 上传与转发（按魔数判类型，不设扩展名白名单） | `api/binary/` |
| 二进制模式漏洞扫描 | `osvscanner_engine.py` |
| 指纹库 | `core/engines/fingerprint_db.json`（23 行**构造数据**，不可用于生产） |

**真缺口**：① 指纹库不真实（MinHash 只对源码文件有效）；② 无 DLL/PE 与包坐标（NuGet/Maven SHA1/SHA256）精确匹配；③ 无"组件 ↔ 二进制"归属。

### 目标与验收

给定静态链接的 Go 二进制 + 一个 fat-jar，输出组件清单（含版本、**置信度**、匹配依据），并显式列出未识别比例。

### 设计

- **A（数据工程，瓶颈）**：指纹库真实化，走 libpack `platform/binary-fingerprints/`（复用 sha256 校验 + 版本可见性）；
- **B**：`firmware_engine` 抽出 `core/engines/binary_engine.py` 统一入口（ELF/PE/JAR/WAR/固件），加符号表与字符串提取 + 版本匹配；
- **C**：组件↔二进制归属并入 ⑦ 的依赖图（同一张图既表达源码依赖也表达二进制成分）；
- Finding 类别 `binary_component`（前端 `ruleCategoryLabel` 已可加），**必须带置信度与匹配依据**。

### 任务分档与前提

| 档 | 内容 | 估时 | 前提 |
|---|---|---|---|
| A | 指纹库真实化（公开数据导出 Top N） | 1–2 周 | **决策 D-4**；拿不到数据就只做 B/C 并显式标注"未覆盖" |
| B | ELF/PE 符号与字符串提取 + 版本匹配 | 1–1.5 人周 | 与 A 配套 |
| C | 组件↔二进制归属（并入 ⑦） | 0.5–1 人周 | 依赖 ⑦ 完成 |

### 风险

**这是数据问题不是代码问题**：硬约束是"宁可显式标注未覆盖，也不拿伪随机指纹库充数"（现状 `fingerprint_db.json` 正是反面教材）。

---

## 通用约定（三项共用，避免各写一套）

| 约定 | 要求 |
|---|---|
| 迁移 | 顺延 V9/V10…，每步带 `db/rollback/*.rollback.sql`（与 V3–V8 一致） |
| 权限 | 策略类配置仅 ADMIN；查看按租户（`TenantScope`） |
| 口径 | 新增统计一律**同时给出"发现总数"与"判定后有效数"**（与 VEX 双口径同规矩） |
| 可追溯 | 策略/判定/归属的变更写 `audit_log`（谁、何时、改了什么） |
| 报告 | 每个新能力都要在报告里有对应章节或附录，否则"扫了但客户看不见" |
| 数据 | 大数据（SPDX 清单、二进制指纹）一律走 libpack `platform/` 分发，不塞进镜像 |
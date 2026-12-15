# P1-4 三个「开启却永远 0 条」引擎的覆盖诚实化

## 背景

审计实测（16 次开启均 0 条）：

| 开关 | 根因 |
|---|---|
| `activityCheck` | 需要 `activity-snapshot.json` 或 `GITHUB_TOKEN`；两者都缺失时只剩 10 条内置样例表，无数据源就不产出结论 |
| `containerCheck` | 规则只在 `component.paths` 里找 Dockerfile/docker-compose，正常依赖清单里不会出现这类路径 |
| `versionPolicy` | 纯规则，只在未固定版本（通配/范围）或预发布版本上触发；锁文件场景组件版本通常是具体版本，因此 0 命中 |

它们不是 `run_stages` 的外部引擎阶段（规则在 `pipeline.run()` 里逐组件执行），
此前完全不在 `engine_coverage` 里。P0-3 约定 `ran=true + error=""` 是复测判
`FIXED` 的唯一前提；这三个开关在界面上显示「开启 · 0 条」却不说明数据源缺失，
会被读成「没有风险」。

## 改动

### 1. 扫描器：把它们纳入 `engine_coverage`

新增三个管线规则探针阶段（`core/engine_stages/inline_stages.py`），注册在
`build_default_stages` 末尾：

- `activityCheck` → `ActivityScoreRule`（`ACTIVITY_SCORE_001`）
- `containerCheck` → `ContainerConfigRule`（`CONTAINER-CONFIG-001`）
- `versionPolicy` → `VersionPolicyRule`（`VERSION_POLICY_001`）

探针不重复执行规则（发现已由 `pipeline.run()` 写入 `all_findings`）：
`StageContext` 新增 `pipeline`，`EngineStage` 新增可选钩子
`coverage_findings()`（按 rule_id 回填命中数，避免 merge 增量为 0 的假象）与
`coverage_note()`（可选说明）。`run_stages` 仍输出
`{stage, ran, findings, error}`，仅在有说明时追加可选 `note` 键；P0-3 的
Spring `EngineCoverage(ran, error)` 只读 stage/ran/error，不受影响。

另：`pipeline.py` 中活跃度规则改为仅当配置了 `GITHUB_TOKEN` 才启用 GitHub API
（`enable_api=bool(token)`），使「快照或 token」成为真实可用的数据源；都缺失时
保持原行为（内置样例/缓存兜底，不编造结论）。`ActivityScoreRule._init_cache`
把缓存目录创建移入异常保护：缓存不可写不应让整个扫描崩溃。

### 2. 每引擎覆盖语义（前 → 后）

| 引擎 | 改动前 | 改动后 |
|---|---|---|
| `activityCheck` | 不在 `engine_coverage`；启用时静默 0 条 | 未启用 → `ran=false, error="未启用"`；启用但无快照且无 token 且 0 命中 → `ran=false, error="未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）"`；有快照/token（或内置样例已产出命中） → `ran=true, findings=N, error=""` |
| `containerCheck` | 不在 `engine_coverage`；永远 0 条 | 未启用 → `ran=false, error="未启用"`；启用但所有组件 paths 都没有 Dockerfile/docker-compose 等 → `ran=false, error="未发现容器配置文件（Dockerfile 等）"`；存在候选配置路径 → `ran=true, findings=N, error=""`（仍只检查组件 paths，不在项目目录发现 Dockerfile） |
| `versionPolicy` | 不在 `engine_coverage` | 未启用（规则未注册）→ `ran=false, error="未启用"`；规则已加载 → `ran=true, findings=N, error=""`；0 命中时附可选 `note="规则已加载，未命中"`，**不**标记 `ran=false` |
| 其余外部引擎阶段 | 现有 P0-3 语义 | 不变 |

复测门禁不变：`ran=true` 且 `error=""` 才允许 `FIXED`；上述三个引擎的 finding
因 `finding.source` 无法归属 stage，Spring 仍按「不可归属」fail-closed 判
`INCONCLUSIVE`（不需要改 `spring-api`；本次未改）。

### 3. 前端：扫描结果页「引擎覆盖」

`web/src/pages/ScanResult.jsx` 读取 `scan.summary.engine_coverage`（Spring
`ScanTaskDto.summary` 原样转发 `scan_task.summary_json`），新增只读卡片：

- stage 映射中文/产品名（trivy→Trivy、semgrep→Semgrep、osvscanner→OSV-Scanner、
  secret→密钥检测、provenance→provenance、code_clone→代码克隆、misconfig→配置检查、
  zizmor→CI 工作流、activityCheck→维护活跃度评分、containerCheck→容器配置检查、
  versionPolicy→版本策略检测 等）；
- `ran=true` → 「已运行 · N 条」（有 `note` 时附注）；
- `ran=false` 且 `error="未启用"` → 「未启用」；
- 其它 `ran=false` → 「未运行」+ `error` 原因；
- 无 `engine_coverage`（老扫描）时不显示该卡片。

### 4. 测试

扫描器：

- `tests/test_engine_coverage.py` 新增：三个引擎探针的未启用/数据源缺失/
  前置条件满足/0 命中/命中计数路径，以及 `ScanEngine.run()` 报告里
  `activityCheck`、`containerCheck` 为 `ran=false` 带中文原因、`versionPolicy`
  为 `ran=true`。
- `tests/test_engine_stages.py` 更新默认阶段顺序断言（末尾多三个探针）。

前端：

- `src/test/ScanResult.test.jsx`：渲染含一个 `ran=true`、一个 `ran=false`+原因、
  一个「未启用」阶段的 summary，断言中文标签、运行状态、发现数与原因都显示。

# P0-3 复测有效性门禁（Retest Validity Gate）

## 背景（缺陷）

`FindingService.resolveRetestsForScan(scanTaskId)` 过去只用“复测扫描里是否再现同组件+同规则/漏洞”来判定：

- 仍检出 → `STILL_PRESENT`（还原人工判定）
- 未检出 → `FIXED`

它从不检查**产出基线 finding 的引擎这次是否实际运行**。扫描器存在默认启用却可能 0 产出/静默跳过的引擎
（如 `activityCheck` 缺 `activity-snapshot.json`、`containerCheck` 只看组件 path 里的 Dockerfile、
`versionPolicy` 空规则表，以及 `trivy`/`semgrep`/`osv-scanner`/`zcode_clone` 等外部 CLI 缺失时跳过）。
这些引擎在复测里跳过时，基线 finding 自然消失，于是被误判为 `FIXED`——这是平台产生假“已修复”的唯一来源。

本次改动：扫描器把每个引擎阶段的运行覆盖（`engine_coverage`）随摘要回调给 Spring；Spring 在
finding 未再现时只允许“基线引擎已归属 + 本次覆盖中 `ran=true` 且无 error”的结论为 `FIXED`，
其余一律 `INCONCLUSIVE`（fail-closed）。

## 扫描侧实现（`opensca_scanner/`）

- `run_stages(...)` 的每阶段摘要统一为紧凑形状：

  ```json
  {"stage": "secret", "ran": true, "findings": 2, "error": ""}
  ```

  - `ran=true`：阶段被启用，且 scan 与 merge 都成功完成（允许 0 发现）。
  - `ran=false` + `error`：未启用（`未启用`）、启用但引擎不可用/前置条件不满足（如
    `Trivy CLI 不可用: ...`、`未发现 IaC/镜像配置文件...`）、scan 抛异常（`扫描异常: ...`）、
    merge 抛异常（`合并异常: ...`）。各 `*Stage.scan()` 在“启用但跳过”分支设置
    `skip_reason`，由编排器写入 `error`。
- `Report.engine_coverage` 承接 `run_stages` 的摘要；`ScannerRuntime.run_task` 把
  `report.engine_coverage` 写入 summary 的 `engine_coverage` 字段。
- 上传制品与仓库扫描都走同一个 `ScannerRuntime.run_task`（`_resolve_project_input` 二选一），
  因此两条链路的回调 `summary` 都带 `engine_coverage`；Spring `ScanService.applyCallback`
  原样存入 `scan_task.summary_json`（与 `total_findings` / `overall_level` / `stageMessage` 同级）。

## finding.source → 扫描器 stage 映射

映射由扫描器代码推导：各 `EngineStage.merge()` / `ResultMerger.merge_to_findings_*()` 写入的
`extra_data.source`，以及引擎自行写入的 source（如 `secret-builtin`、`nuclei`/`zap`）。Spring 侧
`FindingService.SOURCE_TO_STAGE` 与此表一一对应。

| `finding.source`（`raw_json.extra_data.source`） | 产出代码 | `engine_coverage.stage` |
|---|---|---|
| `trivy` | `ResultMerger.merge_to_findings`；`TrivyStage` | `trivy` |
| `trivy-config` | `TrivyEngine.scan_config`；`MisconfigStage.merge` | `misconfig` |
| `semgrep` | `SemgrepEngine` / `merge_to_findings_semgrep`；`SemgrepStage` | `semgrep` |
| `depreach` | `DepReachEngine` / `merge_to_findings_depreach`；`DepreachStage` | `depreach` |
| `osv-scanner` | `OSVScannerEngine` / `merge_to_findings_osvscanner`；`OsvscannerStage` | `osvscanner` |
| `jelly` | `JellyEngine` / `merge_to_findings_jelly`；`JellyStage` | `jelly` |
| `dast`、`nuclei`、`zap` | `merge_to_findings_dast`（默认 `dast`，条目可带 `nuclei`/`zap`）；`DastStage` | `dast` |
| `iast`、`iast-heuristic` | `IASTEngine` / `merge_to_findings_iast`；`IastStage` | `iast` |
| `fuzzing`、`fuzzing-heuristic` | `FuzzingEngine` / `merge_to_findings_fuzzing`；`FuzzingStage` | `fuzzing` |
| `code-clone` | `merge_to_findings_code_clone`；`CodeCloneStage` | `code_clone` |
| `secret`、`secret-builtin` | `merge_to_findings_secret` / `SecretEngine`；`SecretStage` | `secret` |
| `provenance` | `ProvenanceEngine` / `merge_to_findings_provenance`；`ProvenanceStage` | `provenance` |
| `zizmor` | `ZizmorEngine`（SARIF source=zizmor）；`ZizmorStage` | `zizmor` |
| 组合来源 `a+b`（去重合并，如 `osv-scanner+trivy`） | `ResultMerger` 合并来源 | 拆分后映射为 stage 集合；**任一子来源不认识 → 整体不可归属** |
| `ai_malicious`、`OSV-MALICIOUS`、`malicious`、`cn_vuln`、`license`、`source_risk`、`version_policy`、`github_api`/`builtin_cache`/`libpack-snapshot` 等 | 管线规则（`MaliciousRule` 的 `entry.source`、`AIMaliciousRule`、`ActivityScoreRule` 等），非 `run_stages` 阶段 | 不可归属（不在 `engine_coverage` 阶段集合内） |

### source 缺失（null/空）时的 `rule_id` 前缀回退

仅当 `finding.source` 为 null/空时启用；规则前缀来自各 `ResultMerger` 的 default_rule 与引擎固定规则名：

| `rule_id` 前缀 | stage |
|---|---|
| `CODE_CLONE_` | `code_clone` |
| `DAST_` | `dast` |
| `IAST_` | `iast` |
| `FUZZ_` | `fuzzing` |
| `SECRET_`、`SECRET-` | `secret` |
| `PROVENANCE_`、`PROVENANCE-` | `provenance` |
| `CICD_` | `zizmor` |
| `TRIVY_` | `trivy` |
| `SEMGREP_` | `semgrep` |
| `DEPREACH_` | `depreach` |
| `OSVSCANNER_` | `osvscanner` |
| `JELLY_` | `jelly` |

其它前缀（如 `CVE-*`、`GHSA-*`、`VERSION_POLICY_*`、`MALICIOUS_*`、`LICENSE_*` 等）无法可靠归因 → **不可归属**。
`source` 非空但无法识别时**不会**回退到 `rule_id` 前缀（避免把规则引擎/黑名单来源误猜成某个 stage 引擎）。

## 复测闸门判定表

`sameIssue(candidate, baseline)` 未改动：同组件名（忽略大小写）+ 两边 rule_id 都非空比 rule_id，否则比标题。

| 新扫描中是否仍检出 | 复测覆盖状态 | result | finding 状态 | 审计 |
|---|---|---|---|---|
| 是 | 任意（有/无/部分覆盖） | `STILL_PRESENT` | `restoredStatus(previous_status)` | `RETEST_RESOLVED`（与旧逻辑一致） |
| 否 | `summary_json` 无 `engine_coverage`（老扫描器/未上报/解析失败） | `INCONCLUSIVE` | `restoredStatus(previous_status)` | `RETEST_INCONCLUSIVE`（reason 说明未上报覆盖） |
| 否 | 基线引擎不可归属（source 未知/规则引擎来源/null+rule 前缀不匹配） | `INCONCLUSIVE` | `restoredStatus(previous_status)` | `RETEST_INCONCLUSIVE`（`engine="unattributed"`） |
| 否 | 已归属但 `engine_coverage` 缺该阶段 | `INCONCLUSIVE` | `restoredStatus(previous_status)` | `RETEST_INCONCLUSIVE`（reason 说明缺该阶段） |
| 否 | `engine_coverage` 中 `ran=false` | `INCONCLUSIVE` | `restoredStatus(previous_status)` | `RETEST_INCONCLUSIVE`（reason 带引擎的 `error`） |
| 否 | `ran=true` 但 `error` 非空（扫描/合并异常） | `INCONCLUSIVE` | `restoredStatus(previous_status)` | `RETEST_INCONCLUSIVE`（reason 带异常） |
| 否 | 归属的**全部** stage 都 `ran=true` 且 `error` 为空 | `FIXED` | `FIXED` | `RETEST_RESOLVED`（与旧逻辑一致） |

- 组合来源（`osv-scanner+trivy`）要求所有映射 stage 都覆盖；只覆盖其中一个仍 `INCONCLUSIVE`。
- `INCONCLUSIVE` 的 finding 状态与 `STILL_PRESENT` 使用同一个 `restoredStatus(previousStatus)`
  语义（`null`/空白/`RETESTING` → `OPEN`），不会停留在 `RETESTING`。
- `finding_retest.result` 是 `varchar(32)`，加入 `INCONCLUSIVE` 无需数据库迁移。
- 审计明细：`RETEST_INCONCLUSIVE` 记录 `{scanTaskId, result, engine, reason}`；`engine` 为
  stage 名（组合用 `+` 连接）或 `unattributed`。

## Fail-closed 决策与理由

**决策：复测扫描没有任何 `engine_coverage` 时，finding 未再现也不得判 `FIXED`，而是 `INCONCLUSIVE`。**

理由：

1. 本平台“已修复”是关闭风险的最终动作。一次不可验证的复测（老扫描器未上报覆盖、任务未回报、
   `summary_json` 缺失/损坏）如果静默升级为 `FIXED`，风险会被错误关闭，且事后无法证明当时引擎跑没跑。
2. 宁可让用户看到“复测未覆盖、无法判定已修复”，保留原状态并留下审计，也不产生假“已修复”。
   不可归属的 finding（例如规则引擎来源或无法映射的 CVE rule_id）同理 fail-closed。
3. 首次上线时存量/旧扫描器任务没有 `engine_coverage`，会表现为 `INCONCLUSIVE` 而不是误关闭；
   这正是预期的安全默认值。

## 测试与既有夹具调整

- 扫描器新增 `tests/test_engine_coverage.py`：真实 `secret` 引擎命中 `ran=true/findings>=1`；
  `trivy_path` 存在但 CLI 不可用时 `ran=false/error` 非空；`Report.engine_coverage`；
  上传/仓库两种请求的 runtime summary 与回调载荷都携带 `engine_coverage`。
- 扫描器既有 `tests/test_engine_stage_wiring.py` 同步更新摘要契约：
  - 禁用阶段断言从 `{"stage","ran","reason"}` 改为 `{stage, ran, findings, error}`；
  - scan 抛异常从旧的 `ran=true` 改为 `ran=false` + `error`（引擎没成功产出就不能算已覆盖）。
- Spring `FindingRetestResolutionTest`：
  - 既有“未再检出→FIXED”与“换了组件→FIXED”两个合成夹具补上基线 `source` 与
    `engine_coverage`（引擎确实运行），**没有削弱闸门**；
  - 新增：引擎 `ran=false` → `INCONCLUSIVE` + 还原状态 + `RETEST_INCONCLUSIVE` 审计含引擎名；
    完全无 `engine_coverage` → `INCONCLUSIVE`（fail-closed）；仍检出 → `STILL_PRESENT`（与覆盖无关）；
    source 为空且 rule_id 不可映射 → `INCONCLUSIVE`；全部已知 source 映射测试。

## 测试结果

### 扫描器（`opensca_scanner/`）

命令（使用仓库根 `.venv`，在 `cwd` 为仓库根下 Low 完整性目录、`TMP/TEMP` 放在该 cwd 之外的目录执行；原因见下）：

```powershell
$root = 'D:\AI编程项目\供应链\opensca'
$tmp  = "$root\.pytest_tmp\p03_tmp"
$env:TMP = $tmp; $env:TEMP = $tmp
Set-Location "$root\.pytest_tmp\p03_cwd"      # 不在 repo 内，且与 TMP 不同目录
& "$root\.venv\Scripts\python.exe" -m pytest "$root\opensca_scanner\tests" -q
```

结果：

```
collected 2007 items
...
2006 passed, 1 skipped, 2 warnings in 125.02s (0:02:05)
```

环境说明（非本次代码缺陷）：本机 `.venv` 的可执行文件继承 Low 完整性标签，而
`opensca_scanner/` 目录为 Medium 标签，直接从 `opensca_scanner/` 运行时，4 个写相对路径
`data/` 的既有测试会 `PermissionError`；从 repo 根运行则 `core.scan_guard` 把 cwd 视为合法根目录，
导致 3 个“越界路径应拒绝”的测试失败。因此验证时使用独立的 Low cwd + cwd 外 TMP，测试代码与闸门
逻辑均未为此放宽。当前 HEAD 下本次改动前测试总数为 2002 项（加本次新增 5 项为 2007），任务描述中的
基线总数 2019 可能来自其他工作区状态；本次全量结果为 **0 failed**。

### 后端（`spring-api/`）

命令：

```powershell
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'
$env:TEMP=$env:TMP
mvn -B -ntp test
```

结果（基线 763 run / 0 failures / 4 skipped）：

```
[WARNING] Tests run: 768, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

（基线 763 + 本次新增 5 个复测门禁测试 = 768。）

## 前端（不在本次范围）

`web/` 未修改。前端目前直接显示 `retest.result` 原值：

- `web/src/pages/RiskDetail.jsx` 约 325、355 行：`复测结论：[{f.result}]` / `[{rt.result}]`。
  这里需要为 `INCONCLUSIVE` 增加中文标签（建议“无法判定”），否则界面会直接露出英文枚举值。
- 若后续在复测中心/详情增加结果徽标或筛选项，也应在对应 label map 中补上 `INCONCLUSIVE`。

# 扫描引擎能力审计（只读）——13 个引擎/检测开关到底有没有交付

- 日期：2026-12-15
- 范围：`spring-api/`（Spring，`ScanFlags` 13 个开关）→ `opensca_scanner/opensca_scanner/`（FastAPI + 编排）→ 检测规则/外部引擎
- 方法：只读 grep/glob/read + 只读 shell（`docker exec opensca-api ls/pip list/which/--version`、`docker exec opensca-mysql SELECT`）。未改任何文件、未重启容器、未发起扫描。
- 运行环境快照（实测）：容器 `opensca-api`（镜像 `opensca-scanner:latest`）`Up (healthy)`；`OPEN_SCA_CLI_PATH=/opt/opensca/bin/opensca-cli`（因此 **不是** mock 模式，见 `service/scanner_runtime.py:61`）；`OPENSCA_RULES_DIR=/app/data/libpack/platform`；`OPENSCA_NETWORK_MODE=online`；`OPENSCA_LIBPACK_ROOT=/opt/opensca/libpack/current`。

## 0. 结论（一句话）

**骨架是真的，数据源大多也真的装进了镜像，但 13 个开关里只有 6 个在实库里产出过真实发现，2 个结构性失效（container / versionPolicy / activity 中的两个是"永远 0 条"），1 个（cnVuln）的实现是真的但底层库只有 7 条 log4j 级 demo 数据。** 最能打的发现量来自 trivy / OSV / semgrep / zizmor / opensca-cli 这条外部工具链，而自研规则（cnVuln / sourceRisk / malicious / license / lifecycle / activity）的质量受限于随包数据规模。

实库计数（`opensca-mysql`，`SELECT` 只读）：

| 指标 | 值 |
|---|---|
| `scan_task` 总数 / `COMPLETED` | 84 / 76 |
| `finding` 总数 | 11 677 |
| 其中来自**单次 demo 扫描**（`component_name` 形如 `pkg-1..pkg-10000`，标题 `...CVE-2024-000x`） | **10 000**（55 行占比 85.6%） |
| 真实业务发现（扣除 demo） | ≈ 1 677（75 次扫描，均值 ≈ 22 条/次） |
| `finding.asset_id IS NOT NULL` | 853 / 11 677 = **7.3%** |
| `component_node` / `component_edge` | 244 / 55 |
| `sbom_record` | `json` 52、`cyclonedx` 3（**无 spdx**） |
| `finding_retest` | 8 |

按规则族（`rule_id` 前缀）计数：

| 族 | 条数 | 说明 |
|---|---|---|
| `CVE-*` | 10 327 | 其中 1 万条是 demo；真实的是 `[Trivy]` 81 + `[OSV-Scanner]` 252 等 |
| `CODE_CLONE*` | 749 | `CODE_CLONE_MPL_2_0` 150、`CODE_CLONE_<词>_YAML` 563（含 minhash 证据的 571） |
| `SOURCE_RISK_001` | 162 | 几乎全是"来源未知"info 级噪声（见 §2.3） |
| `LICENSE_CHECK_001` | 161 | |
| `(rule_id 为空)` | 87 | 复测标题兜底路径的隐患，见 §5 |
| `.security.*`（semgrep） | 58 | |
| `zizmor/*` | 37 | |
| `SECRET-*` | 23 | |
| `LIFECYCLE-*` | 18 | |
| `MALICIOUS_001` | 9 | |
| `CN_VULN_001` | 7 | 与 7 条 demo 库 1:1 吻合 |
| `PROVENANCE-*` | 4 | 恒定的"缺来源证明" |
| `misconfig.DS-*` | 3 | trivy config |
| `ACTIVITY_SCORE_001` | **0** | 开关在 16 个任务里打开过 |
| `VERSION_POLICY_001` | **0** | 默认开启，从未产出 |
| `CONTAINER*` | **0** | 开关在 16 个任务里打开过 |
| depreach 可达性 / jelly | **0 / 0** | |

## 1. 逐开关：Spring 透传 → 扫描器实现 → 真实发现 → 依赖就位

公共链路（三个入口共用一条）：
`ScanController`（multipart `:114`，JSON `:186`，repo `:201`）→ `ScanFlags`（`ScanController.java:329-342`）→ `ScanService.createTask` → `ScannerClient.ScannerTaskRequest`（`ScannerClient.java:88-140`，snake_case 字段）→ POST `/api/internal/scanner/tasks`（`service/routers/scanner.py:178`）→ `ScannerTaskCreateRequest`（`service/scanner_models.py:30-103`，`service/schemas.py:35-83`）→ `ScannerRuntime._build_engine`（`service/scanner_runtime.py:59-112`）→ `ScanEngine`（`cli/scan_engine.py:375-506`）→ `create_default_pipeline`（`core/pipeline.py:296-429`）/ `build_default_stages`（`core/engine_stages/__init__.py:46-73`）。

透传本身是完整的（不是假的）：`ScanService.java:862-893` 逐个把 `effectiveFlags.*` 送进请求；`:1092-1104` 把 13 个开关写进 `scan_task.dispatch_json`；`:1159-1180` 复测时按落库还原。**所以问题全在扫描器侧，不在透传侧。**

| flag | Spring 透传 | 扫描器真实实现（evidence） | 真实发现？ | 依赖就位？ |
|---|---|---|---|---|
| `cnVuln` | `ScanService.java:862` → `enable_cn_vuln`（`ScannerClient.java:104`） | `CNVulnRule`（`core/rules/cn_vuln.py:37-124`，vendor/product + 版本区间匹配；`pipeline.py:351-356` 注册；`scan_engine.py:1148/1155` 关断） | ✅ 逻辑真、数据假：**库内共 7 条**（`rules/cn_vuln_db.json` 4.6 KB：6 条 log4j + 1 条 typosquat），实库 `CN_VULN_001` 恰好 7 条 | ❌ CNVD/CNNVD 无公开批量源（`core/intel/libpack_refresh.py:8-21` 自述"demo 规模"）；`CNVD_API_URL/TOKEN`、`CNNVD_API_URL/TOKEN`、`NVD_API_KEY` 全为空；`--cn-vuln-db`（SQLite `VulnDBReader`）**Spring 请求里没有这个字段**（`ScannerClient.java:88-140`），只能 CLI 手动 `vulndb build`（`cli/entry.py:382/442`）→ 平台侧不可用 |
| `malicious` | `:863` → `enable_malicious` | `MaliciousRule`（`core/rules/malicious.py`，精确 + Levenshtein 模糊；`pipeline.py:357-359`） | ✅ 9 条 `MALICIOUS_001` | ✅ `/app/data/libpack/platform/malicious_packages.json` **79 MB**（libpack_refresh 从 OSV MAL 拉取）+ 13 MB 兜底副本；随包 seed 2.5 KB 仅占位 |
| `sourceRisk` | `:864` → `enable_source_risk` | `SourceRiskRule`（`core/rules/source_risk.py:53-123`）、`pipeline.py:360-362` | ⚠️ 有 162 条，但 `source_risk.py:63-86`：拿不到来源 URL 就发 `info`「来源未知」→ 实际是噪声，真域名匹配几乎不触发 | ⚠️ 域名表只有 **9 条**（`rules/source_risk_domains.json` 1.3 KB，含 3 条 `safe`），libpack 侧同文件同尺寸，未被刷新 |
| `versionPolicy` | `:865` → `enable_version_policy` | `VersionPolicyRule`（`core/rules/version_policy.py:25-111`，预发布/未固定版本） | ❌ **0 条**（默认开启却从未产出；组件版本来自锁文件，规则的前置条件基本不成立） | ✅ 无外部依赖（纯规则） |
| `licenseCheck` | `:866` → `enable_license_check` | `LicenseCheckRule`（`pipeline.py:375-377`）+ `LicenseCompatibilityRule`（`:380-383`） | ✅ 161 条 `LICENSE_CHECK_001` | ✅ `/app/data/libpack/platform/license_db.json` 175 KB（SPDX 真实数据，spdx-license-list.json 111 KB 随包）+ scancode-toolkit **缺失**（见下）故深度授权扫描不可用 |
| `secretScan` | `:873` → `enable_secret_scan` | `SecretEngine`（`core/engines/secret_engine.py:11-62`，**4 条内置正则**：AWS AK、私钥头、gh*_ token、泛化 api key）+ `SecretStage`（`core/engine_stages/external_engines.py:311-342`） | ✅ 23 条（`SECRET-GENERIC-API-KEY` 12 等） | ✅ 无需外部工具；❌ 但只有 4 条规则、无熵检测、无 gitleaks/trufflehog |
| `provenanceCheck` | `:874` → `enable_provenance_check` | `ProvenanceEngine`（`core/engines/provenance_engine.py:8-83`，**文件名白名单存在性检查**：slsa-provenance.json / intoto.jsonl / cosign.bundle…）+ `ProvenanceStage:345-378` | ⚠️ 4 条 `PROVENANCE-MISSING` — 恒定"没有来源证明"，对源码仓必然触发，不区分对象 | ✅ 无需外部工具；❌ 无 cosign/sigstore 校验（镜像内 `cosign` 不存在） |
| `codeClone` | `:875` → `enable_code_clone` | `CodeCloneEngine`（`core/engines/scancode_engine.py:127-194`，三阶段：Docker+scancode → **MinHash LSH** → 许可证头）+ `CodeCloneStage`（`inline_stages.py:16-64`） | ⚠️ 749 条，但质量差：`CODE_CLONE_MPL_2_0` 150 + `CODE_CLONE_<词>_YAML` 563（YAML 之间互比雷同，正是 `scancode_engine.py:80-83` 注释里 2280 条噪声的同类问题）；MinHash 路径确有 571 条 | ⚠️ `scancode-toolkit` **未安装**（`/opt/scancode-venv/bin/scancode` 不存在；`Dockerfile:252` `INSTALL_SCANCODE=false` 默认），容器内也无 docker socket → Phase 1 恒不可用；Phase 2/3 为纯 Python ✅ |
| `containerCheck` | `:876` → `enable_container_check` | `ContainerConfigRule`（`core/rules/container_config.py:121-229`）+ `pipeline.py:398-401` | ❌ **0 条**（16 个任务开启过）。根因是结构性的：`_find_dockerfiles()` 只在**组件的 `component.paths`** 里找 Dockerfile（`:211-229`），而 paths 来自依赖清单，正常项目里不会出现 Dockerfile → 规则永不触发 | ✅ 无外部依赖（纯 Python + 正则），是"接了但跑不到" |
| `lifecycleCheck` | `:877` → `enable_lifecycle_check` | `ComponentLifecycleRule`（`pipeline.py:366-373`，EOL 表外置 + 内置兜底） | ✅ 18 条（`LIFECYCLE-ALPHA` 17、`LIFECYCLE-EOL` 1） | ✅ `/app/data/libpack/platform/eol-db.json` 873 KB（endoflife.date 刷新） |
| `activityCheck` | `:878` → `enable_activity_check` | `ActivityScoreRule`（`core/rules/activity_score.py:223-441`）+ `pipeline.py:386-395`（**硬编码 `enable_api=False`**） | ❌ **0 条**（16 个任务开启过）。`_fetch_repo_info` 三级降级：缓存 → GitHub API（关） → 离线快照 → 内置样例表（仅 10 个仓库）→ 其余**明确"不产出结论"**（`:436-441`） | ❌ `platform/activity-snapshot.json` **不存在**（两处 libpack 均无）；`GITHUB_TOKEN` 为空 → 无非样例数据源。仓库自己在 `core/intel/libpack_refresh.py:281-283` 记录了同一现象（"D-01 实测（扫描 #90）…ACTIVITY_SCORE_001 全程 0 产出"） |
| `cicdCheck` | `:872` → `enable_cicd_check` | `ZizmorEngine`（`external_engines.py:433-464`，`zizmor` 子进程，SARIF 解析） | ✅ 37 条（`zizmor/unpinned-uses` 8、`excessive-permissions` 8、`artipacked` 8、`dangerous-triggers` 8…） | ✅ `/usr/local/bin/zizmor` 1.30.1 实测 `zizmor --version` 通过；`SCANNER_ZIZMOR_PATH` 已配 |
| `misconfig` | `:893` → `enable_misconfig_check`（`ScannerClient.java:135`） | `MisconfigStage`（`external_engines.py:381-430`）→ `TrivyEngine.scan_config`（`core/engines/trivy_engine.py`）；先 `_has_iac_files` 预检（`scan_engine._has_iac_files`） | ✅ 3 条（`misconfig.DS-0031/0026/0002`）。开关默认关（`ScanController.java:134` `defaultValue=false`），40 个落库任务里 6 个开过 | ✅ `/usr/local/bin/trivy` 0.76.0 实测 `trivy config` 可用；`/opt/opensca/libpack/current/trivy/db/trivy.db` **1.69 GB** 本地漏洞库在位（`runtime_mode.trivy_cache_dir:86-101` 会优先用它） |

## 2. 外部引擎在镜像里的真实状态（实测）

`docker exec opensca-api`：

| 工具 | 路径 | 版本 | 说明 |
|---|---|---|---|
| trivy | `/usr/local/bin/trivy` | 0.76.0 | ✅ `trivy config --help` 可用 |
| osv-scanner | `/usr/local/bin/osv-scanner` | 2.7.1（`Dockerfile:243`） | ✅ |
| semgrep | `/usr/local/bin/semgrep` | 1.185.0 | ✅ |
| zizmor | `/usr/local/bin/zizmor` | 1.30.1 | ✅ |
| guarddog | `/usr/local/bin/guarddog` | 3.2.0 | ✅ 但**没有 Stage**，`core/engine_selection.py:14-15` 明说"给它加勾选只会做出一个勾了也不跑的假开关" |
| depreach | python 模块 + `/usr/local/bin/depreach` | 0.2.0 | ✅ 可导入，`/app/.local/share/vdb` 229 MB 在位，**但从未产出发现** |
| jelly | `/opt/jelly/bin/jelly` | 0.13.0 | ✅ 可执行，实库 0 条 |
| **scancode-toolkit** | `/opt/scancode-venv/bin/scancode` | — | ❌ **不存在**（`INSTALL_SCANCODE=false` 默认；`.env` 却已设 `SCANNER_SCANCODE_PATH`，指向空路径） |
| syft / grype / cosign / gitleaks / trufflehog | — | — | ❌ 均不存在 |

`Dockerfile` 的取舍要看清：`INSTALL_SCANNER_TOOLS` 默认 **false**（`Dockerfile:260`）、`INSTALL_SCANCODE` 默认 **false**（`:252`），本机通过 `.env` `INSTALL_SCANNER_TOOLS=true` 才装齐 semgrep/guarddog/zizmor/depreach；也就是说 **默认构建出来的镜像里 semgrep/zizmor/depreach 三个引擎是全关的**（`should_run` 只看 `*_path` 是否非空）。这是"能力声明 ≥ 镜像实际"的第一来源。

### 2.1 数据源就位情况

`OPENSCA_RULES_DIR=/app/data/libpack/platform`（libpack_refresh 刷新过）：

| 文件 | 大小 | 真实性 |
|---|---|---|
| `malicious_packages.json` | 79 MB | ✅ 真实（OSV MAL） |
| `eol-db.json` | 873 KB | ✅ 真实（endoflife.date） |
| `license_db.json` | 175 KB | ✅ 真实（SPDX） |
| `kev.json` / `epss-top.json` | 276 KB / 3.3 MB | ✅ 真实（CISA KEV / FIRST EPSS） |
| `cn_vuln_db.json` | **4.6 KB（7 条）** | ❌ demo |
| `source_risk_domains.json` | **1.3 KB（9 条）** | ❌ demo |
| `activity-snapshot.json` | **不存在** | ❌ 缺失 |
| `jelly-vulnerabilities.json` | 2 KB | ⚠️ 样例 |

`/opt/opensca/libpack/current/`：`trivy/db/trivy.db` 1.69 GB ✅、`osv/{PyPI,npm,Maven,Go,RubyGems,Alpine}/all.zip`（各 ≈10 MB）✅、`semgrep/rules/`（rulehub 镜像的规则仓库）✅、`license-snapshot.json`（111 B，几乎空）⚠️。

**一个自相矛盾点**：`OPENSCA_NETWORK_MODE=online` → `runtime_mode.semgrep_config()`（`:111-126`）直接返回调用方传的 `"auto"`（`ScanService.java:870`），**已备好的 `semgrep/rules` 离线规则目录被忽略**，semgrep 改为联网取 `auto` 规则集。断网现场会因此从"有规则"退化成"没规则"。

## 3. SBOM：真出的只有 CycloneDX JSON，SPDX 是死代码

- 格式入口：`ScanController.java:119` 默认 `formats="json,html,cyclonedx"`；`ScanService.parseFormats`（`:1501-1509`）**不校验**取值，透传给扫描器。
- 扫描器只在 `"cyclonedx" in output_formats` 时生成（`cli/scan_engine.py:998-1048`），落地 `<项目名>_sbom.json`，`specVersion 1.5`（`core/report/sbom/cyclonedx_ext.py:315-330`），并带国标扩展 `gb_sbom`（`gb_t_43698.py`）。
- **SPDX 从未被调用**：`generate_spdx_sbom`（`core/report/sbom/spdx_ext.py:65`）在全仓库只有 `tests/test_spdx_sbom.py` 引用；`scan_engine._create_renderers`（`:1196-1214`）只支持 html/json/pdf，其它格式仅 `logger.warning("不支持的输出格式")`。
- 前端仍在卖 SPDX：`web/src/sdk/sbom.ts:14-15` 的 `exportCycloneDx` 与 `exportSpdx` **指向同一个下载接口**。实库 `sbom_record` 也印证：`cyclonedx` 3 条、`spdx` 0 条。
- `formats` 里的 `html`/`pdf` 与 SBOM 无关；`json` 报告含 `sbom_entries`（`scan_engine.py:1239-1252`）但那是报告内嵌清单，不是 SBOM 文件。

## 4. 依赖图（`component_edge`）到底是不是真的

- 扫描器侧**没有** `component_edge` 概念（全仓 grep 无此标识）。
- CycloneDX 的 `dependencies[]` 只有两条来源：① `trivy_edges_to_bom_refs` 从 trivy 的 CycloneDX 文档抽 `dependsOn`（`cyclonedx_ext.py:132-146,293-313`）；② 没有 trivy 依赖时 **`build_dependency_graph` 给每个组件写 `dependsOn: []`**（`cyclonedx_ext.py:206-213`，"无原始数据：标记所有组件为独立"）。也就是说默认路径产出的是一张**没有边的平表**。
- Spring 侧才落库：`ScanService.ingestGraphFromSbom`（`:544-599`）按 `dependencies[]` 写 `component_node` / `component_edge`。
- 实库：`component_node` 244 / `component_edge` **55**，且只有 3 个 cyclonedx SBOM 有机会带边 → **依赖图能力真实存在，但覆盖率极低（默认流几乎空）**。另外 `core/analysis/supply_chain_graph.py` 的图算法只吃"组件 + 依赖"入参，同样受制于上游没有边。

## 5. 仓库扫描（`POST /api/scans/repo` → scanner clone）

- Spring 入口：`ScanController.java:201`（`@PostMapping("/repo")`），请求体 `CreateRepoScanRequest`（`:295-318`，`repoUrl` 仅 `@NotBlank`，`preview` 标记 PR 扫描不计入统计）。
- 透传：`ScannerClient.java:125-126` `repo_url` / `repo_branch`；落库供复测复用 `ScanService.java:1122-1128`。
- 扫描器：`service/scanner_runtime.py:163-199` `_resolve_project_input` **repo 优先于制品**；两都为空直接报错（拒绝扫空目录）；`:127-161` `_clone_repo_input` clone 到 `<workdir>/repo` 并作为项目根。
- clone 实现：`core/analysis/webhook_handler.py:219-302`
  - 协议/凭据：仅 **https** 注入凭据（`:210-212`），Basic 头由 `oauth2:<token>` 组成（`:213-216`），token 取 `OPENSCA_SCM_TOKEN`（容器内为空 → 只能扫公开库）；**SSH 不在支持范围**。
  - 令牌不落 argv：走 `GIT_CONFIG_COUNT/KEY_0/VALUE_0` 环境变量（`:257-259`），`GIT_TERMINAL_PROMPT=0`（`:250`）、`credential.helper=` 置空（`:253`）——这几点做得对。
  - 分支：`--branch <name>`，为空则不传（用仓库默认分支，`:262-265`）；先 `--depth 1`，失败回退完整 clone（`:270-273`），超时 300 s。
- **SSRF 护栏位置**：`core/scan_guard.py:190-239` `assert_safe_outbound_url`，在 `webhook_handler.clone_repo:243` 调用。拒绝非 http(s)、`.local/.internal/.localhost`、loopback/private/link-local/multicast/reserved/unspecified，且对域名做 DNS 解析后逐地址判定；白名单 `OPENSCA_ALLOWED_OUTBOUND_HOSTS`（容器内：`spring-api,aip.b.qianxin-inc.cn,host.docker.internal`）。**残余风险**：解析后不锁定 IP（DNS rebinding TOCTOU），且除这 3 个白名单外**任何公网仓库都放行**，Spring 侧对 `repoUrl` 无主机校验。

## 6. 复测语义：`sameIssue` 稳不稳，会不会假"FIXED"

判定键（`spring-api/.../finding/FindingService.java:650-661`）：**组件名（忽略大小写）+ 同一条 `rule_id`**；两侧 `rule_id` 任一为空则退回**标题全等**。刻意不比较版本（`:501-503,647-648` 说明：升级后版本变了但漏洞仍在，把版本当身份会误判"已修复"）。收口流程：`resolveRetestsForScan:507-542`，扫描完成取该任务全部 finding 逐条比对，命中 → `STILL_PRESENT`，未命中 → `FIXED`。

**不算稳定的地方（都会造成假 FIXED）**：
1. **没有"引擎覆盖度"闸门**。`resolveRetestsForScan` 只读 finding 表；扫描器把跳过原因写进 `scan_degradations`（如 `external_engines.py:280-287` DAST、`depreach_engine.py:230-239`），Spring 侧完全不参与判定。只要某个引擎这轮静默没跑（trivy 库下载失败、semgrep 联网取规则失败、zizmor 路径被改空、activity/misconfig 数据缺失），基线里那些类型的发现就会**整类被判 FIXED**。
2. **空 `rule_id` 走标题兜底**。实库有 87 行 `rule_id` 为空；`sameIssue` 注释自己承认 semgrep 标题尾部带容器内临时路径（`/tmp/opensca-scan-XXXX/...`，`:642-645`），此时标题不可能相等 → 假 FIXED 仍会发生，只是被"优先比 rule_id"挡住了一部分。
3. **同组件多份副本会被压成一条键**（无路径/无 asset 维度）：`CVE-X + 组件名` 只要有一份变了就判 FIXED，或反过来被另一份"顶"成 STILL_PRESENT。
4. **入库去重口径与复测口径不一致**：入库按 `component_name + component_version + title` 精确匹配（`FindingService.java:795-801`），而 semgrep/trivy/osv 的标题前缀不同（`[Trivy]` vs `[OSV-Scanner]`）、组件名大小写不同（实库同现 `Django` 与 `django`）→ 同一个 CVE 会**重复入库**（`CVE-2017-12794` 两条），复测时按"任一命中即算仍在"尚可，但风险计数会重复。

## 7. findings 带不带 `asset_id`

- **扫描器从不产出 `asset_id`**（全仓 Python 只有 `service/routers/runtime_deps.py:61` 与 `service/fastapi_app.py:1906` 在自己造 runtime 资产 id，与 finding 无关）。
- 赋值点在 Spring：`FindingService.java:815-822` 的 `INSERT INTO finding (..., asset_id, ...)`，取值 `resolveAssetId`（`:855-877`）——规则是 `(project_id, name, version)` **恰好命中 1 条** `asset` 才回填，0 条（文件/配置级发现）、多条（歧义）、无 projectId（临时扫描）、查询异常 → 一律 `NULL`（`asset_id=NULL` 是刻意选择的"诚实"语义，`:844-853`）。
- 实测：853 / 11 677 = **7.3%** 有 `asset_id`。绝大多数风险在平台上没有资产归属，资产风险画像因而稀疏（这是口径问题，不是 bug，但会直接影响"资产维度风险评估"的可信度）。

## 8. 测试覆盖

- 体量：`.pytest_cache/v/cache/nodeids` 记 **2 019** 个用例；`tests/` 下 **145** 个测试文件（`Get-ChildItem -Recurse -Filter *.py | Measure-Object` = 145）。`tests/` 顶层平铺，无 unit/integration 分层。
- 断言质量分两类：
  - **自研纯 Python 规则/引擎：真断言**。例：`tests/test_rules.py::TestCNVulnRule::test_match_log4j_vulnerability` / `test_not_match_log4j_fixed_version` / `test_match_log4j_boundary_version`（拿 7 条 demo 库做真匹配与边界）；`tests/test_scan90_process_fixes.py::TestCloneCaps::test_identical_files_detected_as_intra_clone`、`test_minhash_same_content_same_signature`；`tests/test_extended_engines.py:13-29`（构造 `.env` 文本断言 `SECRET-GENERIC-API-KEY`、`PROVENANCE-MISSING` 真被检出）；`tests/test_component_lifecycle.py`（EOL 真命中 + 外部表兜底）。
  - **外部 CLI 引擎：只测"命令拼得对 + 输出解析得对"，不测工具真跑**。例：`tests/test_trivy_engine.py::TestScanConfig::test_parses_misconfigurations`（喂固定 JSON）、`TestTrivyIntegration::test_scan_fs_with_mock_stdout`（monkeypatch `subprocess.run`，断言 `CVE-2025-TEST`）、`TestTrivyEngine::test_mock_output_structure`、`tests/test_zizmor_engine.py`（6 个用例全是解析/跳过路径）。semgrep/osv/depreach/jelly 同理。
- 另有若干"生产代码里的 mock 产物"：`TrivyEngine.scan_fs_mock`、`CodeCloneEngine.analyze_mock`（`scancode_engine.py:723-765`）、`DepReachEngine.scan_mock`、`JellyEngine` mock —— 只为测试/演示保留，运行路径不调用（`mock=not bool(OPEN_SCA_CLI_PATH)` 在容器内为 False）。
- **没有**任何端到端用例断言"在真实镜像里 trivy/semgrep/zizmor 跑一次能出 1 条真发现"；也没有针对 13 个开关的"开启 → 该引擎必须新增发现"的契约测试（`test_scan_plumbing.py::TestMisconfigSwitch` 只验证开关语义）。

## 9. 结构性空转/兜底清单（"接了但永远不会产出"）

| 位置 | 形态 |
|---|---|
| `core/rules/container_config.py:211-229` | 只在 `component.paths` 里找 Dockerfile → 正常项目永不命中（16 次开启，0 条） |
| `core/rules/activity_score.py:395-441` + `pipeline.py:386-394` | `enable_api=False` 写死 + 快照缺失 → 只剩 10 个内置仓库样例，其余"不产出结论"（16 次开启，0 条） |
| `core/rules/version_policy.py:40-111` | 前置条件（无版本/通配）在锁文件场景不成立（默认开启，0 条） |
| `core/rules/source_risk.py:63-86` | 缺来源 URL 就发 info 噪声（162 条里绝大多数是这条分支） |
| `core/engines/provenance_engine.py:32-43` | 无证明文件即恒定一条 medium（4 条，恒定） |
| `core/engines/scancode_engine.py:198-221` | `_scancode_available` 依赖容器内 docker CLI + 镜像 → 恒 False（Phase 1 死，Phase 2/3 活） |
| `core/engine_selection.py:14-15` | guarddog 已装但无 Stage，明确不做成假开关 |
| `core/report/sbom/spdx_ext.py:65` | `generate_spdx_sbom` 无生产调用点（只有测试） |
| `web/src/sdk/sbom.ts:14-15` | `exportSpdx` 与 `exportCycloneDx` 同一接口 |
| `core/engine_stages/*.py` | 每个 Stage 的 `except Exception: logger.warning(...); return None`（如 `external_engines.py:42-44,327-329,363-365`、`inline_stages.py:44-46`）——单引擎失败只写日志 + `scan_degradations`，主流程继续；这是合理隔离，但**下游（复测）不消费这些降级信号**（见 §6） |

## 10. 修复优先级（按"会不会导致错误结论"排序）

1. **复测闸门**：`resolveRetestsForScan` 必须先读本次扫描的 `scan_degradations` / `detector_status`，某引擎未跑时把对应类型的基线发现判为 `UNDETERMINED` 而不是 `FIXED`（当前是假"已修复"的唯一来源）。
2. **cnVuln 数据**：要么把 `--cn-vuln-db`（SQLite）加进 `ScannerTaskRequest` 并随 libpack 分发真实库，要么在 UI/报告上明确标注"国内漏洞库当前为 demo（7 条）"。现状是 7 条却能对外宣称"CN 漏洞检测"。
3. **containerCheck / activityCheck / versionPolicy 三个"永远 0 条"的开关**：containerCheck 应该扫项目目录而不是 `component.paths`；activityCheck 应把 `activity-snapshot.json` 纳入 libpack 并在缺失时把开关置灰（现在开关能开、日志只有 info）；versionPolicy 需要明确"依赖锁文件场景下不适用"，否则应默认关闭。
4. **codeClone 噪声**：`CODE_CLONE_<词>_YAML` 563 条属于许可头关键词误报，应把 YAML/README 类文件排除或把 header 阶段限定到源码后缀（`scancode_engine.py:594,653` 的白名单需要收紧）。
5. **SBOM 一致性**：删掉/接通 `generate_spdx_sbom`，修 `web/src/sdk/sbom.ts` 的假 SPDX 导出；`online` 模式下让 semgrep 用已备好的 `libpack/semgrep/rules`，避免"离线库在位却被忽略"。
6. **依赖图覆盖率**：没有 trivy 依赖时不要写空 `dependsOn`（现在会让"图"看起来有 244 个节点其实只有 55 条边），并考虑用 opensca-cli 的 `dependsOn` 补齐。
7. **测试补齐**：至少一条"真实镜像内 trivy/semgrep/zizmor 各出 ≥1 条发现"的 smoke 测试，以及"13 个开关逐个开启都应新增该类发现（或明确 skip 原因）"的契约测试。

## 附：本次审计用到的只读命令（可复核）

```
docker exec opensca-api sh -c "ls -la /usr/local/bin /opt/opensca/libpack/current"
docker exec opensca-api sh -c "semgrep --version; zizmor --version; guarddog --version; jelly --version; trivy --version"
docker exec opensca-api python -c "import importlib.util as u; ..."   # 模块可用性
docker exec opensca-mysql mysql -uroot -p*** -N opensca <<SQL  (SELECT only)
```

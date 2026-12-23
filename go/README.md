# opensca-go（Go 主 + 最小 Python sidecar · Phase 0 骨架）

本目录是按 `.project/specs/go-migration/design.md` 落地的 Go 主服务起点：
Go 承接内部 HTTP 契约（扫描任务 / 系统配置 / sidecar 反代），扫描核心在 Phase 2 接入。
旧 Python 服务保持运行（绞杀者并行），本服务默认不接入现有 compose。

## 当前已实现（Phase 0）

| 能力 | 说明 |
|---|---|
| `GET /health` | 公开健康检查：`{"status":"ok","version":...,"service":"opensca-go"}` |
| `GET /api/internal/scanner/{health,capabilities}` | 返回 `supported_engines` / `supported_formats`（与 Python `ScannerCapabilitiesResponse` 对齐） |
| `POST /api/internal/scanner/tasks` | 创建扫描任务：校验 `business_task_id`/`output_prefix`、`enabled_engines`（与 `ScanEngines.ALL` 同一份 8 引擎名单）、`callback_url` 出站安全校验（SSRF 护栏） |
| `GET /api/internal/scanner/tasks/{id}` | 任务状态（`business_task_id/scanner_task_id/status/progress/stage_message/error/result_object_key/report_object_keys/summary`，snake_case 对齐 Python） |
| `POST /api/internal/scanner/tasks/{id}/cancel` | 取消任务；终态任务返回 `{"status":...,"message":"任务已结束"}` |
| 任务回调 | 与 Spring `ScannerCallbackController` 相同的 camelCase 载荷（`businessTaskId/scannerTaskId/status/progress/stageMessage/summary/resultObjectKey/reportObjectKeys/error`）+ `X-Internal-Token`；同任务串行发送（修正 Python 版“每进度新建线程”）；终态后不重发 |
| 任务注册表 | 并发安全；有界容量（`OPENSCA_GO_MAX_TASKS`，默认 1000）+ TTL（默认 24h）淘汰；进度单调不回退；终态（completed/failed/cancelled）不可被迟到回调覆盖（取消后不“复活”）。**SQLite 持久化**（`OPENSCA_GO_TASK_DB` 非空时）：每次状态变更写入 `scan_tasks` 表；重启时加载未过期任务，上次退出仍为 `queued/running` 的任务重置为 `queued` 并自动重新入队执行（`ResumableIDs`），不再因容器重启丢在途任务；空值=纯内存（兼容旧行为） |
| `GET /api/internal/system/config`、`GET/PUT /api/system/config` | JSON 文件存储（`OPENSCA_GO_CONFIG_FILE`，原子写）；`PUT` 要求 `X-OpenSCA-Actor-Role: ADMIN`（非管理员 403） |
| sidecar 反代 | `/api/internal/report/**`、`/api/internal/reports/**`、`/api/internal/checklist/**` → `OPENSCA_DOC_URL`；`/api/internal/ai/**`、`/api/internal/copilot/**`、`/api/internal/models/**` → `OPENSCA_AI_URL`；保留原路径并注入 `X-Internal-Token` |
| 出站 URL 护栏 | 等价 `scan_guard.assert_safe_outbound_url`：仅 http/https；拒绝本机/私网/链路本地/元数据地址；`OPENSCA_ALLOWED_OUTBOUND_HOSTS` 显式放行（如 `spring-api`）；解析到内网拒绝；无法解析 fail-closed |
| 内部凭据 | `X-Internal-Token` fail-closed（未配置 503 / 缺失错误 401）；常量时间比较；支持 `OPENSCA_INTERNAL_TOKEN_PREVIOUS` 轮换宽限 |
| 扫描 Runner | `scanjob.Runner` 接口 + `UnavailableRunner`（默认，如实失败）；`OPENSCA_GO_RUNNER=scan` 时启用 `scanjob.ScanRunner`（对象存储下载/安全解包/git clone → Go 扫描核心 → JSON/CycloneDX 自渲染 + HTML/PDF 经 `opensca-doc` sidecar 渲染 → 上传 result.json/report.json/报告对象） |

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `OPENSCA_GO_ADDR` | `:8000` | 监听地址（与 Python api 容器端口一致，便于后续切流） |
| `OPENSCA_INTERNAL_TOKEN` | 空（fail-closed） | 内部接口共享凭据（沿用现有变量名） |
| `OPENSCA_INTERNAL_TOKEN_PREVIOUS` | 空 | 轮换宽限旧凭据 |
| `OPENSCA_ALLOWED_OUTBOUND_HOSTS` | 空 | 出站白名单（逗号分隔；如 `spring-api`） |
| `OPENSCA_DOC_URL` | `http://opensca-doc:8000` | 文档/检查表 sidecar |
| `OPENSCA_AI_URL` | `http://opensca-ai:8000` | AI sidecar |
| `OPENSCA_LEGACY_SCANNER_URL` | 空 | 旧 Python 扫描服务基址（切流期 legacy 反代目标：未迁入 `/api/**` 原样转发；空=不启用） |
| `OPENSCA_GO_CONFIG_FILE` | `/app/data/system_config.json` | 系统配置 JSON 文件 |
| `OPENSCA_GO_CALLBACK_TIMEOUT` | `30s` | 单次回调超时（原 10s；大项目 COMPLETED 回调入库耗时可能超 10s，避免误判回调失败） |
| `OPENSCA_GO_TASK_TIMEOUT` | `60m` | 单任务上下文超时 |
| `OPENSCA_GO_TASK_TTL` | `24h` | 终态任务在注册表保留时长 |
| `OPENSCA_GO_MAX_TASKS` | `1000` | 注册表容量上限 |
| `OPENSCA_GO_TASK_DB` | 空（纯内存） | 任务注册表 SQLite 持久化路径（如 `/app/data/opensca_go_tasks.db`）；非空时重启自动恢复未完成任务 |
| `OPENSCA_GO_SCAN_WORK_ROOT` | 空（系统临时目录） | 扫描任务工作目录根；compose 设为 `/app/data/scan-work`（与 opensca-ai 共享 opensca-data 卷，DepReach sidecar 据此读取 project_path） |
| `OPENSCA_GO_RUNNER` | `unavailable` | 扫描执行器：`unavailable`（占位，如实失败）或 `scan`（Go 扫描核心；需可用的对象存储） |
| `OPENSCA_RULES_DIR` | 空（自动解析） | Go 扫描核心规则数据目录；空时按 `OPENSCA_LIBPACK_ROOT/platform` → `/app/opensca_scanner/rules` 回落 |
| `OPENSCA_VERSION` | `dev` | 版本（也可用 ldflags 注入） |

## 运行与测试

```bash
cd opensca/go
go test ./...          # 全部单测（stdlib only，无外部依赖）
go vet ./...
go build ./cmd/opensca-go
./opensca-go serve     # 设置 OPENSCA_INTERNAL_TOKEN 后再调用 /api/internal/**
docker build -t opensca-go:local .
```

## 下一步（Phase 2 起）

1. 把 `core/engines/**` 子进程封装、`cli/scan_engine.py` 编排、规则/评分/合规/SBOM/情报迁入 `internal/scanner`，替换 `UnavailableRunner`；
2. 新增 `internal/queue`（Redis）承接 `worker/beat` 语义，替换 `cmd/opensca-go` 的进程内 goroutine 执行；
3. RuleHub Go（`cmd/opensca-rulehub`）与 `rulehub_client`；
4. 拆分 `opensca-doc` / `opensca-ai` 镜像并接入 compose/Helm（opencode 旧 Python 镜像保留回滚）。

---

## RuleHub Go（Phase 1 核心，`cmd/opensca-rulehub` + `internal/rulehub`）

- 技术：Go 1.22 + `modernc.org/sqlite`（纯 Go SQLite，表结构与 Python 版一致，可读同一 `rulehub.db`）。
- 已实现：Bearer 认证（`RULEHUB_TOKENS`，admin/reader，多 Token 轮换）；默认 6 通道 seed；通道 CRUD + `upstream`/`description` patch；版本列表/latest/manifest；全量包与增量包（`tar.gz` + `manifest.json`，含 `files/deletes`、增量无益 0.8 护栏、sha256 流式校验）；`packages` 查询与 `download`（`X-Package-Sha256`、`X-Channel-Version`）；`upload`（multipart 流式落盘、大小上限 413、`.tar.gz/.tgz/.tar/.zip` 安全解包、路径穿越拒绝、自动建通道、显式/自动版本、内容哈希幂等、`版本已存在` 409）；`sync` 防重入 409 与任务记录（上游同步执行器待 Phase 1b，当前 job 如实失败）；`jobs` 查询与 running 超时懒清理；`whoami`；`/admin` 占位页；启动回收遗留 running 任务；旧版本清理同时删除内容目录/全量包/数据库记录。
- 环境变量：`RULEHUB_DATA_DIR`、`RULEHUB_HOST`、`RULEHUB_PORT`（默认 8300）、`RULEHUB_MAX_UPLOAD_MB`（2048）、`RULEHUB_KEEP_VERSIONS`（5）、`RULEHUB_JOB_STALE_SECONDS`（3600）、`RULEHUB_TOKENS`。
- 未迁移（Phase 1b）：上游同步执行器（platform/osv/github-tarball/url-files/composite 等）、`rulehub_client` Go 版（节点更新代理）、完整 `/admin` 管理页。
- 运行：`go run ./cmd/opensca-rulehub serve` 或 `docker build -f Dockerfile.rulehub -t opensca-rulehub-go .`。

---

## Phase 1b：上游同步 + rulehub-client（已完成）

- **上游同步（`internal/rulehub/syncer.go`）**：`platform`（eol/license/malicious/kev/epss）、`osv`、`github-tarball`（strip_components/include_prefix、流式解包）、`url-files`（流式落盘、路径穿越拒绝）、`composite`（收集子源结果）；条件请求缓存（ETag/Last-Modified 304 复用 + 网络降级用旧缓存）、重试、下载大小上限（`RULEHUB_MAX_DOWNLOAD_MB`，默认 2048MB，413/错误时清理 `.part`）；`POST /sync` 真实执行同步→`publish_from_dir(preserve_previous=true)` merge 语义（保留非受管文件）→ job `done/done_with_errors/failed`。
- **节点更新代理（`internal/rulehub/client.go` + `cmd/rulehub-client`）**：`HubClient`（health/list/latest/packages/下载流式 + sha256 校验 + 每轮重试重置哈希）；`Updater`（通道→libpack 映射、状态文件 `.rulehub/state.json`、增量优先全量兜底、文件型通道逐文件覆盖、目录型原子替换且失败回滚、应用后逐文件 sha 校验、包通道/版本校验、删除清单路径校验）；CLI `status / update [--channels --force --json] / daemon [--interval] / version`。
- 验证：`go test ./...`、`go test -race ./...` 全绿；linux/amd64 静态二进制 `rulehub-client` 8.55MB。
- 仍未迁移：RuleHub 完整 `/admin` 管理页（当前占位页）；Phase 2 扫描核心 / Phase 3 切流与 sidecar 镜像。

---

## Phase 2a：Go 扫描核心 + CLI（已完成，Runner 接线待 Phase 2b）

- **`internal/scan`**（纯 stdlib，无新增依赖）：
  - 模型与报告：`models.go`（`Report`/`Finding`/`Component`/`EnhancedComponent`/`DimensionScores` 与 `RenderReportJSON`/`ResultJSON`），字段与 `core/report/json_renderer.py` 一致（含 `schemaVersion`、`risk_level_distribution` 的 Python 原样行为）。
  - 评分：`scoring.go`（`weights.yaml` 覆盖、组件/项目/七维分、可达性折扣、VEX 排除、利用优先级）、`fixadvisor.go`（`suggest_upgrade`/`suggest_for_component` 精确升级建议）。
  - 合并：`merger.go`（`NormalizeSeverity`、`UpgradeRecommendation`、`DeduplicateFindings` standard/aggressive/minimal、trivy/semgrep/depreach/osv/jelly/zizmor/通用外部发现、SARIF 2.1.0 解析）。
  - 规则：`rules.go`（`CN_VULN_001` / `MALICIOUS_001` / `SOURCE_RISK_001` / `VERSION_POLICY_001` / `LICENSE_CHECK_001`，顺序与 Python `create_default_pipeline` 一致），`version.go`（`VersionRange` 逐语义移植）。
  - 组件与 SBOM：`components.go`（依赖文档组件注入、从发现反推组件、CycloneDX 1.5 SBOM + 国标字段 + 依赖边映射）。
  - 引擎适配：`engines.go`（trivy fs/image + cyclonedx 依赖文档、semgrep、osv-scanner、zizmor；解析与执行分离）、`opensca.go`（`opensca-cli` 调用 + raw JSON 解析，失败如实降级，不回落 demo 数据）。
  - 编排：`engine.go`（`Scanner.Run`：OpenSCA → 依赖文档注入 → 规则 → 18 个阶段 `engine_coverage` → 去重 → 反推组件 → 严重程度归一 → 重评分 → 报告 JSON/SBOM；未迁入阶段配置后如实 `ran=false` + 原因）。
- **CLI**：`cmd/opensca-scanner`（`scan <path>`，支持 `--format/--output-dir/--trivy-path/--semgrep-path/--osvscanner-path/--zizmor-path/--engines/--dedup-strategy/--json-stdout` 等）。
- **Golden 对比**：`internal/scan/testdata/`（夹具 + `gen_golden.py` + `golden_expected.json`）；`TestGolden_PythonParity` 用假引擎二进制端到端跑 Go 扫描，与 Python `JSONRenderer.render_to_dict` 逐字段对比（忽略 `scan_time`/`detector_status`）：**7 组件 / 29 发现 / 75.1 High 完全一致**。
- 验证：`go vet ./...`、`go test ./...`、`go test -race ./...` 全绿；linux/amd64 静态二进制 `opensca-scanner` 2.58MB。

---

## Phase 2b-1：对象存储 + ScanRunner + Runner 接线（已完成）

- **`internal/artifacts`**：对象存储（对应 `service/artifacts.py`）——`LocalStore`（`OPENSCA_ARTIFACTS_DIR`）与 `MinioStore`（S3 兼容，纯 stdlib AWS SigV4；`MINIO_ENDPOINT/ACCESS_KEY/SECRET_KEY/BUCKET/SECURE/REGION`），`DownloadFile` / `UploadFile` / `UploadDirectory`，路径穿越防护。
- **`internal/scanjob`**：
  - `paths.go`：等价 `scan_guard` 路径白名单（`OPENSCA_TOOL_ROOTS` / `OPENSCA_INPUT_ROOTS` / `OPENSCA_MODULE_ROOTS`，工具必须为可执行文件；`semgrep_config` 拒绝远程 URL）。
  - `scan_runner.go`：`ScanRunner` 实现 `scanjob.Runner`——
    - 输入：`repo_url` 优先（SSRF 护栏 + `git clone` 浅克隆/完整克隆兜底；令牌经 `GIT_CONFIG_*` 环境变量注入，非 https 不注入）；否则 `input_object_key`（对象存储下载；`zip/jar/war`、`tar/tar.gz/tgz/gz` 安全解包：路径穿越与符号链接成员拒绝、解压为空报错、单顶层目录下沉；`.7z` 尚未迁入 → 明确报错；≥64MB 未知格式拒绝）；两者皆空 → 拒绝扫描空目录。
    - 扫描：按请求构造 `scan.Config`（引擎路径/开关、`enabled_engines` 校验、规则开关、去重策略、`vex_document`、`OPEN_SCA_CLI_PATH`）。
    - 输出：写出 `report.json`（完整明细，Spring 入库读取）与 `result.json`（摘要），先上传 `<prefix>/result.json` 再上传整个输出目录；summary 含 `overall_score/overall_level/total_components/total_findings/engine_coverage`（`[]StageSummary`，供 Spring 复测门禁 `summary.engine_coverage` 消费）。
- **报告格式**：`json`（始终生成 report.json）、`cyclonedx` 由 Go 自渲染；`html` / `pdf` 调用 `opensca-doc` sidecar 的 `POST /api/internal/reports/render`（Phase 2b-4，内部 Report 模型形态赋值），渲染文件命名与 Python 一致（`<stem>_html.html` / `<stem>_pdf.pdf`）并随目录上传；sidecar 返回 failures / 缺格式 / 非 2xx 均使任务失败（不静默缺格式）。
- **未迁入能力 fail-fast**（不静默忽略）：生效的 `enable_ai` / `enable_llm`、`custom_rules_path`（`enable_compliance`、`enable_summary` 已分别在 Phase 2b-6/2b-7 迁入）。
- 阶段语义补齐（Phase 2b-3 后已落地）：`enable_secret_scan` / `enable_provenance_check` / `enable_misconfig_check` / `enable_cicd_check` / `enable_container_check` / `enable_lifecycle_check` / `enable_iast` / `enable_fuzzing` 与 `jelly_path` 均已真实执行或如实降级；`enable_activity_check` 仍如实报未迁入；`cn_vuln_db` 已支持 SQLite（不可用时 JSON 兜底）。
- **接线**：`cmd/opensca-go` 按 `OPENSCA_GO_RUNNER=scan` 构造 `ScanRunner`（对象存储 `artifacts.FromEnv()`）并注入 `httpapi.New`；默认仍为 `UnavailableRunner`。
- 验证：`internal/artifacts`（Local/MinIO 往返与 SigV4 头断言）、`internal/scanjob`（路径白名单、zip 端到端 7 组件/29 发现/75.1 High、zip-slip/7z/缺输入/SSRF/fail-fast、`enabled_engines` 过滤、git 凭据注入、tar/zip 安全解包、sidecar HTML/PDF 渲染与失败上抛）全部通过；`go vet ./...`、`go test ./...`、`go test -race` 全绿。
- **Phase 2b-4（报告渲染接线）**：`InternalReportJSON`（`internal/scan/report_model.go`）输出与 Python `Report` 模型同形的负载（经真实 Python `Report(**payload)` 与 `render_standard_report` 验证：7 组件/29 发现/75.1 High，HTML 1.19MB 自包含且包含组件与发现）；`ScanRunner.renderReports` 调用 sidecar、写入输出目录并随目录上传。

---

## Phase 2b-2：ThreatIntel（KEV/EPSS）+ VEX 消费（已完成）

- **`internal/scan/threatintel.go`**：从 `$OPENSCA_LIBPACK_ROOT/platform/{kev.json,epss-top.json}` 加载情报；`ApplyPriority`（KEV → `max(base,92)`；EPSS ≥0.5/+10、≥0.1/+5、≥0.02/+2；上限 100）与 `ExtractCVE`（`extra_data.cve_id/cve/vulnerability_id` → `rule_id`）；评分时在可达性折扣之后应用，标注 `kev/epss/epss_percentile/epss_boost` 写入 `extra_data`。
- **`internal/scan/vex.go`**：CycloneDX-VEX / OpenVEX 解析与 `ApplyVEXToFindings`（`not_affected→false_positive`、`resolved/resolved_with_pedigree/fixed→closed`、`affected/exploitable/in_triage/under_investigation→open` + `extra_data.vex` 标注；产品 `products` 与组件 `purl` 收窄）；`Scanner.Run` 在重评分前应用（`Config.VEXDocument`，可由请求 `vex_document` 传入；加载失败记降级不中断扫描）。
- **CLI/请求**：`opensca-scanner --vex <path|json> --libpack <dir>`；`ScanRunner` 透传 `vex_document`。
- 验证：KEV/EPSS 加价与标注、`ExtractCVE`、VEX 两种格式解析/应用/收窄、VEX 豁免不计分、引擎流水线中 VEX 生效与组件发现同步、无效 VEX 降级；golden 对比保持 7/29/75.1 不变。

---

## Phase 2b-3：引擎与规则补齐（已完成）

- **引擎**（`engines_extra.go`、`iast_fuzzing.go`）：
  - `secret`：内置 4 条正则（AWS Key / 私钥 / GitHub Token / 通用 API Key），按忽略目录与后缀遍历，行号定位；
  - `provenance`：来源证明/签名元数据检查（缺失 `PROVENANCE-MISSING`、非法 JSON `PROVENANCE-INVALID`、缺 subject `PROVENANCE-SUBJECT-MISSING`）；
  - `misconfig`：`HasIACFiles` 预检（Dockerfile/Containerfile/*.dockerfile/.tf/.tfvars/docker-compose/K8s YAML）→ `trivy config --format json` → `misconfig.<ID>` Finding（无 IaC 文件/trivy 不可用如实跳过）；
  - `jelly`：`--vulnerabilities/--matches-file/--timeout/--ignore-dependencies` 调用 + matches-file 解析（空/坏输出记降级），按 `file_name` 关联组件路径；
  - `iast` / `fuzzing`：外部报告 JSON（顶层数组或 `findings` 键）优先；无报告时退化为内置启发式（IAST `debug=true`/`flask_debug`；Fuzzing fuzz 入口/语料/依赖清单检查）并记降级。
- **规则**（`license_compat.go`、`container_rule.go`、`lifecycle_rule.go`、`cnvuln_sqlite.go`）：
  - `LICENSE_COMPAT_001`：兼容性矩阵 + `_normalize_spdx`（含 Python 回退顺序）+ 按严重度去重，恒启用（位于 LicenseCheck 之前）；
  - `CONTAINER-CONFIG-001`：10 项 CIS Docker 检查（`enable_container_check`；无 Dockerfile 路径时 `containerCheck` 阶段报「未发现容器配置文件」）；
  - `LIFECYCLE-001`：内置 22 条 EOL 表 + `rules_dir/eol-db.json` 覆盖（空数组不回落）+ `0.x` 早期版本提示（`enable_lifecycle_check`，priority 45）；
  - 国内漏洞库 **SQLite 优先**：`OPENSCA_CN_VULN_DB` / 请求 `cn_vuln_db` / `rules_dir/vulndb.sqlite`（`modernc.org/sqlite`，`cn_vuln` 同表结构），不可用时 JSON 兜底；`dataReadiness` 增 `cn_vuln_sqlite`，`cnVuln` 覆盖 note 含「库 N 条（SQLite：…）」。
- 验证：`go vet ./...`、`go test -count=1 ./...` 全绿；golden 对比保持 7 组件/29 发现/75.1 High；规则/引擎单测与 Python 行为逐项比对（许可证矩阵/描述、容器检查项、生命周期描述逐字一致）。

---

## Phase 2b-4：HTML/PDF 报告渲染接线（已完成）

- `internal/scan/report_model.go`：`InternalReportJSON(report)` 输出 Python `Report` 内部模型形态（`enhanced_components`/`all_findings`/`sbom_entries`/`dimension_scores`/`engine_coverage`…），供 sidecar 渲染端点 `Report(**report)` 还原（JSONRenderer 的 `components/findings` 形态无法被还原）。
- `internal/scanjob/report_render.go`：`ScanRunner.renderReports` 调用 `POST {OPENSCA_DOC_URL}/api/internal/reports/render`（`X-Internal-Token`；`ScanRunner.DocURL/InternalToken` 缺省读环境变量，默认 `http://opensca-doc:8000`），把返回的 base64 文件写入输出目录 `<stem>_html.html` / `<stem>_pdf.pdf` 并随目录上传；sidecar `failures` / 缺格式 / 非 2xx 均返回错误（不上传半套产物）。
- 契约验证：用 Go 生成的负载在 Python venv 中执行 `Report(**payload["report"])` 与 `render_standard_report`，结果为 7 组件 / 29 发现 / 75.1 High，HTML 1.19MB 自包含且包含组件与发现内容。
- 仍需：DOCX/组合报告/客户报告由 `opensca-doc` 承担（D-1）；切流需部署 `opensca-doc` 并保证 `OPENSCA_DOC_URL`/`OPENSCA_INTERNAL_TOKEN` 一致。

---

## Phase 2b-5：许可证补全（本地 LICENSE / 快照 / 注册表）（已完成）

- `internal/scan/licenseresolver.go`（对齐 `core/license_resolver.py`）：
  - 取数优先级：**离线快照**（`OPENSCA_LICENSE_SNAPSHOT` 或 `$OPENSCA_LIBPACK_ROOT/license-snapshot.json`，支持 dict/list 两种写法）→ **本地 LICENSE 证据**（仅 `node_modules/<name>/LICENSE*`，不拿项目根 LICENSE 冒充）→ **在线注册表**（npm `license/licenses`、PyPI `info.license` + classifiers、Maven POM → 父 POM → jar 内 `META-INF/LICENSE*` 兜底；`OPENSCA_NPM_REGISTRY`/`OPENSCA_PYPI_MIRROR`/`OPENSCA_MAVEN_MIRROR` 可指向内网镜像）；
  - `OPENSCA_NETWORK_MODE=offline` 且未配内网镜像时跳过注册表并统计 `skipped_offline`；单次扫描注册表查询上限 60（超出计 `skipped_due_to_cap`，不静默截断）；
  - 已有许可证的组件不改；回填 `license_name`/`license_spdx_id` 与 `raw_metadata.license_source`。
- 引擎接入：规则执行前对 `openscaResult.Components` 补全（许可证规则可见），组件反推后再次补全（对应 Python 4b-3）；`detector_status.licenseStats` 输出 `{resolved, skipped_due_to_cap, skipped_offline}`；离线跳过时登记 `license` 降级项。
- 测试：SPDX 归一化、本地 LICENSE 识别、快照两种形态、npm/PyPI/Maven（含父 POM 与 jar 兜底）mock 注册表、离线跳过/上限/缓存、增强组件补全；`ScanRunner` 端到端验证 zip 内 `node_modules/left-pad/LICENSE(MIT)` 在规则前生效（left-pad 不再报未声明，28 条发现）。

---

## Phase 2b-6：等保 2.0 合规检查（compliance_results）（已完成）

- `internal/scan/compliance.go` + `compliance_baselines.json`（`go:embed`，从 Python `core/compliance/compliance_baselines.json` 原样复制；Python 更新基线时同步，INV-7）：
  - 四种基线：`dengbao_general`（71 项，默认）、`dbll_v2`（6 项）、`financial_2024`（8 项）、`basic`（5 项）；未知/空基线回退 `dengbao_general`；
  - 匹配口径与 Python `ComplianceChecker.check` 一致：`_finding_tags`（rule_id 按 `-` 取前缀并按 `_` 拆分、`extra_data.source` 大写并 `-`→`_`/去 `-` 双写）、`matched_rules` 保基线顺序、状态判定（critical/high 关联发现 → 不符合；有关联发现且有命中 → 部分符合；否则未覆盖）、中文严重度标签；
  - `enable_compliance` 启用时 `Scanner.Run` 写入 `report.compliance_results`；未启用为 `null`。
- `ScanRunner` 不再对 `enable_compliance` fail-fast，透传开关；`report.json` 携带 `compliance_results`。
- 验证：golden 夹具上与 Python `ComplianceChecker` 结果逐项一致（dengbao_general：不符合 6 / 部分符合 2 / 未覆盖 63）；单测覆盖四种基线、状态判定、OSV source 标签、未知基线回退、中文严重度与引擎/ScanRunner 接入。

---

## Phase 2b-7：执行摘要（executive_summary）（已完成）

- `internal/scan/summary.go`（对齐 Python `core/nlp/summarizer.py` 模板路径；Python ScanEngine 不加载模型/LLM → 始终走模板）：
  - `GenerateExecutiveSummary(report, topN=3)`：按 `extra_data.base_score` 降序稳定排序（可达性为 true 时 `min(100, score×1.2)`）；输出 `summary / promptVersion(v2) / summarySource(template) / top_risks[{id,component,severity,score,reachable}] / recommendations[{priority(P0≥85 否则 P1), component, issue(≤100 字), suggestion, reachable}]`；
  - 模板摘要文案与 Python 逐字一致（组件数/发现数/评分/中文等级/可达提示/P0→P1→P2）；
  - `SummarizeFinding` 单词条模板摘要（vulnerability/malicious/license/code_quality/默认）与 `checkReachabilityFromExtra`（depreach reachability / osv is_called）一并移植。
- `enable_summary` 启用时 `Scanner.Run` 写入 `report.executive_summary`（未启用为 `null`）；`ScanRunner` 不再 fail-fast，透传开关。
- 验证：golden 夹具上与 Python `RiskSummarizer.generate_executive_summary` 输出逐字段一致（summary 文案、top_risks 3 项、recommendations 3 项）；单测覆盖可达性提取、模板摘要、可达加权与 P0 优先级、topN、空报告、引擎与 ScanRunner 接入。

### Phase 2b 剩余待办

1. **DepReach**：`opensca-ai` sidecar 适配端点（D-3）；**DAST**（nuclei/docker）与 **code_clone**（scancode）引擎；**Activity**（GitHub API/快照）与 **AI 恶意包**规则；**自定义规则目录**（当前 fail-fast）。
2. **队列**：当前 Go `httpapi` 为进程内注册表 + goroutine，已与 Python `/internal/scanner`（`_REGISTRY` + FastAPI BackgroundTasks）语义一致；Redis 队列 worker/beat 属多副本扩展（D-5），非切流阻断项。
3. **报告渲染**：HTML/PDF 已通过 `opensca-doc` sidecar 渲染（Phase 2b-4）；DOCX/组合报告/客户报告仍由 `opensca-doc` 承担（D-1）。切流时必须部署 `opensca-doc`（`OPENSCA_DOC_URL` 可达且与 Go 共用 `OPENSCA_INTERNAL_TOKEN`）；Spring 默认 `formats=json,html,cyclonedx` 已可直接走 Go 扫描器。

> 切流说明：`OPENSCA_GO_RUNNER=scan` 为 opt-in；默认 `formats=json,html,cyclonedx` 现可完整走 Go 扫描器（含对象存储读写、sidecar HTML/PDF 渲染与回调）；未迁入的 AI/LLM、自定义规则仍 fail-fast（合规检查、执行摘要已迁入）。

---

## Phase 3a：切流准备（legacy 反代 + 配置导入 + compose 叠加 + 灰度对比）

已确认的切流前决策：**关闭全局 AI/LLM**、**禁用 DepReach**（`SCANNER_DEPREACH_PATH=""`）。

- **legacy 反代（绞杀者过渡）**：`OPENSCA_LEGACY_SCANNER_URL`（如 `http://api:8000`）配置后，Go 命中不到自有路由/sidecar 前缀的 `/api/**`（`/api/rulehub/*`、`/api/fix/*`、`/api/intel/*`、`/api/internal/graph/*` 等）原样反代到旧 Python 扫描服务（路径/查询串/请求体保持，注入 `X-Internal-Token`，fail-closed 需内部凭据）；空值时未匹配 `/api/**` 为 404。
- **配置导入 + 关闭 AI**：`opensca-go import-config --url http://api:8000 --token ... --out /app/data/system_config.json --disable-ai`（`internal/configstore.ImportFromURL`）——从旧 `/api/internal/system/config` 读取系统配置（合并默认值后的扁平字典）原子写入 Go 配置，并强制 `ai_enabled=false` / `llm_enabled=false`，其余键（模型路径、自定义规则目录登记等）原样保留。
- **切流叠加文件**：`opensca/docker-compose.go.yml`（与 `docker-compose.yml` 叠加使用）
  - 新增 `opensca-go`（`go/Dockerfile.cutover`：在既有 `opensca-scanner` 镜像上叠加 Go 二进制，外部引擎/规则/挂载不变；`OPENSCA_GO_RUNNER=scan`、MinIO、legacy 反代、doc sidecar 均配好）；
  - 新增 `opensca-doc`（过渡期复用 `opensca-scanner` 镜像，Phase 3b 换精简 doc 镜像）；
  - 覆盖 `spring-api`：`SCANNER_BASE_URL/BUSINESS_URL/GRAPH_URL` → `opensca-go:8000`、`SCANNER_DEPREACH_PATH: ""`；旧 `api/worker/beat` 保留为 legacy 目标与回滚实例。
- **灰度对比脚本**：`scripts/ops/compare_go_python_reports.py`——对比两份 `report.json`（summary / 维度分 / findings 去重键+位置 / severity 分布 / 组件风险分与许可证）及可选回调 summary 的 `engine_coverage`；退出码 0/1，支持 `--strict-text`、`--json`。
- **Runbook**：`.project/specs/go-migration/cutover-runbook.md`（前置条件 → 构建 → 配置导入/关 AI → 切 Spring → 冒烟 → 灰度对比 → 回滚 → 已知限制）。
- 本地/离线构建：`go/Dockerfile.cutover.prebuilt`（宿主交叉编译 `build/linux/opensca-go`、`build/linux/opensca-scanner` 后叠加 `opensca-scanner:latest`，避免 Docker Hub 拉不到 `golang:1.22`；有网 CI 可用 `GO_CUTOVER_DOCKERFILE=Dockerfile.cutover`）。
- 回调早到竞争：`httpapi.notifyCallback` 对 404（Spring `createTask` 事务未提交、任务尚不可见）做有界退避重试（250ms/500ms/1s/1.5s），其余非 2xx 仍只告警不重试。
- 验证：`docker compose -f docker-compose.yml -f docker-compose.go.yml config -q` 通过且 Spring 覆盖变量解析正确；`go vet ./...`、`go test -count=1 ./...` 全绿；对比脚本在 golden 报告自比（exit 0）与构造差异样本（exit 1，逐项列出差异）均验证通过；本地 Docker 栈已实切并通过探烟（详见 `cutover-runbook.md` §10）。

---

## Phase 3b：高优先级问题修复（报告渲染 / 精简 doc 镜像 / 在途任务恢复 / 回调超时）

- **空白报告修复（P1）**：`opensca_scanner/service/routers/internal_report_render.py` 的 `_parse_report` 兼容 JSONRenderer 形态的 `report.json`（`schemaVersion/summary/components/findings/sbom/dimension_scores`）——此前 Go 直接把 `report.json` 传给 `/api/internal/reports/render`，`Report(**raw)` 忽略未知字段导致组件/发现全空、HTML/PDF 渲染空白。现在经 `_looks_like_renderer_report` → `_finding_from_renderer` → `_report_from_renderer_dict` 转换后渲染；Spring 生成报告链路产出与扫描结果一致的组件/发现/评分。
- **精简 doc sidecar 镜像（Phase 3b）**：新增 `opensca/Dockerfile.doc` + `opensca_scanner/service/doc_sidecar_app.py`（仅挂载 `internal_report_render`、`internal_composite`、`internal_customer`、`internal_checklist` + `/api/health`，不加载扫描引擎/AI/Copilot/RuleHub）。镜像基于 `python:3.13-slim`，只装 `fastapi/uvicorn/pydantic/PyYAML/jinja2/python-multipart/python-docx/docxtpl/lxml/playwright`（版本由 `constraints.txt` 锁定），Chromium 从 `opensca-scanner` 镜像的 `/opt/ms-playwright` 复用；`docker-compose.go.yml` 中 `opensca-doc` 改为 `build: Dockerfile.doc` + `image: opensca-doc:${DOC_TAG:-cutover}`，启动入口 `opensca_scanner.service.doc_sidecar_app:app`。镜像体积 **4.39GB → 2.35GB**（-46%）；实测 HTTP 渲染 HTML/JSON/PDF 全成功（PDF 595KB，`%PDF-`）。
- **回调默认超时 10s → 30s**：`internal/config` 默认 `OPENSCA_GO_CALLBACK_TIMEOUT=30s`（大项目入库/复测比对耗时较长）。
- **任务持久化（在途任务恢复）**：`internal/tasks/store.go`（SQLite，`modernc.org/sqlite`，表 `scan_tasks`，`OPENSCA_GO_TASK_DB`）+ `NewRegistryWithStore`/`ResumableIDs`/`Close`；`httpapi.New` 启动时加载并把未完成任务重新 `go s.executeTask(id)`；`cmd/opensca-go` 退出时 `server.Close()`；`docker-compose.go.yml` 为 `opensca-go` 设置 `OPENSCA_GO_TASK_DB=/app/data/opensca_go_tasks.db`。测试：`internal/tasks/store_test.go`、`internal/httpapi/resume_test.go`。持久化安全：库文件创建权限 `0600`；请求凭据字段（`llm_api_key`/`*_api_key`/`token`/`secret`/`password`）落盘前清空（重启恢复时 AI/LLM 为关闭状态，不需要密钥；`input_object_key`/`output_prefix` 等业务字段保留）；SQLite `SetMaxOpenConns(1)` 串行化写入避免 `SQLITE_BUSY`。

---

## Phase 3c：未迁移能力与配置缺口补齐

### 新增/修复

- **opensca-ai sidecar**：新增 `opensca_scanner/service/ai_sidecar_app.py`（挂载 `internal_ai`、`internal_remediation`、`internal_copilot`、`internal_models`、`internal_depreach` + `/api/health`）与 `opensca/Dockerfile.ai`（`python:3.13-slim`，只装 AI/模型管理/DepReach 依赖，1.12GB；`depreach==0.2.0`）。`docker-compose.go.yml` 新增 `opensca-ai` 服务并挂载 `opensca-data`/`appthreat-data`/模型目录；修复 `OPENSCA_AI_URL` 指向不存在服务导致 AI/Copilot/模型管理反代 502 的配置缺口。切流口径不变：全局 `ai_enabled=false` / `llm_enabled=false`，未配置模型/LLM 时 fail-closed（`/api/internal/copilot/status` 返回 `enabled=false`，`/api/internal/ai/remediation` 返回 503 可读原因）。
- **系统配置单一事实源**：新增 `opensca_scanner/service/runtime_config.py`。AI sidecar 设置 `OPENSCA_SYSTEM_CONFIG_FILE=/app/data/system_config.json`：`llm_gateway.llm_settings()` 读 Go 配置（不再依赖 `fastapi_app` 与旧 Python `scan_results.json`，避免旧配置里 `ai_enabled/llm_enabled=true` 在 Go 关闭 AI 后泄漏生效）；`internal_models` 启用模型产物时原子写回 Go 配置 JSON。未设置该环境变量时保持旧 api/worker 行为不变。
- **DepReach 迁移（sidecar 适配，D-3）**：`opensca-ai` 新增 `POST /api/internal/depreach/scan`（`internal_depreach.py` + `depreach_bridge.py` 子进程隔离：临时 CWD、stdout 重定向、超时终止、`skipped_reason` 降级语义）；Go `internal/scanjob/depreach_client.go` 调用 sidecar，`internal/scan/engine.go` 的 `depreach` 阶段真实执行并合并（含按组件名挂载、与 trivy/osv 同 CVE 标准去重）；compose 补 `appthreat-data:/app/.local/share`（VDB）与 `OPENSCA_GO_SCAN_WORK_ROOT=/app/data/scan-work`，并恢复 Spring `SCANNER_DEPREACH_PATH`（`-` 插值：`.env` 缺省取默认模块目录，显式空值可关闭）。
- **自定义规则目录（`custom_rules_path`）**：新增 `internal/scan/custom_rules.go`（YAML/JSON 解析，依赖 `gopkg.in/yaml.v3`；支持 component_name/vendor/language/license × exact/contains/prefix/suffix/regex、模板变量、默认值与坏文件跳过）；与内置规则按 priority 升序稳定合并（同优先级内置在前）；不再 fail-fast。compose 为 `opensca-go` 挂载 `./data/custom-rules:/app/data/custom-rules`。
- **配置对齐**：`opensca-go` 补挂 `appthreat-data`、`./data/custom-rules`、模型目录，新增 `SEMGREP_ENABLE_VERSION_CHECK=0`、`OPENSCA_GO_SCAN_WORK_ROOT`；`cmd/opensca-go/main.go` 注入 `WorkRoot`/`AIURL`。

### 仍未迁入（本阶段明确保留，已在 runbook 登记）

- DAST / code_clone（scancode）：Python 侧依赖 nuclei/scancode 及额外环境，当前镜像未预置且默认关闭；启用时 Go 侧如实 `ran=false` 并给出原因。
- ActivityScoreRule：依赖 `activity-snapshot.json`（当前 libpack 未产出）或 `GITHUB_TOKEN`；启用时仍如实跳过。
- AI 恶意包检测 / LLM 版本区间抽取（扫描期 `enable_ai`/`enable_llm`）：切流决策保持全局关闭，Go 仍 fail-fast；UI 侧 AI 误报分析/Copilot/模型管理已由 `opensca-ai` 恢复。
- legacy 反代端点（rulehub/fix/intel/graph/compliance 等）与 Celery 非扫描任务（worker/beat/training-worker）、Redis 队列多副本：仍由旧栈承接。

---

## Phase 3d：按优先级补齐 4 项遗留（AI 扫描 / ActivityScore / code_clone+DAST / 高频 legacy 端点）

- **扫描期 AI（opensca-ai sidecar）**：新增 `POST /api/internal/ai/malicious`（批量 `AIMaliciousRule`，返回 Python Finding + `detector_status`）与 `POST /api/internal/ai/version-ranges`（正则优先，低置信度且启用 LLM 时回退 `LLMExtractor`，保留 `OPENSCA_LLM_EGRESS` 出口门禁与 SQLite 缓存）；Go `ScanRunner` 经 `ai_client.go` 调用，`AIMaliciousRule` 按 priority=25 汇入规则步骤，版本区间回填到 `Vulnerability.AffectedVersion`；不再 fail-fast。模型/LLM 不可用时写入 `detector_status["AI_MALICIOUS"]` + `degradations`，不中断扫描。
- **ActivityScoreRule + 快照供给**：新增 `internal/scan/activity.go`（仓库解析/评分/快照加载/内置兜底，与 Python 语义一致）与 `activity_snapshot.go`；新增命令 `opensca-go refresh-activity`（GitHub REST API → `activity-snapshot.json`，支持 `GITHUB_TOKEN`；单仓失败跳过、连续 5 次失败提前停）。`activityCheck` 阶段无数据源时如实跳过。
- **code_clone（Go MinHash）**：新增 `internal/scan/code_clone.go`（512KB/800 文件闸门、配置类文件默认排除、64 维 MinHash、指纹库比对 + LSH 分带项目内克隆、`MergeCodeCloneFindings`）；不再返回“尚未迁入”。
- **DAST（Nuclei CLI）**：新增 `internal/scan/dast.go`（`-j` JSONL/JSON 数组解析与归一化、本地 CLI 执行、超时）；阶段执行前用 `guard.ValidateOutboundURL` + `OPENSCA_ALLOWED_OUTBOUND_HOSTS` 做目标地址出站校验；镜像未预置 nuclei 时如实返回 `DAST 工具不可用`。
- **高频 legacy 端点迁入 Go**：`GET /api/compliance/baselines`、`GET /api/compliance/controls`、`POST /api/compliance/check-findings`、`GET /api/license/spdx-ids`、`GET /api/intel/state`、`GET /api/rulehub/status`（`internal/httpapi/legacy_routes.go` + `scan/compliance_api.go`），响应形状与 Python 对齐；其余 legacy 端点继续反代旧 api。
- **Celery 任务**：`refresh-activity` 替代旧 `libpack_refresh` 的 activity 段；其余任务（intel_collect / rulehub_update / detection_quality / scan_registries / training）仍由旧 worker/beat 承接（按使用频率后续逐个迁）；Redis 多副本队列与旧栈下线仍按计划延后。

### Phase 3e：建议的 5 项风险处置

1. **配置与凭据安全**：`configstore` 原子写与 `runtime_config` 写系统配置统一 `0600`；新增 `opensca-go disable-legacy-ai --scan-results <path>` 清理旧 `scan_results.json` 的 `ai_enabled/llm_enabled=true` 与 `llm_api_key`（本次已实跑：`legacy ai False / llm False / key_len 0`，并重启旧 api/worker/beat 重载）；Go legacy 反代明确禁用 `/api/ai/*`（403，内部 AI 走 `/api/internal/ai/*`）。
2. **运行前提**：compose 透传 `GITHUB_TOKEN`，Go 内置 activity 定时刷新（`OPENSCA_GO_ACTIVITY_REFRESH_INTERVAL` 默认 24h，启动即检查缺失/过期）；`opensca-go` 镜像通过可选 `build/linux/nuclei` 打入 Nuclei v3.11.1（4.61GB），`OPENSCA_DAST_PATH` 默认 `/usr/local/bin/nuclei`（仍受目标出站校验与 `dast_url` 触发）。本地无 `GITHUB_TOKEN`，匿名 GitHub 仍限流（启动日志明确失败并按周期重试）。
3. **合规大请求体**：`/api/compliance/check-findings` 单独放宽到 64MB（全局 8MB 不变），单测验证 9MB 请求 200；仍保留 10,000 条 finding 上限。
4. **任务恢复健壮性**：恢复前从 Go `system_config.json` 回填被脱敏的 `llm_api_key/llm_endpoint/ai_model_path`（不写回 SQLite）；启动清理过期 `opensca-scan-go-*` 工作目录；Spring `applyCallback` 终态幂等保护扩展为忽略所有终态重复/乱序回调（含重复 COMPLETED）。
5. **legacy/Celery 迁移推进**：新增 `GET/POST /api/intel/sources` 迁入 Go（7 个情报源状态）；activity 刷新由 Go 定时任务承接。剩余 legacy（`/intel/collect`、`/rulehub/update`、`/binary/upload`、`/vex/*`、graph）与 Celery 任务（intel_collect/rulehub_update/detection_quality/scan_registries/training）、Redis 多副本仍按频率后续迁移。

### Phase 3f：继续迁移（供应链拓扑图）

- `POST /api/internal/graph/supply-chain` 从旧 Python `core/analysis/supply_chain_graph.py` 移植到 Go（`internal/httpapi/supply_chain_graph.go`）：建图（components/binary_components/dependencies/findings/severity_weights）、节点评分、Kahn 深度/环统计、最高累计风险关键路径与摘要；响应 `nodes/edges/criticalPath/stats/summary` 与 Python 一致。
- Spring `SCANNER_GRAPH_URL` 现在直接由 `opensca-go` 处理，不再反代旧 api；单测 `TestSupplyChainGraphMigrated` 与实机请求（2 节点/1 边/criticalPath `app@1.0.0 → lib@2.0.0`）通过。
- 剩余 legacy：`/api/intel/collect`、`/api/rulehub/update`、`/api/binary/upload`；Celery 非扫描任务与 Redis 多副本、旧栈下线仍后续推进。

### Phase 3g：legacy 迁移运营支撑 + DAST 模板

- 新增 `GET /api/internal/scanner/legacy-usage`（内部凭据保护）：按 `method+path` 统计 legacy 反代命中次数，按次数降序返回，供后续按真实使用频率决定剩余端点迁移优先级（`server.go` 记录、`legacy_routes.go` 暴露）。
- DAST 基础模板 `go/nuclei-templates/http-security-headers.yaml`（缺失常见安全响应头，medium）随 `opensca-go` 镜像打入 `/opt/nuclei-templates`；compose `OPENSCA_DAST_TEMPLATES_DIR` 默认 `/opt/nuclei-templates`；`nuclei -validate -t /opt/nuclei-templates` 验证通过。

### Phase 3h：RuleHub 更新端点与定时任务迁入 Go

- 新增 `internal/rulehubupdate`（状态文件 `DATA_DIR/rulehub/last-update.json`、并发防重入、子进程执行 `python3 -m rulehub_client update ... --json`、超时/失败状态、`channelResults` 解析）与 `POST /api/rulehub/update`（支持 query/body `channels/force`；运行中 409）。
- `opensca-go` 增加 `startRulehubUpdater` 定时器（`OPENSCA_GO_RULEHUB_UPDATE_INTERVAL` 默认 2h，`0` 关闭）；compose 为 `opensca-go` 挂 `libpack`（rw）与 `./rulehub:/opt/rulehub:ro`，并为旧 `worker`/`beat` 设置 `OPENSCA_GO_OWNS_RULEHUB_UPDATE=1`（`rulehub_update_task` 直接跳过，避免与 Go 重复更新）。
- 实测：容器内 `POST /api/rulehub/update` → 200 `{status:running, executor:go}`；状态文件最终 `status=done, ok=true, exit_code=0, channelResults=5`；`opensca-go`/`worker`/`beat` healthy。
- 剩余 legacy：`/api/intel/collect`、`/api/binary/upload`；Celery：`intel_collect / detection_quality / scan_registries / training`；Redis 多副本与旧栈下线。

### Phase 3i：检测质量自检（detection_quality）迁入 Go

- 新增 `internal/quality`（移植 Python `detection_quality.py` + `typosquat.py`：恶意库直配、热门包名编辑距离相似度、precision/recall/F1/误报率、未命中/误报样例 JSON + Markdown）与命令 `opensca-go detection-quality --dataset --libpack --out`（默认取 `/app/datasets/malicious-package/real-dataset-*.json` 最新一份）。
- `opensca-go` 增加 `startQualityChecker` 定时任务（`OPENSCA_GO_QUALITY_CHECK_INTERVAL` 默认 168h，启动即执行一次；产物 `/app/data/quality/detection-quality-<stamp>.json` 与 `detection-quality-latest.md`）；旧 `worker`/`beat` 设 `OPENSCA_GO_OWNS_DETECTION_QUALITY=1`，`detection_quality_task` 直接跳过。
- compose 为 `opensca-go` 挂载 `./datasets:/app/datasets:ro` 并设置 `OPENSCA_QUALITY_OUT_DIR=/app/data/quality`。
- 实测（真实数据集 1868 样本）：`tp=11, fp=9, tn=1260, fn=588`，Precision 0.55 / Recall 0.0184 / F1 0.0355 / FPR 0.0071；`malicious_db_hits=0, typosquat_hits=20`；`opensca-go`/`worker`/`beat` healthy。

### Phase 3j：情报采集入口/调度迁入 Go（过渡：Python 桥接）

- 新增 `POST /api/intel/collect`（Go 入口，内部凭据；并发调用返回 409）与 `internal/intelcollect`（调用 `python3 -m opensca_scanner.service.intel_bridge`，超时/错误可读，结果 JSON 仅走临时文件）；新增 `opensca_scanner/service/intel_bridge.py`（与旧 Python 端点同口径：从共享 `scan_results.json` 提取组件 → `run_intel_cycle`）。
- `opensca-go` 增加 `startIntelCollector`（`OPENSCA_GO_INTEL_COLLECT_INTERVAL` 默认 6h，`0` 关闭）；旧 `worker`/`beat` 配 `OPENSCA_GO_OWNS_INTEL_COLLECT=1`，`intel_collect_task` 直接跳过；compose 为 `opensca-go` 只读挂载源码（提供 intel_bridge）并设 `OPENSCA_INTEL_COLLECT_TIMEOUT` 默认 900s。
- 实测：容器内 `POST /api/intel/collect` → 200，13.2s，返回 `{new_vulns:0, matches:0, findings_created:0, notifications:0}`；`opensca-go`/`worker`/`beat` healthy，worker 环境 `OPENSCA_GO_OWNS_INTEL_COLLECT=1`。
- 剩余：`/api/binary/upload`；Celery `scan_registries`、`training`；Redis 多副本与旧栈下线；外部前提 `GITHUB_TOKEN` 与 AI 模型运行时。

### Phase 3k：`/api/binary/upload` 迁入 Go（过渡：Python 桥接）

- 新增 `POST /api/binary/upload`（内部凭据）：Go 以流式 multipart 落临时文件（不整包读入内存，500MB 上限），调用 `internal/binaryupload` → `python3 -m opensca_scanner.service.binary_bridge`（复用现有类型检测 / 固件引擎 / OSV 二进制扫描 / L1 指纹归属 / L2 深度判定，编排与旧 `upload_binary` 一致）；错误状态码（400/413/500/504）与响应字段保持一致。
- 新增 `opensca_scanner/service/binary_analyze.py`（共享分析入口，复用 `service/binary.py` 内部实现）与 `binary_bridge.py`；桥接进程内设置 `OPENSCA_REQUIRE_AUTH=false`（不对外提供鉴权，仅避免导入 auth 时缺 JWT 密钥 fail-fast）。
- 实测：容器内上传最小 JAR（314B，project_id=42）→ 200，`type=jar`、`binary_id=bin_...`，返回 `analysis/components_count/attribution/deepScan/project_id/size`；`attribution` 显示 `evaluatedFiles=1/unrecognizedFiles=1/unrecognizedRatio=1`，`deepScan.scannedFiles=1`。
- 剩余：Celery `scan_registries`、`training`；Redis 多副本/旧 api/worker/beat 下线；外部前提 `GITHUB_TOKEN` 与 AI 模型运行时。

### Phase 3l：`scan_registries` 调度迁入 Go + `training` 边界声明

- 新增 `internal/registryscan` 与命令 `opensca-go scan-registries`、`startRegistryScanner`（`OPENSCA_GO_REGISTRY_SCAN_INTERVAL` 默认 24h，`0` 关闭）；执行体过渡期调用 `opensca_scanner.service.registry_scan_bridge`（`get_registry_configs_for_celery` → `scan_registry` → `evaluate_admission`），错误可读、并发防重入。
- 旧 `worker`/`beat` 注入 `OPENSCA_GO_OWNS_SCAN_REGISTRIES=1`，`scan_registries_task` 直接跳过；实测 `opensca-go scan-registries` 返回 `{"count":0,"results":[]}`（当前旧 `service/registry.py` 配置为进程内存态，跨进程任务本就看不到 API 进程的配置；配置持久化/迁移是下一步遗留）。
- **Training 边界声明**：`training-worker`（Celery `queue=training`）明确保留为长期 Python 边界（torch/datasets/训练脚本/数据集卷），不迁 Go；旧 api/worker/beat 下线后仅保留 training-worker（可选 profile）；详见 `.project/specs/go-migration/training-boundary.md`。

### Phase 3m：Redis 多副本任务状态与队列（2026-12-21）

- 新增 `internal/tasks.Backend` 接口与 `RedisRegistry`：任务状态以 JSON 存 Redis（`opensca:go:task:<id>`，更新用 WATCH/Tx 保证终态与进度单调），任务队列使用 Redis Stream `opensca:go:scan:tasks` + 消费组 `opensca-go`（`XREADGROUP` 领取，同组只投递一个副本；`XAUTOCLAIM` 认领崩溃副本滞留消息）。
- 多副本执行：`OPENSCA_GO_REDIS_URL` 非空启用 Redis 模式（`docker-compose.go.yml` 默认 `redis://redis:6379/0`）；每副本 `OPENSCA_GO_REDIS_WORKERS` 个消费协程（默认 2）。执行期间持有 `opensca:go:lease:<task>` 租约（60s TTL、20s 续租），防止长任务被误认领；取消可落在任意副本，执行副本轮询共享状态并在 1s 内终止 Runner；创建/查询/取消均读写共享状态，无需粘性会话。
- 多副本切换：`opensca-go` 不再固定 `container_name`，可 `docker compose ... up -d --no-deps --scale opensca-go=2 opensca-go`；服务名 `opensca-go` 由 Docker DNS 返回全部副本。回滚单副本时显式设置 `OPENSCA_GO_REDIS_URL=`（空）即切回 SQLite `OPENSCA_GO_TASK_DB` 模式。
- 凭据：Redis 中的任务请求与 SQLite 同样脱敏（`llm_api_key` 等清空），执行时从 Go 配置单一事实源回填。
- 验证：Go 单测 `internal/tasks`（含 Redis 集成测试，在容器网络内对真实 Redis 测试库 15 运行通过）、`internal/httpapi`、`internal/config` 通过；本地栈以 `--scale opensca-go=2` 启动两个副本（均 healthy，DNS `opensca-go` 返回两个 IP）；从副本 1 POST 创建任务、副本 2 GET 读到执行结果（failed，缺少输入）、副本 2 POST cancel 返回已结束；Redis Stream 消费组 pending=0、lag=0。
- 剩余：私有仓库配置持久化/迁移、`/api/vex/*` 等 legacy 兜底、旧 `api`/`worker`/`beat` 下线、外部前提 `GITHUB_TOKEN` 与 AI 模型运行时。

### Phase 3n：旧 Python `api` / `worker` / `beat` 下线（2026-12-21）

- 默认切流栈不再启动旧三件套：`docker-compose.go.yml` 为 `api` / `worker` / `beat` 设置 `profiles: ["legacy"]`；仅在显式 `--profile legacy` 时启动，保留为回滚开关。保留独立 `training-worker`（长期 Python 边界）。
- 移除旧依赖：`opensca-go` 不再 `depends_on api`；`spring-api` 通过 `depends_on: !override` 只依赖 mysql/redis/minio/opensca-go/opensca-doc；`web` 只依赖 `spring-api`。
- Go legacy 反代默认关闭：`OPENSCA_LEGACY_SCANNER_URL` 默认空，未迁入的 `/api/**` 直接 404，不再转发旧 api；需要回滚时设置 `OPENSCA_LEGACY_SCANNER_URL=http://api:8000` 并启用 legacy profile。
- 实测：删除运行中的 `opensca-api`、`opensca-worker`、`opensca-beat` 后，默认栈剩余服务（Go 双副本、Spring、doc、ai、training-worker、web、redis、mysql、minio、rulehub）全部 healthy；`legacy-usage` 为空。
  - Spring 经 Go 调用已迁移端点 `/api/compliance/baselines`、`/api/license-policy/spdx-ids`、`/api/system/rulehub/status`、`/api/findings/vex/summary`、`/api/projects` 均 200。
  - 通过 Spring 上传制品创建扫描任务 #153，Go 执行、回调 Spring 入库，终态 `COMPLETED`（trivy 4 条、共 8 条 findings，total_components=2），全程旧 api/worker/beat 不在运行。
- 剩余：私有仓库配置持久化/迁移、`/api/vex/*` 等 legacy 兜底最终清理（当前仅回滚 profile）、外部前提 `GITHUB_TOKEN` 与 AI 模型运行时。

### Phase 3o–3r：Redis 加固、私有仓库持久化、情报 feed、多副本测试与收尾（2026-12-21）

- **Redis 加固（3o）**：`/health` 增加 Redis Ping（不可用返回 503 degraded）；新增 `GetChecked`/`CreateChecked`，任务创建/查询/取消失败返回 503 而非 404/静默失败；worker 读状态失败或任务未到终态时不 ACK（留给租约/空闲超时重认领）。Stream `XADD MAXLEN ~ OPENSCA_GO_REDIS_STREAM_MAXLEN`（默认 10000）；compose Redis 启用 AOF（everysec）、`maxmemory`（默认 512mb，`OPENSCA_REDIS_MAXMEMORY`）与 `noeviction`。
- **私有仓库配置持久化（3p）**：新增 `internal/registrycfg` 与 `GET/POST /api/registries/configs`、`DELETE /api/registries/configs/{id}`（内部凭据，列表脱敏）；配置落共享 `/app/data/registry_configs.json`（0600 原子写），Python `service/registry.py` 同步改为读写同一文件；`opensca-go scan-registries` 可读取真实配置（实测创建配置后 `count=1`，错误为私网地址被 SSRF 护栏拒绝）。
- **情报采集数据源（3p）**：Go 扫描完成写 `$DATA_DIR/intel-components/<business_task_id>.json`（0600，`internal/intelfeed`）；`intel_bridge.py` 优先读取 feed，仅空 feed 时回退 legacy `scan_results.json`。实测 Spring 扫描 #154 完成并生成 feed（2 组件），`POST /api/intel/collect` 读取 feed 返回 `new_vulns=50`。
- **多副本测试与 legacy 清单（3q）**：新增 Redis 并发消费者恰好一次、Stream 裁剪、租约过期接管集成测试；新增 503 语义单测；新增 `.project/specs/go-migration/legacy-call-inventory.md`（仓库内无旧 api 调用，`legacy-usage` 为空）。
- **外部前提与脚本收尾（3r）**：`deploy-containers.ps1` 默认拒绝执行（需显式 `-Legacy`）；`.env.example` 增补 Redis/情报/外部前提项；新增 `.project/specs/go-migration/external-prerequisites.md`（记录当前 `GITHUB_TOKEN`/NVD 未配置、模型目录存在、training-worker 未装 torch/datasets）。
- 验证：`go test`（tasks/httpapi/config/registrycfg/intelfeed）通过；容器网络内 Redis 集成测试通过；Python 语法检查通过；compose config 通过；切流栈全部 healthy。

### Phase 3s：P2 风险修复（2026-12-21）

- **Redis 创建+入队原子化**：新增 `CreateAndEnqueueChecked`（Lua：`SET` 状态 + `ZADD` 索引 + `XADD` 队列），HTTP 创建任务失败不再留下 queued 残留任务；兼容旧路径保留 Enqueue 失败标记 failed。
- **敏感 URL 脱敏**：`sanitizeRequestForStorage` 对 `*_url` 字段移除 `user:password@` userinfo（`repo_url` 等），Redis/SQLite 不再落盘内嵌凭据；私有仓库凭据继续走 `OPENSCA_SCM_TOKEN/OPENSCA_SCM_USERNAME`。实测 Redis 任务记录 `contains_secret=False`，`repo_url=https://example.invalid/r.git`。
- **Redis 暴露面收紧**：compose 切流 overlay 中 `redis` 使用 `ports: !override []`，不再向宿主机发布 6379（仅内部网络可达）；仍保留 AOF/maxmemory/noeviction。
- **多副本验证**：容器网络 Redis 集成测试新增原子创建+入队校验（XLEN 仅 +1、读回任务且脱敏），并发消费者/裁剪/租约过期/503 测试全部通过；线上双副本 POST→GET 跨副本任务流正常，单个任务仅入队一条消息。
- 旧 Python 单文件 compose 头部标注 legacy 回滚说明；外部调用清单/前提文档沿用 Phase 3q/3r。

### Phase 3t：外部前提与 legacy 归档收尾（2026-12-21）

- **活动度匿名降级**：`GITHUB_TOKEN` 未配置时 `startActivityRefresher` 自动把单次抓取仓库数限制为 10（原默认 200，匿名配额仅 60/h），并在启动日志明确提示；配置 token 后恢复全量。新增 `effectiveActivityMaxRepos` 单测。
- **外部前提自动核查**：新增 `scripts/ops/check-external-prerequisites.ps1`（只读、不打印密钥），检查容器健康/旧栈未运行/`GITHUB_TOKEN`/`NVD_API_KEY`/模型目录与 ONNX/ai sidecar 依赖/training-worker 依赖/Redis AOF+内存+暴露面/Go `/health`；`-Strict` 在 WARN 时返回非零。实测：`warnings=4, failures=0`（`GITHUB_TOKEN`、`NVD_API_KEY`、模型无 ONNX、training 缺 torch/datasets）。
- **修正外部前提文档**：实测模型目录仅含 PyTorch/TF/Flax 权重、无 `.onnx`，`opensca-ai` 有 onnxruntime/transformers 但无 torch → 当前 AI 推理不可用（全局 AI 关闭，不阻断扫描）；training-worker 仅 Celery 存活，不等价于训练依赖就绪。
- **legacy 归档计划**：新增 `.project/specs/go-migration/legacy-archive-plan.md`，明确归档前置条件、保留的 `training-worker`/sidecar 边界与后续归档动作；当前继续保留 `--profile legacy` 回滚开关。
- 验证：`go test ./cmd/opensca-go ./internal/tasks ./internal/httpapi` 通过；重建镜像并部署双副本 healthy；启动日志输出匿名限流降级提示；外部前提脚本检查通过（仅 4 个预期告警）。

### Phase 3u：私有仓库剩余端点迁移 + 历史 feed 回填（2026-12-22）

- **私有仓库端点补齐**：
  - `POST /api/registries/test-connection`：Go 实现 Nexus（`/service/rest/v1/status`）/Artifactory（`/artifactory/api/system/ping`）连通性测试，走 `guard.ValidateOutboundURL` SSRF 护栏、禁跟随重定向、支持 `config_id` 复用已保存凭据（不回显）。
  - `POST /api/registries/{config_id}/scan`：校验配置存在/启用，调用 `registry_scan_bridge --config-id` 单配置扫描（并发扫描返回 409，失败 502/超时 504）。
  - `GET /api/registries/{config_id}/history`：读取共享 `registry_scan_history.json`（bridge 每次成功/失败扫描均追加，0600 原子写，最多保留 500 条）。
  - `GET /api/registries/{config_id}/state`：读取 Python `private_registry` 状态文件（`last_scan_time`/`total_scanned`）。
- **历史回填**：新增 `opensca_scanner.service.intel_feed_backfill`（`--scan-results/--out-dir/--overwrite`），把 legacy `scan_results.json` findings 组件转为 `intel-components` feed（0600 原子写、去重）；实际当前卷内 legacy JSON 仅含 `_configs`/`_audit_events`、无历史 findings（回填 0 条），合成样例验证 1 扫描/2 组件正确写出。
- 验证：Go 单测（registry routes 连接测试/禁用扫描/历史/状态/404、registrycfg、registryscan）通过；重建镜像部署双副本 healthy；live 创建配置 → 手动扫描（SSRF 拒绝，502）→ history 出现 error 记录 → state 正常 → 删除配置；Python 语法检查通过。
- 剩余：仅生产外部旧客户端确认与 legacy 代码最终归档窗口（见 `legacy-archive-plan.md`）；环境级 `GITHUB_TOKEN`/`NVD_API_KEY`/torch/ONNX 前提需部署侧补齐。

### Phase 3v：运维退出闸门与外部前提操作化（2026-12-22）

- **legacy 命中持久化审计**：Go `recordLegacyUsage` 在保留内存计数的同时，把每次 legacy 反代命中追加到 `$DATA_DIR/legacy_usage.jsonl`（`OPENSCA_LEGACY_USAGE_FILE` 可覆盖，0600，跨重启/多副本可审计）；默认 legacy 反代关闭，正常情况下该文件不存在。
- **归档就绪检查脚本**：新增 `scripts/ops/check-legacy-archive-readiness.ps1`（只读）：核查旧三件套未运行、Go `OPENSCA_LEGACY_SCANNER_URL` 为空、持久化命中日志为 0、各 Go 副本内存计数为空、私有仓库 Go 端点可用，并要求运维显式 `-ExternalConfirmed` 确认外部无旧客户端；`-Strict` 下 WARN 即非零。实测当前仅 1 个预期 WARN（`external-confirmation`），其余全部 OK。
- **外部前提操作化**：`external-prerequisites.md` 增加每项前提的具体补齐步骤（Token 配置方式、AI 模型 torch/ONNX 二选一、训练镜像 `INSTALL_TRAINING_DEPS=true` 重建），自动核查脚本继续以 WARN 呈现而不伪造密钥/权重。
- **验证**：`go test ./internal/httpapi` 通过（含 legacy 命中持久化日志断言）；Go 镜像重建并部署双副本 healthy；两个运维脚本 PowerShell 语法解析通过；归档就绪脚本输出 `warnings=1, failures=0`（仅等待外部客户端确认）。
- 尚未执行旧代码删除：按 `legacy-archive-plan.md`，需运维确认外部客户端并保持 legacy 命中为 0 后再进入归档窗口。

### Phase 3w：删除旧栈代码与镜像（2026-12-22）

- **编排清理**：`docker-compose.yml` 与 `docker-compose.go.yml` 删除旧 `api` / `worker` / `beat` 服务定义及 `legacy` profile；`spring-api` / `web` 移除对 `api` 的依赖，base 中 Spring 扫描地址改为 `http://opensca-go:8000`。`docker compose ... config --services` 不再包含旧三件套，`--profile legacy` 也不再列出。
- **部署脚本清理**：删除根目录 `deploy-containers.ps1`（旧栈一键部署）及仅针对旧 api 的 `smoke-d11.ps1` / `smoke-d11-b.ps1`；删除旧栈归档就绪脚本。
- **Go legacy 反代删除**：移除 `LegacyScannerURL` 配置/环境变量、`/api/**` 旧 api 反代、`legacy-usage` 统计与持久化；未注册 `/api/**` 返回 404；`/api/ai/*` 保持 403 禁用；`import-config` 的 `--url` 需显式指定（默认不再指向旧 api:8000）。旧反代相关测试已移除。
- **验证**：`go build ./...`、`go test ./internal/httpapi ./internal/config` 通过；Go 镜像重建并部署双副本 healthy；`/api/rulehub/status` 200、`/api/vex/parse` 404、`/api/ai/findings/1/suggestion` 403；compose 配置校验通过。
- **镜像清理**：已执行 `docker image prune -f`（无悬挂镜像可回收）；旧栈没有独立镜像标签（旧 api/worker/beat 与 `training-worker`/sidecar 构建共用 `opensca-scanner:latest` 基础镜像），该基础镜像仍被 `opensca-go` 预编译构建、`opensca-doc` 构建和 `training-worker` 使用，故保留。
- **共享 Python 代码保留**：`fastapi_app.py`、`celery_app.py` 及相关 service/routers 被 sidecar、训练 worker、迁移桥与既有测试引用，不是旧栈独占；旧栈部署入口（`api/worker/beat` 服务）已删除，共享模块保留以避免破坏 sidecar/training/bridge。

### Phase 3x：AI 恶意包模型推理可用性修复（2026-12-22）

- `opensca-ai` 镜像持久化安装 `torch==2.16.0+cpu`（`TORCH_INDEX_URL` 可覆盖）、`onnx`；保留 `onnxruntime`/`transformers`。`Dockerfile.ai` apt 步骤在未配置 `APT_MIRROR` 时默认改走 HTTPS，避免 http 源被网络阻断；镜像重建后 size≈2.45GB。
- 兼容旧格式 PyTorch 权重：`core/nlp/detector.py` 在 transformers 5.x + torch>=2.6 默认 `weights_only=True` 加载 `pytorch_model.bin` 报错时，回退仅在受信本地模型目录使用 `torch.load(..., weights_only=False)` + `load_state_dict(strict=False)`（基础模型缺分类头）。
- 推理验证：侧车 `POST /api/internal/ai/malicious` 使用系统配置模型 `/app/data/models/ft_20260924075454`（含 `model.safetensors` + `onnx/model.onnx`）返回 `detector_status.state=ready`、`probe.available=true`、`findings=1`（`crossenv` 恶意概率 0.9187）；PyTorch 回退路径对基础/微调模型均可加载（基础 `chinese-roberta-wwm-ext` 未微调，探针提示无判别力，属预期）。
- `check-external-prerequisites.ps1` 更新：优先校验共享卷当前配置模型 ONNX，并要求 `onnxruntime/onnx/torch/transformers` 齐全；实测 `ai-model`/`ai-sidecar-deps` 均 OK，剩余 WARN 为 `GITHUB_TOKEN`、`NVD_API_KEY`、training 依赖。
- 全局 `ai_enabled`/`llm_enabled` 仍按既有决策保持 false（推理已可用；需要时在系统配置或扫描请求中启用 AI）。

### Phase 3y：training-worker 安装 torch / datasets（2026-12-22）

- 新增 `Dockerfile.training`：以 `opensca-scanner:latest` 为基础叠加 CPU 训练依赖（`torch==2.16.0+cpu`、`datasets`、`accelerate`、`scikit-learn`、`onnxscript`），默认走清华 PyPI 镜像并预装 torch 纯 Python 依赖后用 `--no-deps` 精确安装 torch，规避 files.pythonhosted 超时；构建期自检 `import torch, datasets`。
- `docker-compose.yml` 的 `training-worker` 改为构建/使用 `opensca-scanner:${TRAINING_TAG:-training}`；主 scanner 基础镜像保持精简（4.39GB），训练覆盖镜像约 6.39GB。
- 已重建并部署 `opensca-training-worker`（healthy）：容器内 `torch=2.16.0+cpu`、`datasets=5.2.0`、`accelerate=True`、`sklearn=True`、`onnxscript=True`；`missing_training_deps() == []`。
- `check-external-prerequisites.ps1` 结果：`training-deps` 为 OK；总 warnings 降为 2（仅 `GITHUB_TOKEN`、`NVD_API_KEY`）。

### Phase 3z：全局 AI/LLM 开关开启（2026-12-22）

- 通过 Go `PUT /api/system/config` 将全局配置更新为 `ai_enabled=true`、`llm_enabled=true`（其余配置保留：`ai_model_path=/app/data/models/ft_20260924075454`、`ai_threshold=0.5`、`llm_endpoint=https://aip.b.qianxin-inc.cn/v1`、`llm_model=Qwen4-35B-A3B`，`llm_api_key` 已配置不回显）。
- 已验证 `system_config.json` 两个开关均为 true；Spring 扫描会按 `enableAi || ai_enabled` / `llm_enabled` 透传给 Go，AI 恶意包模型使用已验证可用的微调 ONNX 产物。
- 回退方式：系统设置或 `PUT /api/system/config` 将两者改回 false。

### Phase 4a：多副本一致性、调度选主、引擎降级与情报 feed 治理（2026-12-22）

- **系统配置多副本同步**：`configstore.Store` 文件模式读取前从磁盘重新加载（副本 A PUT 后副本 B 立即读到新值）；`Merge` 使用跨进程 `<config>.lock` 目录锁（含 15s 陈旧锁回收）+ 锁内重读最新配置后合并，避免并发覆盖；文件缺失/未设置字段时默认 `ai_enabled=true`/`llm_enabled=true`（显式 false 仍生效）。
- **定时任务跨副本选主**：新增 `internal/leader`（Redis SET NX 租约）与 `acquireSchedulerLease`；`activity-refresh`、`rulehub-update`、`quality-check`、`intel-collect`、`registry-scan` 每轮只有一个副本执行；私有仓库手动扫描通过 `registry-scan-config:<id>` 租约跨副本互斥（冲突返回 409），结束后释放。实测启动后 Redis 存在 `activity-refresh`/`quality-check` 锁且仅副本 1 执行质量自检。
- **Trivy/OSV 离线策略与降级展示**：`OPENSCA_NETWORK_MODE=offline`（含 air-gapped 等别名）时 Trivy/OSV 自动 `--skip-db-update`/`--offline`；联网 Trivy 失败时自动回退本地缓存离线重试并记录 `degradations`；`StageSummary` 新增 `degraded` 字段，失败/跳过阶段明确标记。
- **情报 feed 治理**：Go 扫描写 feed 后按 `OPENSCA_INTEL_FEED_RETENTION_DAYS`（默认 30 天）与 `OPENSCA_INTEL_FEED_MAX_FILES`（默认 2000）裁剪；Python `intel_bridge` 新增 `intel-feed-cache.json`（按 mtime/size 缓存解析结果），未变 feed 不重复解析。
- **AI/LLM 默认与隐私**：Python `runtime_config` 默认 AI/LLM/匿名化开启；运行配置已设 `llm_anonymize_paths=true`；LLM 真实调用冒烟通过：`/api/internal/copilot/status` `available=true`，`/api/internal/copilot/chat` 返回 `pong`（Qwen4-35B-A3B）。
- **测试与部署**：新增 configstore 跨实例 reload/并发 Merge、intelfeed 保留策略、Redis leader 租约集成测试；重建 Go 镜像并部署双副本 healthy；`/tmp` 下 leader 集成测试 PASS；.env 增加 `GITHUB_TOKEN=`/`NVD_API_KEY=` 待填项（仅空占位，不伪造密钥）。

### Phase 4b：支持 `.7z` 制品解包（2026-12-22）

- Go 扫描解包新增 `extract7z`（`github.com/bodgit/sevenzip` 纯 Go 7z 读取器），支持 zip/jar/war/tar.gz/tgz/tar/7z 统一入口；与 zip/tar 同口径做路径穿越（`safeJoin`）与符号链接成员拒绝。
- 无效 7z 保留可读错误“制品不是有效的 7z 包”；解压为空仍拒绝扫描（避免 0 发现假成功）；单顶层目录仍自动返回该目录。
- 新增测试：有效 7z 解包内容校验、7z-slip `../evil.txt` 拒绝且不写出目标目录、无效 7z 错误；`go test ./internal/scanjob ./...` 通过；`go mod tidy` 补齐 sevenzip 及其纯 Go 依赖。
- 说明：IAST/Fuzzing 仍保持“外部报告接入 + 内置启发式”边界，未改为完整动态引擎。

### Phase 4c：Trivy 离线运行模式配置（2026-12-22）

- `.env` 已显式设置 `OPENSCA_NETWORK_MODE=offline`；Go 副本重建后容器环境确认 `OPENSCA_NETWORK_MODE=offline`。
- 预置离线 DB 已存在于共享卷：`/app/.cache/trivy/db/trivy.db` + `metadata.json`（约 1.9GB）。
- 实测扫描 #158（Spring→Go）：`status=COMPLETED`、`findings=10`、`trivy_ran=True`、`trivy_findings=4`、`trivy_error=`（离线跳过 DB 更新，无网络失败/降级）。
- `.env.example` 增补 `OPENSCA_NETWORK_MODE=offline` 说明；离线 DB 需更新时，可在联网窗口临时切回 `online` 执行一次 Trivy 扫描或 `docker exec opensca-opensca-go-1 trivy image --download-db-only --cache-dir /app/.cache/trivy` 后切回 `offline`。

### Phase 4d：P2 收尾（手工触发互斥、仓库文件锁、深度健康检查、离线 DB 工具、测试稳定性）（2026-12-22）

- **手工触发跨副本互斥**：`POST /api/intel/collect` 使用 `intel-collect-manual` 租约（TTL=超时+30s，结束后释放）；`POST /api/rulehub/update` 使用 `rulehub-update-manual` 租约（成功保留至更新超时+1m 防重复，失败立即释放），跨副本并发返回 409/503。
- **私有仓库文件锁**：Go `registrycfg.Upsert/Delete` 与 Python `service/registry.py` 共用 `<file>.lock` 目录锁（15s 陈旧回收）；bridge 追加 `registry_scan_history.json` 同样加锁，避免多副本后写覆盖。
- **深度健康检查**：`OPENSCA_GO_HEALTH_CHECK_DEPS=true`（compose 默认）时 `/health` 返回 `dependencies{redis,opensca-doc,opensca-ai,minio}`，任一不可用返回 503 degraded；实测双副本返回各依赖均 ok。
- **Trivy 离线 DB 更新工具**：新增 `scripts/ops/refresh-trivy-db.ps1`（联网窗口调用容器内 `trivy image --download-db-only --cache-dir /app/.cache/trivy`），无需切换运行模式即可刷新共享缓存卷。
- **测试稳定性**：`rulehubupdate.writeState` 增加 `renameWithRetry`（Windows 短暂占用重试），降低全量测试偶发 Access denied；新增/更新测试仍全部通过。
- 验证：`go build ./...`、`go test ./internal/httpapi ./internal/registrycfg ./internal/rulehubupdate ./internal/scanjob ./internal/config`、Python 语法检查通过；重建镜像后双副本 healthy，`/health` dependencies 全 ok。

### Phase 4e：P3 边界/维护收尾（2026-12-22）

- **intel feed 缓存并发保护**：`intel_bridge` 新增 `<intel-feed-cache.json>.lock` 目录锁，跨进程串行化缓存读改写；避免多副本同时写缓存产生抖动/覆盖。
- **测试补齐**：新增 `internal/quality/quality_test.go`（levenshtein/typosquat、Evaluate 指标、ToMarkdown、WriteOutputs），填补 `internal/quality` 无测试空白。
- **能力边界文档**：新增 `.project/specs/go-migration/capability-boundaries.md`，明确：
  - IAST/Fuzzing = 外部报告接入 + 内置启发式（不冒充完整动态引擎）；
  - 共享 Python 模块清单（sidecar/training/bridge 所需；旧 FastAPI 不再作为部署入口）；
  - 各镜像体量与重建维护约定（training 基于 scanner 需同步重建）；
  - intel feed 缓存为派生数据、锁与裁剪策略；
  - `.7z` 已支持、Trivy 离线 DB 维护、外部 Token 暂不申请。
- 验证：`go test ./internal/quality/` 通过；Python `intel_bridge` 语法检查通过；Go 全量/相关包测试通过。

### Phase 4f：共享 Python 模块大规模删除 + Maven 全量测试（2026-12-22）

- **共享 Python 最小化**：按 sidecar/training/bridge 依赖闭包删除 100 个旧栈 Python 模块——旧 FastAPI 业务应用与业务 routers、旧 CLI、旧扫描管线/引擎/规则/存储适配、旧 beat 任务及 SQLAlchemy 存储；仅保留 `ai_sidecar_app`、`doc_sidecar_app`、`celery_app`（仅 training 队列）、`training_tasks`、`model_admin`、5 个 bridge（registry/binary/intel/depreach 及 backfill）与必要共享依赖。
- **配置入口收口**：`llm_gateway`、`internal_models` 移除对已删除 `fastapi_app` 的回退 import，统一通过 `service/runtime_config.py` 读写 `/app/data/system_config.json`；`Dockerfile` 自检改导入 AI/文档/训练模块，默认 CMD 改为 `celery -A opensca_scanner.service.celery_app worker -Q training`；`pyproject.toml` 移除旧 `opensca-scanner` CLI 入口。
- **测试清理与回归**：删除 83 个仅覆盖已删除模块的 pytest 文件，并清理剩余引用旧入口/旧类的 47 个失败用例；新增 `runtime_config` 配置合并断言与真实 `GetObjectResponse` 流测试替身。Python 全量：`979 passed, 1 skipped`；Java/Spring Maven 全量：`Tests run: 1428, Failures: 0, Errors: 0, Skipped: 8`（`BUILD SUCCESS`）。
- **Maven 测试稳定性修复**：`ScanServiceArtifactHashTest` 修复 Mockito 对 `FilterInputStream.read` 拦截导致的 JDK21 无限栈定位卡死（改用真实 `GetObjectResponse` + `ByteArrayInputStream`）；`putObject` mock 消费 `DigestInputStream`，确保流式摘要断言有效。
- **运行验证**：`ai_sidecar_app`（11 routes）、`doc_sidecar_app`（9 routes）、`celery_app`、5 个 bridge 导入通过；`opensca-ai`/`opensca-doc`/`training-worker` 容器 healthy，`/api/internal/copilot/status` 返回 `available=true`。共享 Python 模块边界与删除范围见 `.project/specs/go-migration/capability-boundaries.md`。

### Phase 4g：核心漏报与扫描链路修复（2026-12-23）

- **OpenSCA 主引擎漏洞入库**：`FindingsFromOpenSCAVulnerabilities` 把 OpenSCA CLI 漏洞转换为标准 Finding（组件、CVE、严重度、extra_data），进入 `allFindings`、组件/项目评分、`report.json` 与 Spring `finding` 入库；修复 scoped npm PURL 规范化后漏洞组件名不匹配、同漏洞 ID 跨组件被全局去重问题。
- **扫描参数与报告契约**：前端扫描表单恢复 CycloneDX 默认格式，并透传扫描范围/DAST/IAST/Fuzzing 字段；删除无效的扫描页 AI/LLM 本地副本输入（统一由全局 AI 配置页维护）；`scan_scope=direct_only` 按 Trivy CycloneDX 直接依赖裁剪（无法确定时显式降级回全量）；`report_template` 透传到 `opensca-doc` 的 `report.html` / `evaluation/index.html` 模板；Go 报告使用真实项目名。
- **任务状态机**：复扫命中旧 finding 时重新打开并刷新 rule_id/severity/raw_json；回调 UPDATE 增加终态条件并检查影响行数；ScanTaskReaper 默认 70 分钟（高于 Go 60 分钟超时）；Go 任务注册表按 `business_task_id` 幂等，容量淘汰仅删除终态任务，Redis 续租失败取消本地执行避免双跑；手工/定时任务租约统一。
- **评分与引擎语义**：外部 finding 的 base_score 按 CVSS/严重度映射到 0-100 分档；去重合并保留 reachability/is_called/purl，source 多值匹配；VEX 带 products 时要求 finding 具备匹配 purl；OSV 默认递归；OSV/Semgrep/Zizmor/Nuclei 非零退出或坏 JSON 记录错误/降级；解压限制文件数与总大小上限。
- **部署与验证**：`Dockerfile` 默认 `INSTALL_SCANNER_TOOLS=true` 并内置真实 `prebuilt/opensca-cli`；`opensca-scanner:latest`、`opensca-go:cutover`、`opensca/spring-api:local` 已重建并替换运行容器（Go 双副本健康、Spring healthy）。Go 全量测试、Maven 1428 测试、Python 981 测试、前端 793 测试通过。

### Phase 4h：扫描 UI、客户隔离、队列幂等与 P2 收尾（2026-12-23）

- **Scan.jsx 无文件提交卡死**：`handleStartScan` 增加未选文件/已上传制品的可读错误，删除无效的 `projectPath`/`outputDir`/`demoPath` 旧字段与输入框；开始扫描按钮在无制品时禁用；`ScanEngines.test.jsx` 补回归用例。
- **服务端客户上下文隔离**：`TenantContext` 增加 `customerId` ThreadLocal；`AuthInterceptor` 校验 `X-OpenSCA-Customer-Id` 归属当前租户并写入会话，普通 USER 未选客户拒绝业务接口（认证/健康检查/客户列表引导接口白名单），ADMIN 允许全租户视角，门户账号走 `/api/portal/**`；前端 `request.ts` 统一注入头；`CustomerScope.requireOwnedCustomer` 优先会话客户并拒绝与显式参数不一致；各业务服务统一使用校验后的客户 id；新增 `AuthInterceptorCustomerContextTest`。
- **Redis Stream 队列可靠性**：移除 `MAXLEN` 裁剪，Lua 脚本按 `business_task_id` 幂等查重（已存在返回原 task_id），`Enqueue` 不再裁剪；并发/幂等测试补齐，避免排队任务在队列挤压时被静默淘汰。
- **OpenSCA CLI 配置显式化**：`resolveOpenSCAConfigPath()` 读取 `OPENSCA_CLI_CONFIG` 或 `/app/config.json` 并传入 `OpenSCAConfig`；`docker-compose.go.yml` 注入 `OPENSCA_CLI_CONFIG=/app/config.json`；新增 `opensca_config_test.go`。
- **摘要/合规/误报模型管理**：`ScanFlags`/multipart/`ScanService`/`ScannerTaskRequest` 全链路接通 `enable_summary`、`enable_compliance`，前端扫描页新增开关；`AiConfigService` 纳入 `fp_model_path` 白名单并在 `AiDetection.jsx` 提供输入。
- **P2 修复**：能力中心 `license_policy`/`checklist_template` 计数增加 `tenant_id` 过滤；项目风险评分 GET 改为只读，新增 `POST /api/projects/{projectId}/risk-score/snapshot`（`project:edit`）；Evidence 报告查询以 `COALESCE(scan_task.project_id, checklist_assessment.project_id)` 归属并流式写 ZIP；新增 `V43__binary_asset.sql` + 回滚脚本持久化二进制分析历史，Binary 增加列表/详情/删除接口并接入前端。
- **验证与部署**：Go `go test ./...` 全绿、`go vet ./...` 无告警；Maven `1432 run / 0 failures / 0 errors / 8 skipped`；Python `984 passed, 1 skipped`；前端 Vitest `794 passed` 且 `vite build` 通过。重建并部署 `opensca-go:cutover`（双副本 healthy）、`opensca/spring-api:local`（healthy），`web/dist` 已更新，`OPENSCA_CLI_CONFIG` 在运行容器中生效。

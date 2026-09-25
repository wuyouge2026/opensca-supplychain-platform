# 引擎启用级排查矩阵（2026-09-25）

**方法**：构造一个"每类引擎都埋触发点"的最小目标（`package.json` 含 lodash 4.17.11 / axios 0.21.1、
无 `USER` 的 Dockerfile、`proxy_pass` 无 `internal` 的 nginx.conf、`pull_request_target` 的 GitHub Actions、
弱哈希 + 原始 SQL 拼接 + 不安全解压 + 硬编码 AWS key 的 py、MPL-2.0 LICENSE），**开满平台 13 个开关**
上传扫描 → `scan_task id=55`（COMPLETED）。可复跑：`scripts/qa/engine-enable-sweep.ps1`。

**为什么做**：此前一份"差距分析"把多个**已实现**的能力判成"无"（无可达性 / 无二进制 / 无 VEX / 无溯源…），
会把优先级带偏。本表用运行期产出把"真不具备"与"已实现但没产出"分开。

## 结论一句话

平台入口只有 13 个开关，扫描器支持 19 项；**真正要开发的只有 D 类（接入通道）与 E 类（从零缺）**，
而最大的一根杠杆是**依赖解析**——trivy/osv 拿不到依赖图时，会连带 8–10 个依赖类规则集体 0 产出。

## 运行期证据（scan 55）

| 观测项 | 值 |
|---|---|
| 进度时序 | `QUEUED\|5 → RUNNING\|10→20→…→70 → COMPLETED\|100`（D5 修复在真实路径生效） |
| findings 来源 | `semgrep 6 / zizmor 5 / code-clone 1 / secret-builtin 1`（共 14） |
| 降级项 | `[{"engine":"opensca","reason":"核心 SCA 引擎未接入真实 CLI，…demo 数据模拟","detail":"mock=true cli_path=(empty)"}]` |
| AI 检测器 | `state=ready, model=/app/data/models/ft_20260924075454, probe.available=true, malicious_prob=0.919(探针样本), hits=0, threshold=0.8` |
| 评分 | `overall_score=0.0, overall_level="None", total_findings=14`（对照 scan 45：`Critical`） |

## 矩阵

| 引擎 / 规则 | 引擎实现 | 输入依赖 | 平台可下发 | 本次产出 | 定性 |
|---|---|---|---|---|---|
| semgrep（含 IaC / GitHub Actions 规则） | ✅ | 源码 | ✅ | **6** | **A 打开即用** |
| zizmor（CI/CD 工作流） | ✅ | workflow 文件 | ✅ | **5** | **A 打开即用** |
| code-clone（scancode/MinHash） | ✅ | 源码 | ✅ | **1** | **A 打开即用** |
| secret-builtin（密钥/凭据） | ✅ | 源码 | ✅ | **1** | **A 打开即用** |
| container_config（内置容器规则） | ✅ `core/rules/container_config.py` | **探针已提供无 USER 的 Dockerfile** | ✅ `enableContainerCheck` | **0** | **B 需定位**（输入齐全未命中） |
| guarddog | ✅ `guarddog_engine` | `package.json`（探针有） | ✅ | **0** | **B 需定位** |
| jelly | ✅ `jelly_engine`（容器内有二进制） | 源码 | ❌ 无开关 | **0** | **B/C** |
| ai_malicious | ✅ `core/rules/ai_malicious.py` | 依赖发现 | ✅ `enableAi` | **0**（hits=0） | **B 需定位**（模型就绪、阈值 0.8 下未命中） |
| trivy | ✅ `trivy_engine` | **可解析的依赖清单（锁文件）/ 公网源** | ✅ | **0** | **C 被上游饿死**（Maven 429、无锁文件） |
| osv-scanner | ✅ | 同上 | ✅ | **0** | **C 被上游饿死** |
| depreach（可达性） | ✅ `depreach_engine` | 依赖图 + 调用图 | ❌ 无开关 | **0** | **C 级联** |
| license_check / version_policy / source_risk | ✅ 三个规则模块 | 依赖清单 | ✅ | **0** | **C 级联** |
| activity_score / component_lifecycle | ✅ 两个规则模块 | 依赖清单 + 上游元数据 | ✅ | **0** | **C 级联** |
| cn_vuln（国内漏洞库）/ malicious（恶意包库） | ✅ | 命中特征 | ✅ | 0 | 本次合理未命中（探针包正常且非国内库特征） |
| provenance（SLSA/in-toto） | ✅ `provenance_engine` | `.git` / 溯源材料（探针无） | ✅ | 0 | **C 输入缺失**（合理） |
| crypto_detector / firmware / scancode / private_registry | ✅ 均有模块 | 各自输入 | 部分有 | 0 | **C/待验** |
| DAST（nuclei / ZAP） | ✅ `dast_engine`（需 `target_url`，跑容器镜像） | 目标 URL + 能跑 nuclei/zap 镜像 | ❌ 无 `dastUrl`，无镜像通道 | — | **D 需外部接入** |
| IAST 运行时 | ✅ `iast_engine`（需 `tool_path`+`report_path`） | 运行时探针产物 | ❌ 无开关、无探针接入 | — | **D 需外部接入** |
| 模糊测试 | ✅ `fuzzing_engine` | 工具 + 语料 | ❌ 无开关 | — | **D 需外部接入** |
| 执行摘要 / 等保合规检查 | ✅ 扫描器支持 `enable_summary` / `enable_compliance` | — | ❌ Java 未透传 | — | **D 口径分裂** |
| LLM 解读（扫描器侧） | ✅ `enable_llm` | — | ⚠️ 未透传（平台走 Copilot 通道） | — | **D 口径分裂** |
| **真实 OpenSCA CLI** | ❌ 占位 shim（7,463 B） | — | — | 降级已上报 | **E 真不具备** |
| **误报检测模型** | ❌ 未训练（标注 23 / 门禁 200） | — | — | `degraded=true` | **E 真不具备** |
| 仓库防火墙 / 组件准入 | ❌ | — | — | — | **E 真不具备** |
| 自动修复执行（PR / 升级） | ❌（仅 AI 草稿 + Renovate pending） | — | — | — | **E 真不具备** |
| CI/CD 原生插件（IDE / PR 注释） | ❌（仅 REST + webhook 触发） | — | — | — | **E 真不具备** |
| 分布式限流 | ❌ 进程内 `ConcurrentHashMap` | — | — | — | **E 真不具备** |

## 三条新发现（本轮首次观测）

1. **`docker-entrypoint.sh` 的 `OPEN_SCA_CLI_PATH` 自动导出未落到进程**
   证据：降级明细 `mock=true cli_path=(empty)`（走的是 mock 分支，说明进程内两个变量名都为空）。
   影响：即使 shim 可执行、entrypoint 有导出逻辑，核心 SCA 仍必然走 demo。
2. **评分口径异常**：14 条 finding（含 2 条 high）但 `overall_score=0.0` / `overall_level="None"`；
   对照 scan 45 为 `Critical`。疑似只统计 `vulnerability` 类别，而本次为 IaC / CI-CD / code_quality。
3. **`container_config` 有输入不产出**：`enableContainerCheck=true` 且目标含无 `USER` 的 Dockerfile，
   规则实现里就有该条目（`container_config.py`），却 0 产出；同目标的 Semgrep 规则
   `dockerfile.security.missing-user` 命中了，说明文件确实进入了扫描范围。

## 建议动作（按投入产出比排序）

1. **修依赖解析**（锁文件支持 + Maven 私服/预置缓存）→ 一次性点亮 trivy / osv / depreach / license /
   version / source_risk / activity / lifecycle 这批（当前全被上游饿死）；
2. 定位 B 类两项（container 规则、guarddog）为什么有输入不产出；查 AI 阈值（0.8 vs 产物建议 0.5）；
3. 补 D 类接入通道（DAST 目标 URL + 镜像运行、IAST 探针回传、模糊测试工具/语料），并把
   `enable_llm` / `enable_summary` / `enable_compliance` 的透传口径统一；
4. E 类按业务优先级排期（真实 CLI 是硬阻塞，FP 模型属数据任务）。

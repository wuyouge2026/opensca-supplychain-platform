# 决策：依赖清单取数主路径 与 能力口径边界（2026-09-25）

**状态**：已采纳（本文件即为对外口径的依据）
**背景**：与市面成熟产品的差距评估里，P0-3（SCA 主引擎）与 P1-12（DAST/IAST/模糊测试）都存在"**能力已实现但不可用 / 未接入**"的口径风险。这份决策把口径一次定清楚，避免"宣称与实现不一致"在采购环节被一票否决。

---

## 决定 1：依赖清单以 **trivy CycloneDX 依赖文档**为主路径

**现状问题**：核心 OpenSCA CLI 未接入真实二进制（容器内仅 7,463 B shim + Windows 二进制），扫描降级项如实报 `mock=true`；而"依赖类规则 0 产出"曾长期存在。

**决定**：把"**trivy `fs --format cyclonedx` 的依赖文档**"作为组件清单的**正式主路径**，不再把它当作对 OpenSCA CLI 的临时替代。

**理由**：
1. **已现场验证可用**：`scan_task 58` 同一靶子下，依赖清单在**规则之前**注入组件（日志：`依赖清单预注入组件：2 个（规则前）`），依赖类规则从 0 产出变为 `SOURCE_RISK ×2 / LICENSE_CHECK ×1 / LIFECYCLE-EOL ×1 / LIFECYCLE-ALPHA ×1`；
2. 依赖文档是**依赖清单本身**，与"目标是否有已知 CVE""上游是否限流"**无关**——比"从漏洞结果反推组件"更可靠；
3. trivy 已支持多生态锁文件解析，且其漏洞库可**随 libpack 离线分发**（本轮已实现"本地库优先"，`online` 下也不再依赖 `mirror.gcr.io` 可达）；
4. 不引入新的交付阻塞：接真实 OpenSCA CLI 属**外部交付问题（二进制授权/构建）**，不应继续阻塞产品可用性。

**配套约束**：
- 对外表述统一为：**"SCA 依赖解析由 trivy 负责（CycloneDX 依赖文档），OpenSCA CLI 为可选增强"**；
- 若后续接入真实 OpenSCA CLI，它作为**额外组件来源**合并（`backfill` 幂等，天然支持多来源），**不改变主路径**；
- 依赖类规则的产出前提是"组件清单非空"，因此**组件注入必须保持在 `pipeline.run` 之前**（已有顺序测试守护：`TestDependencyComponentInjection`）。

---

## 决定 2：DAST / IAST / 模糊测试的**能力边界**（对外口径）

**现状**：`core/engines/` 内 `dast_engine`（nuclei/ZAP，支持本地二进制与 Docker 双模式）、`iast_engine`（需 `tool_path` + `report_path`）、`fuzzing_engine`（需工具与语料）**均已实现**，但**平台侧无对应开关/接入通道**，实测 0 产出。

**决定**：
1. **不得**对外宣称"开箱即用的 DAST/IAST/模糊测试"；
2. 正确表述为：**"平台已内置引擎适配层，需接入外部工具（nuclei/ZAP 二进制或镜像、IAST 探针产物、模糊测试工具与语料）后方可使用"**；
3. DAST 为**下一步优先接入项**（引擎已具备二进制/镜像双模式，成本 8–15 人日）；IAST 与模糊测试需先定义探针回传契约与沙箱隔离策略。

---

## 决定 3：trivy 漏洞库**本地优先**（已实现）

**判据从"是否离线模式"改为"本地有没有库"**：`runtime_mode.trivy_cache_dir()` 在 `online` 下也会返回含 `db/trivy.db` 的 libpack `trivy/`，`TrivyEngine._prefer_local_db()` 据此追加 `--skip-db-update`。

**理由**：实测内网下 `mirror.gcr.io` 不可达会让 trivy 因"下载漏洞库失败"整条 FATAL、**完全没有输出**，而 libpack 里已有可用库却未被使用。原则：**模式判定 ≠ 数据可用性**。

**代价与边界**：需要更新漏洞库时，替换 libpack 包（或清空缓存目录）即可，不依赖扫描过程联网。

---

## 决定 4：数据就绪必须**显式可见**（已实现）

`report.detector_status.dataReadiness` 上报每个规则数据文件的「存在/体积/mtime」，未就绪时告警；**不做成 Finding**（会进评分与去重，把"引擎没数据"伪装成"项目有风险"）；**不让规则层感知 `is_offline()`**（online 但内网不通同样没数据）。

---

## 影响与后续

| 项 | 影响 |
|---|---|
| 对外材料/销售话术 | 需按决定 1/2 修订：SCA 主路径 = trivy；DAST/IAST/fuzzing 标注"需外部接入" |
| 后续接入真实 OpenSCA CLI | 不再作为 P0 阻塞项，降级为"可选增强" |
| 待补的工程项 | DAST 平台开关与镜像通道（P1-12）、SPDX SBOM 导出、EPSS/KEV 优先级、CI 原生集成 |

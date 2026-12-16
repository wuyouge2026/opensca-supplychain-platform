# 未决清单评估与交付形态确认后的修复批

日期：2026-12-16
前提：用户确认交付形态为**内网单客户独立部署**；`cnVuln` 接真库、`codeClone` 调规则已定口径。

---

## 一、已批准并执行

### perf-scale-10k 测试数据清理（1 万条）
- 清理范围：项目 64、扫描 `perf_scale_10k`、探针 `stuck_probe_1` 及其复测行、评分快照
- 结果：finding 总数 **11,677 → 1,677**（真实业务数据），看板/评分口径恢复真实
- 脚本留存：`web/.cache/tmp/cleanup_perf_scale.sql`

## 二、本轮两项修复

### cnVuln 接真库（`ae91d564` + `cebc6e6c`，清理误提交产物）

| 维度 | 内容 |
|---|---|
| 数据源 | **NVD CVE API v2**（免 key 匿名档，429 自恢复），54 分钟拉取 **113,291 条** application-CPE 记录，合并去重后 **113,298 条**（含 2026-12-09 最新 CVE），SQLite 110.9MB |
| 默认路径链 | 显式参数 > `OPENSCA_CN_VULN_DB` > `rules_dir()/vulndb.sqlite`（容器内即 `/app/data/libpack/platform/vulndb.sqlite`，随 `opensca-data` 卷持久化）；判定标准是「sqlite3 能打开且有 cn_vuln 表」，不靠文件名猜 |
| Spring | **零改动**（扫描器自知文件系统；compose 三服务 env 白名单已补 `OPENSCA_CN_VULN_DB`） |
| 诚实覆盖 | 缺库 → `ran=false` + 可读原因；可用 → `note: "库 113,298 条，更新于 2026-12-16（SQLite：…）"` |
| 真实 CNVD/CNNVD 导出 | `vulndb-build <dir>` 免代码接入（字段级转换 + 分页 + 429 处理均有单测） |
| 持续更新 | celery 每日 2:30 刷新（配 `NVD_API_KEY` 可从 55 分钟提速到约 10 分钟）；断网保留旧库并 WARN |
| 现场验证 | 复扫任务 128 → `ran:true, note:"库 113,298 条…（SQLite）"` ✅（首次复扫 127 的「JSON 7 条」是卷拷贝完成前的时序残留） |
| 测试 | 扫描器 **2055 passed / 1 skipped / 0 failed**（+34） |

### codeClone 误报治理（`df5c8367`）

| 维度 | 内容 |
|---|---|
| 许可证头 | **不再报为克隆**：`CodeCloneEngine(enable_header_check)` 默认 False；显式开启时在合并阶段归类为 `license` 类（`LICENSE_HEADER_*`，info），永不进 `code_clone`。原 150 条 `CODE_CLONE_MPL_2_0` medium 全部消失且不会回来 |
| 许可证信号 | 未丢失（LicenseCheckRule/license_resolver/scancode_license 覆盖）；诚实披露：无对应组件的单文件许可头只有 opt-in 诊断路径覆盖 |
| YAML 配置克隆 | 纯配置扩展名（yaml/yml/json/xml/toml/cfg/conf/ini/properties/plist/env）**默认不参与克隆采样**；`clone_include_config_files=True` 可恢复旧第二梯队行为；源码阈值 0.6 不变 |
| 效果 | 同语料 A/B：**29 → 1（−97%）**；实库估算 563/749（≈73%）误报消除；真实 `.py` 克隆仍检出（全链路验证） |
| 复测兼容 | 真克隆 rule_id 不变；`LICENSE_HEADER_*` 与旧 `CODE_CLONE_*` 不碰撞，无误配对 |
| 测试 | TDD 红→绿 10 例新测；克隆相关 63 passed |

## 三、部署状态

- `opensca-scanner:latest` + `opensca/spring-api:local` 均重建，两容器 healthy
- docker/api-deploy/rootfs 的 3 个改动文件已由子代理同步到当前 master（此前曾漂移自 a7d9f289）
- 远端 = `ae91d564` 系提交（含误提交清理，净删 3.95M 行临时产物，.gitignore 已防再犯）

## 四、内网单客户交付面还剩什么

| 项 | 状态 | 下一步 |
|---|---|---|
| 报告「风险登记/处置计划/优先级」占位 | **未修** | 建议下一批：`buildRiskBlocks` 接 `remediation_plan`（API 已备） |
| LLM 默认外发 + 匿名化关闭 | **未修** | 一处默认值改动（内网可配内网 LLM；默认应匿名化或要求显式开启外发） |
| 备份 | Disabled（按你要求） | 脚本已加固；恢复演练 + MinIO 纳入备份待执行 |
| TLS | 未启用 | 模板/脚本已备（`scripts/enable-tls.ps1`）；对外前执行 |
| provenanceCheck/secretScan 增强 | 未修 | 低优先（provenance 恒发一条 medium 的噪声问题仍在） |
| DPA/SLA 文档定稿 | 商务侧 | `docs/ops/delivery-readiness.md` 已备清单 |

**建议下一批（内网单客户收尾）**：报告接整改计划 + LLM 匿名化默认收紧 + 备份恢复演练（含 MinIO）。三项做完即可交付。

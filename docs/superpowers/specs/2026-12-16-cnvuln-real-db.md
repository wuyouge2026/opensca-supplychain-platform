# 2026-12-16 cnVuln 真实漏洞库（NVD 补库 + SQLite 默认化）实施报告

对应设计/说明：`docs/cn-vuln-db.md`（schema、来源、路径、刷新命令）。本文件记录
实现过程、验证证据与实测数字。

## 任务要求 → 落点

| 要求 | 落点 | 状态 |
|---|---|---|
| NVD CVE API v2 拉取（无 key、守限速）→ 平台记录 | `core/intel/libpack_refresh.py`：`fetch_nvd_cve_records`（匿名 6s/页，配 NVD_API_KEY 自动 1s/页）+ `map_nvd_cves` | ✅ 实测拉通 |
| application CPE 过滤 + 版本区间 | `_cpe_parse`（只收 part=a、vulnerable=true）+ `_nvd_affected_range`（Start/End 区间字段优先，无区间收敛 `[v,v]`） | ✅ |
| 转换成 cn_vuln_db 记录形态 | `map_nvd_cves` 字段级契约测试（TestMapNvdCves，15 字段全集断言） | ✅ |
| 规则容忍空 cnnvd/cnvd 且按 CVE+区间命中 | 既有行为属实（匹配不读国内编号），补 3 条钉子测试 `TestEmptyCnIdsStillMatch` | ✅ |
| 断网优雅降级（保留旧库 + results 报告） | `refresh_cn_vuln_db` fetched=False 分支 + 测试 `test_degrades_gracefully_offline` | ✅ |
| 目录 drop-in 重建（已有能力） | `vulndb-build` 接受目录（`build_from_json_dir`）——验证存在，schema 写入 `docs/cn-vuln-db.md` §2 | ✅ |
| 扫描器侧 SQLite 默认（env OPENSCA_CN_VULN_DB / libpack） | 新模块 `core/cn_vuln_db.py::resolve_default_cn_vuln_db`，接入 `create_default_pipeline` | ✅ |
| 两者都不可用 → 诚实覆盖 | 新 `CNVulnStage` 探针：`ran=false` + 中文原因 | ✅ |
| 覆盖 note 带条数/新鲜度 | `data_readiness[cn_vuln_*].{records,updated_at}` → `coverage_note`："库 N 条，更新于 YYYY-MM-DD" | ✅ |
| Spring 不改 | 未动 spring-api；`req.cn_vuln_db` 空值 → 扫描器默认 | ✅ |
| 刷新阶段注册进 libpack 管线 | `run()` 新增 `cnvuln` 源；celery `libpack-refresh-daily` args 追加；CLI `--only cnvuln` | ✅ |
| 库落在挂载卷 | `/app/data/libpack/platform/vulndb.sqlite`（`opensca-data` 卷，rebuild 不丢） | ✅ |

## 关键实现决策

1. **为什么 Spring 不发路径**：扫描器知道自己容器内的 rules 目录（`rules_dir()` 已有
   libpack/platform 优先级解析），默认库放 `<rules_dir>/vulndb.sqlite` 与 JSON 同目录
   同生命周期；Spring 侧新增字段反而要过 `scan_guard` 路径白名单与"路径漂移"问题。
   `req.cn_vuln_db` 保留为显式覆盖口（CLI/人工调试用）。
2. **"可用"的判定不是看文件名**：`_usable_sqlite()` 用 sqlite3 实际打开并查
   `sqlite_master.cn_vuln` 表；坏文件/空文件一律视为不可用 → 回落链继续。
3. **cnVuln 探针语义**（对齐 P1-4 versionPolicy 哲学）：库可用 = 能下结论（0 命中也是
   结论）→ `ran=true`；只有"两个库都无记录"才 `ran=false`。note 永远带库信息。
4. **去重键用 (product 小写, cve_id)**：CNVD 导出与 NVD 的 vendor 命名粒度不一致
   （`org.apache.logging.log4j` vs `apache`），vendor 参与去重会让同一 CVE 存两条，
   扫描重复报。国内记录优先保留（有 cnnvd/cnvd 编号）。
5. **SQLite 从临时目录构建**：绝不用 `build_from_json_dir(platform_dir)`——staging 里有
   eol/license/malicious 等其它源 JSON，会被当漏洞记录吸进库（测试钉住）。
6. **不猜 severity**：NVD 无 CVSS 数据时 `security_level_id=0`（info/未知），不映射成
   中危伪装有结论。

## 验证证据（本机实测）

- 新增契约测试：`opensca_scanner/tests/test_cnvuln_real_db.py` — **21 passed**。
- 邻接套件回归：test_vulndb / test_engine_stages / test_engine_coverage / test_rules /
  test_pipeline / test_offline_mode / test_scan_guard — **172 passed, 1 skipped**。
  （scan_guard 4 例首跑失败为已知环境问题：TEMP 位于 cwd 之下会让
  `OPENSCA_INPUT_ROOTS` 隐含根吸收"外部路径"用例；把 TMP/TEMP 移出仓库目录后全绿，
  见 2026-12-15-a3 报告同款说明，非本次代码缺陷。）
- **NVD 实网拉取**：分页脚本实测 **54 分钟取回 113,291 条唯一记录**（totalResults
  447,747，仅 application CPE 带版本区间的 CVE 可转换；429 时等待 32s 重试自动恢复，
  实跑中出现 3 次 429、零失败）。样本（2026-12-09 发布，security_level_id=1）：
  `CVE-2026-145717 big-ip_access_policy_manager [21.1.0,21.1.0]`。
- **实库构建**：合并 demo 7 条 → 去重 → **113,298 条**；SQLite 110.9 MB
  （`cnvuln-staging/platform/vulndb.sqlite`，同时放进包内
  `opensca_scanner/opensca_scanner/rules/vulndb.sqlite`，镜像内也有可用默认库）；
  demo 记录（含 CNNVD/CNVD 编号的 log4j 6 条 + 恶意包 1 条）原样保留。
- 全量扫描器门禁（实库就位后复跑）：**2053 passed / 1 skipped / 0 failed**。

## 运维口径（重申）

```bash
# 手动补库 + 重建 SQLite（容器外）
python scripts/ops/refresh_libpack.py --only cnvuln --out staging-out
# 产物应用（vulndb.sqlite 必须一起拷贝）
cp staging-out/platform/cn_vuln_db.json staging-out/platform/vulndb.sqlite \
   /app/data/libpack/platform/
# 定时已挂：celery beat libpack-refresh-daily（含 cnvuln），拉取失败自动保留旧库
```

## 已知边界 / 后续

- NVD 全量 447,747 条 CVE 中 113,291 条可转换（application CPE + 版本区间）；
  首轮实库 **113,298 条**（含 demo 7 条）已构建。匿名档翻页实测 ~55 分钟/轮（含 3 次
  429 等待），每日一次完全可行；配 `NVD_API_KEY` 后约 10 分钟。
- `NVD_PAGE_DELAY_DEFAULT=6.0` 匿名档稳态；429 由页循环内的 32s 窗口等待自动恢复
  （`NVD_429_BACKOFF_SECONDS`，重试 3 次仍 429 → 单源失败 → 保留旧库，次日重试）。
- CNVD/CNNVD 授权数据接入路径不变：`vulndb-build <dir> --db ...` 或
  `--merge-cnvuln`；国内编号进来后去重逻辑自动让国内记录优先。
- **部署生效两步**（本任务不重启容器，由用户 re-verify）：
  1. 镜像重建已自带包内默认库（`opensca_scanner/rules/vulndb.sqlite`，
     `COPY opensca_scanner/opensca_scanner/` 已把它带进镜像）；
  2. libpack 卷路径按既有流程应用：把 `cnvuln-staging/platform/{cn_vuln_db.json,
     vulndb.sqlite}` 拷到 `opensca-data` 卷的 `/app/data/libpack/platform/`（该路径
     通过 OPENSCA_RULES_DIR 优先生效；未拷贝时包内默认库兜底，行为一致）。

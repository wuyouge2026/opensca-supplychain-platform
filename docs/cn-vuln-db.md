# cnVuln 真实漏洞库（NVD 补库 + SQLite 默认化）

日期：2026-12-16 · 范围：`opensca_scanner/`（Python）+ `docker-compose.yml`（env 白名单一行）· **零 Java 改动**

## 1. 背景与结论

cnVuln 引擎（`CNVulnRule`）此前只有两条路：`req.cn_vuln_db`（Spring 从不发送 → 恒空）
或 7 条 demo 记录的 `rules/cn_vuln_db.json`。本次改动：

1. **SQLite 默认化**：扫描器自己解析默认库，优先级 `显式参数 > OPENSCA_CN_VULN_DB >
   <rules_dir>/vulndb.sqlite`。Spring 无需下发路径——扫描器知道自己的文件系统。
2. **真实补库**：libpack_refresh 新增 `cnvuln` 阶段，从 NVD CVE API v2
   （`https://services.nvd.nist.gov/rest/json/cves/2.0`，匿名档免费、限速 5 请求/30s）
   拉取 application CPE 记录，转成平台 schema 合并进 `platform/cn_vuln_db.json`，
   并重建 `platform/vulndb.sqlite`。
3. **诚实覆盖**：新增 `cnVuln` 覆盖探针（engine_coverage），库缺失/为空时
   `ran=false + 原因`；可用时 `ran=true + note:"库 N 条，更新于 YYYY-MM-DD"`。

## 2. 记录 schema（`cn_vuln_db.json` / `vulndb.sqlite` 的 `cn_vuln` 表，两者字段一致）

```json
{
  "vendor": "apache",                  // CPE vendor；CNVD/CNNVD 导出可为任意粒度（组件 vendor 子串匹配）
  "product": "log4j-core",             // 必填，与组件名精确匹配（小写敏感：按组件名原样）
  "version_range": "[2.0,2.15.0)",     // 必填，OpenSCA 区间语法；多区间用 || 连接；通配 *
  "language": "",                      // 可空（NVD 记录无生态信息）
  "id": "CVE-2021-44228",              // 唯一键；NVD 记录用 CVE 编号，CNVD 导出用其编号
  "cve_id": "CVE-2021-44228",
  "cnnvd_id": "",                      // 可空 —— 匹配不依赖国内编号（见 §5）
  "cnvd_id": "",                       // 可空
  "name": "...",                       // 展示名
  "description": "...",
  "suggestion": "...",
  "attack_type": "远程",               // 自由文本
  "release_date": "2021-12-10",        // YYYY-MM-DD
  "security_level_id": 1,              // 1 critical / 2 high / 3 medium / 4 low / 0 未知
  "exploit_level_id": 0
}
```

- SQLite 表结构与索引见 `opensca_scanner/core/vulndb/models.py`（`cn_vuln` 表 + product/vendor/cve/cnnvd 索引）。
- 构建命令（有真实 CNVD/CNNVD 导出的运维路径，无需改代码）：

```bash
# 单文件或分片目录（目录内 *.json 逐个导入）
python -m opensca_scanner vulndb-build <json|dir> --db /app/data/libpack/platform/vulndb.sqlite
# 增量追加
python -m opensca_scanner vulndb-update <json> --db /app/data/libpack/platform/vulndb.sqlite
```

## 3. 数据来源与刷新

| 项 | 值 |
|---|---|
| 主源 | NVD CVE API v2（免 key；配 `NVD_API_KEY` 后 50 请求/30s，翻页间隔自动降到 1s） |
| 过滤 | 仅 `configurations` 里 CPE `part=a`（application）且 `vulnerable=true`；OS CPE / 通配版本丢弃 |
| 版本区间 | 优先 `versionStart/EndIncluding/Excluding` 区间字段；无区间字段时收敛为 `[v,v]` 精确版本 |
| severity | CVSS V31 > V30 > V2 首个可用值；都没有 → 0（未知，不猜） |
| 国内编号 | `cnnvd_id/cnvd_id` 恒为空串（NVD 无此信息；CNVD/CNNVD 授权源接入后由 `--merge-cnvuln` 补） |
| 去重 | 同 `(product 小写, cve_id)` 只留一条，国内记录优先（`_dedup_by_product_cve`） |
| 降级 | NVD 不可达 → 保留旧库、SQLite 照常重建、results 里报 `WARN`（单源失败不阻塞其他源） |

刷新入口（三选一，同一实现）：

```bash
# 手动（宿主机/CI）
python scripts/ops/refresh_libpack.py --only cnvuln --out staging-out
# 直接写挂载点（容器内）
python scripts/ops/refresh_libpack.py --only cnvuln --target /app/data/libpack
# 定时（已注册）
# celery beat libpack-refresh-daily，args=["eol","spdx","malicious","activity","cnvuln"]
```

限速现实：全量约 37 万条记录（2000 条/页，约 190 页），匿名档 6s/页 ≈ **20 分钟/轮**；
配 `NVD_API_KEY` 后约 4 分钟。每日一次足够。`--cnvuln-max-records N` 可做小规模试跑。

## 4. 默认路径与部署

```
解析顺序：req.cn_vuln_db（显式，如 CLI --cn-vuln-db）
       → env OPENSCA_CN_VULN_DB（compose 已声明，默认空）
       → <OPENSCA_RULES_DIR 或包内 rules>/vulndb.sqlite
```

- **容器内实际生效路径**：`/app/data/libpack/platform/vulndb.sqlite`
  （`OPENSCA_RULES_DIR=/app/data/libpack/platform`，位于命名卷 **`opensca-data`**，
  rebuild 不丢）。
- 判定"可用"= sqlite3 能打开且含 `cn_vuln` 表；环境变量路径无效时回落默认位置，
  再不行由规则侧 JSON 兜底 + 探针如实报告。
- 应用刷新产物时**必须连 SQLite 一起拷贝**（celery 任务返回的 note 已更新）：
  `cp staging/platform/*.json staging/platform/vulndb.sqlite /app/data/libpack/platform/`
- `docker-compose.yml` 三个服务（api/worker/beat）的 environment 白名单补了
  `OPENSCA_CN_VULN_DB: ${OPENSCA_CN_VULN_DB:-}`（空 = 用默认位置）。
- `test_default_db_path_passes_input_guard` 钉住：默认路径解析结果能过
  `scan_guard.assert_allowed_input_path`（`/app/data/libpack/platform` 在
  `OPENSCA_INPUT_ROOTS` 默认根 `/app` 内）。

## 5. 空国内编号的匹配行为（已验证为真 + 钉住测试）

`CNVulnRule._match_vulnerability` 只看 `vendor`（非空时子串互含）、`product`（精确）、
`version_range`（区间包含）——`cnnvd_id/cnvd_id` **从不参与匹配**，为空串的记录
正常命中并回填进 `Vulnerability`/`Finding.extra_data`。三条钉子测试在
`tests/test_cnvuln_real_db.py::TestEmptyCnIdsStillMatch`（SQLite 路径 / JSON 路径 /
修复版本不命中）。

## 6. 诚实覆盖（engine_coverage）

新探针 `CNVulnStage`（`core/engine_stages/inline_stages.py`，注册于
`build_default_stages` 末尾，stage 名 `cnVuln`）：

| 场景 | engine_coverage 条目 |
|---|---|
| 规则未注册（enable_cn_vuln=false） | `ran=false, error="未启用"` |
| SQLite 与 JSON 均缺失/为空且 0 命中 | `ran=false, error="国内漏洞库不可用：SQLite（…）与 JSON（…）均缺失或为空，CNVuln 未产出任何结论"` |
| 任一库有记录 | `ran=true, findings=N, error=""` |
| 库可用 | `note="库 3,214 条，更新于 2026-12-15（SQLite：/app/data/libpack/platform/vulndb.sqlite）"`（JSON 也有记录时附加 `JSON 7 条，更新于 …`） |
| 库在但 0 条且 0 命中 | `ran=true, note="规则已加载，漏洞库无记录"`（与 versionPolicy 同哲学：能下结论就算运行） |

条数/新鲜度由 `create_default_pipeline` 统一统计（`_cn_vuln_db_stats`）写入
`data_readiness["cn_vuln_sqlite"/"cn_vuln_db"].{records,updated_at}`，探针只读不加载。

## 7. 改动文件清单

| 文件 | 内容 |
|---|---|
| `core/cn_vuln_db.py`（新） | 默认路径解析 `resolve_default_cn_vuln_db()` |
| `core/pipeline.py` | 接默认解析；`data_readiness` 补 `records/updated_at` |
| `core/rules/cn_vuln.py` | 新增 `db_source` 属性（实际用库 sqlite/json）；匹配逻辑未动 |
| `core/engine_stages/inline_stages.py` | 新增 `CNVulnStage` 探针 |
| `core/engine_stages/__init__.py` | 注册 `cnVuln` 阶段 |
| `core/intel/libpack_refresh.py` | `map_nvd_cves` / `fetch_nvd_cve_records` / `refresh_cn_vuln_db` / `cnvuln` 阶段 / CLI 参数 |
| `service/celery_app.py` | 每日刷新加 `cnvuln`；应用提示含 vulndb.sqlite |
| `docker-compose.yml` | 三服务 env 白名单补 `OPENSCA_CN_VULN_DB` |
| `tests/test_cnvuln_real_db.py`（新） | 21 条契约测试 |
| `tests/test_engine_stages.py` | 阶段顺序断言加 `cnVuln` |

**Spring 改动：无。** `ScannerClient.ScannerTaskRequest` 不加 `cn_vuln_db` 字段——
扫描器侧默认已从自身文件系统解析（libpack 平台目录），Spring 下发路径反而引入
路径白名单/一致性问题；`req.cn_vuln_db` 字段保留原语义（显式覆盖用），置空即走默认。

## 8. 测试

新增 21 条（`tests/test_cnvuln_real_db.py`）：NVD payload 转换字段级断言、分页推进/
封顶/空页防御、SQLite 优先于 JSON、env 优先级链、显式参数最优先、缺库诚实
`ran=false`、可用库 note 携带条数与日期、`ScanEngine.run()` 报告含 cnVuln 阶段、
空 cnnvd/cnvd 命中（SQLite/JSON/边界）、离线降级保留旧库、refresh 产物双落盘
（JSON + SQLite）、同 product+cve 去重、默认路径过 scan_guard。

全量扫描器门禁与实测数字见 `docs/superpowers/specs/2026-12-16-cnvuln-real-db.md`。

-- Copilot 回答质量评测样本（幂等，可重复执行）
--
-- 为什么需要它
-- ------------
-- 黄金用例必须在**任何环境**都能跑（本地开发库、CI 的一次性库、别人的机器），
-- 所以样本不能依赖“本地真实扫描产物”。本文件把评测所需的样本一次性补全：
--   ① 一个专用项目 `EVAL-COPILOT`（tenant_id=1，否则按租户过滤查不出来）；
--   ② 一次扫描任务（扫描类用例要有可指向的 scanTaskId）；
--   ③ 6 条发现，覆盖 4+ 个来源引擎，且含三类“最容易被答错”的关键字段：
--      · 可达性 UNREACHABLE（两条判读路径：osv-scanner 的 is_called、DepReach 的 reachability）
--      · 带 fixed_version + pkg_path（回答“怎么修”的依据）
--      · 无 VEX 判定（NOT_STARTED，即“未判定”——必须被点明，不能假装有人判定过）
--
-- 影响面（务必知悉）
-- ----------------
-- 只写**一个专用项目**（`code = EVAL-COPILOT`）及其扫描任务/发现，
-- **不修改任何业务项目**（ERP/DEMO-APP/… 一行不动）。
-- 该项目的发现会出现在风险中心/项目中心的列表里，因此用一个一眼能认出的名字与前缀 `[EVAL]`。
--
-- 用法
-- ----
--   docker exec -i opensca-mysql mysql -u$MYSQL_USER -p$MYSQL_PASSWORD -D opensca \
--     < scripts/copilot-eval-seed.sql
--   （CI 由 .github/workflows/copilot-eval.yml 自动执行本文件）
--
-- 清理（不需要了再执行，顺序不能反：先子表后父表）
-- ----
--   -- 复核/复测记录有外键指向 finding，必须先删，否则删 finding 会被 FK 挡住（实测踩到）
--   DELETE FROM finding_review WHERE finding_id IN
--     (SELECT id FROM finding WHERE project_id = (SELECT id FROM project WHERE code = 'EVAL-COPILOT'));
--   DELETE FROM finding   WHERE project_id = (SELECT id FROM project WHERE code = 'EVAL-COPILOT');
--   DELETE FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1';
--   DELETE FROM project   WHERE code = 'EVAL-COPILOT';
--
-- 注意：清掉之后 `python scripts/eval-copilot-qa.py --dry-run` 会把相关用例记为 SKIP 并提示重跑本文件
-- ——这是刻意的 fail-closed（不静默跳过、也不假装通过）。

-- ① 项目（租户/工作区固定为 1：发现查询按 project.tenant_id 过滤，写成 NULL 会查不出来）
INSERT INTO project (tenant_id, workspace_id, name, code, status, description)
SELECT 1, 1, '[EVAL] Copilot 回答质量评测样本', 'EVAL-COPILOT', 'ACTIVE',
       '自动化评测专用项目：仅含评测样本，删除不影响业务数据（见 scripts/copilot-eval-seed.sql）'
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM project WHERE code = 'EVAL-COPILOT');

-- ② 扫描任务（扫描类用例指向它）
INSERT INTO scan_task (business_task_id, project_id, project_name, scanner_task_id,
                       input_object_key, output_prefix, source_object_name, formats_json,
                       status, progress, tenant_id)
SELECT 'EVAL-COPILOT-SCAN-1',
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] Copilot 回答质量评测样本', 'eval-scan-1',
       '', 'eval/', 'eval-sample.zip', CAST('["json","html"]' AS JSON),
       'COMPLETED', 100, 1
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1');

-- ③ 发现（每条的 raw_json 都带 extra_data.source，与结果分块/风险中心同一口径）
--  3.1 可达性 UNREACHABLE（osv-scanner 口径：is_called=false）
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] CVE-2024-99001 foo-utils 相关函数未被调用', 'high', 'foo-utils', '1.0.0', 'OPEN',
       CAST('{"rule_id":"CVE-2024-99001","description":"[EVAL] 评测样本：扫描服务未发现该漏洞函数被项目代码调用（OSV-Scanner is_called=false）。","recommendation":"升级到 1.0.1 或以上。","extra_data":{"source":"osv-scanner","is_called":false,"fixed_version":"1.0.1","pkg_path":"node_modules/foo-utils"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] CVE-2024-99001 foo-utils 相关函数未被调用');

--  3.2 可达性 UNREACHABLE（DepReach 口径：reachability.{url}.is_reachable=false）＋多引擎命中
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] CVE-2024-99002 bar-lib 在调用图上不可达', 'critical', 'bar-lib', '2.0.0', 'OPEN',
       CAST('{"rule_id":"CVE-2024-99002","description":"[EVAL] 评测样本：DepReach 判定该漏洞函数在调用图上不可达（is_reachable=false），且 trivy 也报出了同一问题。","recommendation":"升级到 2.0.2 或以上。","extra_data":{"source":"trivy+depreach","reachability":{"app/main.py":{"is_reachable":false}},"fixed_version":"2.0.2","pkg_path":"libs/bar-lib"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] CVE-2024-99002 bar-lib 在调用图上不可达');

--  3.3 依赖漏洞：带修复版本与依赖路径，无 VEX（NOT_STARTED = 未判定）
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] CVE-2024-99003 baz-core 存在已知漏洞', 'high', 'baz-core', '3.1.0', 'OPEN',
       CAST('{"rule_id":"CVE-2024-99003","description":"[EVAL] 评测样本：依赖漏洞，平台给出了修复版本与依赖路径。","recommendation":"升级到 3.1.1 或以上。","extra_data":{"source":"trivy","fixed_version":"3.1.1","pkg_path":"libs/baz-core"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] CVE-2024-99003 baz-core 存在已知漏洞');

--  3.4 组件生命周期 EOL（同一组件再记一条，让“问题最多的组件”有确定答案）
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] baz-core 3.1.0 已停止维护（EOL）', 'medium', 'baz-core', '3.1.0', 'OPEN',
       CAST('{"rule_id":"LIFECYCLE-001","description":"[EVAL] 评测样本：该组件版本已进入生命周期终止，不再获得安全修复。","extra_data":{"source":"lifecycle"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] baz-core 3.1.0 已停止维护（EOL）');

--  3.5 密钥/凭据类（内置检测器 secret-builtin 口径；值本身是占位串，不是真凭据）
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] 示例配置文件存在硬编码凭据', 'high', 'config/app.yml', '1.0', 'OPEN',
       CAST('{"rule_id":"SECRET-001","description":"[EVAL] 评测样本：配置文件中出现疑似硬编码凭据（示例占位值，非真实密钥）。","recommendation":"改用环境变量或密钥管理服务，并轮换该凭据。","extra_data":{"source":"secret-builtin","file_path":"config/app.yml"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] 示例配置文件存在硬编码凭据');

--  3.6 代码缺陷（SAST 口径）
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1'),
       (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] 未参数化的 SQL 拼接', 'medium', 'app/query.py', '1.0', 'OPEN',
       CAST('{"rule_id":"python.lang.security.audit.sqli","description":"[EVAL] 评测样本：字符串拼接构造 SQL，存在注入风险。","recommendation":"改用参数化查询。","extra_data":{"source":"semgrep","file_path":"app/query.py","start_line":42}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] 未参数化的 SQL 拼接');

-- ④ 兜底：把该项目的发现都挂到这条扫描任务上（老库先前建的样本可能没有 scan_task_id）
UPDATE finding
   SET scan_task_id = (SELECT id FROM scan_task WHERE business_task_id = 'EVAL-COPILOT-SCAN-1')
 WHERE project_id = (SELECT id FROM project WHERE code = 'EVAL-COPILOT')
   AND scan_task_id IS NULL;

-- 自检：应看到 1 个项目 / 1 条扫描任务 / 6 条发现 / 5 个来源引擎
SELECT p.code, p.tenant_id,
       (SELECT COUNT(*) FROM scan_task s WHERE s.project_id = p.id) AS scans,
       (SELECT COUNT(*) FROM finding f WHERE f.project_id = p.id) AS findings,
       (SELECT COUNT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.extra_data.source')))
          FROM finding f WHERE f.project_id = p.id) AS engines
  FROM project p
 WHERE p.code = 'EVAL-COPILOT';

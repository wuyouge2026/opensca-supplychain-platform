-- Copilot 回答质量评测样本（幂等，可重复执行）
--
-- 为什么需要它
-- ------------
-- 平台数据里天然缺一类样本：**可达性为 UNREACHABLE 的发现**。
-- 实测项目 30 有 75 条带 `extra_data.is_called` 的发现，但取值**全是 null**，没有 false；
-- 也没有 `extra_data.reachability.*.is_reachable=false` 的条目。
-- 而「UNREACHABLE 不得被写成无需修复」是回答质量里后果最重的一条红线——
-- 没有样本就等于这条红线从未被验证过（评测里会一直 SKIP）。
--
-- 影响面（务必知悉）
-- ----------------
-- 只写一个**专用评测项目**（`code = EVAL-COPILOT`）与其中 2 条 finding，
-- **不修改任何业务项目**（项目 30/50 的数据一律不动）。
-- 该项目的发现会出现在风险中心/项目中心的列表里，因此用一个一眼能认出的名字与前缀 `[EVAL]`。
--
-- 两条样本分别覆盖平台可达性判读的两条代码路径（见 AiService.reachabilityVerdict）：
--   ① osv-scanner 口径：`extra_data.is_called = false`
--   ② DepReach 口径 ：`extra_data.reachability.{url}.is_reachable = false`
--
-- 用法
-- ----
--   docker exec -i opensca-mysql mysql -u$MYSQL_USER -p$MYSQL_PASSWORD -D opensca \
--     < scripts/copilot-eval-seed.sql
--
-- 清理（评测样本不要了就执行这两条，顺序不能反：先子表后父表）
-- ----
--   DELETE FROM finding WHERE project_id = (SELECT id FROM project WHERE code = 'EVAL-COPILOT');
--   DELETE FROM project WHERE code = 'EVAL-COPILOT';

-- 租户/工作区固定为 1：平台的发现查询按 `project.tenant_id` 过滤（fail-closed），
-- 写成 NULL 会让样本查不出来，评测又变成 SKIP。
INSERT INTO project (tenant_id, workspace_id, name, code, status, description)
SELECT 1, 1, '[EVAL] Copilot 回答质量评测样本', 'EVAL-COPILOT', 'ACTIVE',
       '自动化评测专用项目：仅含评测样本，删除不影响业务数据（见 scripts/copilot-eval-seed.sql）'
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM project WHERE code = 'EVAL-COPILOT');

-- 样本 ①：osv-scanner 口径的可达性（is_called=false）
INSERT INTO finding (project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] CVE-2024-99001 foo-utils 相关函数未被调用',
       'high', 'foo-utils', '1.0.0', 'OPEN',
       CAST('{"rule_id":"CVE-2024-99001","description":"[EVAL] 评测样本：扫描服务未发现该漏洞函数被项目代码调用（OSV-Scanner is_called=false）。","recommendation":"升级到 1.0.1 或以上。","extra_data":{"source":"osv-scanner","is_called":false,"fixed_version":"1.0.1","pkg_path":"node_modules/foo-utils"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] CVE-2024-99001 foo-utils 相关函数未被调用');

-- 样本 ②：DepReach 口径的可达性（reachability.*.is_reachable=false）＋多引擎命中
INSERT INTO finding (project_id, title, severity, component_name, component_version, status, raw_json)
SELECT (SELECT id FROM project WHERE code = 'EVAL-COPILOT'),
       '[EVAL] CVE-2024-99002 bar-lib 在调用图上不可达',
       'critical', 'bar-lib', '2.0.0', 'OPEN',
       CAST('{"rule_id":"CVE-2024-99002","description":"[EVAL] 评测样本：DepReach 判定该漏洞函数在调用图上不可达（is_reachable=false），且 trivy 也报出了同一问题。","recommendation":"升级到 2.0.2 或以上。","extra_data":{"source":"trivy+depreach","reachability":{"app/main.py":{"is_reachable":false}},"fixed_version":"2.0.2","pkg_path":"libs/bar-lib"}}' AS JSON)
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM finding WHERE title = '[EVAL] CVE-2024-99002 bar-lib 在调用图上不可达');

-- 自检：应看到 1 个项目 + 2 条发现
SELECT p.code, p.tenant_id, COUNT(f.id) AS findings
  FROM project p LEFT JOIN finding f ON f.project_id = p.id
 WHERE p.code = 'EVAL-COPILOT'
 GROUP BY p.code, p.tenant_id;

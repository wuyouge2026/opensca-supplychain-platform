-- 双租户隔离集成测试数据（幂等；tenant 1 = 测试用户所属租户，tenant 2 = 对照租户）
-- 回滚：删除 code/business_task_id 以 SEED- 开头、title 以 'seed finding' 开头的行。
-- 注：JSON 字面量保持 ASCII，避免客户端字符集转换导致 Invalid JSON。
INSERT IGNORE INTO tenant (id, name, code, status) VALUES (2, 'seed-tenant-2', 'SEED-T2', 'ACTIVE');
INSERT IGNORE INTO project (tenant_id, name, code, supplier_name, owner, status)
  VALUES (1, 'seed-project-t1', 'SEED-T1', '', 'seed', 'ACTIVE');
INSERT IGNORE INTO project (tenant_id, name, code, supplier_name, owner, status)
  VALUES (2, 'seed-project-t2', 'SEED-T2', '', 'seed', 'ACTIVE');
INSERT IGNORE INTO scan_task (business_task_id, project_id, project_name, scanner_task_id,
  input_object_key, output_prefix, source_object_name, formats_json, status, result_object_key,
  report_object_keys_json)
  SELECT 'seed-bt-t1', p.id, p.name, 'scanner-seed-t1', '', '', '', '[]', 'COMPLETED', '', '[]'
  FROM project p WHERE p.code = 'SEED-T1'
  AND NOT EXISTS (SELECT 1 FROM scan_task s WHERE s.business_task_id = 'seed-bt-t1');
INSERT IGNORE INTO scan_task (business_task_id, project_id, project_name, scanner_task_id,
  input_object_key, output_prefix, source_object_name, formats_json, status, result_object_key,
  report_object_keys_json)
  SELECT 'seed-bt-t2', p.id, p.name, 'scanner-seed-t2', '', '', '', '[]', 'COMPLETED', '', '[]'
  FROM project p WHERE p.code = 'SEED-T2'
  AND NOT EXISTS (SELECT 1 FROM scan_task s WHERE s.business_task_id = 'seed-bt-t2');
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name,
  component_version, status, raw_json)
  SELECT st.id, st.project_id, 'seed finding t1', 'low', 'lodash', '4.17.11', 'OPEN',
    CAST('{"rule_id":"TEST-RULE-1","description":"known vuln in dependency","extra_data":{"engine":"opensca","cvss":3.1}}' AS JSON)
  FROM scan_task st WHERE st.business_task_id = 'seed-bt-t1'
  AND NOT EXISTS (SELECT 1 FROM finding f WHERE f.title = 'seed finding t1');
INSERT INTO finding (scan_task_id, project_id, title, severity, component_name,
  component_version, status, raw_json)
  SELECT st.id, st.project_id, 'seed finding t2', 'high', 'axios', '0.21.1', 'OPEN',
    CAST('{"rule_id":"TEST-RULE-2","description":"known vuln in dependency","extra_data":{"engine":"opensca","cvss":7.5}}' AS JSON)
  FROM scan_task st WHERE st.business_task_id = 'seed-bt-t2'
  AND NOT EXISTS (SELECT 1 FROM finding f WHERE f.title = 'seed finding t2');

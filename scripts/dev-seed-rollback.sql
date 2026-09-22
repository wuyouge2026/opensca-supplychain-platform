-- ═══════════════════════════════════════════════════════════
-- OpenSCA Supply Chain Platform — 演示环境种子数据回滚
-- ═══════════════════════════════════════════════════════════
--
-- 所有 DEMO- 前缀的数据都会被清理；admin 用户和系统角色保留。
-- 使用：
--   docker exec -i opensca-mysql mysql -uopensca -p<pwd> opensca < scripts/dev-seed-rollback.sql
-- ═══════════════════════════════════════════════════════════

SET FOREIGN_KEY_CHECKS = 0;

-- 15. remediation_draft（无业务键前缀，靠创建者区分）
DELETE FROM remediation_draft WHERE username IN ('demo', 'admin');

-- 14. copilot_message → copilot_conversation
DELETE FROM copilot_message WHERE conversation_id IN (
  SELECT id FROM copilot_conversation WHERE username IN ('demo', 'admin')
);
DELETE FROM copilot_conversation WHERE username IN ('demo', 'admin');

-- 13. component_edge → component_node
DELETE FROM component_edge WHERE scan_task_id IN (
  SELECT id FROM scan_task WHERE business_task_id LIKE 'DEMO-BT-%'
);
DELETE FROM component_node WHERE scan_task_id IN (
  SELECT id FROM scan_task WHERE business_task_id LIKE 'DEMO-BT-%'
);

-- 12. audit_log（seed 场景专用动作）
DELETE FROM audit_log WHERE action IN (
  'SCAN_CREATE', 'FINDING_CONFIRM', 'FINDING_REVIEW', 'REPORT_GENERATE',
  'LICENSE_POLICY_CREATE', 'LICENSE_POLICY_UPDATE', 'PROJECT_CREATE',
  'SCAN_RETRY', 'SYSTEM_SETTING_UPDATE', 'SBOM_UPLOAD',
  'REMEDIATION_DRAFT_GENERATE', 'COPILOT_CHAT', 'ASSET_SYNC'
);

-- 11. system_setting
DELETE FROM system_setting WHERE setting_key IN (
  'scan.default_timeout', 'scan.max_parallel', 'audit.log_enabled',
  'report.default_template', 'api.rate_limit_per_min',
  'token_hours', 'audit_log_enabled'
);

-- 10. license_policy
DELETE FROM license_policy WHERE note LIKE '%合规红线%' OR license_id = '*';
DELETE FROM license_policy WHERE updated_by IN ('admin', 'demo');

-- 9. sbom_record → report
DELETE FROM sbom_record WHERE object_key LIKE 'sboms/%';
DELETE FROM report WHERE object_key LIKE 'reports/%';

-- 8. finding_review / finding_retest
DELETE FROM finding_review WHERE finding_id IN (SELECT id FROM finding WHERE title LIKE '%(Log4Shell)%');
DELETE FROM finding_retest WHERE finding_id IN (SELECT id FROM finding WHERE title LIKE 'Django%');

-- 7. finding（关联 DEMO-BT 任务）
DELETE FROM finding WHERE scan_task_id IN (
  SELECT id FROM scan_task WHERE business_task_id LIKE 'DEMO-BT-%'
);

-- 6. scan_result
DELETE FROM scan_result WHERE business_task_id LIKE 'DEMO-BT-%';

-- 5. scan_task
DELETE FROM scan_task WHERE business_task_id LIKE 'DEMO-BT-%';

-- 4. asset（通过项目关联）
DELETE FROM asset WHERE project_id IN (
  SELECT id FROM project WHERE code IN ('ERP','OA','CRM','PAY-GW','DATA','SCM','DEMO-MC','DEMO-APP','DEMO-ECOMM','DEMO-MQ','DEMO-LOG','DEMO-APIGW')
);

-- 3. supplier
DELETE FROM supplier WHERE code LIKE 'SUP-%';

-- 2. project
DELETE FROM project WHERE code IN ('ERP','OA','CRM','PAY-GW','DATA','SCM','DEMO-MC','DEMO-APP','DEMO-ECOMM','DEMO-MQ','DEMO-LOG','DEMO-APIGW');

-- 1. workspace → tenant
DELETE FROM workspace WHERE code IN ('DEFAULT-WS','PROD-WS','TEST-WS','DEMO-WS');
DELETE FROM tenant WHERE code IN ('DEMO-T');
-- 注意：默认租户 DEFAULT 保留（id=1），因为 admin 用户的 tenant 关联可能依赖它

SET FOREIGN_KEY_CHECKS = 1;

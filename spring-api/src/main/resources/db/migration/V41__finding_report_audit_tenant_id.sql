-- finding / report / audit_log 补租户标识（V41，P2-c：客户隔离标识落每个实体）。
--
-- 目标（路线图 docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §三 P2-c）：
--   「数据落库即带客户隔离标识」，供未来的直查/导出/客户级汇总直接按 tenant_id 收窄，
--   不必每次都经 project / scan_task 链式推导。
--
-- ⚠️ 刻意不改任何既有查询（P2-c 范围边界）：
--   现有的链式隔离（finding 经 scan_task/project、report 经 scan_task/assessment/customer、
--   audit_log 全量可见）继续工作；本迁移只补「落库标识 + 新写入路径写值」。
--   查询切换（WHERE tenant_id = ?）留后续批次——一次切换三张高频表的查询面回归风险过大。
--
-- 字段口径：
--   三列全部 NULL 可空加列。存量回填按既有归属链推导（见下）；推导不出的行保持 NULL
--   （fail-closed：NULL 对租户查询不可见，与 V4 对无项目扫描的口径一致），不猜、不归
--   哨兵租户。
--
-- 回填链（与 V4/V17/V31 的既有口径同源）：
--   finding   ← scan_task_id → scan_task.tenant_id（临时扫描无项目也有归属；链缺失留 NULL）
--   report    ← scan_task_id 优先 → scan_task.tenant_id；
--               scan_task_id 为空的行经 assessment_id → checklist_assessment.tenant_id；
--               再为空的经 business_task_id = 'cust:{id}' → customer.tenant_id；
--               全部走不通保持 NULL
--   audit_log ← 操作人列 actor（username 字符串，V1 表结构）→ sys_user.tenant_id；
--               操作人不存在（system / 已删用户）保持 NULL——审计行没有业务归属链，
--               只能按操作人推断
--
-- 索引：idx_finding_tenant / idx_report_tenant / idx_audit_log_tenant——按租户收窄的
--   直查/导出（P3 批次的查询切换）直接命中，不做复合索引（既有查询不按 tenant_id 过滤）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V41__finding_report_audit_tenant_id.rollback.sql（手工执行）

-- ── finding ──────────────────────────────────────────────
ALTER TABLE finding ADD COLUMN tenant_id BIGINT NULL;

UPDATE finding f
SET f.tenant_id = (SELECT s.tenant_id FROM scan_task s WHERE s.id = f.scan_task_id)
WHERE f.tenant_id IS NULL;

CREATE INDEX idx_finding_tenant ON finding (tenant_id);

-- ── report ───────────────────────────────────────────────
ALTER TABLE report ADD COLUMN tenant_id BIGINT NULL;

-- 优先 scan_task 链（标准报告/检查表报告有 scan_task_id 的行）
UPDATE report r
SET r.tenant_id = (SELECT s.tenant_id FROM scan_task s WHERE s.id = r.scan_task_id)
WHERE r.tenant_id IS NULL;

-- 次选 assessment 链（scan_task_id 为空的检查表/综合报告行）
UPDATE report r
SET r.tenant_id = (SELECT ca.tenant_id FROM checklist_assessment ca WHERE ca.id = r.assessment_id)
WHERE r.tenant_id IS NULL;

-- 最后 customer 链（business_task_id = 'cust:{customerId}' 的客户整体报告行）
UPDATE report r
JOIN customer c
  ON c.id = CAST(SUBSTRING(r.business_task_id, 6) AS UNSIGNED)
SET r.tenant_id = c.tenant_id
WHERE r.tenant_id IS NULL AND r.business_task_id LIKE 'cust:%';

CREATE INDEX idx_report_tenant ON report (tenant_id);

-- ── audit_log ────────────────────────────────────────────
ALTER TABLE audit_log ADD COLUMN tenant_id BIGINT NULL;

-- 操作人列 actor 是 username 字符串（V1 表结构）；按 sys_user.username 回填
UPDATE audit_log a
SET a.tenant_id = (SELECT u.tenant_id FROM sys_user u WHERE u.username = a.actor)
WHERE a.tenant_id IS NULL;

CREATE INDEX idx_audit_log_tenant ON audit_log (tenant_id);

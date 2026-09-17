-- 扫描任务的「租户归属」：给 scan_task 增加 tenant_id。
--
-- 背景（审计 §11.21 F-3）：此前扫描任务的可见性按 project → tenant 推导，
-- 因此**不属于任何项目**的扫描（POST /api/scans 未传 projectId）对自己也不可见：
-- 创建成功后接口读回自己刚建的任务会 404，最终整个事务回滚，任务凭空消失（仅消耗自增 id）。
--
-- 修复方式：任务直接带租户归属，读写按 tenant_id 判定，无项目扫描亦可被其租户看见。
ALTER TABLE scan_task ADD COLUMN tenant_id BIGINT NULL;

CREATE INDEX idx_scan_task_tenant ON scan_task (tenant_id);

-- 历史数据回填：能经 project 推断的按 project 归属回填。
UPDATE scan_task st
JOIN project p ON st.project_id = p.id
SET st.tenant_id = p.tenant_id
WHERE st.tenant_id IS NULL;

-- 说明：无 project 的历史数据无法推断租户，保持 NULL —— 对任何租户都不可见（fail-closed），
-- 与迁移前行为一致，不会因此暴露历史数据。

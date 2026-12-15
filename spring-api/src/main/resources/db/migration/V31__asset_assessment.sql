-- 资产模型补齐评估字段与租户归属（V31，P1-1）。
--
-- 为什么需要这些列：资产中心此前只有「名称/版本/生态/purl/许可」，没有类型、重要性、
--   负责人，也没有租户归属列——「围绕资产做评估」无法表达资产的重要性与责任归属，
--   风险排序/处置优先级都只能靠项目层级近似。本迁移为资产补上评估维度，并把 tenant_id
--   固化到资产行上（从 owning project 派生，不接受任何外部输入）。
--
-- 字段口径（与前端编辑、AssetService 校验保持同一套）：
--   asset_type  VARCHAR(32) NOT NULL DEFAULT 'COMPONENT'
--               允许值：COMPONENT（组件，扫描同步的默认值）/ SYSTEM（系统）/
--               APPLICATION（应用）/ SERVICE（服务）/ OTHER（其它）
--   criticality VARCHAR(16) NOT NULL DEFAULT 'MEDIUM'
--               允许值：CRITICAL / HIGH / MEDIUM / LOW
--   owner       VARCHAR(120) NULL   负责人（可空）
--   tenant_id   BIGINT NOT NULL     资产归属租户；只能从 project.tenant_id 派生
--
-- 为什么 tenant_id 可空加列、回填后再收紧 NOT NULL：
--   存量资产的 tenant_id 起初没有值，必须先回填再收紧，否则 ALTER 会因 NULL 失败。
--   回填只从 owning project 派生：asset JOIN project ON p.id = a.project_id。
--
-- 孤儿资产（project 缺失，或 project.tenant_id 为空）：
--   这类行在现有所有租户隔离查询里本来就不可见（列表/详情都按 a.project_id IN
--   (SELECT id FROM project WHERE tenant_id = ?) 过滤），也不属于任何真实租户。
--   为了不丢数据、又让 tenant_id 的 NOT NULL 不因历史脏数据失败，把它们回填为哨兵值 0
--   （tenant.id 自增从 1 开始，0 不对应任何真实租户，对任何租户都不可见，fail-closed）。
--   不建 tenant 外键：哨兵 0 没有 tenant 行，且资产租户归属由服务层按 project 校验。
--
-- 索引：
--   idx_asset_project_name (project_id, name)  资产聚合/按项目+名称定位
--   idx_asset_tenant (tenant_id)               按租户收窄资产范围
--
-- 回滚脚本：见 src/main/resources/db/rollback/V31__asset_assessment.rollback.sql（手工执行）

ALTER TABLE asset
  ADD COLUMN asset_type VARCHAR(32) NOT NULL DEFAULT 'COMPONENT' AFTER license,
  ADD COLUMN criticality VARCHAR(16) NOT NULL DEFAULT 'MEDIUM' AFTER asset_type,
  ADD COLUMN owner VARCHAR(120) NULL AFTER criticality,
  ADD COLUMN tenant_id BIGINT NULL AFTER project_id;

-- 从所属项目回填租户归属（project 缺失的资产自然被 JOIN 排除）
UPDATE asset a JOIN project p ON p.id = a.project_id
SET a.tenant_id = p.tenant_id
WHERE a.tenant_id IS NULL;

-- 仍为 NULL 的孤儿资产：保留数据，落哨兵 0（不对应任何真实租户，对所有租户不可见）
UPDATE asset SET tenant_id = 0 WHERE tenant_id IS NULL;

ALTER TABLE asset MODIFY COLUMN tenant_id BIGINT NOT NULL;

ALTER TABLE asset
  ADD INDEX idx_asset_project_name (project_id, name),
  ADD INDEX idx_asset_tenant (tenant_id);

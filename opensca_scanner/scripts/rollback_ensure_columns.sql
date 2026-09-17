-- 回滚脚本：撤销 PostgreSQL 侧的运行期列补齐（service/db.py 的 _ensure_*_columns）
--
-- 背景（审计 P2-11）：
--   Python 服务在启动时用 `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` 自动补齐若干列
--   （见 service/db.py:1010-1100）。这类运行期 DDL 原先没有对应回滚脚本，
--   与 AGENTS.md「DDL 变更必须附带回滚 SQL」的要求不一致。
--
-- 执行方式（人工，仅在需要回退到旧版本 schema 时）：
--   psql "$DATABASE_URL" -f scripts/rollback_ensure_columns.sql
--
-- 注意：
--   1. DROP COLUMN 会丢失该列数据，执行前请先备份；
--   2. 若新版本服务仍在运行，启动时会再次把这些列加回来（幂等），
--      因此回滚必须与"代码回滚"同时进行；
--   3. 本脚本仅覆盖自研服务自动补齐的列，业务表的初始建表语句见 db.py 的 _ensure_tables。

BEGIN;

-- scan_tasks
ALTER TABLE scan_tasks
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id,
  DROP COLUMN IF EXISTS project_id,
  DROP COLUMN IF EXISTS customer_name,
  DROP COLUMN IF EXISTS owner,
  DROP COLUMN IF EXISTS tags,
  DROP COLUMN IF EXISTS queued_at,
  DROP COLUMN IF EXISTS retry_count,
  DROP COLUMN IF EXISTS parent_scan_id,
  DROP COLUMN IF EXISTS request_data;

-- assets
ALTER TABLE assets
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id,
  DROP COLUMN IF EXISTS project_id,
  DROP COLUMN IF EXISTS supplier_id;

-- sbom_records
ALTER TABLE sbom_records
  DROP COLUMN IF EXISTS record_key,
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id,
  DROP COLUMN IF EXISTS project_id,
  DROP COLUMN IF EXISTS source,
  DROP COLUMN IF EXISTS metadata,
  DROP COLUMN IF EXISTS updated_at;

-- projects
ALTER TABLE projects
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id;

-- suppliers
ALTER TABLE suppliers
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id;

-- findings
ALTER TABLE findings
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id,
  DROP COLUMN IF EXISTS project_id;

-- audit_logs
ALTER TABLE audit_logs
  DROP COLUMN IF EXISTS tenant_id,
  DROP COLUMN IF EXISTS workspace_id,
  DROP COLUMN IF EXISTS project_id;

COMMIT;

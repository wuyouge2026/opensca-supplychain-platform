-- V16: 客户维度（customer）
-- 需求：客户有多个软件做技术评估；管理评估按客户只做一次；客户出整体报告。
-- 设计：.project/specs/customer-dimension/design.md（2026-11-02 业务确认 D1-D5）

-- ── 1. 客户实体（被评估单位，业务维度；tenant 是平台隔离维度） ──
CREATE TABLE IF NOT EXISTS customer (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NULL,
  name VARCHAR(200) NOT NULL,
  code VARCHAR(100) NOT NULL UNIQUE,
  contact VARCHAR(120) NOT NULL DEFAULT '',
  industry VARCHAR(120) NOT NULL DEFAULT '',
  status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
  description TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_customer_tenant FOREIGN KEY (tenant_id) REFERENCES tenant(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE INDEX idx_customer_tenant ON customer(tenant_id);

-- ── 2. 软件归属客户（可空：存量软件未归类） ──
ALTER TABLE project
  ADD COLUMN customer_id BIGINT NULL,
  ADD CONSTRAINT fk_project_customer FOREIGN KEY (customer_id) REFERENCES customer(id),
  ADD INDEX idx_project_customer (customer_id);

-- ── 3. 管理评估支持客户级（scope=CUSTOMER 时按客户聚合事实，project_id 放宽可空） ──
ALTER TABLE checklist_assessment
  ADD COLUMN customer_id BIGINT NULL,
  ADD COLUMN scope VARCHAR(16) NOT NULL DEFAULT 'PROJECT',
  MODIFY project_id BIGINT NULL,
  ADD CONSTRAINT fk_assessment_customer FOREIGN KEY (customer_id) REFERENCES customer(id),
  ADD INDEX idx_assessment_customer (customer_id);

-- 回滚脚本（AGENTS.md 硬性要求；Flyway 不自动执行，人工执行）：
-- ALTER TABLE checklist_assessment MODIFY project_id BIGINT NOT NULL;
-- ALTER TABLE checklist_assessment DROP FOREIGN KEY fk_assessment_customer;
-- ALTER TABLE checklist_assessment DROP INDEX idx_assessment_customer,
--   DROP COLUMN customer_id, DROP COLUMN scope;
-- ALTER TABLE project DROP FOREIGN KEY fk_project_customer;
-- ALTER TABLE project DROP INDEX idx_project_customer, DROP COLUMN customer_id;
-- DROP TABLE IF EXISTS customer;

-- 例外审批实体（V40，P2-b：project_exception_approval）。
--
-- 为什么要有这张表：
--   路线图（docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §三 P2-b）：
--   高风险不可修时的风险接受需要显式留痕——为什么接受（原因）、用什么补偿（补偿措施）、
--   谁批准（审批人）、批到什么时候（有效期）、到期要复核。finding_id 可空：关联具体发现的
--   例外，或项目级例外（null = 整个项目的风险接受口径）。
--
-- 字段口径（与 ProjectExceptionService 保持同一套）：
--   finding_id  BIGINT NULL         关联的发现 ID；NULL = 项目级例外（不指向具体发现）
--   risk_level  VARCHAR(16) NOT NULL 风险等级（critical/high/medium/low，服务层小写归一）
--   reason      VARCHAR(500) NOT NULL 例外原因（为什么不能修/为什么接受）
--   compensation VARCHAR(500) NOT NULL 补偿措施（接受风险后的缓解手段）
--   approver    VARCHAR(80) NOT NULL  审批人姓名/账号（业务留痕，非登录账号外键）
--   valid_until DATE NOT NULL         有效期截止日（含当日）；过期由列表读取时惰性置 EXPIRED
--   status      VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'
--               三态：ACTIVE（生效中）/ EXPIRED（已到期，读路径惰性写回）/
--               REVOKED（已撤销，撤销是终态）
--   created_by  VARCHAR(80) NOT NULL  创建人（当前登录用户名；创建仅限 ADMIN）
--   created_at / updated_at             行时间戳（updated_at 随状态写回变化）
--
-- 为什么 tenant_id 直接落在表上：
--   例外列表按 tenant_id 直接过滤（与 project_stage 的 V37 口径一致），跨租户按不存在 404。
--
-- 为什么不建 finding / project 外键：
--   沿用 V37 的既定风格：例外审批是「风险接受决策」的留痕，发现被改挂/项目被删除后，
--   「当时谁批准接受这个风险」仍应可审计。归属正确性由服务层读写时校验。
--
-- 索引：
--   idx_exception_tenant (tenant_id)          按租户收窄
--   idx_exception_project (tenant_id, project_id)  项目详情例外列表点查（租户+项目复合）
--   idx_exception_valid_until (valid_until)   到期复核扫描（P3 客户级汇总/提醒将按日期查）
--
-- 回滚脚本：见 src/main/resources/db/rollback/V40__project_exception_approval.rollback.sql（手工执行）

CREATE TABLE project_exception_approval (
  id BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  finding_id BIGINT NULL,
  risk_level VARCHAR(16) NOT NULL,
  reason VARCHAR(500) NOT NULL,
  compensation VARCHAR(500) NOT NULL,
  approver VARCHAR(80) NOT NULL,
  valid_until DATE NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
  created_by VARCHAR(80) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_exception_tenant (tenant_id),
  KEY idx_exception_project (tenant_id, project_id),
  KEY idx_exception_valid_until (valid_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

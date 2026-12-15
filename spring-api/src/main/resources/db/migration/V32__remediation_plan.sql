-- 整改计划实体与权限点（V32，P1-2）。
--
-- 为什么要有这张表：
--   此前只有 remediation_draft（AI 修复建议草稿，按 user_id 归属、只是文本），
--   没有“谁负责 / 何时完成 / 用什么措施 / 谁验证关闭”的业务实体，
--   风险登记/处置计划/优先级无法从库里回答。本表是整改建议与防护措施的**业务事实**：
--   整改了多少、谁负责、是否逾期、是否验证关闭，都以 remediation_plan 为准，
--   不再借 finding.status 近似。
--   与 remediation_draft 物理隔离：草稿仍是草稿，不参与任何统计与本表状态机。
--
-- 字段口径（与 RemediationPlanService 校验保持同一套）：
--   strategy VARCHAR(16) NOT NULL
--               允许值：MITIGATE（缓解/修复）/ ACCEPT（接受）/ TRANSFER（转移）/ AVOID（规避）
--   status   VARCHAR(16) NOT NULL DEFAULT 'OPEN'
--               允许值：OPEN / IN_PROGRESS / DONE / VERIFIED / CLOSED
--               状态机（服务层强制）：OPEN→IN_PROGRESS→DONE→VERIFIED→CLOSED；
--               另允许 DONE→IN_PROGRESS（验证不通过打回）；CLOSED 为终态，不提供 DELETE。
--   owner          VARCHAR(120) NULL  负责人（可为空）
--   due_date       DATE NULL          计划完成日（可为空；逾期口径见服务层）
--   measures       TEXT NULL           防护/整改措施
--   verification_note TEXT NULL        验证说明（进入 DONE/VERIFIED 前必须非空）
--   verified_by / verified_at          进入 VERIFIED 时由服务层写入当前用户与时间
--   created_by     VARCHAR(120) NOT NULL DEFAULT ''  创建人（服务层写当前用户）
--   created_at / updated_at            行时间戳
--
-- 为什么 tenant_id 直接落在表上，而不是只经 project_id 从属推导：
--   整改计划是租户内处置资产，列表/计数/状态推进都按 tenant_id 直接过滤；
--   同时避免 project 被删除后计划随子查询一起“消失”。
--
-- 为什么不建 finding / project / asset 外键：
--   沿用 V29（project_risk_score）/ V31（资产孤儿行）的既定风格：处置计划是历史与
--   审计证据，finding/项目被删除或归档后仍应保留“当时怎么处置、何时关闭”的记录；
--   级联删除会把整改历史拦腰截断。归属正确性由服务层在创建/更新时按
--   tenant_id + project_id + finding_id 校验（跨租户按不存在 404），查询一律带 tenant_id。
--
-- 索引：
--   idx_remediation_plan_project (tenant_id, project_id)  按租户+项目收窄列表/计数
--   idx_remediation_plan_status  (tenant_id, status)      byStatus 聚合与逾期统计
--   idx_remediation_plan_finding (finding_id)             按风险发现回查整改计划
--
-- 权限点：
--   remediation:manage（创建/编辑/推进整改计划状态与闭环验证）。
--   V23 的 remediation:draft 只覆盖 AI 草稿，不覆盖业务整改；本迁移按 V30 的
--   INSERT IGNORE + 按 code 取行授权口径，授给 ADMIN 与 USER（与 V23 两内置角色
--   拥有全部业务动作的现状一致）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V32__remediation_plan.rollback.sql（手工执行）

CREATE TABLE remediation_plan (
  id BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  finding_id BIGINT NULL,
  asset_id BIGINT NULL,
  title VARCHAR(500) NOT NULL,
  strategy VARCHAR(16) NOT NULL,
  owner VARCHAR(120) NULL,
  due_date DATE NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
  measures TEXT NULL,
  verification_note TEXT NULL,
  created_by VARCHAR(120) NOT NULL DEFAULT '',
  verified_by VARCHAR(120) NULL,
  verified_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_remediation_plan_project (tenant_id, project_id),
  KEY idx_remediation_plan_status (tenant_id, status),
  KEY idx_remediation_plan_finding (finding_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO permission (code, name, module, description)
VALUES ('remediation:manage', '整改计划维护', 'remediation', '创建/编辑整改计划、推进状态与闭环验证');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', 'remediation:manage', 'migration' FROM permission WHERE code = 'remediation:manage'
  UNION ALL
  SELECT 'USER', 'remediation:manage', 'migration' FROM permission WHERE code = 'remediation:manage';

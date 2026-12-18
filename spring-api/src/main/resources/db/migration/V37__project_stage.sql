-- 项目七阶段编排层（V37，P0：ProjectStage 编排骨架）。
--
-- 为什么要有这张表：
--   平台已有扫描/依赖/SBOM/风险/整改/哈希校验等能力，但它们是散点——没有任何实体回答
--   「这个项目评估走到哪一步了」。本表把路线图（docs/superpowers/specs/
--   2026-12-18-roadmap-final-no-third-party.md §二）的七阶段显式实例化到每个项目：
--   资产接入 → 自动化检测 → 依赖治理 → SBOM 透明化 → 风险定级 → 闭环处置 → 可信验证。
--   P0 只做骨架：建项目自动实例化 7 行 + 状态推进 + 只读时间线；阶段门禁自动判定
--   （准入/准出用现有数据判定）与项目状态六态流转是 P1，不在本迁移表达。
--
-- 字段口径（与 ProjectStageService 保持同一套）：
--   stage_no   INT NOT NULL          1..7，固定顺序（uk_stage 的一半）
--   stage_key  VARCHAR(32) NOT NULL  7 个固定键：asset_intake / auto_scan / dep_governance /
--                                    sbom_transparency / risk_grading / closed_loop / trusted_verify
--   stage_name VARCHAR(100) NOT NULL 中文名（实例化时由服务层写入模板名，不依赖前端翻译）
--   status     VARCHAR(16) NOT NULL DEFAULT 'PENDING'
--              P0 只保留四态：PENDING / IN_PROGRESS / COMPLETED / BLOCKED。
--              门禁结论（六态流转、gate 结论列）是 P1 的字段，现在不建。
--   owner      VARCHAR(120) NULL     阶段负责人（可空）
--   note       VARCHAR(500) NULL     阶段备注（推进时随手留痕）
--   started_at   TIMESTAMP NULL      首次进入 IN_PROGRESS 的时间（服务层写）
--   completed_at TIMESTAMP NULL      进入 COMPLETED 的时间（服务层写）
--   created_at / updated_at            行时间戳（updated_at 随推进变化，审计之外的时间线索）
--
-- 为什么 tenant_id 直接落在表上：
--   阶段列表/推进都按 tenant_id 直接过滤（与 remediation_plan 的 V32 口径一致），
--   避免每条查询都经 project 子查询转一层；跨租户按不存在 404。
--
-- 为什么不建 project 外键：
--   沿用 V29（project_risk_score）/ V31（资产孤儿行）/ V32（整改计划）的既定风格：
--   阶段实例是「评估过程」的留痕，项目被删除或归档后，"当时走到哪一步、谁推进的"
--   仍应可审计；级联删除会把过程记录拦腰截断。归属正确性由服务层在读写时按
--   tenant_id + project_id 校验（跨租户按不存在 404）。
--
-- 索引：
--   uk_stage (project_id, stage_no)   唯一约束：一个项目每个阶段恰一行，
--                                     ensureStages 的幂等性靠它兜底
--   idx_stage_tenant (tenant_id)      按租户收窄（客户切换/租户级聚合）
--   idx_stage_project (project_id)    项目详情时间线的点查
--
-- 回滚脚本：见 src/main/resources/db/rollback/V37__project_stage.rollback.sql（手工执行）

CREATE TABLE project_stage (
  id BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  stage_no INT NOT NULL,
  stage_key VARCHAR(32) NOT NULL,
  stage_name VARCHAR(100) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
  owner VARCHAR(120) NULL,
  note VARCHAR(500) NULL,
  started_at TIMESTAMP NULL,
  completed_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_stage (project_id, stage_no),
  KEY idx_stage_tenant (tenant_id),
  KEY idx_stage_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

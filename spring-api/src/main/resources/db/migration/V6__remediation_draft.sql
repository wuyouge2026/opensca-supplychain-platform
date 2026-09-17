-- AI 修复建议草稿（V6）
--
-- 设计口径（详见 .project/decisions/remediation-draft-design-2026-09-17.md）：
-- 1) **草稿不是业务事实**：本表任何字段都不参与风险评级、报告与合规结论的计算；
-- 2) **零业务回写**：本功能涉及的所有写操作只写本表与 audit_log，
--    绝不写 finding / finding_review / finding_retest / report / scan_result；
-- 3) 可见范围：**仅创建者本人**——查询一律同时限定 tenant_id 与 user_id，越权/不存在统一 404；
-- 4) 数据最小化：只存正文与元数据，**不存 finding 的字段快照**
--    （finding_updated_at 只是一个时间戳，用于提示"依据可能已过期"）；
-- 5) 可追溯：model 与 prompt_version 必须随每份草稿落库，出问题时要能归因到"哪版提示词、哪个模型"。

CREATE TABLE remediation_draft (
  id                 BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id          BIGINT NOT NULL,
  user_id            BIGINT NOT NULL,
  username           VARCHAR(80) NOT NULL,
  finding_id         BIGINT NOT NULL,
  project_id         BIGINT NULL,
  component          VARCHAR(300) NOT NULL DEFAULT '',
  severity           VARCHAR(32) NOT NULL DEFAULT '',
  title              VARCHAR(500) NOT NULL DEFAULT '',
  content            TEXT NOT NULL,
  status             VARCHAR(16) NOT NULL DEFAULT 'DRAFT',
  source             VARCHAR(32) NOT NULL DEFAULT 'LLM',
  model              VARCHAR(120) NOT NULL DEFAULT '',
  prompt_version     VARCHAR(32) NOT NULL DEFAULT '',
  finding_updated_at TIMESTAMP NULL,
  reviewed_by        VARCHAR(80) NULL,
  reviewed_at        TIMESTAMP NULL,
  review_comment     VARCHAR(1000) NULL,
  created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_remediation_owner (tenant_id, user_id, updated_at),
  KEY idx_remediation_finding (finding_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

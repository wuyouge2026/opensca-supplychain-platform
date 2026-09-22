-- V12: 检查表评估模块（模板 → 作业 → 逐条应答 → 合成结果 → 报告归属）。
--
-- 为什么单开一块表群而不是复用 compliance：
--   现有 compliance 是**只读**的静态控制项匹配（ComplianceController 仅两个 GET，判定在扫描服务
--   core/compliance/checker.py），既没有人工应答也没有落库。本模块要承载"人工填写 + 机器回填 +
--   冲突裁决 + 口径冻结"，与它并存会让"合规"出现两套口径。因此独立成表，compliance 保持只读。
--
-- 三条口径红线落在结构上（服务层实现，此处记录以免后人误读表）：
--   1. 「未评估」与「不符合」必须分开：checklist_response.verdict 的 NOT_ASSESSED 表示
--      "材料未提供、无法核验"，**不计入分母**；把前者写成后者等于替被评估方下结论。
--   2. 冲突裁决取更严一方，结果落 effective_verdict：报告与统计只读这一列，
--      否则"同一次评估重算得到不同分数"会变成常态。豁免只标注、不改写生效值。
--   3. 否决门 7 项独立于评分：门不过就是不过（checklist_assessment_summary.veto_passed），
--      与 score_rate 互不掩盖。
--
-- 口径演进可追溯：checklist_assessment_summary.engine_version 记录算法版本；
--   checklist_item.full_score 显式落库（当前恒 2.00），未来改口径不会污染历史作业。
--
-- 报告归属约定：`report.business_task_id` 是 NOT NULL 的既有约束，检查表报告约定写作
--   `chk:{assessment_id}`（扫描报告写 business_task_id）；另加 report.assessment_id 便于按作业归集，
--   否则 evidence 导出（report JOIN scan_task）会漏掉 scan_task_id 为空的检查表报告。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V12__checklist_assessment.rollback.sql（手工执行）

-- ── 1. 术语替换档案（去领域化） ────────────────────────────────
-- 为什么单独建档案而不是把替换词写进代码：同一张检查表要能服务不同行业，
-- 替换表属于**数据**（可评审、可版本化），不属于代码。
CREATE TABLE IF NOT EXISTS terminology_profile (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  code VARCHAR(100) NOT NULL,
  name VARCHAR(200) NOT NULL,
  note VARCHAR(500) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uk_terminology_profile (tenant_id, code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS terminology_rule (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  profile_id BIGINT NOT NULL,
  pattern VARCHAR(200) NOT NULL,
  replacement VARCHAR(200) NOT NULL,
  is_regex TINYINT(1) NOT NULL DEFAULT 0,
  sort_order INT NOT NULL DEFAULT 0,
  hit_count INT NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_terminology_rule_profile FOREIGN KEY (profile_id)
    REFERENCES terminology_profile(id) ON DELETE CASCADE,
  UNIQUE KEY uk_terminology_rule (profile_id, pattern),
  INDEX idx_terminology_rule_order (profile_id, sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── 2. 检查表模板与版本 ────────────────────────────────────────
-- 为什么模板与版本分表：检查表会改版，历史作业必须锁定到"当时那一版"，
-- 所以条款快照挂在版本上；模板只是逻辑主体（改名不影响历史）。
CREATE TABLE IF NOT EXISTS checklist_template (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  code VARCHAR(100) NOT NULL,
  name VARCHAR(200) NOT NULL,
  domain_label VARCHAR(80) NOT NULL DEFAULT '',
  status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
  created_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_checklist_template_tenant FOREIGN KEY (tenant_id) REFERENCES tenant(id),
  UNIQUE KEY uk_checklist_template (tenant_id, code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS checklist_template_version (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  template_id BIGINT NOT NULL,
  version_no INT NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
  source_object_key VARCHAR(500) NOT NULL,
  source_checksum CHAR(64) NOT NULL,
  source_format VARCHAR(16) NOT NULL DEFAULT 'docx',
  terminology_profile_id BIGINT NULL,
  scale_json JSON NULL,
  veto_mode VARCHAR(16) NOT NULL DEFAULT 'ALL_PASS',
  item_count INT NOT NULL DEFAULT 0,
  released_at TIMESTAMP NULL,
  released_by VARCHAR(120) NULL,
  locked_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_version_template FOREIGN KEY (template_id)
    REFERENCES checklist_template(id) ON DELETE CASCADE,
  CONSTRAINT fk_version_terminology FOREIGN KEY (terminology_profile_id)
    REFERENCES terminology_profile(id),
  UNIQUE KEY uk_version_no (template_id, version_no),
  INDEX idx_version_status (template_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 分组树（检查域 / 一级分类 / 二级分类），用物化路径保序
CREATE TABLE IF NOT EXISTS checklist_section (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  version_id BIGINT NOT NULL,
  parent_id BIGINT NULL,
  level TINYINT NOT NULL,
  name VARCHAR(200) NOT NULL,
  path VARCHAR(500) NOT NULL,
  sort_order INT NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_section_version FOREIGN KEY (version_id)
    REFERENCES checklist_template_version(id) ON DELETE CASCADE,
  CONSTRAINT fk_section_parent FOREIGN KEY (parent_id) REFERENCES checklist_section(id),
  UNIQUE KEY uk_section_path (version_id, path),
  INDEX idx_section_order (version_id, sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 条款快照（版本内不可变：版本 locked_at 非空后服务层必须拒绝一切写路径）
CREATE TABLE IF NOT EXISTS checklist_item (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  version_id BIGINT NOT NULL,
  section_id BIGINT NOT NULL,
  item_no VARCHAR(24) NOT NULL,
  sort_order INT NOT NULL,
  category VARCHAR(16) NOT NULL DEFAULT 'MANAGEMENT',
  content TEXT NOT NULL,
  content_raw TEXT NOT NULL,
  situation_note TEXT NULL,
  material_request TEXT NULL,
  is_key TINYINT(1) NOT NULL DEFAULT 0,
  is_veto_gate_linked TINYINT(1) NOT NULL DEFAULT 0,
  auto_rule_code VARCHAR(64) NULL,
  full_score DECIMAL(4,2) NOT NULL DEFAULT 2.00,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_item_version FOREIGN KEY (version_id)
    REFERENCES checklist_template_version(id) ON DELETE CASCADE,
  CONSTRAINT fk_item_section FOREIGN KEY (section_id) REFERENCES checklist_section(id),
  UNIQUE KEY uk_item_no (version_id, item_no),
  INDEX idx_item_tree (version_id, section_id, sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 否决门定义：pass_condition_json 支持两类门——条款聚合型与"技术事实型"，
-- 这样 7 项门既独立于评分，又不脱离证据。
CREATE TABLE IF NOT EXISTS checklist_veto_gate (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  version_id BIGINT NOT NULL,
  code VARCHAR(64) NOT NULL,
  name VARCHAR(200) NOT NULL,
  description TEXT NULL,
  pass_condition_json JSON NOT NULL,
  sort_order INT NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_veto_gate_version FOREIGN KEY (version_id)
    REFERENCES checklist_template_version(id) ON DELETE CASCADE,
  UNIQUE KEY uk_veto_gate (version_id, code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── 3. 评估作业 ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS checklist_assessment (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  template_version_id BIGINT NOT NULL,
  name VARCHAR(200) NOT NULL,
  assessor_org VARCHAR(200) NOT NULL DEFAULT '',
  status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
  signer_json JSON NULL,
  started_at TIMESTAMP NULL,
  submitted_at TIMESTAMP NULL,
  reviewed_at TIMESTAMP NULL,
  locked_at TIMESTAMP NULL,
  locked_by VARCHAR(120) NULL,
  report_object_key VARCHAR(500) NULL,
  report_generated_at TIMESTAMP NULL,
  row_version INT NOT NULL DEFAULT 0,
  created_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_assessment_tenant FOREIGN KEY (tenant_id) REFERENCES tenant(id),
  CONSTRAINT fk_assessment_project FOREIGN KEY (project_id) REFERENCES project(id),
  CONSTRAINT fk_assessment_version FOREIGN KEY (template_version_id)
    REFERENCES checklist_template_version(id),
  INDEX idx_assessment_tenant_status (tenant_id, status),
  INDEX idx_assessment_project (tenant_id, project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 作业 ↔ 扫描任务。多扫描时"同一条款取最近一次成功扫描"为事实基准（服务层排序，见证据注明）。
CREATE TABLE IF NOT EXISTS checklist_assessment_scan (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  assessment_id BIGINT NOT NULL,
  scan_task_id BIGINT NOT NULL,
  is_primary TINYINT(1) NOT NULL DEFAULT 0,
  bound_by VARCHAR(120) NULL,
  bound_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_ascan_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment(id) ON DELETE CASCADE,
  CONSTRAINT fk_ascan_task FOREIGN KEY (scan_task_id) REFERENCES scan_task(id),
  UNIQUE KEY uk_assessment_scan (assessment_id, scan_task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── 4. 逐条应答（核心表） ──────────────────────────────────────
-- 一条条款一行，靠 uk_response upsert；effective_verdict 是唯一对外口径。
CREATE TABLE IF NOT EXISTS checklist_response (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  assessment_id BIGINT NOT NULL,
  item_id BIGINT NOT NULL,
  verdict VARCHAR(16) NOT NULL DEFAULT 'NOT_ASSESSED',
  situation_note TEXT NULL,
  responder VARCHAR(120) NULL,
  responded_at TIMESTAMP NULL,
  machine_verdict VARCHAR(16) NULL,
  machine_rule_code VARCHAR(64) NULL,
  machine_reason VARCHAR(500) NULL,
  machine_evidence_json JSON NULL,
  effective_verdict VARCHAR(16) NOT NULL DEFAULT 'NOT_ASSESSED',
  conflict_flag TINYINT(1) NOT NULL DEFAULT 0,
  conflict_type VARCHAR(24) NULL,
  conflict_reason VARCHAR(500) NULL,
  waived_by VARCHAR(120) NULL,
  waived_reason VARCHAR(500) NULL,
  waived_at TIMESTAMP NULL,
  score DECIMAL(4,2) NULL,
  reviewer VARCHAR(120) NULL,
  review_comment VARCHAR(500) NULL,
  reviewed_at TIMESTAMP NULL,
  updated_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_response_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment(id) ON DELETE CASCADE,
  CONSTRAINT fk_response_item FOREIGN KEY (item_id) REFERENCES checklist_item(id),
  UNIQUE KEY uk_response (assessment_id, item_id),
  INDEX idx_response_verdict (assessment_id, verdict),
  INDEX idx_response_conflict (assessment_id, conflict_flag)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 条款证据。ref_type 多态引用**不建** FK（目标表多、易引发级联误删），
-- 读取时按 ref_type 二次做租户校验。
CREATE TABLE IF NOT EXISTS checklist_evidence (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  assessment_id BIGINT NOT NULL,
  item_id BIGINT NULL,
  evidence_type VARCHAR(16) NOT NULL DEFAULT 'TEXT',
  ref_type VARCHAR(24) NULL,
  ref_id BIGINT NULL,
  object_key VARCHAR(500) NULL,
  file_name VARCHAR(255) NULL,
  content_type VARCHAR(128) NULL,
  size_bytes BIGINT NULL,
  checksum VARCHAR(128) NULL,
  note TEXT NULL,
  uploaded_by VARCHAR(120) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_evidence_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment(id) ON DELETE CASCADE,
  CONSTRAINT fk_evidence_item FOREIGN KEY (item_id) REFERENCES checklist_item(id),
  INDEX idx_evidence_item (assessment_id, item_id),
  INDEX idx_evidence_ref (ref_type, ref_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── 5. 合成结果快照（报告口径冻结） ────────────────────────────
-- payload_hash 让"同输入同输出"可复核；coverage_rate 是防"少填多得"的强制指标。
CREATE TABLE IF NOT EXISTS checklist_assessment_summary (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  assessment_id BIGINT NOT NULL,
  computed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  template_version_id BIGINT NOT NULL,
  engine_version VARCHAR(24) NOT NULL,
  item_total INT NOT NULL DEFAULT 0,
  applicable_total INT NOT NULL DEFAULT 0,
  assessed_total INT NOT NULL DEFAULT 0,
  not_assessed_total INT NOT NULL DEFAULT 0,
  not_applicable_total INT NOT NULL DEFAULT 0,
  earned_score DECIMAL(8,2) NOT NULL DEFAULT 0,
  full_score DECIMAL(8,2) NOT NULL DEFAULT 0,
  score_rate DECIMAL(6,2) NULL,
  coverage_rate DECIMAL(6,4) NOT NULL DEFAULT 0,
  conclusion VARCHAR(32) NOT NULL DEFAULT 'NOT_RATED',
  veto_passed TINYINT(1) NOT NULL DEFAULT 0,
  veto_json JSON NULL,
  maturity_level VARCHAR(32) NULL,
  maturity_json JSON NULL,
  missing_material_json JSON NULL,
  conflict_count INT NOT NULL DEFAULT 0,
  waived_count INT NOT NULL DEFAULT 0,
  section_scores_json JSON NULL,
  payload_hash CHAR(64) NOT NULL DEFAULT '',
  CONSTRAINT fk_summary_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment(id) ON DELETE CASCADE,
  UNIQUE KEY uk_summary_assessment (assessment_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── 6. 让检查表报告能被报告中心/证据中心按作业归集 ─────────────
-- ON DELETE SET NULL：删作业不应被报告行卡住，报告留档本身仍有价值。
ALTER TABLE report
  ADD COLUMN assessment_id BIGINT NULL,
  ADD CONSTRAINT fk_report_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment(id) ON DELETE SET NULL,
  ADD INDEX idx_report_assessment (assessment_id);

-- 跨阶段证据实体（V39，P2-a：project_stage_evidence）。
--
-- 为什么要有这张表：
--   路线图（docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §三 P2-a）把
--   checklist_evidence 的「证据材料」模式推广为通用证据：挂 项目+阶段，扫描原始结果 /
--   复核记录 / SBOM / 报告 / 复测记录 / 制品哈希 / 手工上传件都登记为该阶段的证据行，
--   使「这个阶段的结论靠什么支撑」可审计、可追溯；SHA-256（可空）防篡改留档。
--
-- 字段口径（与 ProjectStageEvidenceService 保持同一套）：
--   evidence_type VARCHAR(32) NOT NULL  七个固定值：scan_result / finding_review / sbom_file /
--                                       report / retest_record / artifact_hash / manual_upload
--   file_or_link  VARCHAR(500) NOT NULL 证据定位：multipart 上传件为 MinIO 对象键
--                                       （evidence/{tenant}/{project}/{stage}/ 前缀），
--                                       链接型证据为外部 URL 或内部对象键；
--                                       与 (project_id, stage_no) 组成唯一键防重复登记
--   sha256        VARCHAR(64) NULL      证据内容 SHA-256（64 位十六进制，小写）；
--                                       multipart 上传件在上传时点流式计算（与 V38
--                                       scan_task.artifact_sha256 同一模式）；链接型证据
--                                       平台不持有内容，如实留 NULL，绝不伪造哈希
--   description   VARCHAR(300) NULL     证据说明（人工填写；自动采集行写采集口径）
--   created_by    VARCHAR(80) NOT NULL  登记人：手工操作为当前登录用户名，自动采集为 system
--   created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
--
-- 为什么 tenant_id 直接落在表上：
--   证据列表按 tenant_id 直接过滤（与 project_stage 的 V37 口径一致），跨租户按不存在 404。
--
-- 为什么不建 project 外键：
--   沿用 V37（project_stage）的既定风格：证据是「评估过程」的留痕，项目删除后
--   「当时凭什么过的阶段」仍应可审计。归属正确性由服务层读写时按 tenant_id + project_id
--   校验。
--
-- 索引：
--   uk_stage_evidence (project_id, stage_no, file_or_link)
--                                     唯一约束：同一阶段同一证据不重复登记；
--                                     自动采集的幂等性靠它 + 服务层先查后插兜底
--   idx_stage_evidence_tenant (tenant_id)   按租户收窄（客户切换/租户级聚合）
--   idx_stage_evidence_project (project_id) 项目详情证据列表点查
--
-- 回滚脚本：见 src/main/resources/db/rollback/V39__project_stage_evidence.rollback.sql（手工执行）

CREATE TABLE project_stage_evidence (
  id BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  stage_no INT NOT NULL,
  evidence_type VARCHAR(32) NOT NULL,
  file_or_link VARCHAR(500) NOT NULL,
  sha256 VARCHAR(64) NULL,
  description VARCHAR(300) NULL,
  created_by VARCHAR(80) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_stage_evidence (project_id, stage_no, file_or_link),
  KEY idx_stage_evidence_tenant (tenant_id),
  KEY idx_stage_evidence_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

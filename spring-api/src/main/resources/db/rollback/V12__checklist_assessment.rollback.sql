-- 回滚 V12：移除检查表评估模块的全部表与 report.assessment_id 列。
--
-- 注意：这批表装的是**人工评估作业**（逐条判定、情况说明、证据、合成快照），
-- 不是扫描派生数据 —— 删掉**无法**从扫描产物重建。执行前必须：
--   1) 先跑 scripts/backup.sh 备份；
--   2) 确认待删作业的报告已导出并归档（MinIO 里的 docx 仍在，但作业侧口径快照会丢）。
--
-- 回滚后：既有功能（扫描/报告/证据/风险中心）不受影响；本模块的接口会因表不存在而报错，
-- 因此回滚应与**服务版本一并回退**（不要只回滚数据库）。
--
-- 顺序：先删依赖方（子表/加列），再删被依赖方（父表），避免外键阻塞。

-- 1. report.assessment_id（含其外键与索引）
ALTER TABLE report
  DROP FOREIGN KEY fk_report_assessment;
ALTER TABLE report
  DROP INDEX idx_report_assessment;
ALTER TABLE report
  DROP COLUMN assessment_id;

-- 2. 合成结果与逐条应答（作业的从属数据）
DROP TABLE IF EXISTS checklist_assessment_summary;
DROP TABLE IF EXISTS checklist_evidence;
DROP TABLE IF EXISTS checklist_response;

-- 3. 作业与扫描绑定
DROP TABLE IF EXISTS checklist_assessment_scan;
DROP TABLE IF EXISTS checklist_assessment;

-- 4. 版本内快照与定义
DROP TABLE IF EXISTS checklist_veto_gate;
DROP TABLE IF EXISTS checklist_item;
DROP TABLE IF EXISTS checklist_section;
DROP TABLE IF EXISTS checklist_template_version;
DROP TABLE IF EXISTS checklist_template;

-- 5. 术语档案
DROP TABLE IF EXISTS terminology_rule;
DROP TABLE IF EXISTS terminology_profile;

-- V15 的回滚：删掉报告章节数据列。
--
-- ⚠️ 数据丢失：评估人填写的 12 张章节数据会全部丢失（报告随后会退回"未填写"占位）。
-- 与 V12/V14 同类（丢业务数据），与 V13 不同（只动约束）。
--
-- 回滚后行为：生成报告时不再从库里取章节数据，"未填写"占位重新生效；
-- 仍可临时由调用方在 `POST /report` 请求里带上 blocks。
ALTER TABLE checklist_assessment
  DROP COLUMN report_blocks_json;

-- V13 的回滚：把 fk_section_parent 还原为默认 RESTRICT（即 V12 的原状）。
--
-- 回滚后"删除已导入条款的模板"会重新失败（ERROR 1451），需要按 子 → 父 顺序手工清理：
--   DELETE FROM checklist_item   WHERE version_id = ?;
--   DELETE FROM checklist_section WHERE version_id = ? AND level = 3;  -- 再 2、再 1
--   DELETE FROM checklist_template_version WHERE id = ?;
--   DELETE FROM checklist_template WHERE id = ?;
--
-- 注意：本回滚只动约束，**不删数据**（与 V12 回滚不同——那个会丢 105 条条款快照）。
ALTER TABLE checklist_section DROP FOREIGN KEY fk_section_parent;

ALTER TABLE checklist_section
  ADD CONSTRAINT fk_section_parent FOREIGN KEY (parent_id)
    REFERENCES checklist_section (id);

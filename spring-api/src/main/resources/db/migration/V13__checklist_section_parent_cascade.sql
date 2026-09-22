-- 修 V12 遗留缺陷：checklist_section 的自引用外键缺 ON DELETE CASCADE。
--
-- 症状：删除一个已导入条款的模板报 ERROR 1451 —— 删除路径是
--   checklist_template → (CASCADE) checklist_template_version → (CASCADE) checklist_section，
-- 级联删 section 时子节点先于父节点被删，被 fk_section_parent 的默认 RESTRICT 拦住，
-- 于是"模板删不掉"，只能手工按 子 → 父 顺序清（V12 时没暴露，因为当时表里没有数据）。
--
-- 影响面：只影响删除路径；归档（设计 §4.2）与"被作业引用时禁止删除"的业务路径不受影响。
-- 口径：分组树是树（不是图、无环），级联删除是安全的；完整性仍由 FK 保证。
ALTER TABLE checklist_section DROP FOREIGN KEY fk_section_parent;

ALTER TABLE checklist_section
  ADD CONSTRAINT fk_section_parent FOREIGN KEY (parent_id)
    REFERENCES checklist_section (id) ON DELETE CASCADE;

-- 报告章节数据（人工提供的"无事实源章节"）。
--
-- 为什么需要：报告里有 12 张表没有事实源（评估依据、产品清单、测评方法、系统信息、
-- 优势短板、跟踪安排、风险登记、处置计划、周期任务、成熟度阶段、优先事项、分发范围），
-- 现在由 `generateReport` 补"未填写"占位让报告能出去。评估人要填真值时，原来只能每次
-- 生成报告时随请求带上——**刷新就没了**。这一列把它们变成作业上的正式记录：
-- 一次填写、多次复用、可追溯谁在什么时候改的。
--
-- 存储结构：`{"<根键>": <该章节的数据>}`，根键与报告模板的根键同名
-- （standards / products / methods / t5 / t28 / t46 / risks / treatments /
--  cycle_tasks / maturity_stages / priorities / distribution）。
--
-- 合并优先级（generateReport 里实现）：**调用方传入 > 本列存储 > 自动装配 > 未填写占位**。
-- 因此这一列填了真值就自动盖掉占位，没填的行仍按自动/占位走，不会把报告"填坏"。
ALTER TABLE checklist_assessment
  ADD COLUMN report_blocks_json JSON NULL;

-- 复测执行化（2026-09-24）
--
-- 背景：此前「发起复测」只往 finding_retest 插一条 CREATED 记录、把 finding 置为 RETESTING，
-- 全仓没有任何消费者去执行复测——风险会永久停在「复测中」，闭环只能靠人工。
--
-- 现在：复测 = 复用原扫描任务的引擎配置重新派发一次扫描；扫描完成后自动与基线比对并更新状态。
--
-- finding_retest.result          FIXED（新扫描未再检出该问题）/ STILL_PRESENT（仍然检出）；NULL=未出结论
-- finding_retest.previous_status 发起复测前的 finding 状态。为什么必须留存：复测发现「仍然存在」时，
--                                要把人工判定（CONFIRMED / FALSE_POSITIVE / 原始 OPEN）还回去，
--                                直接写 OPEN 会把「已确认漏洞」这条人工结论抹掉。
-- finding_retest.finished_at     结论落库时间（人工复测走 /review 时为空）。
-- scan_task.dispatch_json        本次实际派发给 scanner 的引擎开关与报告模板。为什么必须落库：
--                                这些开关以前只存在于 ScannerTaskRequest 里，库里只有 formats，
--                                复测只能按默认开关重扫——原任务开了 secretScan、复测关掉，
--                                就会出现「没检出 → 误判已修复」的假结论。
--                                **不含任何密钥**：llm_api_key / endpoint / 模型路径在派发时从全局
--                                AI 配置重新解析，不落在 scan_task 里。
ALTER TABLE finding_retest
  ADD COLUMN result VARCHAR(32) NULL,
  ADD COLUMN previous_status VARCHAR(32) NULL,
  ADD COLUMN finished_at TIMESTAMP NULL;

ALTER TABLE scan_task
  ADD COLUMN dispatch_json JSON NULL;

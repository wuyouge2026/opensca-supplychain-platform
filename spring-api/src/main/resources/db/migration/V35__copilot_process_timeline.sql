-- V35：Copilot 消息处理过程时间线（SSE 流式对话批次，2026-12-16）
--
-- 设计口径：
-- 1) 过程数据是「过程」不是「对话内容」：助手气泡本体仍存 content（TEXT），process_json
--    只存 SSE 时间线摘要（{t, kind: thinking|tool_call|tool_result|answer, tool?, summary?,
--    ok?, durationMs?, rows?, error?}），用于刷新后回看「AI 做了什么」；两者相互独立。
-- 2) 两列都可空：V35 之前的旧消息没有时间线（前端不渲染折叠条），历史关闭时也不落库。
-- 3) duration_ms：整轮问答（用户提问 → 最终答案落库）的毫秒数；同样可空。
-- 4) 条数上限不进 schema：服务端写入前裁剪到 200 条（CopilotService.capTimeline），
--    3 轮工具对话实际只产生十几条，200 是面向未来协议消息的护栏。
-- 5) 回滚脚本：见 src/main/resources/db/rollback/V35__copilot_process_timeline.rollback.sql
--    （先回退代码中对这两列的读写并重启服务，再手工执行回滚，Flyway 不运行 rollback）。
ALTER TABLE copilot_message
  ADD COLUMN process_json MEDIUMTEXT NULL,
  ADD COLUMN duration_ms INT NULL;

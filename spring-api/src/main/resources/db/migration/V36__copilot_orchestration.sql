-- V36：Copilot 会话编排模式列（工具栏升级批次，2026-12-16）
--
-- 设计口径：
-- 1) orchestration 记录会话发起时的编排模式：'single'（单代理，默认，与改造前行为一致）
--    或 'deep'（深度委派：主代理可经 task 工具按需委派子代理）。续聊以会话上持久化的
--    值为准，前端逐请求传的 mode 只在「新会话首问」时生效。
-- 2) NOT NULL + DEFAULT 'single'：V36 之前的存量会话零迁移成本地被当作单代理模式，
--    历史续聊行为逐字节不变。
-- 3) VARCHAR(16) 恰好容纳两个合法值；更长的脏值靠服务端白名单（normalizeOrchestration）
--    兜底，不在 schema 层加 CHECK（MySQL 8.0.16 之前 CHECK 不生效，跨版本口径不一致）。
-- 4) 模型通道（ai.copilot.model_channels）存放在扫描服务 system_config，不走本迁移。
-- 5) 回滚脚本：见 src/main/resources/db/rollback/V36__copilot_orchestration.rollback.sql
--    （先回退代码中对该列的读写并重启服务，再手工执行回滚，Flyway 不运行 rollback）。
ALTER TABLE copilot_conversation
  ADD COLUMN orchestration VARCHAR(16) NOT NULL DEFAULT 'single';

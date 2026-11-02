-- A-09：首登强制改密标记
--
-- 背景：DataInitializer 首次播入管理员时口令来自部署方注入（.env / secret），
-- 该口令对"部署执行者"是明文——供应者天然知道初始管理员口令。首次登录强制
-- 改密收掉这个口子：供应者拿到的口令在管理员首登后立即失效。
--
-- 只约束"引导期创建的账号"：存量账号（已有真实使用者）默认 0，不做无差别强制。
--
-- 回滚脚本：src/main/resources/db/rollback/V11__sys_user_must_change_password.rollback.sql

ALTER TABLE sys_user
  ADD COLUMN must_change_password TINYINT(1) NOT NULL DEFAULT 0;

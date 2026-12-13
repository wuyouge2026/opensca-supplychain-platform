-- sys_user_role 回填（V25）——身份源从 sys_user.role 迁到角色关联表。
--
-- 为什么需要这次回填：sys_role / sys_user_role 两张表 2026-09 就建好了，但数据从未同步
-- （实测 sys_user_role 只有 1 行，而 sys_user.role 是 1 个 ADMIN + 5 个 USER）。多角色的前提是
-- 每个现有用户至少在关联表里有一行：否则登录后角色集合为空，所有带 @RequirePermission 的动作
-- 全部 403——迁移的当天就会把业务用户挡在门外。
--
-- 为什么用 INSERT IGNORE ... SELECT ... JOIN，而不是按用户硬编码：
--   角色 id 会随环境重建变化，写死 id 会在别的环境授错角色；按 sys_role.code 联表才是可移植的。
--   IGNORE 让脚本幂等（R22）：本地/客户环境可能已有部分关联行，重跑不因主键冲突中断。
--   联表口径与角色语义一致：sys_user.role 里的大小写差异在这里会被 sys_role.code 的精确匹配挡掉，
--   匹配不上的用户不会被塞进任意角色——宁可少给，不可错给。
--
-- 为什么不改 sys_user.role：它被降级为展示字段（R20），但仍要被现有 31 个读 actor.role() 的
--   文件与旧前端使用。本脚本只新增关联行，不删列、不改类型——DDL 层回退只是删掉本次新增的行。
--
-- 为什么不给 sys_user_role 补 tenant_id：租户隔离落在 sys_user.tenant_id 上，角色是平台级的（R22）。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V25__user_role_backfill.rollback.sql（手工执行）

INSERT IGNORE INTO sys_user_role (user_id, role_id)
SELECT u.id, r.id
FROM sys_user u
JOIN sys_role r ON r.code = u.role;

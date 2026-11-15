-- V2 的回滚：删除角色表。
--
-- ⚠️ 数据丢失：sys_role 初始化数据（ADMIN / USER）与 sys_user_role 的用户授权关系全部丢失。
-- 回滚后系统退回「只有 sys_user.role 单列角色」的形态；若代码仍按 sys_user_role 判权，
-- 会表现为「所有人没有角色」——回滚需同时回滚使用角色表的代码版本。
--
-- 先删关联表再删主表（sys_user_role 引用 sys_role）。

DROP TABLE IF EXISTS sys_user_role;
DROP TABLE IF EXISTS sys_role;

-- 回滚 V25：删除本次回填新增的 sys_user_role 行。
--
-- 为什么必须先备份再删：本脚本分不清"本次回填插进去的行"与"运营手工给某人加的第二个角色"。
--   按 (user_id, role_id) 与 sys_user.role 联表圈定范围，仍然会误删那些 sys_user.role 恰好等于
--   某个手工角色的情况；一旦删掉，多角色授权就只能凭记忆重建。所以先把**将要删除的整行**复制进
--   备份表（含原始 created_at），再按备份表精确删除；要恢复就 INSERT ... SELECT 从备份表插回去。
--
-- 删除范围：只删「与当前 sys_user.role 对应的那条关联行」，即本次回填会重新插回去的那批。
--   与 sys_user.role 不一致的手工多角色行保留——这正是 R23 的口径：回滚不该顺手"纠正"数据。
--   注意：若某人的 sys_user.role 在回填之后被改过，按现值反推可能圈错行；先备份是这条的底线。
--
-- 执行顺序：先停服务（避免回滚期间有人登录拿到半套角色），再执行本脚本，最后按需回退代码——
--   代码侧把 rolesOf() 改回 Set.of(user.role) 才是完整回退（设计文档 §5）。单跑本脚本后，
--   sys_user_role 变空，登录会走 R20 的兜底（角色集合为空时沿用 sys_user.role），行为回到迁移前。
--
-- 备份表可保留也可以删；确认不需要恢复能力后再 DROP TABLE sys_user_role_backup_v25。

CREATE TABLE IF NOT EXISTS sys_user_role_backup_v25 (
  user_id       BIGINT    NOT NULL,
  role_id       BIGINT    NOT NULL,
  created_at    TIMESTAMP NOT NULL,
  backed_up_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, role_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO sys_user_role_backup_v25 (user_id, role_id, created_at)
SELECT ur.user_id, ur.role_id, ur.created_at
FROM sys_user_role ur
JOIN sys_user u ON u.id = ur.user_id
JOIN sys_role r ON r.id = ur.role_id AND r.code = u.role;

DELETE FROM sys_user_role
WHERE EXISTS (
  SELECT 1 FROM sys_user_role_backup_v25 b
  WHERE b.user_id = sys_user_role.user_id AND b.role_id = sys_user_role.role_id
);

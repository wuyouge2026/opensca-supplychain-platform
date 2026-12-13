-- 回滚 V23：删除角色权限授权与权限字典。
--
-- 顺序不能反：role_permission.permission 有外键指向 permission.code，
--   先删父表 permission 会被外键拒绝（或留下悬空授权，取决于是否关外键检查），
--   所以必须先删子表 role_permission，再删父表 permission。
--
-- 注意：这两张表是**人工维护的授权配置**（不是扫描派生数据），删掉即丢当前授权口径，
--   无法从扫描产物重建。执行前先备份（scripts/backup.sh），并确认已有新的授权方案。
--   回滚后服务的行为取决于上层：注解/拦截器（Task 5/7）找不到授权时应默认拒绝，
--   而不是静默放行；这里删表只保证结构回到 V22。

DROP TABLE IF EXISTS role_permission;

DROP TABLE IF EXISTS permission;

-- 管理评估（检查表作业）动作权限点（V33，P1-3）。
--
-- 为什么要在 permission 表里新增权限点，而不是继续让检查表作业写接口裸奔：
--   ChecklistAssessmentController 此前没有任何 @RequirePermission，任意登录用户（含只读
--   角色）都能建作业、改应答、绑扫描、生成报告；现在写接口统一挂
--   @RequirePermission("checklist:manage")。AuthInterceptor 的判权走 PermissionGuard
--   （fail-closed：拿不到授权集合就拒绝，见 PermissionGuard#allows 的 null 处理注释），
--   权限码必须能在 permission 表校验——授权页可列举/启停；写一个不在表里的码等于
--   要求一个不存在的权限，除 ADMIN 外全员 403。
--
-- 为什么授给 ADMIN 与 USER：
--   V23 口径是两个内置角色拥有全部业务动作。管理评估的填写/提交/证据上传在界面上
--   本就对 USER 开放（此前无动作权限注解），本次只补权限约束、不收紧既有角色边界：
--   授予 ADMIN/USER 后，两内置角色的正常评估流程不受影响；只读角色（如 CUSTOMER）
--   不授予，写接口会被拒绝。读接口仍只要求登录 + 租户过滤。
--
-- 为什么 INSERT IGNORE + WHERE code 过滤的 SELECT 授权（V23/V28/V30/V32 混合口径）：
--   脚本要能在已有部分数据的本地/客户环境重跑（幂等）；权限点命中即跳过，不覆盖人工
--   维护的文案；授权按 code 精确取行，不会把 V23 的其它权限顺带重授一遍。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V33__checklist_manage_permission.rollback.sql（手工执行）

INSERT IGNORE INTO permission (code, name, module, description)
VALUES ('checklist:manage', '管理评估维护', 'checklist', '创建/填写管理评估作业、提交/复核/锁定/重开与证据材料维护');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', 'checklist:manage', 'migration' FROM permission WHERE code = 'checklist:manage'
  UNION ALL
  SELECT 'USER', 'checklist:manage', 'migration' FROM permission WHERE code = 'checklist:manage';

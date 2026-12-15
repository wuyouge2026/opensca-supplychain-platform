-- 报告导出权限点（V30，Copilot 批次②）。
--
-- 为什么要在 permission 表里新增一个权限点，而不是让 Copilot 的报告动作绕开权限模型：
--   CopilotActionService.propose / confirm 都用 PermissionGuard.allows 判权
--   （fail-closed：拿不到授权集合就拒绝，见 PermissionGuard#allows 的 null 处理注释），
--   权限码必须能在 permission 表校验——授权页可列举/启停；写一个不在表里的码等于
--   要求一个不存在的权限，除 ADMIN 外全员 403。
--
-- 为什么授给 ADMIN 与 USER：
--   V23 口径是两个内置角色拥有全部业务动作。报告生成/导出在界面上（POST
--   /api/projects/{projectId}/reports）本就对两者开放，该端点未挂 @RequirePermission；
--   Copilot 的 report.generate 落到同一条 ReportGenerationService 生成路径，
--   权限模型不因「入口是 AI」而收紧或放宽。
--
-- 为什么 INSERT IGNORE + WHERE code 过滤的 SELECT 授权（V23/V28 混合口径）：
--   脚本要能在已有部分数据的本地/客户环境重跑（幂等）；权限点命中即跳过，不覆盖人工
--   维护的文案；授权按 code 精确取行，不会把 V23 的其它权限顺带重授一遍。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V30__report_export_permission.rollback.sql（手工执行）

INSERT IGNORE INTO permission (code, name, module, description)
VALUES ('report:export', '报告导出', 'report', '生成/导出项目报告（含 Copilot 报告生成动作 report.generate）');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', 'report:export', 'migration' FROM permission WHERE code = 'report:export'
  UNION ALL
  SELECT 'USER', 'report:export', 'migration' FROM permission WHERE code = 'report:export';

-- 写端点动作权限补齐（2026-12-20 评审 P1）。
--
-- 背景：Supplier / SBOM / Binary 的写端点未挂 @RequirePermission，管理员在权限矩阵里
-- 收回 USER 的写权限后，这些入口仍可被已登录用户调用（RBAC 旁路）。
-- 种子口径沿用 V23/V30/V32：新权限点同时授予 ADMIN 与 USER（保持现状零行为变化），
-- 以后要收敛 USER 的权限改 role_permission 的行即可。
--
-- 回滚脚本：src/main/resources/db/rollback/V42__write_action_permissions.rollback.sql

INSERT IGNORE INTO permission (code, name, module, description) VALUES
  ('supplier:edit', '供应商维护',   'supplier', '创建/修改/删除供应商主数据'),
  ('sbom:upload',   'SBOM 上传登记', 'sbom',     '上传/登记 SBOM 记录'),
  ('binary:upload', '二进制制品分析', 'binary',   '上传二进制制品进行分析');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', code, 'migration' FROM permission
   WHERE code IN ('supplier:edit', 'sbom:upload', 'binary:upload')
  UNION ALL
  SELECT 'USER', code, 'migration' FROM permission
   WHERE code IN ('supplier:edit', 'sbom:upload', 'binary:upload');

-- 回滚 V42：移除 supplier:edit / sbom:upload / binary:upload 权限点及其全部授权。
-- 执行顺序：先删 role_permission（外键指向 permission.code），再删 permission。
-- 人工执行，Flyway 不会自动运行。

DELETE FROM role_permission
 WHERE permission IN ('supplier:edit', 'sbom:upload', 'binary:upload');
DELETE FROM permission
 WHERE code IN ('supplier:edit', 'sbom:upload', 'binary:upload');

-- 客户门户只读账号（V28）。
--
-- 目标：让客户自己的员工登录后只能看到「绑定客户」的项目、风险与报告（只读），
-- 看不到同租户其它客户的数据，也无法进入任何业务写接口。
--
-- 为什么绑定放在 sys_user.customer_id：
--   门户的客户范围必须只由登录身份推导（服务端从当前会话用户读绑定），不能信任请求参数；
--   放在用户行上，登录后的每个请求都能用「当前用户 → customer_id」得到唯一答案。
--   外键 ON DELETE SET NULL：删客户时不让用户行悬空，也不因外键挡住删客户；
--   绑定丢失后门户按 fail-closed 返回 403（未绑定客户），不会退化成"看全部"。
--
-- 为什么新增 CUSTOMER 角色且只授 portal:view：
--   门户使用独立只读端点（/api/portal/**），不复用业务端点，因此只给一个门户权限点；
--   ADMIN/USER 的授权不做任何增删（V23 的 7 个权限点原样保留）。
--   拦截器另有一道「CUSTOMER 且非 ADMIN 只允许 /api/auth/** 与 /api/portal/**」的硬隔离，
--   即使将来有人误给 CUSTOMER 授了业务权限，也进不去业务接口。
--
-- 为什么 permission / role_permission 用 INSERT IGNORE：
--   脚本要能在已有部分数据的本地/客户环境重跑（R22 幂等）；
--   sys_role.code 与 permission.code 都是唯一键，命中即跳过，不会覆盖人工维护的文案。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V28__customer_portal.rollback.sql（手工执行）

ALTER TABLE sys_user ADD COLUMN customer_id BIGINT NULL AFTER tenant_id;
ALTER TABLE sys_user ADD KEY idx_sys_user_customer (customer_id);
ALTER TABLE sys_user ADD CONSTRAINT fk_sys_user_customer
  FOREIGN KEY (customer_id) REFERENCES customer(id) ON DELETE SET NULL;

INSERT IGNORE INTO sys_role (code, name, description)
VALUES ('CUSTOMER', '客户用户', '客户门户只读：仅可查看所绑定客户的项目、风险与报告');

INSERT IGNORE INTO permission (code, name, module, description)
VALUES ('portal:view', '客户门户只读', 'portal', '访问客户门户：查看本客户项目、风险与报告（只读）');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
VALUES ('CUSTOMER', 'portal:view', 'migration');

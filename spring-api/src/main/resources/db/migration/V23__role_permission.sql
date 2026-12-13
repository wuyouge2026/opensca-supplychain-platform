-- 角色 → 动作权限模型（V23）。
--
-- 为什么独立建 permission 表，而不是在代码里写死一份枚举：
--   权限点要能在界面上列举、启停、说明用途（Task 6 的权限管理页），枚举做不到"运营改一次不用发版"；
--   同时注解（Task 5）里的权限串必须能被库中数据校验，写错一个字符应在启动/授权时暴露，而不是静默放行。
--
-- 为什么用 role_permission(role_code, permission) 而不是给 sys_role 加 JSON 列：
--   授权是**多对多关系**，按权限反查"谁能做这个动作"是权限页和排障的常见问题；
--   联合主键天然挡住重复授权，授权/回收各是一条 INSERT/DELETE，不需要读改写整块 JSON。
--   role_code 直接存 sys_role.code（ADMIN/USER）而不是 role_id：这是人工维护的配置数据，
--   code 稳定、id 会随重建环境变化，脚本里写死 id 会在别的环境授错角色。
--
-- 种子口径：7 个权限点先入 permission，再由两条 SELECT ... FROM permission 分别授给
--   ADMIN 与 USER —— 两个内置角色当前拥有相同的全部业务动作（保持现状零回归）；
--   以后要收敛 USER 的权限，改的是 role_permission 的行，不是这张权限字典。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V23__role_permission.rollback.sql（手工执行）

CREATE TABLE permission (
  code        VARCHAR(64)  NOT NULL PRIMARY KEY,
  name        VARCHAR(120) NOT NULL,
  module      VARCHAR(64)  NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  enabled     TINYINT(1)   NOT NULL DEFAULT 1,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE role_permission (
  role_code  VARCHAR(64) NOT NULL,
  permission VARCHAR(64) NOT NULL,
  granted_at TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
  granted_by VARCHAR(120) NOT NULL DEFAULT '',
  PRIMARY KEY (role_code, permission),
  CONSTRAINT fk_rp_permission FOREIGN KEY (permission) REFERENCES permission(code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO permission (code, name, module, description) VALUES
  ('finding:review',    '风险复核',     'finding',     '确认/误报/已修复/不修复'),
  ('finding:retest',    '发起复测',     'finding',     '对已处置风险发起复测'),
  ('remediation:draft', '整改草稿维护', 'remediation', '创建/修改/删除整改草稿'),
  ('scan:create',       '发起扫描',     'scan',        '创建扫描任务'),
  ('scan:cancel',       '取消扫描',     'scan',        '取消进行中的扫描'),
  ('project:edit',      '项目维护',     'project',     '创建与修改项目'),
  ('asset:edit',        '资产维护',     'asset',       '创建/修改/删除资产');

INSERT INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', code, 'migration' FROM permission
  UNION ALL
  SELECT 'USER',  code, 'migration' FROM permission;

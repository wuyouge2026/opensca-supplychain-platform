package com.opensca.api.bootstrap;

import com.opensca.api.config.AppProperties;
import org.springframework.boot.CommandLineRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class DataInitializer implements CommandLineRunner {
  private final JdbcTemplate jdbcTemplate;
  private final PasswordEncoder passwordEncoder;
  private final AppProperties properties;
  private final RoleConsistencyChecker roleConsistencyChecker;

  public DataInitializer(
      JdbcTemplate jdbcTemplate,
      PasswordEncoder passwordEncoder,
      AppProperties properties,
      RoleConsistencyChecker roleConsistencyChecker) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
    this.roleConsistencyChecker = roleConsistencyChecker;
  }

  @Override
  public void run(String... args) {
    seedAdmin();
    seedDefaultTenantAndWorkspace();
    // 放在播种之后：默认管理员的关联行刚由 seedUserRole 写入，先校验会把它误报成"缺关联行"。
    // 只告警、不修数据（R23）：差异可能是运维有意为之，静默改写会掩盖真实配置问题。
    roleConsistencyChecker.checkAndWarn();
  }

  private void seedAdmin() {
    seedRoles();
    AppProperties.DefaultAdmin admin = properties.getAuth().getDefaultAdmin();
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sys_user WHERE username = ?",
        Integer.class,
        admin.getUsername());
    if (count == null || count == 0) {
      if (admin.getPassword() == null
          || admin.getPassword().isBlank()
          || "admin123".equals(admin.getPassword())
          || "admin".equals(admin.getPassword())) {
        // 首次创建管理员时必须由部署方提供真实口令：
        // 否则部署后存在“公开已知口令的管理员账号”。
        throw new IllegalStateException(
            "未配置合法的 OPENSCA_ADMIN_PASSWORD（禁止空值/内置示例口令），拒绝播入默认管理员");
      }
      jdbcTemplate.update(
          """
          INSERT INTO sys_user (username, password_hash, display_name, role, enabled, must_change_password)
          VALUES (?, ?, ?, 'ADMIN', 1, 1)
          """,
          admin.getUsername(),
          passwordEncoder.encode(admin.getPassword()),
          admin.getDisplayName());
      // 仅在首次创建时授予 ADMIN：已存在账号不再补写关联行，
      // 否则管理员降权会在每次重启后被 INSERT IGNORE 静默还原（R23：启动期只告警、不静默改权限）。
      seedUserRole(admin.getUsername(), "ADMIN");
    }
  }

  private void seedRoles() {
    jdbcTemplate.update(
        """
        INSERT IGNORE INTO sys_role (code, name, description)
        VALUES
          ('ADMIN', '管理员', '系统管理、审计、配置和全部业务操作权限'),
          ('USER', '业务用户', '项目、扫描、风险、报告和 SBOM 等业务操作权限')
        """);
  }

  private void seedUserRole(String username, String roleCode) {
    Long userId = jdbcTemplate.queryForObject("SELECT id FROM sys_user WHERE username = ?", Long.class, username);
    Long roleId = jdbcTemplate.queryForObject("SELECT id FROM sys_role WHERE code = ?", Long.class, roleCode);
    jdbcTemplate.update(
        """
        INSERT IGNORE INTO sys_user_role (user_id, role_id)
        VALUES (?, ?)
        """,
        userId,
        roleId);
  }

  private void seedDefaultTenantAndWorkspace() {
    jdbcTemplate.update(
        """
        INSERT IGNORE INTO tenant (name, code, status)
        VALUES ('默认客户', 'default', 'ACTIVE')
        """);
    Long tenantId = jdbcTemplate.queryForObject(
        "SELECT id FROM tenant WHERE code = 'default'",
        Long.class);
    jdbcTemplate.update(
        """
        INSERT IGNORE INTO workspace (tenant_id, name, code)
        VALUES (?, '默认工作区', 'default')
        """,
        tenantId);
    // 多租户归属：未绑定租户的用户归入 default 租户，
    // 否则服务层的 fail-closed 归属判定会直接 403（无租户即拒绍）
    jdbcTemplate.update("UPDATE sys_user SET tenant_id = ? WHERE tenant_id IS NULL", tenantId);
  }
}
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

  public DataInitializer(JdbcTemplate jdbcTemplate, PasswordEncoder passwordEncoder, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
  }

  @Override
  public void run(String... args) {
    seedAdmin();
    seedDefaultTenantAndWorkspace();
  }

  private void seedAdmin() {
    seedRoles();
    AppProperties.DefaultAdmin admin = properties.getAuth().getDefaultAdmin();
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sys_user WHERE username = ?",
        Integer.class,
        admin.getUsername());
    if (count == null || count == 0) {
      jdbcTemplate.update(
          """
          INSERT INTO sys_user (username, password_hash, display_name, role, enabled)
          VALUES (?, ?, ?, 'ADMIN', 1)
          """,
          admin.getUsername(),
          passwordEncoder.encode(admin.getPassword()),
          admin.getDisplayName());
    }
    seedUserRole(admin.getUsername(), "ADMIN");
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
  }
}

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
    AppProperties.DefaultAdmin admin = properties.getAuth().getDefaultAdmin();
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sys_user WHERE username = ?",
        Integer.class,
        admin.getUsername());
    if (count != null && count > 0) {
      return;
    }
    jdbcTemplate.update(
        """
        INSERT INTO sys_user (username, password_hash, display_name, role, enabled)
        VALUES (?, ?, ?, 'ADMIN', 1)
        """,
        admin.getUsername(),
        passwordEncoder.encode(admin.getPassword()),
        admin.getDisplayName());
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

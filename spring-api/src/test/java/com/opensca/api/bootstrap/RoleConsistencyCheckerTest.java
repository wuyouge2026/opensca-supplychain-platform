package com.opensca.api.bootstrap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 启动期角色一致性校验（R23）。
 *
 * <p>为什么要有这个校验：迁移后 {@code sys_user_role} 是身份源，{@code sys_user.role} 降级为展示字段。
 * 两者一旦不一致（手工改过库、旧的用户管理界面只写了旧列、回填漏了一批人），现象是"界面显示管理员、
 * 实际被拒"或反之——只在运行时靠 403 才发现，排查成本极高。
 *
 * <p>为什么只 WARN 不修数据（R23）：差异可能是运维有意为之（手工加了第二个角色），
 * 启动时静默改写会掩盖真实配置问题，而且会与"多角色"这个新能力互相打架。
 *
 * <p>纯 JUnit + Mockito + logback ListAppender：不起 Spring 上下文，直接驱动 check() 看日志。
 */
class RoleConsistencyCheckerTest {

  private JdbcTemplate jdbcTemplate;
  private RoleConsistencyChecker checker;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    checker = new RoleConsistencyChecker(jdbcTemplate);
    Logger logger = (Logger) LoggerFactory.getLogger(RoleConsistencyChecker.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @org.junit.jupiter.api.AfterEach
  void tearDown() {
    Logger logger = (Logger) LoggerFactory.getLogger(RoleConsistencyChecker.class);
    logger.detachAppender(logs);
  }

  @Test
  void 旧列与关联表推出的主角色不一致时WARN列出该用户() {
    // bob：sys_user.role=USER，但 sys_user_role 只给了 ADMIN（手工改过关联表或回填后又被改旧列）
    givenRows(
        row(1L, "admin", "ADMIN", "ADMIN"),
        row(2L, "bob", "USER", "ADMIN"),
        row(3L, "carol", "USER", "USER"));

    checker.checkAndWarn();

    assertThat(logs.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              String message = event.getFormattedMessage();
              assertThat(message)
                  .as("WARN 必须点名不一致的用户与两个来源的值，否则运维无法定位")
                  .contains("bob")
                  .contains("USER")
                  .contains("ADMIN");
              assertThat(message)
                  .as("一致的用户不该出现在告警里（否则 WARN 变成噪音）")
                  .doesNotContain("carol")
                  .doesNotContain("admin(");
            });
  }

  @Test
  void 关联表无记录也算不一致并提示回退() {
    // 关联行缺失：登录时会回退到 sys_user.role（R20），但这正是"身份源还没迁移完"的信号
    givenRows(row(7L, "dave", "USER", null));

    checker.checkAndWarn();

    assertThat(logs.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("dave")
                  .contains("sys_user_role");
            });
  }

  @Test
  void 全部一致时不打WARN() {
    givenRows(
        row(1L, "admin", "ADMIN", "ADMIN"),
        row(2L, "carol", "USER", "USER"));

    checker.checkAndWarn();

    assertThat(logs.list).isEmpty();
  }

  @Test
  void 大小写差异不算不一致() {
    // 历史数据里可能是小写 'admin'；把它报成不一致只会制造噪音，判定口径与 AdminGuard 一致
    givenRows(row(1L, "legacy", "admin", "ADMIN"));

    checker.checkAndWarn();

    assertThat(logs.list).isEmpty();
  }

  @Test
  void 多角色用户按其集合推出的主角色比较() {
    // 双角色（USER+ADMIN）推出的主角色是 ADMIN：旧列写 ADMIN 即一致
    givenRows(
        row(1L, "both", "ADMIN", "USER"),
        row(1L, "both", "ADMIN", "ADMIN"));

    checker.checkAndWarn();

    assertThat(logs.list).isEmpty();
  }

  @Test
  void 查询失败时只告警不阻断启动() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class)))
        .thenThrow(new org.springframework.jdbc.BadSqlGrammarException(
            "check", "SELECT ...", new java.sql.SQLException("boom")));

    // 启动期不能因为"检查本身失败"把服务拦在门外：这是观察手段，不是准入条件
    checker.checkAndWarn();

    assertThat(logs.list)
        .anySatisfy(event -> assertThat(event.getLevel()).isEqualTo(Level.WARN));
  }

  private static Map<String, Object> row(long userId, String username, String legacy, String roleCode) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("user_id", userId);
    row.put("username", username);
    row.put("legacy_role", legacy);
    row.put("role_code", roleCode);
    return row;
  }

  @SuppressWarnings("unchecked")
  private void givenRows(Map<String, Object>... rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class)))
        .thenAnswer(
            invocation -> {
              RowMapper<RoleConsistencyChecker.RoleRow> mapper = invocation.getArgument(1);
              List<RoleConsistencyChecker.RoleRow> mapped = new ArrayList<>();
              for (int i = 0; i < rows.length; i++) {
                ResultSet rs = mock(ResultSet.class);
                Object userId = rows[i].get("user_id");
                when(rs.getLong("user_id")).thenReturn((Long) userId);
                when(rs.getString("username")).thenReturn((String) rows[i].get("username"));
                when(rs.getString("legacy_role")).thenReturn((String) rows[i].get("legacy_role"));
                when(rs.getString("role_code")).thenReturn((String) rows[i].get("role_code"));
                mapped.add(mapper.mapRow(rs, i));
              }
              return mapped;
            });
  }
}

package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantContext;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * 权限矩阵接口（{@code GET/PUT /api/system/permissions}）的口径测试。
 *
 * <p>为什么不起 Spring 上下文：本仓库的测试全部是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest}/{@code MockMvc} 基建；而这里要守的每条规则（拒绝哪些输入、覆盖写先删后插、
 * 审计里 added/removed 分别是什么、事务边界在哪）都是控制器的分支行为，与容器装配无关。真正的前缀限权由
 * {@code AuthInterceptorTest}/{@code AuthInterceptorPermissionTest} 覆盖。
 *
 * <p>控制器把写入委托给 {@code PermissionAdminService}，本测试仍从控制器入口进去、真实走一遍服务，
 * 只 mock {@code JdbcTemplate}/{@code AuditService}——这样断言的是端到端行为，而不是"控制器是否
 * 记得调某个方法"。
 *
 * <p>为什么断言 SQL 片段而不是只断言返回值：覆盖式保存的**危险**在于"保存把停用权限的授权行
 * 一起删掉"以及"先插后删导致重复主键"。返回值看不出这两件事，只有 DELETE/INSERT 的调用形态
 * 能看出来，所以这里刻意锁住 {@code DELETE FROM role_permission} 先于
 * {@code INSERT INTO role_permission}，且读旧授权时**不联 permission 过滤 enabled**。
 */
class PermissionControllerTest {

  /** V23 种子里的 7 个权限串，与迁移脚本逐字一致。 */
  private static final List<String> KNOWN_CODES =
      List.of(
          "finding:review",
          "finding:retest",
          "remediation:draft",
          "scan:create",
          "scan:cancel",
          "project:edit",
          "asset:edit");

  private PermissionService permissionService;
  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private PermissionController controller;

  @BeforeEach
  void setUp() {
    // 控制器层自己也要判管理员（AdminGuard，纵深防御），因此这里提供"已认证的管理员"。
    // 拦截器层面的前缀规则由 AuthInterceptor*Test 覆盖，本测试只证明控制器自身不会放行非管理员。
    TenantContext.set(session("ADMIN"));
    permissionService = mock(PermissionService.class);
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    PermissionAdminService permissionAdminService =
        new PermissionAdminService(jdbcTemplate, auditService);
    controller = new PermissionController(permissionService, permissionAdminService);

    // 权限字典按 V23 种子给出；某角色当前没有授权（各用例按需覆盖）
    when(jdbcTemplate.queryForList(anyString(), eq(String.class))).thenReturn(KNOWN_CODES);
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), anyString())).thenReturn(List.of());
  }

  @AfterEach
  void tearDown() {
    // ThreadLocal 必须清：容器线程复用，测试线程同样会被 JUnit 复用
    TenantContext.clear();
  }

  // --- GET：矩阵读取 ---

  @Test
  void 非管理员读写矩阵都抛403() {
    // 纵深防御：拦截器的前缀规则是第一道门；但路由与规则一旦不同步（例如未解码路径，
    // 见 AuthInterceptorPermissionTest），控制器自身必须仍然拒绝非管理员，而不是把
    // "拦截器已拦"当成唯一保证。
    TenantContext.set(session("USER"));

    assertThatThrownBy(() -> controller.matrix())
        .as("读取整个权限目录同样是管理员信息")
        .isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(
            () ->
                controller.save(
                    "USER", new PermissionController.PermissionsRequest(List.of("finding:review"))))
        .isInstanceOf(ForbiddenException.class);

    // 拒绝必须先于任何读库/写库/审计：否则"被拒"的请求也已经读到了权限目录
    verifyNoInteractions(jdbcTemplate, auditService, permissionService);
  }

  @Test
  void 矩阵原样返回含停用项的清单与授权并声明管理员恒有全部() {
    List<Map<String, Object>> catalog =
        List.of(permission("finding:review", true), permission("scan:cancel", false));
    Map<String, List<String>> grants = new LinkedHashMap<>();
    grants.put("ADMIN", List.of("finding:review", "scan:cancel"));
    grants.put("USER", List.of("finding:review"));
    when(permissionService.catalog()).thenReturn(catalog);
    when(permissionService.grantsByRole()).thenReturn(grants);

    Map<String, Object> state = controller.matrix();

    assertThat(state)
        .as("接口契约：catalog + grants + adminAlwaysAll（UI 据此说明管理员列不可编辑）")
        .containsOnlyKeys("catalog", "grants", "adminAlwaysAll");
    assertThat(state).containsEntry("adminAlwaysAll", true);
    // 停用项必须原样出现：Task 8 的矩阵要靠它保住授权行，若这里过滤，保存时就把行删了
    assertThat(state.get("catalog")).isEqualTo(catalog);
    assertThat(state.get("grants")).isEqualTo(grants);
  }

  // --- PUT：输入校验（任何一项不合法都必须在写库之前拒绝） ---

  @Test
  void 保存拒绝非内置角色且不碰数据库() {
    assertThatThrownBy(
            () ->
                controller.save(
                    "AUDITOR", new PermissionController.PermissionsRequest(List.of("finding:review"))))
        .isInstanceOf(IllegalArgumentException.class)
        .as("sys_user.role 只会是 ADMIN / USER，其它角色串说明调用方写错了")
        .hasMessageContaining("AUDITOR")
        .hasMessageContaining("ADMIN")
        .hasMessageContaining("USER");

    verifyNoInteractions(jdbcTemplate, auditService, permissionService);
  }

  @Test
  void 保存拒绝未知权限并点名非法项() {
    assertThatThrownBy(
            () ->
                controller.save(
                    "USER",
                    new PermissionController.PermissionsRequest(
                        List.of("finding:review", "not:a:permission", "asset:delete"))))
        .isInstanceOf(IllegalArgumentException.class)
        .as("必须点名非法项：只说'参数不合法'让人无从修正；合法项不该出现在错误里")
        .hasMessageContaining("not:a:permission")
        .hasMessageContaining("asset:delete")
        .hasMessageNotContaining("finding:review");

    // 校验失败不得留下半套写入，也不得产生"改过权限"的审计
    verifyNoWrites();
    verifyNoInteractions(auditService);
  }

  @Test
  void 保存拒绝空串与纯空白权限项() {
    for (String blank : List.of("", "   ", "\t")) {
      assertThatThrownBy(
              () ->
                  controller.save(
                      "USER",
                      new PermissionController.PermissionsRequest(
                          List.of("finding:review", blank))))
          .isInstanceOf(IllegalArgumentException.class)
          .as("空白项不能被当成一条授权写进 role_permission（外键也挡不住，'' 会直接报错或污染数据）")
          .hasMessageContaining("权限");
    }

    verifyNoWrites();
    verifyNoInteractions(auditService);
  }

  @Test
  void 保存拒绝缺失的权限数组() {
    // @RequestBody 缺失时 Spring 自己会回 400；但 {"permissions": null} 反序列化后是 null，
    // 若当成空集处理就等于"一次误操作清空该角色全部授权"，所以显式拒绝。
    assertThatThrownBy(() -> controller.save("USER", null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("permissions");
    assertThatThrownBy(
            () -> controller.save("USER", new PermissionController.PermissionsRequest(null)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("permissions");

    verifyNoInteractions(jdbcTemplate, auditService);
  }

  // --- PUT：覆盖式保存与审计 ---

  @Test
  void 保存为覆盖式先删后插并审计新增与移除() {
    givenGrants("USER", "finding:review", "scan:create");

    Map<String, Object> saved =
        controller.save(
            "USER",
            new PermissionController.PermissionsRequest(List.of("scan:create", "project:edit")));

    // 旧授权必须整体删掉再按请求重插：覆盖语义，不是增量
    InOrder order = inOrder(jdbcTemplate);
    order.verify(jdbcTemplate).update(contains("DELETE FROM role_permission"), eq("USER"));
    order.verify(jdbcTemplate)
        .update(contains("INSERT INTO role_permission"), eq("USER"), eq("scan:create"));
    order.verify(jdbcTemplate)
        .update(contains("INSERT INTO role_permission"), eq("USER"), eq("project:edit"));
    verify(jdbcTemplate, never())
        .update(contains("INSERT INTO role_permission"), eq("USER"), eq("finding:review"));

    // 旧授权的读取必须是原始的授权行（不联 permission 过滤 enabled）：停用项也要参与 diff，
    // 否则"删掉一个停用授权"不会出现在 removed 里，审计看不出这次保存真正拿走了什么。
    verify(jdbcTemplate)
        .queryForList(contains("SELECT permission FROM role_permission"), eq(String.class), eq("USER"));

    assertThat(saved).containsEntry("roleCode", "USER");
    assertThat(saved.get("permissions"))
        .as("返回该角色的新状态，顺序与请求一致")
        .isEqualTo(List.of("scan:create", "project:edit"));

    Map<String, Object> detail = capturedAuditDetail("USER");
    assertThat(detail.get("added")).isEqualTo(List.of("project:edit"));
    assertThat(detail.get("removed")).isEqualTo(List.of("finding:review"));
  }

  @Test
  void 保存空集合即回收该角色全部授权() {
    givenGrants("USER", "finding:review", "scan:create");

    Map<String, Object> saved =
        controller.save("USER", new PermissionController.PermissionsRequest(List.of()));

    verify(jdbcTemplate).update(contains("DELETE FROM role_permission"), eq("USER"));
    verify(jdbcTemplate, never())
        .update(contains("INSERT INTO role_permission"), anyString(), anyString());
    assertThat(saved.get("permissions")).isEqualTo(List.of());

    Map<String, Object> detail = capturedAuditDetail("USER");
    assertThat(detail.get("added")).isEqualTo(List.of());
    assertThat(detail.get("removed")).isEqualTo(List.of("finding:review", "scan:create"));
  }

  @Test
  void 校验权限码时不过滤停用项() {
    // 矩阵页会把停用权限的授权行也画出来（否则保存时它们会被物理删除）。因此保存路径必须
    // 按"permission 表里存在"判定，而不是按"enabled = 1"——否则界面上带着停用项保存就直接 400。
    controller.save(
        "USER", new PermissionController.PermissionsRequest(List.of("scan:cancel")));

    verify(jdbcTemplate)
        .queryForList(
            argThat(sql -> sql.contains("FROM permission") && !sql.contains("enabled")),
            eq(String.class));
  }

  @Test
  void 保存忽略大小写差异并去重() {
    // 权限字典里只有小写串；界面/脚本传大写不应变成一个"未知权限"的 400，
    // 但落库与审计必须是字典里的唯一小写写法，否则 role_permission 会违反外键。
    Map<String, Object> saved =
        controller.save(
            "USER",
            new PermissionController.PermissionsRequest(
                List.of("FINDING:REVIEW", " finding:review ", "finding:review")));

    verify(jdbcTemplate, times(1))
        .update(contains("INSERT INTO role_permission"), anyString(), anyString());
    verify(jdbcTemplate)
        .update(contains("INSERT INTO role_permission"), eq("USER"), eq("finding:review"));
    assertThat(saved.get("permissions")).isEqualTo(List.of("finding:review"));

    Map<String, Object> detail = capturedAuditDetail("USER");
    assertThat(detail.get("added")).isEqualTo(List.of("finding:review"));
    assertThat(detail.get("removed")).isEqualTo(List.of());
  }

  @Test
  void 保存把角色名归一为大写() {
    // role_code 由 UserAdminService 以大写入库；请求里的大小写差异不该产生一条查不到的授权
    Map<String, Object> saved =
        controller.save(
            "admin", new PermissionController.PermissionsRequest(List.of("finding:review")));

    verify(jdbcTemplate).update(contains("DELETE FROM role_permission"), eq("ADMIN"));
    verify(jdbcTemplate)
        .update(contains("INSERT INTO role_permission"), eq("ADMIN"), eq("finding:review"));
    assertThat(saved).containsEntry("roleCode", "ADMIN");
    assertThat(capturedAuditDetail("ADMIN").get("added")).isEqualTo(List.of("finding:review"));
  }

  @Test
  void 保存未变化时仍写一条空差异审计() {
    givenGrants("USER", "finding:review");

    controller.save(
        "USER", new PermissionController.PermissionsRequest(List.of("finding:review")));

    Map<String, Object> detail = capturedAuditDetail("USER");
    assertThat(detail.get("added")).isEqualTo(List.of());
    assertThat(detail.get("removed")).isEqualTo(List.of());
  }

  @Test
  void 整次保存的删插与审计同属一个事务() throws Exception {
    // 并发读窗口是真的：覆盖写先 DELETE 后 INSERT，若两条语句各自提交，任何一次
    // PermissionService.grantedTo 都可能落在中间态、看到"该角色无授权"并 403——不需要任何故障。
    // 同理，审计写在提交之后时，审计失败会留下一条没留痕的权限变更。
    // 廉价证明（不搭并发夹具，事务语义交给 Spring）：删/插/审计所在的唯一入口方法必须带
    // @Transactional，且三者都在它体内（由本类其它用例证明）——因此三者同属一次事务。
    Method save = PermissionAdminService.class.getMethod("save", String.class, List.class);

    Transactional transactional = save.getAnnotation(Transactional.class);
    assertThat(transactional)
        .as("DELETE/INSERT/审计必须在同一个事务里，否则并发请求会观察到空授权窗口")
        .isNotNull();
    assertThat(transactional.propagation())
        .as("REQUIRED：加入调用方事务或新开一个，都满足'一次保存一个事务'")
        .isEqualTo(Propagation.REQUIRED);
  }

  // --- helpers ---

  /** 当前请求的登录用户；role 决定 {@code AdminGuard} 放行与否。 */
  private static AuthService.SessionUser session(String role) {
    return new AuthService.SessionUser(1L, "tester", "测试用户", role, 0L, 1L);
  }

  /** 断言没有任何写库动作（DELETE 与 INSERT 的参数个数不同，分开锁）。 */
  private void verifyNoWrites() {
    verify(jdbcTemplate, never()).update(anyString(), anyString());
    verify(jdbcTemplate, never()).update(anyString(), anyString(), anyString());
  }

  private void givenGrants(String role, String... permissions) {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq(role)))
        .thenReturn(List.of(permissions));
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> capturedAuditDetail(String role) {
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService)
        .record(
            isNull(),
            eq("UPDATE_ROLE_PERMISSION"),
            eq("role_permission"),
            eq(role),
            detail.capture());
    return detail.getValue();
  }

  private static Map<String, Object> permission(String code, boolean enabled) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("code", code);
    row.put("name", code);
    row.put("module", code.substring(0, code.indexOf(':')));
    row.put("description", "");
    row.put("enabled", enabled);
    return row;
  }
}

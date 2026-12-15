package com.opensca.api.system;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 平台用户管理（仅管理员）。
 *
 * <p>安全约定：
 * <ul>
 *   <li>只返回 {@code password_hash} 以外的字段，哈希永不出库；</li>
 *   <li>口令一律走 {@link PasswordEncoder}（BCrypt），不接受明文存储；</li>
 *   <li>新用户归属当前管理员所在租户，避免凭空产生"无租户用户"导致越权或数据不可见；
 *       租户只取自会话上下文，请求体没有（也不会接受）租户字段；</li>
 *   <li>所有管理操作都按当前管理员的 {@code tenant_id} 收窄：列表只返回本租户用户，
 *       按 id 的读写先做租户归属校验，跨租户 id 与不存在统一 404（不泄露存在性）；
 *       ADMIN 只是平台级角色，不因此获得跨租户用户管理能力，也没有隐式超管旁路；</li>
 *   <li>不允许修改自己的角色/启用状态，且必须至少保留一个启用的管理员，
 *       防止一次误操作把系统锁死；</li>
 *   <li>删除语义为"停用"（{@code enabled=false}）而不是物理删除：审计与历史数据仍需要引用用户。</li>
 *   <li>角色身份源是 {@code sys_user_role}（V25 起）：新建用户与显式改角色时同步写关联表，
 *       {@code sys_user.role} 同时保留，但只作为展示字段（R20）。</li>
 * </ul>
 */
@Service
public class UserAdminService {

  private static final Set<String> ROLES = Set.of("ADMIN", "USER", "CUSTOMER");
  private static final String EMPTY_ROLES_MESSAGE =
      "不能清空用户的角色，至少保留一个角色（ADMIN、USER 或 CUSTOMER）";
  private static final int MIN_PASSWORD_LENGTH = 8;
  private static final int MAX_DISPLAY_NAME_LENGTH = 120;

  private final JdbcTemplate jdbcTemplate;
  private final PasswordEncoder passwordEncoder;

  public UserAdminService(JdbcTemplate jdbcTemplate, PasswordEncoder passwordEncoder) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
  }

  /** 用户列表（管理员）：只返回当前管理员所在租户的用户。 */
  public List<Map<String, Object>> list() {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    long tenantId = requireTenantId(actor);
    List<Map<String, Object>> users = jdbcTemplate.query("""
        SELECT id, username, display_name, role, enabled, tenant_id, customer_id, created_at, updated_at
        FROM sys_user
        WHERE tenant_id = ?
        ORDER BY id ASC
        """, userRowMapper(), tenantId);
    // 身份源在 sys_user_role（R20）：列表页要展示/预勾选"全部角色"，不能只给主角色。
    // 一次批量读（而不是每个用户查一次）避免用户数增长后的 N+1；查询失败不做兜底——
    // 静默吞掉会让界面显示空角色，看起来像"这个人没有任何权限"。
    Map<Long, List<String>> rolesByUser = readRolesByUser();
    return users.stream().map(user -> withRoles(user, rolesByUser)).toList();
  }

  /** sys_user 行到响应 Map 的唯一映射（列表与按 id 查询共用，避免返回字段漂移）。 */
  private RowMapper<Map<String, Object>> userRowMapper() {
    return (rs, rowNum) -> {
      Map<String, Object> user = new LinkedHashMap<>();
      user.put("id", rs.getLong("id"));
      user.put("username", rs.getString("username"));
      user.put("displayName", rs.getString("display_name"));
      user.put("role", rs.getString("role"));
      user.put("enabled", rs.getBoolean("enabled"));
      long tenantId = rs.getLong("tenant_id");
      user.put("tenantId", rs.wasNull() ? null : tenantId);
      long customerId = rs.getLong("customer_id");
      user.put("customerId", rs.wasNull() ? null : customerId);
      user.put("createdAt", instant(rs.getTimestamp("created_at")));
      user.put("updatedAt", instant(rs.getTimestamp("updated_at")));
      return user;
    };
  }

  /** 把用户行补上 {@code roles} 数组；关联表无行时按 R20 回退旧列的单值。 */
  private Map<String, Object> withRoles(
      Map<String, Object> user, Map<Long, List<String>> rolesByUser) {
    Map<String, Object> enriched = new LinkedHashMap<>(user);
    List<String> roles = List.of();
    if (user.get("id") instanceof Number id) {
      roles = rolesByUser.getOrDefault(id.longValue(), List.of());
    }
    if (roles.isEmpty()) {
      Object legacy = user.get("role");
      if (legacy != null && !String.valueOf(legacy).isBlank()) {
        roles = List.of(String.valueOf(legacy).trim().toUpperCase(Locale.ROOT));
      }
    }
    enriched.put("roles", roles);
    return enriched;
  }

  /**
   * 批量读取用户 → 角色集合（大写、按角色码排序，顺序稳定）。
   *
   * <p>用 {@code queryForList} 而不是联表塞进主查询：主查询的 RowMapper 与单元测试的桩都按"一行用户"
   * 构造，塞进来会让返回形状随 SQL 细节漂移；单独一次批量读也让"关联表为空"能干净地落到 R20 回退。
   */
  private Map<Long, List<String>> readRolesByUser() {
    List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
        SELECT ur.user_id, r.code
        FROM sys_user_role ur
        JOIN sys_role r ON r.id = ur.role_id
        ORDER BY ur.user_id ASC, r.code ASC
        """);
    Map<Long, List<String>> rolesByUser = new HashMap<>();
    for (Map<String, Object> row : rows) {
      Object rawUserId = row.get("user_id");
      Object rawCode = row.get("code");
      if (!(rawUserId instanceof Number userId) || rawCode == null) {
        continue;
      }
      String code = String.valueOf(rawCode).trim().toUpperCase(Locale.ROOT);
      if (code.isEmpty()) {
        continue;
      }
      rolesByUser.computeIfAbsent(userId.longValue(), key -> new ArrayList<>()).add(code);
    }
    return rolesByUser;
  }

  /** 用户的角色集合（审计/展示用）：读关联表，关联表为空时回退旧列（R20）。 */
  public List<String> rolesOf(long id) {
    return List.copyOf(currentRoles(getById(id)));
  }

  /**
   * 新建用户（管理员）。兼容旧调用：等价于 {@code roles == null}。
   *
   * @param username    登录名，唯一
   * @param password    初始口令（明文仅在本次请求内使用，落库前哈希）
   * @param displayName 显示名，留空时取登录名
   * @param role        ADMIN / USER，留空时取 USER
   * @param enabled     是否启用，留空时启用
   * @return 新建用户（不含口令哈希）
   */
  @Transactional
  public Map<String, Object> create(
      String username, String password, String displayName, String role, Boolean enabled) {
    return create(username, password, displayName, role, null, null, enabled);
  }

  /**
   * 新建用户（多角色）。
   *
   * <p>{@code roles != null} 时它权威（忽略 {@code role}），否则回退单值 {@code role}——
   * 旧客户端仍然只发 {@code role}，不能因为后端升级就创建出"无关联行"的账号。
   *
   * @param roles 角色集合，显式空列表是 400（P3）；未知角色码是 400（P4）
   */
  @Transactional
  public Map<String, Object> create(
      String username, String password, String displayName, String role, List<String> roles, Boolean enabled) {
    return create(username, password, displayName, role, roles, null, enabled);
  }

  /**
   * 新建用户（多角色 + 可选客户绑定）。
   *
   * <p>{@code customerId} 为客户门户账号绑定的被评估客户（{@code sys_user.customer_id}）：
   * 非空时必须属于当前管理员所在租户，否则 400（不创建用户）；门户接口只从会话用户读这个绑定。
   * 角色 {@code CUSTOMER} 只授予门户只读权限，业务角色行为与既有逻辑一致。
   *
   * @param customerId 客户 id；null 表示不绑定（CUSTOMER 账号未绑定时门户返回可读的 403）
   */
  @Transactional
  public Map<String, Object> create(
      String username, String password, String displayName, String role, List<String> roles,
      Long customerId, Boolean enabled) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    String login = requireUsername(username);
    String secret = requirePassword(password);
    String name = normalizeDisplayName(displayName, login);
    Set<String> normalizedRoles = roles != null ? normalizeRoles(roles) : Set.of(normalizeRole(role));
    String primaryRole = primaryRole(normalizedRoles);
    boolean active = enabled == null || enabled;
    Long tenantId = requireTenantId(actor);
    requireOwnedCustomer(customerId, tenantId);

    if (customerId == null) {
      // 不带客户绑定时保留原有 SQL 形状（既有调用/桩按 6 个参数匹配）
      jdbcTemplate.update("""
          INSERT INTO sys_user (username, password_hash, display_name, role, enabled, tenant_id)
          VALUES (?, ?, ?, ?, ?, ?)
          """, login, passwordEncoder.encode(secret), name, primaryRole, active, tenantId);
    } else {
      jdbcTemplate.update("""
          INSERT INTO sys_user (username, password_hash, display_name, role, enabled, tenant_id, customer_id)
          VALUES (?, ?, ?, ?, ?, ?, ?)
          """, login, passwordEncoder.encode(secret), name, primaryRole, active, tenantId, customerId);
    }

    Long id = jdbcTemplate.queryForObject(
        "SELECT id FROM sys_user WHERE username = ?", Long.class, login);
    // 身份源是 sys_user_role（V25 起）：新用户必须同时有全部关联行。缺了它，登录后角色集合为空，
    // 只能靠 R20 的迁移期兜底去读 sys_user.role——那是保险，不是正常路径。
    saveRolesInternal(id, normalizedRoles);
    return getById(id);
  }

  /**
   * 更新用户（管理员）。字段为 {@code null} 表示不修改。兼容旧调用：等价于 {@code roles == null}。
   *
   * @param id          用户 ID
   * @param displayName 显示名
   * @param role        角色（单值，旧客户端）
   * @param enabled     是否启用
   * @param password    新口令（留空表示不改）
   * @return 更新后的用户（不含口令哈希）
   */
  @Transactional
  public Map<String, Object> update(
      long id, String displayName, String role, Boolean enabled, String password) {
    return update(id, displayName, role, null, null, enabled, password);
  }

  /**
   * 更新用户（多角色）。
   *
   * <p>{@code roles != null} 时它权威（忽略 {@code role}）：整组替换关联表，而不是追加——
   * 界面提交的是"这个人应该有哪些角色"的完整集合。{@code sys_user.role} 同步为主角色，
   * 它只是展示字段，但不能与关联表漂移（否则列表页与真实权限对不上）。
   *
   * <p>显式空集合是 400（P3）：调用方的意图是"清空角色"，我们无法在不破坏登录语义的前提下照办；
   * 静默回退成 USER 会把危险意图伪装成成功。
   */
  @Transactional
  public Map<String, Object> update(
      long id, String displayName, String role, List<String> roles, Boolean enabled, String password) {
    return update(id, displayName, role, roles, null, enabled, password);
  }

  /**
   * 更新用户（多角色 + 可选客户绑定）。
   *
   * <p>{@code customerId} 为 null 表示不修改绑定；非空时把 {@code sys_user.customer_id} 改为该客户，
   * 且客户必须属于当前管理员所在租户（否则 400）。解绑走显式开关 {@code clearCustomer}
   * （见 {@link #update(long, String, String, List, Long, Boolean, Boolean, String)}）。
   */
  @Transactional
  public Map<String, Object> update(
      long id, String displayName, String role, List<String> roles, Long customerId,
      Boolean enabled, String password) {
    return update(id, displayName, role, roles, customerId, null, enabled, password);
  }

  /**
   * 更新用户（多角色 + 客户绑定 + 显式解绑）。
   *
   * <p>绑定三态（修掉「null = 不修改所以没法解绑」的死角）：
   * <ul>
   *   <li>{@code customerId} 非空：改绑到该客户（校验租户归属，同今天）；</li>
   *   <li>{@code clearCustomer == TRUE}：解绑——{@code sys_user.customer_id = NULL}；
   *       对本来未绑定的用户是幂等成功（UPDATE 落 NULL，无副作用）；</li>
   *   <li>两者都 null：不修改绑定。</li>
   * </ul>
   *
   * <p>{@code clearCustomer} 与 {@code customerId} 同时给出是 400：两个参数对同一列的意图
   * 相互矛盾，静默选一边（无论选哪边）都会让操作员看到「成功」但结果不是自己想要的。
   * 解绑同改绑一样属于「修改客户绑定」，管理员不能对自己操作。
   */
  @Transactional
  public Map<String, Object> update(
      long id, String displayName, String role, List<String> roles, Long customerId,
      Boolean clearCustomer, Boolean enabled, String password) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    long tenantId = requireTenantId(actor);
    Map<String, Object> current = getById(id);
    boolean self = actor != null && actor.id() == id;

    // clearCustomer 与 customerId 对同一列的意图冲突，先于任何校验/写入拒绝（可读 400）
    if (Boolean.TRUE.equals(clearCustomer) && customerId != null) {
      throw new IllegalArgumentException(
          "clearCustomer 与 customerId 不能同时设置：解绑请只传 clearCustomer=true，改绑请只传 customerId");
    }

    // P1：自己的角色/启用状态一律不改。必须同时覆盖 roles——只看单值 role 的话，
    // 新前端（只发 roles）可以让管理员给自己降权，把最后一个管理员锁死在门外。
    if (self && (role != null || roles != null || enabled != null || customerId != null
        || Boolean.TRUE.equals(clearCustomer))) {
      throw new IllegalArgumentException("不能修改自己的角色、客户绑定或启用状态，请由其他管理员操作");
    }

    Set<String> requestedRoles = roles != null
        ? normalizeRoles(roles)
        : (role != null ? Set.of(normalizeRole(role)) : null);

    requireOwnedCustomer(customerId, tenantId);

    List<String> assignments = new ArrayList<>();
    List<Object> params = new ArrayList<>();
    if (displayName != null) {
      assignments.add("display_name = ?");
      params.add(normalizeDisplayName(displayName, String.valueOf(current.get("username"))));
    }
    if (requestedRoles != null) {
      assignments.add("role = ?");
      params.add(primaryRole(requestedRoles));
    }
    if (customerId != null) {
      assignments.add("customer_id = ?");
      params.add(customerId);
    }
    if (Boolean.TRUE.equals(clearCustomer)) {
      // 显式解绑：置 NULL。对未绑定用户同样落 NULL（幂等），不报错也不跳过
      assignments.add("customer_id = NULL");
    }
    if (enabled != null) {
      assignments.add("enabled = ?");
      params.add(enabled);
    }
    if (password != null && !password.isBlank()) {
      assignments.add("password_hash = ?");
      params.add(passwordEncoder.encode(requirePassword(password)));
    }
    if (assignments.isEmpty()) {
      throw new IllegalArgumentException("没有可更新的用户字段");
    }

    // P2：不能让系统失去最后一个启用状态的管理员。只有"目标当前就是启用管理员"才可能造成损失：
    // 对普通用户降权/停用不该被这条规则误伤（旧实现不判断目标身份，会把普通用户改角色也拒掉）。
    boolean losesAdmin = Boolean.TRUE.equals(current.get("enabled"))
        && currentRoles(current).contains("ADMIN")
        && ((requestedRoles != null && !requestedRoles.contains("ADMIN"))
            || Boolean.FALSE.equals(enabled));
    if (losesAdmin && countOtherEnabledAdmins(id, tenantId) == 0) {
      throw new IllegalArgumentException(
          "必须至少保留一个启用状态的管理员；请先任命另一位管理员再操作");
    }

    params.add(id);
    params.add(tenantId);
    jdbcTemplate.update(
        "UPDATE sys_user SET " + String.join(", ", assignments)
            + " WHERE id = ? AND tenant_id = ?",
        params.toArray());
    if (requestedRoles != null) {
      // P2 防的是"关联表被清空而旧列还写着 ADMIN"这类静默失效；整组替换保证判权与展示同源。
      saveRolesInternal(id, requestedRoles);
    }
    return getById(id);
  }

  /**
   * 把用户的角色关联整体替换为给定集合（先删后插，事务内）。
   *
   * <p>对外入口先做租户归属校验：直接调用本方法同样不能操作其他租户的用户（跨租户按
   * 404 处理）。{@code update} / {@code create} 内部已校验过归属，走包内私有的
   * {@link #saveRolesInternal(long, Set)}，避免重复查询。
   *
   * <p>显式空集合不会被写：{@link #normalizeRoles(List)} 已在入口拒绝；直接调用本方法传入空集
   * 会删除全部关联（SQL 层没有拦截），所以调用方必须先过校验。
   */
  @Transactional
  public void saveRoles(long userId, Set<String> roles) {
    getById(userId);
    saveRolesInternal(userId, roles);
  }

  /** 角色关联整组替换的内部实现；调用方必须已经确认目标用户属于当前租户。 */
  private void saveRolesInternal(long userId, Set<String> roles) {
    jdbcTemplate.update("DELETE FROM sys_user_role WHERE user_id = ?", userId);
    for (String roleCode : roles) {
      insertUserRole(userId, roleCode);
    }
  }

  /** 追加一行用户-角色关联；角色码不在 sys_role 里时插不进任何行（登录仍会走 R20 兜底）。 */
  private void insertUserRole(long userId, String roleCode) {
    jdbcTemplate.update(
        "INSERT IGNORE INTO sys_user_role (user_id, role_id) SELECT ?, id FROM sys_role WHERE code = ?",
        userId,
        roleCode);
  }

  /**
   * 按 id 取用户（管理员），并强制归属当前租户。
   *
   * <p>跨租户 id 与不存在的 id 返回同一个 {@link NotFoundException}：403 会泄露"该 id 存在"，
   * 因此这里按仓库既有语义统一 404。查询本身带 {@code tenant_id} 谓词，避免只靠内存过滤。
   */
  private Map<String, Object> getById(long id) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    long tenantId = requireTenantId(actor);
    List<Map<String, Object>> users = jdbcTemplate.query("""
        SELECT id, username, display_name, role, enabled, tenant_id, customer_id, created_at, updated_at
        FROM sys_user
        WHERE id = ? AND tenant_id = ?
        """, userRowMapper(), id, tenantId);
    if (users.isEmpty()) {
      throw new NotFoundException("用户不存在: " + id);
    }
    return withRoles(users.get(0), readRolesByUser());
  }

  /** 取当前管理员的租户；未绑定租户一律拒绝（fail-closed，不允许"缺失即放行"）。 */
  private long requireTenantId(AuthService.SessionUser actor) {
    if (actor == null || actor.tenantId() == null) {
      throw new ForbiddenException("当前管理员未绑定租户，拒绝访问用户管理");
    }
    return actor.tenantId();
  }

  /**
   * 除 {@code excludeId} 之外，当前租户还有几个「启用中的管理员」。
   *
   * <p>数"启用中的管理员"属于判权，必须与登录后的真实身份源一致：读 {@code sys_user_role} +
   * {@code sys_role}（V25 起身份源在关联表）。读旧列会在两者不一致时把「最后一个管理员」数错。
   * 同时必须限定在当前租户内：管理员只管理自己租户的用户，若把别的租户的管理员算进来，
   * 就会允许把自己租户降到 0 个管理员、再也没人能在本租户内管理用户。
   *
   * <p><b>为什么要 {@code FOR UPDATE} 而不是 {@code COUNT(*)}</b>：REPEATABLE READ 下普通读
   * 看不到并发事务未提交的删改。两个管理员同时互相降权时，各自都读到「除我以外还有 1 个」
   * 而双双通过，提交后启用管理员变成 0 —— 系统从此没人能进管理面，只能改库救回来。
   * 先锁住全部 ADMIN 关联行再统计，把并发降权串行化：后到的事务必须等先到者提交，
   * 从而看到真实结果并拒绝。<b>必须在事务内调用</b>（{@code update} 已有 {@code @Transactional}）。
   *
   * <p>锁范围说明：不按 {@code enabled} 过滤行再锁——并发把某行停用时锁集合会变，反而出现
   * 缝隙。管理员数量在几十人量级，整组加锁的代价可以接受，换来的是不会锁死整个系统。
   */
  private int countOtherEnabledAdmins(long excludeId, long tenantId) {
    List<Map<String, Object>> admins = jdbcTemplate.query("""
        SELECT u.id AS id, u.enabled AS enabled
        FROM sys_user u
        JOIN sys_user_role ur ON ur.user_id = u.id
        JOIN sys_role r ON r.id = ur.role_id
        WHERE r.code = 'ADMIN' AND u.tenant_id = ?
        FOR UPDATE
        """, (rs, rowNum) -> {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("id", rs.getLong("id"));
      row.put("enabled", rs.getBoolean("enabled"));
      return row;
    }, tenantId);
    return (int) admins.stream()
        .filter((row) -> Boolean.TRUE.equals(row.get("enabled")))
        .filter((row) -> ((Long) row.get("id")).longValue() != excludeId)
        .count();
  }

  /**
   * 校验客户绑定属于给定租户。
   *
   * <p>fail-closed：查不到（不存在/跨租户）直接 400 拒绝，不创建/不更新用户；
   * {@code customerId == null} 表示本次不绑定（创建）或不修改（更新），直接通过。
   */
  private void requireOwnedCustomer(Long customerId, Long tenantId) {
    if (customerId == null) {
      return;
    }
    if (tenantId == null) {
      throw new IllegalArgumentException("当前管理员未绑定租户，无法绑定客户");
    }
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?",
        Integer.class,
        customerId,
        tenantId);
    if (count == null || count == 0) {
      throw new IllegalArgumentException("客户不存在或不属于当前租户: " + customerId);
    }
  }

  private String requireUsername(String username) {
    String value = username == null ? "" : username.trim();
    if (!value.matches("[A-Za-z0-9._-]{3,64}")) {
      throw new IllegalArgumentException("用户名只能是 3-64 位字母、数字、点、下划线或连字符");
    }
    Integer exists = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sys_user WHERE username = ?", Integer.class, value);
    if (exists != null && exists > 0) {
      throw new IllegalArgumentException("用户名已存在: " + value);
    }
    return value;
  }

  private String requirePassword(String password) {
    String value = password == null ? "" : password;
    if (value.trim().length() < MIN_PASSWORD_LENGTH) {
      throw new IllegalArgumentException("口令至少 " + MIN_PASSWORD_LENGTH + " 位");
    }
    return value;
  }

  private String normalizeDisplayName(String displayName, String fallback) {
    String value = displayName == null ? "" : displayName.trim();
    if (value.isBlank()) {
      value = fallback;
    }
    if (value.length() > MAX_DISPLAY_NAME_LENGTH) {
      throw new IllegalArgumentException("显示名不能超过 " + MAX_DISPLAY_NAME_LENGTH + " 个字符");
    }
    return value;
  }

  /**
   * 归一化并校验角色集合（P3/P4）：trim → 大写（{@link Locale#ROOT}，避免土耳其语 i 之类
   * 区域设置把 USER 变成 USERS）→ 去重 → 保留首次出现顺序。
   *
   * @throws IllegalArgumentException 空集合（P3）或含未知角色码（P4），消息直接给操作员看
   */
  private Set<String> normalizeRoles(List<String> roles) {
    if (roles == null || roles.isEmpty()) {
      throw new IllegalArgumentException(EMPTY_ROLES_MESSAGE);
    }
    Set<String> normalized = new LinkedHashSet<>();
    List<String> unknown = new ArrayList<>();
    for (String raw : roles) {
      String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
      if (value.isEmpty()) {
        unknown.add("<空>");
      } else if (!ROLES.contains(value)) {
        unknown.add(value);
      } else {
        normalized.add(value);
      }
    }
    if (!unknown.isEmpty()) {
      // 把"允许什么"写进消息：操作员看到 400 时不必翻文档才知道合法值
      throw new IllegalArgumentException(
          "未知角色: " + String.join("、", unknown) + "；允许的角色：ADMIN、USER、CUSTOMER");
    }
    if (normalized.isEmpty()) {
      throw new IllegalArgumentException(EMPTY_ROLES_MESSAGE);
    }
    return normalized;
  }

  /** 主角色派生（R20）：含 ADMIN → ADMIN；否则第一个其他角色；空集 → USER。 */
  private String primaryRole(Set<String> roles) {
    if (roles.contains("ADMIN")) {
      return "ADMIN";
    }
    return roles.stream()
        .filter(role -> role != null && !role.isBlank())
        .findFirst()
        .orElse("USER");
  }

  /** 读一个用户行的角色集合：优先 roles（新列表形状），缺失时回退单值 role（旧测试桩/旧响应）。 */
  private static Set<String> currentRoles(Map<String, Object> user) {
    Set<String> roles = new LinkedHashSet<>();
    Object claimed = user.get("roles");
    if (claimed instanceof Collection<?> values) {
      for (Object value : values) {
        if (value == null || String.valueOf(value).isBlank()) {
          continue;
        }
        roles.add(String.valueOf(value).trim().toUpperCase(Locale.ROOT));
      }
    }
    if (roles.isEmpty()) {
      Object legacy = user.get("role");
      if (legacy != null && !String.valueOf(legacy).isBlank()) {
        roles.add(String.valueOf(legacy).trim().toUpperCase(Locale.ROOT));
      }
    }
    return roles;
  }

  private String normalizeRole(String role) {
    String value = role == null || role.isBlank() ? "USER" : role.trim().toUpperCase(Locale.ROOT);
    if (!ROLES.contains(value)) {
      throw new IllegalArgumentException("未知角色: " + value + "；允许的角色：ADMIN、USER、CUSTOMER");
    }
    return value;
  }

  private String instant(Timestamp value) {
    return value == null ? null : Instant.ofEpochMilli(value.getTime()).toString();
  }

  /** 便于日志与自检：当前登录用户是否被租户约束。 */
  boolean hasActor() {
    return TenantContext.get() != null;
  }
}

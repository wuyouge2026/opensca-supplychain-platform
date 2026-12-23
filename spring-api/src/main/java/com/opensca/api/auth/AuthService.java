package com.opensca.api.auth;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.InvalidCredentialsException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.permission.RoleService;
import com.opensca.api.system.SystemSettingsService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
  private static final Logger log = LoggerFactory.getLogger(AuthService.class);

  private final JdbcTemplate jdbcTemplate;
  private final PasswordEncoder passwordEncoder;
  private final AppProperties properties;
  private final SystemSettingsService settingsService;
  private final LoginThrottle loginThrottle;
  private final RoleService roleService;
  private final AuditService auditService;
  private final SecretKey signingKey;

  @Autowired
  public AuthService(
      JdbcTemplate jdbcTemplate,
      PasswordEncoder passwordEncoder,
      AppProperties properties,
      SystemSettingsService settingsService,
      LoginThrottle loginThrottle,
      RoleService roleService,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
    this.settingsService = settingsService;
    this.loginThrottle = loginThrottle;
    this.roleService = roleService;
    this.auditService = auditService;
    String secret = properties.getAuth().getJwtSecret();
    if (secret == null || secret.isBlank() || secret.getBytes().length < 32) {
      // 安全要求：JWT 签名密钥必须由部署方注入（OPENSCA_JWT_SECRET）且不小于 32 字节；
      // 不得退化为固定补齐串或默认值，否则任何人都能离线伪造 ADMIN token。
      throw new IllegalStateException(
          "未配置合法的 opensca.auth.jwt-secret（OPENSCA_JWT_SECRET，至少 32 字节），拒绝启动");
    }
    this.signingKey = Keys.hmacShaKeyFor(secret.getBytes());
  }

  /**
   * 兼容不注入审计的调用方（历史单测等）。
   *
   * <p>生产装配走带 {@link AuditService} 的构造器；此重载只为不破坏已有调用点，
   * 缺失审计时不写认证审计，但不影响登录本身。
   */
  public AuthService(
      JdbcTemplate jdbcTemplate,
      PasswordEncoder passwordEncoder,
      AppProperties properties,
      SystemSettingsService settingsService,
      LoginThrottle loginThrottle,
      RoleService roleService) {
    this(jdbcTemplate, passwordEncoder, properties, settingsService, loginThrottle, roleService, null);
  }

  /** 兼容旧签名（不带上来源 IP 的调用方，例如单元测试）。 */
  public AuthController.LoginResponse login(String username, String password) {
    return login(username, password, null);
  }

  public AuthController.LoginResponse login(String username, String password, String clientIp) {
    String attemptedUsername = username == null ? "" : username;
    // 先做节流校验：已锁定或时间窗内失败过多直接 429，避免继续对密码哈希做计算
    String throttleKey = username == null ? "" : username.trim().toLowerCase();
    try {
      loginThrottle.assertAllowed(throttleKey, clientIp);
    } catch (RuntimeException ex) {
      // 被节流拒绝同样是一次失败的认证尝试；此时尚未查库，不写 userId（不泄露账号是否存在）
      recordAuthFailure(attemptedUsername, null);
      throw ex;
    }

    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, password_hash, display_name, role, enabled, tenant_id, must_change_password FROM sys_user WHERE username = ?",
          username);
    } catch (EmptyResultDataAccessException ex) {
      loginThrottle.recordFailure(throttleKey, clientIp);
      // 未知账号只记录尝试的用户名；不能通过审计细节区分"用户不存在"与"密码错误"
      recordAuthFailure(attemptedUsername, null);
      throw new InvalidCredentialsException("用户名或密码错误");
    }
    if (!isEnabled(user.get("enabled"))) {
      recordAuthFailure(attemptedUsername, userIdOf(user));
      throw new ForbiddenException("用户已停用");
    }
    String hash = String.valueOf(user.get("password_hash"));
    if (!passwordEncoder.matches(password, hash)) {
      loginThrottle.recordFailure(throttleKey, clientIp);
      recordAuthFailure(attemptedUsername, userIdOf(user));
      throw new InvalidCredentialsException("用户名或密码错误");
    }
    loginThrottle.recordSuccess(throttleKey);

    long userId = ((Number) user.get("id")).longValue();
    String displayName = String.valueOf(user.get("display_name"));
    String role = String.valueOf(user.get("role"));
    Set<String> roles = resolveRoles(userId, role);
    Object tenantValue = user.get("tenant_id");
    Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;

    recordAuthSuccess(attemptedUsername, userId);
    return issueSession(userId, username, displayName, role, roles, tenantId,
        isEnabled(user.get("must_change_password")));
  }

  /**
   * 自助修改口令（A-09）：校验当前口令 → 更新哈希 → 清除首登改密标记 → 签发新令牌。
   *
   * @throws InvalidCredentialsException 会话无效或当前口令不正确
   * @throws IllegalArgumentException 新口令不符合强度要求
   */
  public AuthController.LoginResponse changePassword(
      String authorization, String currentPassword, String newPassword) {
    SessionUser session = requireSession(authorization);
    if (newPassword == null || newPassword.length() < 10) {
      throw new IllegalArgumentException("新口令长度至少 10 位");
    }
    if (newPassword.equals(currentPassword)) {
      throw new IllegalArgumentException("新口令不能与当前口令相同");
    }
    Map<String, Object> row;
    try {
      row = jdbcTemplate.queryForMap(
          "SELECT username, password_hash, display_name, role, enabled, tenant_id FROM sys_user WHERE id = ?",
          session.id());
    } catch (EmptyResultDataAccessException ex) {
      throw new InvalidCredentialsException("登录态无效或已过期");
    }
    if (!isEnabled(row.get("enabled"))) {
      throw new InvalidCredentialsException("登录态无效或已过期");
    }
    String hash = String.valueOf(row.get("password_hash"));
    if (!passwordEncoder.matches(currentPassword == null ? "" : currentPassword, hash)) {
      throw new InvalidCredentialsException("当前口令不正确");
    }
    jdbcTemplate.update(
        "UPDATE sys_user SET password_hash = ?, must_change_password = 0 WHERE id = ?",
        passwordEncoder.encode(newPassword), session.id());
    long userId = session.id();
    String username = String.valueOf(row.get("username"));
    String legacyRole = row.get("role") == null ? null : String.valueOf(row.get("role"));
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("username", username);
    detail.put("userId", userId);
    recordAuthEvent(username, AuditService.ACTION_CHANGE_PASSWORD, String.valueOf(userId), detail);
    Set<String> roles = resolveRoles(userId, legacyRole);
    Object tenantValue = row.get("tenant_id");
    Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;
    String displayName = row.get("display_name") == null ? username : String.valueOf(row.get("display_name"));
    return issueSession(userId, username, displayName, legacyRole, roles, tenantId, false);
  }

  private AuthController.LoginResponse issueSession(
      long userId,
      String username,
      String displayName,
      String role,
      Set<String> roles,
      Long tenantId,
      boolean mustChangePassword) {
    // Token 有效期取自系统配置（未配置时回落环境变量），使「系统设置」里的修改真正生效
    long expiresAt = Instant.now().plusSeconds(settingsService.tokenHours() * 3600L).getEpochSecond();

    // Build JWT with user claims（含租户：服务层据此做资源归属判定）
    // roles 与 role 同时下发：新代码读 roles（多角色），存量客户端与网关只认 role（主角色），
    // 两个声明都由同一份集合派生，不会互相矛盾。
    var tokenBuilder = Jwts.builder()
        .subject(String.valueOf(userId))
        .claim("username", username)
        .claim("displayName", displayName)
        .claim("role", role)
        .claim("roles", List.copyOf(roles))
        .issuedAt(new Date())
        .expiration(new Date(expiresAt * 1000L));
    if (tenantId != null) {
      tokenBuilder.claim("tenantId", tenantId);
    }
    String token = tokenBuilder.signWith(signingKey).compact();

    // Map.of 不接受 null 值，因此用 HashMap 承载可空的 tenantId
    Map<String, Object> userMap = new HashMap<>();
    userMap.put("id", userId);
    userMap.put("username", username);
    userMap.put("displayName", displayName);
    userMap.put("role", role);
    userMap.put("roles", roles);
    userMap.put("expiresAt", expiresAt);
    userMap.put("tenantId", tenantId);
    userMap.put("mustChangePassword", mustChangePassword);
    return new AuthController.LoginResponse(token, "Bearer", expiresAt, userMap);
  }

  /** 从用户行取 id；异常数据按未知处理，不让审计影响登录主流程。 */
  private static Long userIdOf(Map<String, Object> user) {
    Object value = user.get("id");
    return value instanceof Number number ? number.longValue() : null;
  }

  private void recordAuthSuccess(String username, long userId) {
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("username", username);
    detail.put("userId", userId);
    recordAuthEvent(
        username,
        AuditService.ACTION_AUTH_LOGIN_SUCCESS,
        String.valueOf(userId),
        detail);
  }

  /**
   * 记录一次失败的认证尝试。
   *
   * <p>未知账号的 detail 只含 {@code username}（不含 userId），避免审计视图被用来枚举账号；
   * 密码与令牌从不进入 detail。
   */
  private void recordAuthFailure(String username, Long userId) {
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("username", username);
    String targetId = "";
    if (userId != null) {
      detail.put("userId", userId);
      targetId = String.valueOf(userId);
    }
    recordAuthEvent(username, AuditService.ACTION_AUTH_LOGIN_FAILED, targetId, detail);
  }

  /**
   * 认证审计的落库入口：异常只记 WARN，不向上抛。
   *
   * <p>与业务写操作的审计不同（后者失败应回滚事务），登录必须可用：审计库故障不能让
   * 用户无法登录，也不能把失败原因伪装成密码错误。
   */
  private void recordAuthEvent(
      String actor, String action, String targetId, Map<String, Object> detail) {
    if (auditService == null) {
      return;
    }
    try {
      auditService.record(actor, action, "sys_user", targetId, detail);
    } catch (RuntimeException ex) {
      log.warn("认证审计写入失败（不影响登录结果）: action={} actor={} error={}",
          action, actor, ex.getMessage());
    }
  }

  /**
   * 登录时解析角色集合：以 {@code sys_user_role} 为准，关联表空时回退 {@code sys_user.role}（R20）。
   *
   * <p>为什么保留这个兜底：关联表在迁移前从未同步（实测只有 1 行），而用户可能由管理界面新建、
   * 尚未写入关联行。没有兜底的话，这类账号登录后角色集合为空，每个带动作权限的端点都 403——
   * 界面上却是"用户存在、能登录"。兜底只覆盖"关联表一行都没有"这一种情况，一旦有行，
   * {@code sys_user.role} 就不再参与（它是展示字段）。
   *
   * <p>注意 {@code String.valueOf(null)} 会得到字面量 {@code "null"}：这是既有行为
   * （令牌里的 role 声明一直是这么写的），这里沿用同一来源，不额外"纠正"，以免同一账号
   * 在 role 与 roles 上给出不同答案。
   */
  private Set<String> resolveRoles(long userId, String legacyRole) {
    Set<String> roles = roleService.rolesOf(userId);
    if (!roles.isEmpty()) {
      return roles;
    }
    if (legacyRole == null || legacyRole.isBlank()) {
      return Set.of();
    }
    return Set.of(legacyRole);
  }

  private boolean isEnabled(Object value) {
    if (value instanceof Boolean bool) return bool;
    if (value instanceof Number number) return number.intValue() == 1;
    if (value == null) return false;
    String text = String.valueOf(value).trim();
    return "1".equals(text) || "true".equalsIgnoreCase(text);
  }

  public Map<String, Object> currentUser(String authorization) {
    SessionUser user = requireSession(authorization);
    return user.toMap();
  }

  public SessionUser requireSession(String authorization) {
    String token = extractToken(authorization);
    return parseToken(token);
  }

  /** 校验请求携带的客户上下文属于当前用户租户（fail-closed，防跨租户伪造客户 id）。 */
  public void requireCustomerInTenant(long customerId, SessionUser user) {
    if (user == null || user.tenantId() == null) {
      throw new ForbiddenException("未识别到登录租户，拒绝客户上下文");
    }
    List<Long> ids = jdbcTemplate.queryForList(
        "SELECT id FROM customer WHERE id = ? AND tenant_id = ?",
        Long.class, customerId, user.tenantId());
    if (ids.isEmpty()) {
      throw new ForbiddenException("客户不存在或不属于当前租户: " + customerId);
    }
  }

  private String extractToken(String authorization) {
    if (authorization == null || authorization.isBlank()) {
      throw new InvalidCredentialsException("缺少 Authorization");
    }
    if (authorization.startsWith("Bearer ")) {
      return authorization.substring("Bearer ".length()).trim();
    }
    return authorization.trim();
  }

  private SessionUser parseToken(String token) {
    try {
      Claims claims = Jwts.parser()
          .verifyWith(signingKey)
          .build()
          .parseSignedClaims(token)
          .getPayload();
      long userId = Long.parseLong(claims.getSubject());
      // 每个请求以数据库为准重查账号状态/角色/租户：JWT 无状态意味着停用账号、
      // 降权（收回 ADMIN）后旧令牌在过期前仍有效；这里 fail-closed，查不到或停用即拒绝。
      Map<String, Object> row;
      try {
        row = jdbcTemplate.queryForMap(
            "SELECT enabled, role, tenant_id, must_change_password FROM sys_user WHERE id = ?",
            userId);
      } catch (EmptyResultDataAccessException ex) {
        throw new InvalidCredentialsException("登录态无效或已过期");
      }
      if (!isEnabled(row.get("enabled"))) {
        throw new InvalidCredentialsException("登录态无效或已过期");
      }
      String dbRole = row.get("role") == null ? null : String.valueOf(row.get("role"));
      Set<String> roles = resolveRoles(userId, dbRole);
      Object tenantValue = row.get("tenant_id");
      Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;
      return new SessionUser(
          userId,
          claims.get("username", String.class),
          claims.get("displayName", String.class),
          roles,
          claims.getExpiration().getTime() / 1000L,
          tenantId,
          isEnabled(row.get("must_change_password")));
    } catch (JwtException | NumberFormatException ex) {
      throw new InvalidCredentialsException("登录态无效或已过期");
    }
  }

  /**
   * 把 {@code roles} 声明读成集合。
   *
   * <p>JSON 数组经 Jackson 反序列化成 {@link java.util.Collection}；为兼容手写/第三方令牌里
   * 出现的单个字符串，也接受 String。其它类型（含缺失）一律按空集处理，交给调用方走
   * {@code role} 兜底——不要在这里抛异常，否则一个畸形声明会变成"登录态无效"。
   *
   * <p>不做大写归一化：令牌由本服务签名，写入时已是大写（{@link RoleService}）；对令牌内容
   * 再做改写只会让"签发时是什么、运行时是什么"难以追踪。
   */
  private static Set<String> rolesFromClaim(Object claim) {
    if (claim instanceof Collection<?> values) {
      Set<String> roles = new LinkedHashSet<>();
      for (Object value : values) {
        if (value == null) {
          continue;
        }
        String role = String.valueOf(value).trim();
        if (!role.isEmpty()) {
          roles.add(role);
        }
      }
      return roles.isEmpty() ? Set.of() : Collections.unmodifiableSet(roles);
    }
    if (claim instanceof String role && !role.isBlank()) {
      return Set.of(role.trim());
    }
    return Set.of();
  }

  /**
   * 会话用户。
   *
   * <p>为什么同时保留角色集合与主角色（R20）：
   * <ul>
   *   <li>{@link #roles()} 是判权依据（多角色取并集；任一 ADMIN 即管理员）；</li>
   *   <li>{@link #role()} 是展示/日志用的"主角色"，派生规则唯一，避免各处各判。</li>
   * </ul>
   * 31 个后端文件仍读 {@code role()}（审计、日志、上报归属），保留它才能让它们零改动；
   * 真正判权的 {@code PermissionGuard} / {@code AdminGuard} / {@code AuthInterceptor} 已改读集合。
   *
   * <p>规范构造器只接受集合：不可能再出现"集合说 USER、单值说 ADMIN"的不一致对象。
   * 单值 String 构造器是旧调用点的简写，二者由同一份集合派生，所以永远自洽。
   */
  public record SessionUser(
      long id,
      String username,
      String displayName,
      Set<String> roles,
      long expiresAt,
      Long tenantId,
      boolean mustChangePassword) {

    public SessionUser {
      roles = immutableSorted(roles);
    }

    /** 旧调用点简写：不强制改密。 */
    public SessionUser(
        long id, String username, String displayName, Set<String> roles, long expiresAt, Long tenantId) {
      this(id, username, displayName, roles, expiresAt, tenantId, false);
    }

    /** 旧调用点的简写：单值角色等价于单元素集合（null/空白等价于空集）。 */
    public SessionUser(
        long id, String username, String displayName, String role, long expiresAt, Long tenantId) {
      this(
          id,
          username,
          displayName,
          role == null || role.isBlank() ? Set.of() : Set.of(role),
          expiresAt,
          tenantId,
          false);
    }

    /**
     * 主角色派生（R20）：集合含 {@code ADMIN} → {@code ADMIN}；否则字典序第一个；集合空 → null。
     *
     * <p>抽成静态纯函数是为了让启动一致性校验复用同一份规则（{@code RoleConsistencyChecker}）：
     * 派生规则若有两份实现，检查就会与运行时给不同答案，"WARN 说一致但用户被拒"最难排查。
     *
     * <p>ADMIN 用精确匹配：与 {@code PermissionGuard} 同口径，不把小写 {@code admin} 悄悄提权。
     * 管理员判权（{@code AdminGuard}）仍是大小写不敏感，那是既有行为，不在此改写。
     */
    public static String primaryRole(Set<String> roles) {
      if (roles == null || roles.isEmpty()) {
        return null;
      }
      if (roles.contains("ADMIN")) {
        return "ADMIN";
      }
      return roles.stream()
          .filter(role -> role != null && !role.isBlank())
          .min(String::compareTo)
          .orElse(null);
    }

    /** 主角色（展示/日志用）；判权请读 {@link #roles()}。 */
    public String role() {
      return primaryRole(roles);
    }

    public Map<String, Object> toMap() {
      // HashMap：tenantId 可能为 null（Map.of 不允许 null 值）
      Map<String, Object> values = new HashMap<>();
      values.put("id", id);
      values.put("username", username);
      values.put("displayName", displayName);
      values.put("role", role());
      values.put("roles", roles);
      values.put("expiresAt", expiresAt);
      values.put("tenantId", tenantId);
      values.put("mustChangePassword", mustChangePassword);
      return values;
    }

    /**
     * 防御性复制：会话对象在一次请求里被多处读取，可变集合会让调用方顺手改到判权依据；
     * 排序则让 {@code /me} 的数组与日志顺序稳定。
     *
     * <p>只过滤 null/空白、不 trim、不改大小写：构造函数不该"纠正"输入——把 {@code " ADMIN "}
     * 变成 {@code ADMIN} 就等于悄悄扩大权限面。
     */
    private static Set<String> immutableSorted(Set<String> roles) {
      if (roles == null || roles.isEmpty()) {
        return Set.of();
      }
      TreeSet<String> sorted = new TreeSet<>();
      for (String role : roles) {
        if (role == null || role.isBlank()) {
          continue;
        }
        sorted.add(role);
      }
      return sorted.isEmpty() ? Set.of() : Collections.unmodifiableSet(sorted);
    }
  }
}
package com.opensca.api.system;

import com.opensca.api.audit.AuditService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 用户管理接口（仅管理员，授权见 {@link UserAdminService}）。
 *
 * <p>前端对应「系统设置 → 用户管理」。口令只在请求体里出现一次，落库前哈希，
 * 接口从不返回 {@code password_hash}。
 */
@RestController
@RequestMapping("/api/system")
public class UserAdminController {

  private final UserAdminService userAdminService;
  private final AuditService auditService;

  public UserAdminController(UserAdminService userAdminService, AuditService auditService) {
    this.userAdminService = userAdminService;
    this.auditService = auditService;
  }

  /** 用户列表（管理员）。 */
  @GetMapping("/users")
  public List<Map<String, Object>> list() {
    return userAdminService.list();
  }

  /** 新建用户（管理员）。 */
  @PostMapping("/users")
  public Map<String, Object> create(@Valid @RequestBody CreateUserRequest request) {
    Map<String, Object> created = userAdminService.create(
        request.username(), request.password(), request.displayName(), request.role(),
        request.roles(), request.customerId(), request.enabled());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("username", created.get("username"));
    detail.put("role", created.get("role"));
    detail.put("customerId", request.customerId());
    // P5：创建时"之前没有角色"，之后是提交的集合；与更新共用同一组键，privilege 变更可重建
    detail.put("rolesBefore", List.of());
    detail.put("rolesAfter", created.get("roles"));
    auditService.record(null, "CREATE_USER", "sys_user", String.valueOf(created.get("id")), detail);
    return created;
  }

  /** 更新用户（管理员）；口令留空表示不修改，客户绑定用 customerId 改绑 / clearCustomer 解绑。 */
  @PutMapping("/users/{id}")
  public Map<String, Object> update(
      @PathVariable long id, @RequestBody UpdateUserRequest request) {
    // P5：更新前先取一次角色，审计里必须有 before/after 才能还原"谁把 ADMIN 给了谁"
    List<String> rolesBefore = userAdminService.rolesOf(id);
    Map<String, Object> updated = userAdminService.update(
        id, request.displayName(), request.role(), request.roles(), request.customerId(),
        request.clearCustomer(), request.enabled(), request.password());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("role", updated.get("role"));
    detail.put("enabled", updated.get("enabled"));
    // clearCustomer 是解绑动作的显式证据（customerId=null 不代表解绑），审计里必须能看到
    detail.put("customerId", request.customerId());
    detail.put("clearCustomer", Boolean.TRUE.equals(request.clearCustomer()));
    detail.put("passwordReset", request.password() != null && !request.password().isBlank());
    detail.put("rolesBefore", rolesBefore);
    detail.put("rolesAfter", updated.get("roles"));
    auditService.record(null, "UPDATE_USER", "sys_user", String.valueOf(id), detail);
    return updated;
  }

  public record CreateUserRequest(
      @NotBlank(message = "用户名不能为空") String username,
      @NotBlank(message = "口令不能为空") String password,
      String displayName,
      String role,
      List<String> roles,
      Long customerId,
      Boolean enabled) {

    /** 旧客户端/旧测试的构造简写：不绑定客户。 */
    public CreateUserRequest(
        String username, String password, String displayName, String role,
        List<String> roles, Boolean enabled) {
      this(username, password, displayName, role, roles, null, enabled);
    }
  }

  public record UpdateUserRequest(
      String displayName,
      String role,
      List<String> roles,
      Long customerId,
      Boolean clearCustomer,
      Boolean enabled,
      String password) {

    /** 旧客户端/旧测试的构造简写：不修改客户绑定（也不解绑）。 */
    public UpdateUserRequest(
        String displayName, String role, List<String> roles, Boolean enabled, String password) {
      this(displayName, role, roles, null, null, enabled, password);
    }

    /** 兼容中间形态的构造简写：只带 customerId、不显式解绑。 */
    public UpdateUserRequest(
        String displayName, String role, List<String> roles, Long customerId,
        Boolean enabled, String password) {
      this(displayName, role, roles, customerId, null, enabled, password);
    }
  }
}

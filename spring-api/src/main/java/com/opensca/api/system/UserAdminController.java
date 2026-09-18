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
        request.username(), request.password(), request.displayName(), request.role(), request.enabled());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("username", created.get("username"));
    detail.put("role", created.get("role"));
    auditService.record(null, "CREATE_USER", "sys_user", String.valueOf(created.get("id")), detail);
    return created;
  }

  /** 更新用户（管理员）；口令留空表示不修改。 */
  @PutMapping("/users/{id}")
  public Map<String, Object> update(
      @PathVariable long id, @RequestBody UpdateUserRequest request) {
    Map<String, Object> updated = userAdminService.update(
        id, request.displayName(), request.role(), request.enabled(), request.password());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("role", updated.get("role"));
    detail.put("enabled", updated.get("enabled"));
    detail.put("passwordReset", request.password() != null && !request.password().isBlank());
    auditService.record(null, "UPDATE_USER", "sys_user", String.valueOf(id), detail);
    return updated;
  }

  public record CreateUserRequest(
      @NotBlank(message = "用户名不能为空") String username,
      @NotBlank(message = "口令不能为空") String password,
      String displayName,
      String role,
      Boolean enabled) {}

  public record UpdateUserRequest(
      String displayName,
      String role,
      Boolean enabled,
      String password) {}
}

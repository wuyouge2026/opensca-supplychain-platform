package com.opensca.api.system;

import com.opensca.api.audit.AuditService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 系统运行配置接口（单一前门架构）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成，管理员授权与取值白名单见
 * {@link SystemSettingsService}。前端对应「系统设置 → 系统配置」卡片。
 */
@RestController
@RequestMapping("/api/system")
public class SystemSettingsController {

  private final SystemSettingsService settingsService;
  private final AuditService auditService;

  public SystemSettingsController(SystemSettingsService settingsService, AuditService auditService) {
    this.settingsService = settingsService;
    this.auditService = auditService;
  }

  /** 读取系统配置（管理员）。 */
  @GetMapping("/settings")
  public Map<String, Object> get() {
    return settingsService.read();
  }

  /**
   * 更新系统配置（管理员）。
   *
   * @param payload 待更新字段（白名单：{@code token_hours}、{@code audit_log_enabled}）
   * @return 更新后的配置视图
   */
  @PutMapping("/settings")
  public Map<String, Object> update(@RequestBody Map<String, Object> payload) {
    Map<String, Object> updated = settingsService.update(payload);
    // 审计只记录"改了哪些键"，不记录值；该动作本身不可被审计开关屏蔽（见 AuditService）
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("fields", String.join(",", payload.keySet()));
    auditService.record(null, AuditService.ACTION_UPDATE_SYSTEM_CONFIG, "system_config", "-", detail);
    return updated;
  }
}

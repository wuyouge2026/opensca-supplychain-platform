package com.opensca.api.audit;

import com.opensca.api.security.AdminGuard;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 审计日志查询（仅 ADMIN）。
 *
 * <p>两道门：{@code AuthInterceptor.ADMIN_ENDPOINTS} 的前缀规则是第一道（快，但依赖路径
 * 匹配的正确性）；这里的 {@link AdminGuard#requireAdmin()} 是第二道，且不依赖路径——
 * 曾出现过「匹配未解码 URI 导致编码路径绕过前缀规则」的真实缺陷（见 2026-12-13 权限模型
 * 的最终评审 C1），凡 admin-only 面都应具备这道不依赖路径的兜底。
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {
  private final AuditService auditService;

  public AuditController(AuditService auditService) {
    this.auditService = auditService;
  }

  @GetMapping
  public List<AuditDto> list(
      @RequestParam(required = false) String action,
      @RequestParam(required = false) String targetType,
      @RequestParam(defaultValue = "100") int limit) {
    AdminGuard.requireAdmin();
    return auditService.listAudits(action, targetType, limit);
  }
}

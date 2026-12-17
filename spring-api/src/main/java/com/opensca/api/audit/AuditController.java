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

  /**
   * 旧查询接口：保持原状（action/targetType/limit，默认 100）。
   *
   * <p>审计中心页面已改用 {@link #search}（服务端分页 + detail_json 检索），这个入口
   * 保留给旧调用方与脚本；response 形状（数组）与参数口径都向后兼容。
   */
  @GetMapping
  public List<AuditDto> list(
      @RequestParam(required = false) String action,
      @RequestParam(required = false) String targetType,
      @RequestParam(defaultValue = "100") int limit) {
    AdminGuard.requireAdmin();
    return auditService.listAudits(action, targetType, limit);
  }

  /**
   * 服务端过滤 + 分页的审计查询（2026-12-17 审计中心 P1）。
   *
   * <p>response：{@code {items, total, page, pageSize}}——{@code items} 与旧接口的元素
   * 结构完全一致（含 detail），外层多出的四个键只增不减，旧消费方按数组消费的地方
   * 已随页面一起迁移到本端点。
   */
  @GetMapping("/search")
  public AuditService.PageResult search(
      @RequestParam(required = false) String action,
      @RequestParam(required = false) String targetType,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "0") int page,
      @RequestParam(defaultValue = "20") int pageSize) {
    AdminGuard.requireAdmin();
    return auditService.searchAudits(action, targetType, q, page, pageSize);
  }

  /**
   * 动作字典：库里真实存在的动作名 + 条数。
   *
   * <p>为什么单独一个端点而不是前端常量：动作名由各业务模块写入（74 种且会增长），
   * 前端写死任何清单都会重演「下拉选项与真实动作名大面积错位」——这正是本次修复的问题本体。
   */
  @GetMapping("/actions")
  public List<AuditService.ActionCount> actions() {
    AdminGuard.requireAdmin();
    return auditService.listActions();
  }
}

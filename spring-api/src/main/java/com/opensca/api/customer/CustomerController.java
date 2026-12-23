package com.opensca.api.customer;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.customer.CustomerReportService;
import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import com.opensca.api.security.TenantContext;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 客户（被评估单位）端点：客户中心页面的后端契约。
 *
 * <p>权限口径（2026-12 审计 P1-1）：写端点挂动作权限——create/linkSoftware/update 要求
 * {@code project:edit}（V23 种子码；客户与项目同属建档语义域，权限表没有 customer:edit，
 * 与 CopilotActionRegistry 的 customer.create 口径一致）；generateReport 要求
 * {@code report:export}（V30 种子码，与报告端点同口径）。delete 不挂动作权限注解：
 * ADMIN 判定在服务层 {@code AdminGuard.requireAdmin()}（严格/级联两模式一刀切，
 * 由 {@code CustomerControllerPermissionTest} 锁定）。读端点保持登录即可访问。
 */
@RestController
@RequestMapping("/api/customers")
public class CustomerController {

  private final CustomerService customerService;
  private final CustomerReportService customerReportService;

  public CustomerController(CustomerService customerService,
                            CustomerReportService customerReportService) {
    this.customerService = customerService;
    this.customerReportService = customerReportService;
  }

  @GetMapping
  public List<Map<String, Object>> list() {
    return customerService.list();
  }

  @GetMapping("/{id}")
  public Map<String, Object> get(@PathVariable long id) {
    requireActiveCustomer(id);
    return customerService.get(id);
  }

  @PostMapping
  @RequirePermission("project:edit")
  public Map<String, Object> create(@Valid @RequestBody CreateCustomerRequest request) {
    return customerService.create(new com.opensca.api.customer.CustomerService.CreatePayload(
        request.name(), request.code(), request.contact(), request.industry(), request.description(),
        request.creditCode(), request.orgType(), request.contactPhone(), request.contactEmail(),
        request.address(), request.securityLevel()));
  }

  /** 生成客户整体报告（N 软件技术评估 + 1 管理评估；assessmentId 可空 → 取最新客户级评估）。 */
  @PostMapping("/{id}/report")
  @RequirePermission("report:export")
  public Map<String, Object> generateReport(@PathVariable long id,
                                            @RequestBody(required = false) GenerateReportRequest request) {
    requireActiveCustomer(id);
    Long assessmentId = request == null ? null : request.assessmentId();
    Map<String, Object> params = request == null ? null : request.params();
    return customerReportService.generate(id, assessmentId, params);
  }

  /** 把已有软件（project）挂到客户下（登记客户资产）。 */
  @PostMapping("/{id}/softwares")
  @RequirePermission("project:edit")
  public Map<String, Object> linkSoftware(@PathVariable long id,
                                          @Valid @RequestBody LinkSoftwareRequest request) {
    requireActiveCustomer(id);
    return customerService.linkSoftware(id, request.projectId());
  }

  @PatchMapping("/{id}")
  @RequirePermission("project:edit")
  public Map<String, Object> update(@PathVariable long id,
                                    @RequestBody Map<String, Object> patch) {
    requireActiveCustomer(id);
    return customerService.update(id, patch);
  }

  /**
   * 删除客户（两模式）：默认严格模式（有软件/管理评估时拒绝，可读 400）；
   * {@code ?cascade=true} 级联删除客户及全部挂接数据（软件/扫描/评估/发现/资产/拓扑/证据对象），
   * 报告与审计日志保留，用户仅解绑。级联为破坏性操作，前端需二次确认后调用。
   *
   * <p>{@code @NoPermissionRequired}：动作权限码对 delete 不适用——保护口径是 ADMIN（服务层
   * {@code AdminGuard.requireAdmin()} 一刀切，严格/级联两模式同样生效）；显式豁免登记进
   * {@code PermissionAnnotationCoverageTest}，防"漏标"与"误挂动作权限码"两种漂移
   * （同 ScanController#reingest 形态）。
   */
  @DeleteMapping("/{id}")
  @NoPermissionRequired
  public Map<String, Object> delete(@PathVariable long id,
                                    @RequestParam(name = "cascade", defaultValue = "false") boolean cascade) {
    requireActiveCustomer(id);
    return customerService.delete(id, cascade);
  }

  /** 当前会话已选客户时，按客户 id 的读写只能落在该客户上（跨客户按不存在 404）。 */
  private void requireActiveCustomer(long id) {
    Long activeCustomerId = TenantContext.customerId();
    if (activeCustomerId != null && activeCustomerId != id) {
      throw new NotFoundException("客户不存在: " + id);
    }
  }

  public record CreateCustomerRequest(
      @NotBlank(message = "客户名称不能为空") String name,
      String code,
      String contact,
      String industry,
      String description,
      String creditCode,
      String orgType,
      String contactPhone,
      String contactEmail,
      String address,
      String securityLevel) {}

  public record LinkSoftwareRequest(@NotNull Long projectId) {}

  public record GenerateReportRequest(Long assessmentId, Map<String, Object> params) {}
}

package com.opensca.api.compliance;

import com.opensca.api.scanner.ScannerBusinessClient;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriUtils;

/**
 * 等保合规检查接口（单一前门架构）。
 *
 * <p>合规判定逻辑位于扫描服务；本控制器作为唯一用户入口，负责：
 * <ol>
 *   <li>用户鉴权（由 {@code AuthInterceptor} 统一完成，未认证请求不会到达这里）；</li>
 *   <li>租户归属判定（{@link ComplianceService}，扫描任务必须属于当前租户）；</li>
 *   <li>以内部凭据调用扫描服务并回传结果。</li>
 * </ol>
 */
@RestController
@RequestMapping("/api/compliance")
public class ComplianceController {

  private final ScannerBusinessClient scanner;
  private final ComplianceService complianceService;

  public ComplianceController(ScannerBusinessClient scanner, ComplianceService complianceService) {
    this.scanner = scanner;
    this.complianceService = complianceService;
  }

  /**
   * 获取合规控制项定义列表（静态定义，不含租户数据）。
   *
   * @param baseline 可选基线 id（dbll_v2 / financial_2024 / basic）；缺省时扫描服务沿用
   *     历史默认映射，调用路径与改动前完全一致
   * @return 控制项列表
   */
  @GetMapping("/controls")
  public List<Map<String, Object>> controls(
      @RequestParam(name = "baseline", required = false) String baseline) {
    return scanner.getList(withBaseline("/compliance/controls", baseline));
  }

  /**
   * 获取可选的行业合规基线列表（id / 名称 / 描述），原样代理扫描服务。
   *
   * @return 基线列表
   */
  @GetMapping("/baselines")
  public List<Map<String, Object>> baselines() {
    return scanner.getList("/compliance/baselines");
  }

  /**
   * 对指定扫描任务执行合规检查。
   *
   * <p>判定输入来自本服务持久化的 {@code finding} 表（历史扫描也能重新判定），不再依赖
   * 扫描服务的内存结果库；扫描服务负责按基线计算并原样返回结果。
   *
   * @param scanTaskId 本服务侧的扫描任务 id
   * @param baseline 可选基线 id；缺省时扫描服务沿用历史默认行为
   * @return 合规检查结果
   */
  @GetMapping("/check/{scanTaskId}")
  public Map<String, Object> check(
      @PathVariable long scanTaskId,
      @RequestParam(name = "baseline", required = false) String baseline) {
    Map<String, Object> payload = complianceService.findingsPayloadForTenant(scanTaskId);
    if (baseline != null && !baseline.isBlank()) {
      payload.put("baseline", baseline);
    }
    return scanner.postMap("/compliance/check-findings", payload);
  }

  /**
   * 仅在显式传入基线时追加查询参数。
   *
   * <p>为什么不用 {@code ?baseline=}（空值）占位：缺省调用必须与历史路径逐字符一致，
   * 否则扫描服务的访问日志/缓存键会无谓变化。
   */
  private static String withBaseline(String path, String baseline) {
    if (baseline == null || baseline.isBlank()) {
      return path;
    }
    return path + "?baseline=" + UriUtils.encodeQueryParam(baseline, StandardCharsets.UTF_8);
  }
}

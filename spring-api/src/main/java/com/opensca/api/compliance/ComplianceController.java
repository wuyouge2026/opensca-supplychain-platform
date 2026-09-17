package com.opensca.api.compliance;

import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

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
   * 获取等保合规控制项定义列表（静态定义，不含租户数据）。
   *
   * @return 控制项列表
   */
  @GetMapping("/controls")
  public List<Map<String, Object>> controls() {
    return scanner.getList("/compliance/controls");
  }

  /**
   * 对指定扫描任务执行等保合规检查。
   *
   * @param scanTaskId 本服务侧的扫描任务 id
   * @return 合规检查结果
   */
  @GetMapping("/check/{scanTaskId}")
  public Map<String, Object> check(@PathVariable long scanTaskId) {
    String scannerTaskId = complianceService.scannerTaskIdForTenant(scanTaskId);
    return scanner.getMap("/compliance/check/" + scannerTaskId);
  }
}

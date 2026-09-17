package com.opensca.api.ai;

import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * AI 分析服务（单一前门架构）。
 *
 * <p>职责边界：
 * <ol>
 *   <li><b>鉴权与租户判定在这里完成</b>：通过 {@link FindingService#getFinding(long)} 取发现，
 *       该查询已带租户过滤，跨租户或不存在一律 404（fail-closed）；</li>
 *   <li><b>分析在扫描服务完成</b>：按其负载调用内部端点
 *       {@code POST /api/internal/ai/suggestion}，携带内部共享凭据。</li>
 * </ol>
 *
 * <p>为什么按负载传递：Java 用 MySQL、扫描服务用扫描结果存储，两侧 finding id 不对应；
 * 传负载既复用了同一检测器，也避免引入跨服务的 id 映射（映射一旦错位会把 A 租户的
 * 分析结果返回给 B 租户）。
 */
@Service
public class AiService {

  private final FindingService findingService;
  private final ScannerBusinessClient scanner;

  public AiService(FindingService findingService, ScannerBusinessClient scanner) {
    this.findingService = findingService;
    this.scanner = scanner;
  }

  /**
   * 对指定风险发现给出 AI 误报分析建议。
   *
   * @param findingId 本服务侧的风险发现 id
   * @return 扫描服务返回的分析结果（含 suggestion）
   */
  public Map<String, Object> suggestForFinding(long findingId) {
    FindingDto finding = findingService.getFinding(findingId);
    return scanner.postMap("/internal/ai/suggestion", buildPayload(finding));
  }

  /**
   * 组装给检测器的负载。
   *
   * <p>{@code raw_json} 是扫描服务上报的原始 finding 结构（检测器依赖其中的 rule_id、
   * extra_data 等字段，修复建议依赖其 description/recommendation），
   * Java 侧关系型字段作为权威值覆盖同名项。
   *
   * <p>包内可见且无实例状态：修复建议链路复用同一份组装逻辑，避免两处口径逐渐漂移。
   *
   * @param finding 已通过租户校验的发现
   * @return 负载字典
   */
  static Map<String, Object> buildPayload(FindingDto finding) {
    Map<String, Object> payload = new LinkedHashMap<>();
    if (finding.rawJson() != null) {
      payload.putAll(finding.rawJson());
    }
    payload.put("finding_id", String.valueOf(finding.id()));
    payload.put("id", finding.id());
    if (finding.title() != null) {
      payload.put("title", finding.title());
    }
    if (finding.severity() != null) {
      payload.put("severity", finding.severity());
    }
    if (finding.componentName() != null) {
      payload.put("component_name", finding.componentName());
    }
    if (finding.componentVersion() != null) {
      payload.put("component_version", finding.componentVersion());
    }
    if (finding.status() != null) {
      payload.put("status", finding.status());
    }
    return payload;
  }
}
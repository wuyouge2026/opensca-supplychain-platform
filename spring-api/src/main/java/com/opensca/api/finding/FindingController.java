package com.opensca.api.finding;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/findings")
public class FindingController {
  private final FindingService findingService;
  private final VexService vexService;

  public FindingController(FindingService findingService, VexService vexService) {
    this.findingService = findingService;
    this.vexService = vexService;
  }

  /**
   * 风险列表。
   *
   * @param assetId 可选：只看某个资产的风险（资产详情页用）。NULL 语义见 {@link FindingDto#assetId()}
   *     ——"不是组件级风险"的发现不会出现在任何 assetId 的结果里。
   */
  @GetMapping
  public List<FindingDto> list(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String severity,
      @RequestParam(required = false) String status,
      @RequestParam(required = false) Long scanTaskId,
      @RequestParam(required = false) Long customerId,
      @RequestParam(required = false) Long assetId) {
    return findingService.listFindings(projectId, severity, status, scanTaskId, customerId, assetId);
  }

  /**
   * 风险中心服务端分页搜索。
   *
   * <p>为什么不复用 {@link #list}：风险中心此前把全量风险拉到浏览器再分页，数据量大时
   * 首屏与带宽都不可接受。过滤/范围口径与列表逐字一致（共用 WHERE 构建），排序固定
   * {@code id DESC}。分页契约（默认值、上限夹取、超页空列表）见 {@link FindingSearchDto}。
   */
  @GetMapping("/search")
  public FindingSearchDto search(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String severity,
      @RequestParam(required = false) String status,
      @RequestParam(required = false) Long scanTaskId,
      @RequestParam(required = false) Long customerId,
      @RequestParam(required = false) Long assetId,
      @RequestParam(required = false) String keyword,
      @RequestParam(required = false) Integer page,
      @RequestParam(required = false) Integer pageSize) {
    return findingService.searchFindings(
        projectId, severity, status, scanTaskId, customerId, assetId, keyword, page, pageSize);
  }

  /**
   * 风险统计（头部数字与严重度分布）。
   *
   * <p>口径见 {@link FindingSummaryDto}：total 含已解决；open/bySeverity 只算未解决
   * （FIXED/FALSE_POSITIVE/WONT_FIX 之外，大小写不敏感，NULL 状态按未解决 fail-closed）。
   */
  @GetMapping("/summary")
  public FindingSummaryDto summary(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) Long customerId) {
    return findingService.findingSummary(projectId, customerId);
  }

  @GetMapping("/{id}")
  public FindingDto get(@PathVariable long id) {
    return findingService.getFinding(id);
  }

  @PostMapping("/{id}/review")
  @RequirePermission("finding:review")
  public FindingDto review(
      @PathVariable long id,
      @Valid @RequestBody ReviewRequest request) {
    return findingService.submitReview(id, request.reviewer(), request.status(), request.comment());
  }

  @PostMapping("/{id}/retest")
  @RequirePermission("finding:retest")
  public FindingDto retest(
      @PathVariable long id,
      @Valid @RequestBody RetestRequest request) {
      return findingService.submitRetest(id, request.scanTaskId(), request.comment());
  }

  /**
   * 写入 VEX（漏洞可利用性）声明。
   *
   * <p>权限与取值校验都在服务层（{@code AdminGuard} + {@link FindingVex}）：
   * 非管理员 403，取值或组合不合法 400；每次写入都落审计。
   */
  @PutMapping("/{id}/vex")
  @RequirePermission("finding:review")
  public FindingDto updateVex(@PathVariable long id, @Valid @RequestBody VexRequest request) {
    return findingService.submitVex(id, request.status(), request.justification());
  }

  /**
   * 导出 OpenVEX 文档（仅含已做 VEX 判定的发现）。
   *
   * <p>仅返回当前租户的数据；未判定的不导出（避免接收方误以为已评估）。
   */
  @GetMapping("/vex/export")
  public Map<String, Object> exportVex(@RequestParam(required = false) Long projectId) {
    return vexService.exportOpenVex(projectId);
  }

  /**
   * 导入 OpenVEX 文档（**仅管理员**）。
   *
   * <p>逐条容错：坏语句只计入返回值的 errors，不影响其余语句。
   */
  @PostMapping("/vex/import")
  @RequirePermission("finding:review")
  public Map<String, Object> importVex(@RequestBody Map<String, Object> document) {
    return vexService.importOpenVex(document);
  }

  /**
   * VEX 双口径统计（决策 D-6：必须同时给出含豁免与不含豁免两套数字）。
   */
  @GetMapping("/vex/summary")
  public Map<String, Object> vexSummary(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) Long scanTaskId) {
    return vexService.summary(projectId, scanTaskId);
  }

  /**
   * 生成 VEX 附录（HTML，含双口径与逐条声明；仅管理员）。
   *
   * <p>为什么是独立附录、不改扫描主报告：主报告在扫描时生成，VEX 是扫描之后判定的，
   * 时间上不可能一致（详见 VexAppendix 注释）。
   */
  @GetMapping(value = "/vex/appendix", produces = "text/html;charset=UTF-8")
  public ResponseEntity<byte[]> vexAppendix(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) Long scanTaskId) {
    Map<String, Object> appendix = vexService.appendix(projectId, scanTaskId);
    byte[] body = String.valueOf(appendix.get("html")).getBytes(StandardCharsets.UTF_8);
    return ResponseEntity.ok()
        .header(
            HttpHeaders.CONTENT_DISPOSITION,
            "attachment; filename=\"" + appendix.get("fileName") + "\"")
        .contentType(MediaType.valueOf("text/html;charset=UTF-8"))
        .body(body);
  }

  public record ReviewRequest(
      String reviewer,
      @NotBlank(message = "复核状态不能为空") String status,
      String comment) {}

  public record RetestRequest(
      Long scanTaskId,
      String comment) {}

  public record VexRequest(
      @NotBlank(message = "VEX 状态不能为空") String status,
      String justification) {}
}
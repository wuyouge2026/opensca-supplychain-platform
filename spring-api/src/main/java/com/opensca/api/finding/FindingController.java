package com.opensca.api.finding;

import jakarta.servlet.http.HttpServletResponse;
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

  @GetMapping
  public List<FindingDto> list(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String severity,
      @RequestParam(required = false) String status,
      @RequestParam(required = false) Long scanTaskId,
      @RequestParam(required = false, defaultValue = "0") int page,
      @RequestParam(required = false, defaultValue = "0") int size,
      // Q-02 实测（扫描 #90）：2334/2364 条 info 级清单条目淹没 30 条真实风险。
      // excludeInfo=true 时服务端直接过滤 severity=info，默认关闭保持旧契约。
      @RequestParam(required = false, defaultValue = "false") boolean excludeInfo,
      // A-02：按规则筛选（走 rule_id 列 + 索引，不再 JSON_EXTRACT）
      @RequestParam(required = false) String ruleId,
      // A-11：服务端筛选补齐（原先由前端拉批后过滤，分页正确性靠前端补偿）
      @RequestParam(required = false) String search,
      @RequestParam(required = false) String source,
      @RequestParam(required = false) String vexStatus,
      HttpServletResponse response) {
    FindingService.PagedFindings result =
        findingService.listFindings(projectId, severity, status, scanTaskId, page, size, excludeInfo,
            ruleId, search, source, vexStatus);
    // 总数放在响应头，保持返回体裁不变（前端原有 client-side 分页可无感接入）
    response.setHeader("X-Total-Count", String.valueOf(result.total()));
    response.setHeader("Access-Control-Expose-Headers", "X-Total-Count");
    return result.items();
  }

  /**
   * 风险发现统计（服务端分页后的统计卡口径）。
   *
   * <p>路径注意：本映射是字面量 {@code /stats}，Spring 会优先于 {@code /{id}} 匹配，
   * 不会把 "stats" 当成 finding id。参数与列表接口保持一致，便于前端复用同一查询条件。
   */
  @GetMapping("/stats")
  public Map<String, Object> stats(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String severity,
      @RequestParam(required = false) String status,
      @RequestParam(required = false) Long scanTaskId,
      @RequestParam(required = false, defaultValue = "false") boolean excludeInfo,
      @RequestParam(required = false) String ruleId,
      @RequestParam(required = false) String search,
      @RequestParam(required = false) String source,
      @RequestParam(required = false) String vexStatus) {
    return findingService.stats(projectId, severity, status, scanTaskId, excludeInfo, ruleId,
        search, source, vexStatus);
  }

  @GetMapping("/{id}")
  public FindingDto get(@PathVariable long id) {
    return findingService.getFinding(id);
  }

  @PostMapping("/{id}/review")
  public FindingDto review(
      @PathVariable long id,
      @Valid @RequestBody ReviewRequest request) {
    return findingService.submitReview(id, request.reviewer(), request.status(), request.comment());
  }

  @PostMapping("/{id}/retest")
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
package com.opensca.api.license;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 许可证策略接口（P1 ⑤）。
 *
 * <p>权限分两层，别混：
 * <ul>
 *   <li>**策略配置**（列表/增改删/导入模板）= 组织口径，仅管理员；
 *   <li>**判定结果**（某项目下哪些组件通过/需审查/被拒）= 项目数据，项目成员即可读。
 * </ul>
 * 判定结果里已经带了"命中哪条规则 + 义务"，因此普通成员不需要（也不应该）看到全部策略配置。
 */
@RestController
@RequestMapping("/api")
public class LicensePolicyController {

  private final LicensePolicyService licensePolicyService;
  private final ScannerBusinessClient scannerBusinessClient;

  public LicensePolicyController(
      LicensePolicyService licensePolicyService, ScannerBusinessClient scannerBusinessClient) {
    this.licensePolicyService = licensePolicyService;
    this.scannerBusinessClient = scannerBusinessClient;
  }

  /** 策略列表（仅管理员）。 */
  @GetMapping("/license-policy")
  public List<LicensePolicyService.PolicyRow> list() {
    return licensePolicyService.listPolicies();
  }

  /** 新增/覆盖一条策略（仅管理员）。 */
  @PutMapping("/license-policy/{licenseId}")
  public LicensePolicyService.PolicyRow upsert(
      @PathVariable String licenseId, @RequestBody UpsertPolicyRequest request) {
    return licensePolicyService.upsertPolicy(
        licenseId, request.action(), request.obligation(), request.note());
  }

  /** 删除一条策略（仅管理员）。 */
  @DeleteMapping("/license-policy/{licenseId}")
  public void delete(@PathVariable String licenseId) {
    licensePolicyService.deletePolicy(licenseId);
  }

  /** 导入默认模板，只补缺失条目（仅管理员）。 */
  @PostMapping("/license-policy/template")
  public Map<String, Object> applyTemplate() {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("inserted", licensePolicyService.applyDefaultTemplate());
    return result;
  }

  /**
   * 项目许可证判定（项目成员）。
   *
   * @param id 项目 ID
   */
  @GetMapping("/projects/{id}/license-policy/evaluate")
  public Map<String, Object> evaluate(@PathVariable long id) {
    return licensePolicyService.evaluate(id);
  }

  /** 租户级许可证判定（项目成员；用于"全局看还有多少需审查"）。 */
  @GetMapping("/license-policy/evaluate")
  public Map<String, Object> evaluateTenant(@RequestParam(required = false) Long projectId) {
    return licensePolicyService.evaluate(projectId);
  }

  /**
   * SPDX 许可证 ID 清单（仅管理员）。
   *
   * <p>为什么需要它：策略里配的是 SPDX ID，写错的规则**不会报错**，只会静默落进兜底档
   * （兜底是"需审查"，看着像谨慎，实际是配置没生效）。前端据此给候选并提示拼写。
   */
  @GetMapping("/license-policy/spdx-ids")
  public Map<String, Object> spdxIds() {
    AdminGuard.requireAdmin();
    return scannerBusinessClient.getMap("/license/spdx-ids");
  }

  /** 许可证义务与结论附录（HTML，仅管理员）。 */
  @GetMapping(value = "/projects/{id}/license-policy/appendix", produces = "text/html;charset=UTF-8")
  public ResponseEntity<byte[]> appendix(@PathVariable long id) {
    Map<String, Object> appendix = licensePolicyService.appendix(id);
    byte[] body = String.valueOf(appendix.get("html")).getBytes(StandardCharsets.UTF_8);
    return ResponseEntity.ok()
        .header(
            HttpHeaders.CONTENT_DISPOSITION,
            "attachment; filename=\"" + appendix.get("fileName") + "\"")
        .contentType(MediaType.valueOf("text/html;charset=UTF-8"))
        .body(body);
  }

  public record UpsertPolicyRequest(String action, String obligation, String note) {}
}
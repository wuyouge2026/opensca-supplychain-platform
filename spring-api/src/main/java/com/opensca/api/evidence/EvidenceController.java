package com.opensca.api.evidence;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.nio.charset.StandardCharsets;import java.util.List;
import java.util.Map;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

/**
 * 证据中心接口。
 *
 * <p>鉴权由 {@code AuthInterceptor} 完成，租户归属与打包逻辑见 {@link EvidenceService}。
 */
@RestController
@RequestMapping("/api")
public class EvidenceController {

  private final EvidenceService evidenceService;
  private final TenantScope tenantScope;

  public EvidenceController(EvidenceService evidenceService, TenantScope tenantScope) {
    this.evidenceService = evidenceService;
    this.tenantScope = tenantScope;
  }

  /** 证据清单：按项目汇总报告与 SBOM。 */
  @GetMapping("/evidence")
  public List<Map<String, Object>> list() {
    return evidenceService.summary();
  }

  /**
   * 导出某个项目的证据包（ZIP）。
   *
   * <p>注意：租户与操作者在**请求线程**上取好再传进流式回调——流式写入发生在另一个线程，
   * 那时 {@code TenantContext} 已被请求结束逻辑清理，回调里再取会拿不到归属，等于丢过滤条件。
   */
  @GetMapping("/projects/{id}/evidence/export")
  public ResponseEntity<StreamingResponseBody> export(@PathVariable long id) {
    // 隶属校验与操作者必须在请求线程上取好：流式写入跑在异步线程，
    // 那时 TenantContext（ThreadLocal）已被请求结束逻辑清掉
    Long tenantId = tenantScope.requireTenantId();
    Long customerId = TenantContext.customerId();
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null) {
      throw new ForbiddenException("未识别到登录用户，拒绍导出证据");
    }
    String fileName = evidenceService.fileNameFor(id);
    StreamingResponseBody body = out -> {
      // 在异步线程重建请求身份：下游报告/SBOM 读取仍会做租户校验，不能丢上下文
      TenantContext.set(actor);
      TenantContext.setCustomerId(customerId);
      try {
        evidenceService.writeZip(id, tenantId, out, actor.username());
      } finally {
        TenantContext.clear();
      }
    };
    return ResponseEntity.ok()
        .contentType(MediaType.parseMediaType("application/zip"))
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment()
                .filename(fileName, StandardCharsets.UTF_8)
                .build().toString())
        .body(body);
  }
}
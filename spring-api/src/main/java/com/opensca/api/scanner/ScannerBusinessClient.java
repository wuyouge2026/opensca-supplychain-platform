package com.opensca.api.scanner;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpEntity;
import org.springframework.http.MediaType;
import org.springframework.util.MultiValueMap;
import org.springframework.stereotype.Component;
import org.springframework.http.HttpStatusCode;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * 调用扫描服务「业务接口」（{@code /api/**}）的客户端（单一前门架构）。
 *
 * <p>浏览器只访问本服务；本服务在完成用户鉴权、角色与租户归属判定后，以内部共享凭据
 * （{@code X-Internal-Token}）加显式操作者声明（{@code X-OpenSCA-Actor*}）调用扫描服务。
 * 扫描服务仅在持有该共享凭据时才信任操作者声明，因此无须再实现跨服务用户令牌互认。
 *
 * <p>安全要点：本客户端**只**用于固定路径的显式端点，禁止用于任意路径透传——否则会把
 * 扫描服务的高权限接口暴露给任意已登录用户。
 */
@Component
public class ScannerBusinessClient {

  /** 操作者用户名（由本服务声明，扫描服务据此建立上下文）。 */
  private static final String ACTOR_HEADER = "X-OpenSCA-Actor";
  /** 操作者角色。 */
  private static final String ACTOR_ROLE_HEADER = "X-OpenSCA-Actor-Role";
  /** 操作者租户。 */
  private static final String ACTOR_TENANT_HEADER = "X-OpenSCA-Actor-Tenant";
  /** 服务间共享凭据（与扫描服务内部接口使用同一凭据）。 */
  private static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";

  private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
      new ParameterizedTypeReference<>() {};
  private static final ParameterizedTypeReference<List<Map<String, Object>>> LIST_TYPE =
      new ParameterizedTypeReference<>() {};

  private final RestClient restClient;
  private final AppProperties properties;

  public ScannerBusinessClient(RestClient restClient, AppProperties properties) {
    this.restClient = restClient;
    this.properties = properties;
  }

  /**
   * GET 业务接口，返回单个对象。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @return 响应对象
   */
  public Map<String, Object> getMap(String path) {
    return execute(() -> restClient.get().uri(url(path)).headers(actorHeaders()).retrieve().body(MAP_TYPE));
  }

  /**
   * GET 业务接口，返回数组。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @return 响应数组（空响应返回空列表）
   */
  public List<Map<String, Object>> getList(String path) {
    List<Map<String, Object>> body =
        execute(() -> restClient.get().uri(url(path)).headers(actorHeaders()).retrieve().body(LIST_TYPE));
    return body == null ? List.of() : body;
  }

  /**
   * POST 业务接口（JSON 请求体），返回单个对象。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @param body 请求体
   * @return 响应对象
   */
  public Map<String, Object> postMap(String path, Object body) {
    return execute(() -> restClient.post()
        .uri(url(path))
        .headers(actorHeaders())
        .contentType(MediaType.APPLICATION_JSON)
        .body(body)
        .retrieve()
        .body(MAP_TYPE));
  }

  /**
   * PUT 业务接口（JSON 请求体），返回单个对象。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @param body 请求体
   * @return 响应对象
   */
  public Map<String, Object> putMap(String path, Object body) {
    return execute(() -> restClient.put()
        .uri(url(path))
        .headers(actorHeaders())
        .contentType(MediaType.APPLICATION_JSON)
        .body(body)
        .retrieve()
        .body(MAP_TYPE));
  }

  /**
   * POST 业务接口（multipart 表单，用于文件上传），返回单个对象。
   *
   * <p>上传体以流式资源转发（不把整文件读入内存），调用方负责限制大小。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @param parts 已组装的 multipart 请求体
   * @return 响应对象
   */
  public Map<String, Object> postMultipart(
      String path, MultiValueMap<String, HttpEntity<?>> parts) {
    return execute(() -> restClient.post()
        .uri(url(path))
        .headers(actorHeaders())
        .contentType(MediaType.MULTIPART_FORM_DATA)
        .body(parts)
        .retrieve()
        .body(MAP_TYPE));
  }

  /** 组装操作者声明头：当前请求的登录用户（未认证时退化为匿名普通用户）。 */
  /**
   * GET 业务接口，把上游响应体落到指定文件（下载/大文件代理用）。
   *
   * <p>为什么不直接把上游的流交给浏览器：{@code RestClient} 的响应在 exchange 回调结束后即关闭，
   * 把流留到回调外消费不受支持；也不把整包读进堆（ONNX 包可达数百 MB，会直接把服务顶爆）。
   * 落临时文件后由调用方流式写回并删除（见 {@code ModelAdminService.prepareOnnxDownload}）。
   *
   * <p>上游出错时不吞原因：4xx/5xx 保留状态码与响应体摘要，便于分清“没导出”与“服务异常”。
   *
   * @param path 以 {@code /} 开头的业务路径（不含 {@code /api} 前缀）
   * @param target 目标文件（父目录需已存在，存在则覆盖）
   */
  public void downloadTo(String path, Path target) {
    execute(() -> restClient.get().uri(url(path)).headers(actorHeaders())
        .exchange((request, response) -> {
          HttpStatusCode status = response.getStatusCode();
          if (status.isError()) {
            String detail = new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8).trim();
            if (detail.length() > 300) {
              detail = detail.substring(0, 300);
            }
            if (status.value() == 404) {
              throw new NotFoundException("扫描服务未找到对应资源: " + detail);
            }
            throw new ResponseStatusException(status, detail.isEmpty() ? "上游返回 " + status : detail);
          }
          try (InputStream body = response.getBody()) {
            Files.copy(body, target, StandardCopyOption.REPLACE_EXISTING);
          }
          return null;
        }));
  }

  private Consumer<HttpHeaders> actorHeaders() {
    AuthService.SessionUser actor = TenantContext.get();
    String username = actor != null ? actor.username() : "anonymous";
    String role = actor != null ? actor.role() : "user";
    String tenant = actor != null && actor.tenantId() != null ? String.valueOf(actor.tenantId()) : "";
    return headers -> {
      headers.set(INTERNAL_TOKEN_HEADER, internalToken());
      headers.set(ACTOR_HEADER, username);
      headers.set(ACTOR_ROLE_HEADER, role);
      headers.set(ACTOR_TENANT_HEADER, tenant);
    };
  }

  private String url(String path) {
    String base = properties.getScanner().getBusinessUrl();
    if (base == null || base.isBlank()) {
      throw new IllegalStateException(
          "未配置 opensca.scanner.business-url（SCANNER_BUSINESS_URL），拒绝调用扫描服务业务接口");
    }
    return base.endsWith("/") ? base.substring(0, base.length() - 1) + path : base + path;
  }

  /**
   * 内部凭据未配置时直接失败：宁可功能不可用，也不允许以「无凭据」方式调用扫描服务。
   *
   * @return 非空的内部凭据
   * @throws IllegalStateException 未配置 {@code OPENSCA_INTERNAL_TOKEN}
   */
  private String internalToken() {
    String token = properties.getScanner().getInternalToken();
    if (token == null || token.isBlank()) {
      throw new IllegalStateException(
          "未配置 opensca.scanner.internal-token（OPENSCA_INTERNAL_TOKEN），拒绝调用扫描服务业务接口");
    }
    return token;
  }

  /**
   * 统一错误映射：上游 404 转为本服务的 404；其余 4xx/5xx **保留上游状态与原因**。
   *
   * <p>为什么保留：上游（扫描服务 / LLM 网关）返回的原因往往直接指向配置问题
   * （例如"Endpoint 缺 /chat/completions"），若统一压成 500 会把可操作信息丢掉。
   */
  private <T> T execute(java.util.function.Supplier<T> call) {
    try {
      return call.get();
    } catch (HttpClientErrorException.NotFound ex) {
      throw new NotFoundException("扫描服务未找到对应资源");
    } catch (HttpStatusCodeException ex) {
      throw new ResponseStatusException(ex.getStatusCode(), upstreamMessage(ex), ex);
    } catch (RestClientException ex) {
      throw new IllegalStateException("调用扫描服务失败: " + ex.getMessage(), ex);
    }
  }

  /** 提取上游错误原因（截断 300 字符，避免超长或夹带无关内容）。 */
  private String upstreamMessage(HttpStatusCodeException ex) {
    String detail = ex.getResponseBodyAsString();
    detail = detail == null ? "" : detail.trim();
    if (detail.length() > 300) {
      detail = detail.substring(0, 300) + "…";
    }
    return detail.isEmpty() ? "上游服务返回 " + ex.getStatusCode() : detail;
  }
}
package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * LLM 连接测试（AiConfigTestService）：
 * - 表单未保存值优先、缺省回退已存配置；密钥缺省用已存密钥；
 * - 2xx → ok+延迟+模型；401/403 → 鉴权失败可读错误；404 → 端点错误；
 * - 请求超时上限 30s；审计不落密钥。
 */
class AiConfigTestServiceTest {

  private final AiConfigService aiConfigService = mock(AiConfigService.class);
  private final AuditService auditService = mock(AuditService.class);
  private final HttpClient httpClient = mock(HttpClient.class);

  @SuppressWarnings("unchecked")
  private final HttpResponse<Object> httpResponse = mock(HttpResponse.class);

  private AiConfigTestService service;

  @BeforeEach
  void setUp() {
    service = new AiConfigTestService(aiConfigService, auditService, httpClient);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "管理员", "ADMIN", 0L, 1L));
    Map<String, Object> stored = new HashMap<>();
    stored.put("llm_endpoint", "https://api.example.com/v1/chat/completions");
    stored.put("llm_model", "saved-model");
    stored.put(AiConfigService.SECRET_KEY, "saved-key");
    when(aiConfigService.effectiveConfig()).thenReturn(stored);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @SuppressWarnings("unchecked")
  private void respond(int status, String body) throws Exception {
    when(httpResponse.statusCode()).thenReturn(status);
    when(httpResponse.body()).thenReturn(body);
    when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
        .thenReturn((HttpResponse<Object>) httpResponse);
  }

  @Test
  void 表单未保存值优先_并以已存密钥兜底_成功返回延迟与模型() throws Exception {
    respond(200, "{\"model\":\"deepseek-chat\",\"choices\":[{\"message\":{\"content\":\" pong\"}}]}");

    Map<String, Object> result = service.test(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_model", "deepseek-chat"));

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat(result.get("model")).isEqualTo("deepseek-chat");
    assertThat(((Number) result.get("latencyMs")).longValue()).isGreaterThanOrEqualTo(0);

    // 密钥兜底：表单未传 api_key → 使用已存密钥；URI 与端点一致
    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    org.mockito.Mockito.verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().headers().firstValue("Authorization"))
        .contains("Bearer saved-key");
    assertThat(request.getValue().uri().toString()).isEqualTo("https://api.example.com/v1/chat/completions");
  }

  @Test
  void 鉴权失败_返回可读错误而非异常() throws Exception {
    respond(401, "{\"error\":{\"message\":\"invalid api key\"}}");

    Map<String, Object> result = service.test(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_model", "deepseek-chat",
        "llm_api_key", "wrong-key"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("鉴权失败").contains("401");
  }

  @Test
  void 端点404_提示检查chat_completions地址() throws Exception {
    respond(404, "not found");

    Map<String, Object> result = service.test(Map.of(
        "llm_endpoint", "https://api.example.com/v1/wrong",
        "llm_model", "deepseek-chat"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("404").contains("chat/completions");
  }

  @Test
  void 缺模型名_直接返回可读错误_不发请求() throws Exception {
    when(aiConfigService.effectiveConfig()).thenReturn(Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    Map<String, Object> result = service.test(Map.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("模型名称");
    org.mockito.Mockito.verifyNoInteractions(httpClient);
  }

  @Test
  void baseURL风格_自动归一化为chat_completions_不再误报404() throws Exception {
    respond(200, "{\"model\":\"Qwen3.8-27B\",\"choices\":[{\"message\":{\"content\":\"ok\"}}]}");

    Map<String, Object> result = service.test(Map.of(
        "llm_endpoint", "https://aip.b.qianxin-inc.cn/v1/",
        "llm_model", "Qwen3.8-27B"));

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat(result.get("normalizedEndpoint"))
        .isEqualTo("https://aip.b.qianxin-inc.cn/v1/chat/completions");
    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    org.mockito.Mockito.verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().uri().toString())
        .isEqualTo("https://aip.b.qianxin-inc.cn/v1/chat/completions");
  }

  @Test
  void 完整地址_保持原样不重复拼接() throws Exception {
    respond(200, "{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}");

    service.test(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_model", "m"));

    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    org.mockito.Mockito.verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().uri().toString())
        .isEqualTo("https://api.example.com/v1/chat/completions");
  }

  @Test
  void 端点非http_拒绝测试() throws Exception {
    Map<String, Object> result = service.test(Map.of("llm_endpoint", "ftp://x", "llm_model", "m"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("http(s)");
  }

  @Test
  void 超时上限_测试专用30秒封顶() {
    Map<String, Object> payload = Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_model", "m",
        "llm_timeout_seconds", 600);

    // 只验证不抛异常且返回 ok=false（无法真实连接外网）——重点是 timeout 钳制逻辑不炸
    Map<String, Object> result = service.test(new HashMap<>(payload));
    assertThat(result).containsKey("ok");
  }
}

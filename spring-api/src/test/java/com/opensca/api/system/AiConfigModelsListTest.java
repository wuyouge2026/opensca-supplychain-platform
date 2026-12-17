package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * 拉取模型列表（AiConfigTestService.listModels）：
 * - models URL 派生：/v1/chat/completions → /v1/models；/v1 → /v1/models；
 *   /v1/models 原样；无 /v1 端点原样；
 * - 解析 OpenAI 兼容 {data:[{id}]}，字母序、上限 100；
 * - 401/403、404、超时、连接失败 → 可读中文错误，绝不回显密钥；
 * - channelId 走 resolveChannel（密钥缺省回落全局）；
 * - 审计 AI_MODELS_LISTED 只记端点与数量。
 */
class AiConfigModelsListTest {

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

  // ---------------------------------------------------------------
  // models URL 派生（纯函数）
  // ---------------------------------------------------------------

  @Test
  void URL派生_chat_completions结尾_取到v1根加models() {
    assertThat(AiConfigTestService.deriveModelsBaseUrl("https://host/v1/chat/completions"))
        .isEqualTo("https://host/v1/models");
  }

  @Test
  void URL派生_v1结尾_加models() {
    assertThat(AiConfigTestService.deriveModelsBaseUrl("https://host/v1"))
        .isEqualTo("https://host/v1/models");
  }

  @Test
  void URL派生_已是models结尾_原样保留() {
    assertThat(AiConfigTestService.deriveModelsBaseUrl("https://host/v1/models"))
        .isEqualTo("https://host/v1/models");
  }

  @Test
  void URL派生_无v1根_原样返回() {
    assertThat(AiConfigTestService.deriveModelsBaseUrl("https://host/custom-gateway"))
        .isEqualTo("https://host/custom-gateway");
  }

  @Test
  void URL派生_子路径v1_截到v1根() {
    assertThat(AiConfigTestService.deriveModelsBaseUrl("https://host/api/v1/chat/completions"))
        .isEqualTo("https://host/api/v1/models");
  }

  // ---------------------------------------------------------------
  // 成功解析
  // ---------------------------------------------------------------

  @Test
  void 成功_解析data_id_按字母序返回_表单密钥优先() throws Exception {
    respond(200, "{\"data\":[{\"id\":\"b-model\"},{\"id\":\"a-model\"},{\"id\":\"a-model\"}]}");

    Map<String, Object> result = service.listModels(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_api_key", "form-key"));

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat(result.get("normalizedEndpoint")).isEqualTo("https://api.example.com/v1/models");
    assertThat((List<String>) result.get("models")).containsExactly("a-model", "b-model");
    assertThat(result.get("count")).isEqualTo(2);

    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().uri().toString()).isEqualTo("https://api.example.com/v1/models");
    assertThat(request.getValue().headers().firstValue("Authorization"))
        .contains("Bearer form-key");
  }

  @Test
  void 成功_缺省密钥用已存密钥() throws Exception {
    respond(200, "{\"data\":[{\"id\":\"m\"}]}");

    service.listModels(Map.of("llm_endpoint", "https://api.example.com/v1"));

    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().headers().firstValue("Authorization"))
        .contains("Bearer saved-key");
  }

  @Test
  void 成功_超过100条_截断到100并保持排序() throws Exception {
    String data = IntStream.rangeClosed(0, 119)
        .mapToObj(i -> "{\"id\":\"m" + i + "\"}")
        .collect(Collectors.joining(","));
    respond(200, "{\"data\":[" + data + "]}");

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat((List<String>) result.get("models")).hasSize(100).isSorted();
    assertThat(result.get("count")).isEqualTo(100);
  }

  @Test
  void 成功_空data数组_ok且count为0() throws Exception {
    respond(200, "{\"data\":[]}");

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat((List<String>) result.get("models")).isEmpty();
    assertThat(result.get("count")).isEqualTo(0);
  }

  // ---------------------------------------------------------------
  // 失败模式：可读中文，且不泄露密钥
  // ---------------------------------------------------------------

  @Test
  void 鉴权失败401_可读错误且不泄露密钥() throws Exception {
    respond(401, "{\"error\":{\"message\":\"invalid key form-key saved-key\"}}");

    Map<String, Object> result = service.listModels(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_api_key", "form-key"));

    assertThat(result.get("ok")).isEqualTo(false);
    String message = String.valueOf(result.get("message"));
    assertThat(message).contains("API Key").contains("401");
    assertThat(message).doesNotContain("form-key").doesNotContain("saved-key");
  }

  @Test
  void 端点404_提示网关不支持models请手动填写() throws Exception {
    respond(404, "not found");

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("message"))).contains("404").contains("手动填写");
  }

  @Test
  void 请求超时_提示网关超时() throws Exception {
    when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
        .thenThrow(new java.net.http.HttpTimeoutException("timed out"));

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("message"))).contains("超时");
  }

  @Test
  void 连接失败_提示地址不可达() throws Exception {
    when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
        .thenThrow(new java.net.ConnectException("refused"));

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("message"))).contains("连接失败").contains("不可达");
  }

  @Test
  void 成功但响应体不是JSON_可读错误不抛异常() throws Exception {
    respond(200, "<html>gateway</html>");

    Map<String, Object> result = service.listModels(
        Map.of("llm_endpoint", "https://api.example.com/v1/chat/completions"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("message"))).contains("解析");
  }

  @Test
  void 端点非http_拒绝且不发请求() {
    Map<String, Object> result = service.listModels(Map.of("llm_endpoint", "ftp://x"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("message"))).contains("http(s)");
    verifyNoInteractions(httpClient);
  }

  // ---------------------------------------------------------------
  // channelId：resolveChannel 解析 endpoint/model/密钥
  // ---------------------------------------------------------------

  @Test
  void 通道id_用通道端点与通道密钥() throws Exception {
    when(aiConfigService.resolveChannel("qwen")).thenReturn(Map.of(
        "id", "qwen", "name", "通义", "model", "qwen-max",
        "endpoint", "https://q.example.com/v1/chat/completions",
        "apiKey", "q-key"));
    respond(200, "{\"data\":[{\"id\":\"qwen-max\"}]}");

    Map<String, Object> result = service.listModels(Map.of("channelId", "qwen"));

    assertThat(result.get("ok")).isEqualTo(true);
    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().uri().toString()).isEqualTo("https://q.example.com/v1/models");
    assertThat(request.getValue().headers().firstValue("Authorization"))
        .contains("Bearer q-key");
  }

  @Test
  void 通道id_通道未配密钥_回落全局已存密钥() throws Exception {
    when(aiConfigService.resolveChannel("qwen")).thenReturn(Map.of(
        "id", "qwen", "name", "通义", "model", "qwen-max",
        "endpoint", "https://q.example.com/v1",
        "apiKey", ""));
    respond(200, "{\"data\":[{\"id\":\"m\"}]}");

    service.listModels(Map.of("channelId", "qwen"));

    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().headers().firstValue("Authorization"))
        .contains("Bearer saved-key");
  }

  @Test
  void 通道id_通道不可用_回落全局端点() throws Exception {
    when(aiConfigService.resolveChannel("nope")).thenReturn(null);
    respond(200, "{\"data\":[{\"id\":\"m\"}]}");

    Map<String, Object> result = service.listModels(Map.of("channelId", "nope"));

    assertThat(result.get("ok")).isEqualTo(true);
    ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
    verify(httpClient).send(request.capture(), any(HttpResponse.BodyHandler.class));
    assertThat(request.getValue().uri().toString()).isEqualTo("https://api.example.com/v1/models");
  }

  // ---------------------------------------------------------------
  // 审计
  // ---------------------------------------------------------------

  @Test
  void 审计_AI_MODELS_LISTED_只记端点与数量不记密钥() throws Exception {
    respond(200, "{\"data\":[{\"id\":\"a\"},{\"id\":\"b\"}]}");

    service.listModels(Map.of(
        "llm_endpoint", "https://api.example.com/v1/chat/completions",
        "llm_api_key", "form-key"));

    ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(any(), action.capture(), any(), any(), detail.capture());
    assertThat(action.getValue()).isEqualTo("AI_MODELS_LISTED");
    Map<String, Object> auditDetail = detail.getValue();
    assertThat(auditDetail.get("endpoint")).isEqualTo("https://api.example.com/v1/models");
    assertThat(auditDetail.get("count")).isEqualTo("2");
    assertThat(String.valueOf(auditDetail)).doesNotContain("form-key").doesNotContain("saved-key");
  }
}

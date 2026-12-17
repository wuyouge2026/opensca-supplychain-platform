package com.opensca.api.system;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import java.net.URI;
import java.util.List;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * AI 大模型配置——连接测试（2026-11-04）。
 *
 * <p>语义：以当前表单值（未保存也可）或已存配置，向 OpenAI 兼容
 * {@code chat/completions} 端点发送一个 max_tokens=1 的最小请求，
 * 验证<b>连通性、鉴权、模型可用性</b>三件事，返回延迟与可读错误。
 *
 * <p>安全：仅管理员；密钥不写入日志/审计；测试超时上限 30s（防慢网拖死管理会话）。
 */
@Service
public class AiConfigTestService {

  private static final Logger log = LoggerFactory.getLogger(AiConfigTestService.class);

  /** 测试专用请求超时上限（秒）：真实超时可能是 60s+，测试不应拖死管理端会话。 */
  static final int MAX_TEST_TIMEOUT_SECONDS = 30;
  private static final int CONNECT_TIMEOUT_SECONDS = 10;
  private static final int MAX_SAMPLE_LENGTH = 80;
  /** 模型列表返回条数上限：防超大网关列表拖死前端下拉。 */
  private static final int MAX_MODELS_LISTED = 100;

  private final AiConfigService aiConfigService;
  private final AuditService auditService;
  private final HttpClient httpClient;
  private final ObjectMapper objectMapper = new ObjectMapper();

  @Autowired
  public AiConfigTestService(AiConfigService aiConfigService, AuditService auditService) {
    this(aiConfigService, auditService, HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(CONNECT_TIMEOUT_SECONDS))
        .build());
  }

  /** 测试可注入伪造的 HttpClient。 */
  AiConfigTestService(AiConfigService aiConfigService, AuditService auditService,
                      HttpClient httpClient) {
    this.aiConfigService = aiConfigService;
    this.auditService = auditService;
    this.httpClient = httpClient;
  }

  /**
   * 执行连接测试。
   *
   * @param payload 可携带 {@code llm_endpoint / llm_model / llm_api_key / llm_timeout_seconds}
   *                （表单未保存值优先）；缺省字段回退已存配置；密钥缺省用已存密钥
   * @return {@code {ok, latencyMs, model, sample?, status?, error?}}
   */
  public Map<String, Object> test(Map<String, Object> payload) {
    com.opensca.api.auth.AuthService.SessionUser actor =
        com.opensca.api.security.AdminGuard.requireAdmin();

    Map<String, Object> stored = aiConfigService.effectiveConfig();
    // 端点归一化：与 python 扫描链路 normalize_endpoint 语义一致——
    // 控制台常见的 base URL（…/v1）自动补全 /chat/completions，避免误报 404
    String endpoint = normalizeEndpoint(firstNonBlank(
        payload != null ? payload.get("llm_endpoint") : null,
        stored.get("llm_endpoint"),
        "https://api.deepseek.com/v1/chat/completions"));
    String model = firstNonBlank(
        payload != null ? payload.get("llm_model") : null,
        stored.get("llm_model"), "").trim();
    String apiKey = firstNonBlank(
        payload != null ? payload.get("llm_api_key") : null,
        stored.get(AiConfigService.SECRET_KEY), "").trim();
    int timeoutSeconds = resolveTimeout(
        payload != null ? payload.get("llm_timeout_seconds") : null,
        stored.get("llm_timeout_seconds"));

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("normalizedEndpoint", endpoint);
    if (!endpoint.startsWith("http://") && !endpoint.startsWith("https://")) {
      result.put("ok", false);
      result.put("error", "端点仅支持 http(s) 地址，当前值不合法");
      return result;
    }
    if (model.isBlank()) {
      result.put("ok", false);
      result.put("error", "请先填写模型名称（如 deepseek-chat、qwen2.5:7b）");
      return result;
    }

    long start = System.currentTimeMillis();
    try {
      String requestBody = objectMapper.writeValueAsString(Map.of(
          "model", model,
          "messages", List.of(Map.of("role", "user", "content", "连接测试")),
          "max_tokens", 1,
          "temperature", 0));

      HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
          .uri(URI.create(endpoint))
          .timeout(Duration.ofSeconds(timeoutSeconds))
          .header("Content-Type", "application/json")
          .POST(HttpRequest.BodyPublishers.ofString(requestBody));
      if (!apiKey.isBlank()) {
        requestBuilder.header("Authorization", "Bearer " + apiKey);
      }

      HttpResponse<String> response =
          httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString());
      long latency = System.currentTimeMillis() - start;
      int status = response.statusCode();

      if (status >= 200 && status < 300) {
        result.put("ok", true);
        result.put("latencyMs", latency);
        result.put("model", responseModel(response.body(), model));
        result.put("sample", sampleReply(response.body()));
      } else if (status == 401 || status == 403) {
        result.put("ok", false);
        result.put("status", status);
        result.put("error", "鉴权失败（HTTP " + status + "）：请检查 API Key 是否正确、是否有该模型权限");
      } else if (status == 404) {
        result.put("ok", false);
        result.put("status", status);
        result.put("error", "端点不存在（HTTP 404）：请检查 URL 是否为 OpenAI 兼容的 chat/completions 完整地址");
      } else {
        result.put("ok", false);
        result.put("status", status);
        result.put("error", "服务返回 HTTP " + status + "：" + brief(response.body()));
      }
    } catch (java.net.http.HttpTimeoutException ex) {
      result.put("ok", false);
      result.put("error", "连接超时（测试上限 " + timeoutSeconds + "s）：请检查网络可达性与端点地址");
    } catch (java.net.ConnectException ex) {
      result.put("ok", false);
      result.put("error", "无法建立连接：目标地址拒绝或不可达");
    } catch (IllegalArgumentException ex) {
      result.put("ok", false);
      result.put("error", "端点地址不合法：" + ex.getMessage());
    } catch (Exception ex) {
      log.warn("AI 连接测试失败: {}", ex.toString());
      result.put("ok", false);
      result.put("error", "测试失败：" + brief(String.valueOf(ex.getMessage())));
    }

    // 审计只记动作与结果，不记端点/密钥/模型之外的内容值
    auditService.record(actor != null ? actor.username() : "system",
        "TEST_AI_CONFIG", "ai_config", "-",
        Map.of("ok", String.valueOf(result.get("ok")),
               "endpoint", endpoint,
               "model", model));
    return result;
  }

  /**
   * 拉取 OpenAI 兼容网关的模型列表（{@code GET <base>/models}）。
   *
   * <p>语义：与 {@link #test} 相同的取值优先级（表单值 &gt; 通道 &gt; 已存配置），
   * 从归一化端点派生 models 基址（见 {@link #deriveModelsBaseUrl}）后请求
   * {@code /models}，解析 {@code {data:[{id}]}}，按字母序去重返回、上限 100 条。
   *
   * <p>安全：仅管理员；密钥只进 Authorization 头，绝不进日志/审计/错误消息；
   * 审计 {@code AI_MODELS_LISTED} 只记归一化端点与数量。
   *
   * @param payload 可携带 {@code llm_endpoint / llm_api_key / llm_timeout_seconds / channelId}
   *                （channelId 走 {@link AiConfigService#resolveChannel}，通道密钥缺省回落全局密钥）
   * @return {@code {ok:true, models:[...], count, normalizedEndpoint}}
   *         或 {@code {ok:false, message, status?}}
   */
  public Map<String, Object> listModels(Map<String, Object> payload) {
    com.opensca.api.auth.AuthService.SessionUser actor =
        com.opensca.api.security.AdminGuard.requireAdmin();

    Map<String, Object> stored = aiConfigService.effectiveConfig();
    Map<String, Object> channel = payload != null && payload.get("channelId") != null
        ? aiConfigService.resolveChannel(String.valueOf(payload.get("channelId")).trim())
        : null;

    String endpoint = normalizeEndpoint(firstNonBlank(
        payload != null ? payload.get("llm_endpoint") : null,
        channel != null ? channel.get("endpoint") : null,
        stored.get("llm_endpoint"),
        "https://api.deepseek.com/v1/chat/completions"));
    String apiKey = firstNonBlank(
        payload != null ? payload.get("llm_api_key") : null,
        channel != null ? channel.get("apiKey") : null,
        stored.get(AiConfigService.SECRET_KEY), "").trim();
    int timeoutSeconds = resolveTimeout(
        payload != null ? payload.get("llm_timeout_seconds") : null,
        stored.get("llm_timeout_seconds"));

    // models 基址：/v1 根 + /models；无法定位 /v1 时端点原样（部分网关 /models 挂在根）
    String modelsUrl = deriveModelsBaseUrl(endpoint);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("normalizedEndpoint", modelsUrl);
    if (!modelsUrl.startsWith("http://") && !modelsUrl.startsWith("https://")) {
      result.put("ok", false);
      result.put("message", "端点仅支持 http(s) 地址，当前值不合法");
      return result;
    }

    List<String> models = new java.util.ArrayList<>();
    try {
      HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
          .uri(URI.create(modelsUrl))
          .timeout(Duration.ofSeconds(timeoutSeconds))
          .header("Accept", "application/json")
          .GET();
      if (!apiKey.isBlank()) {
        requestBuilder.header("Authorization", "Bearer " + apiKey);
      }

      HttpResponse<String> response =
          httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString());
      int status = response.statusCode();

      if (status >= 200 && status < 300) {
        models = parseModelIds(response.body());
        if (models == null) {
          result.put("ok", false);
          result.put("message", "模型列表响应格式无法解析：返回内容不是 OpenAI 兼容的"
              + " {data:[{id}]} JSON（HTTP " + status + "），请确认网关地址");
        } else {
          result.put("ok", true);
          result.put("models", models);
          result.put("count", models.size());
        }
      } else if (status == 401 || status == 403) {
        result.put("ok", false);
        result.put("status", status);
        result.put("message", "鉴权失败（HTTP " + status + "）：API Key 无效或未配置，"
            + "请检查密钥是否有该网关权限");
      } else if (status == 404) {
        result.put("ok", false);
        result.put("status", status);
        result.put("message", "该网关不支持 /models 模型列表端点（HTTP 404），请手动填写模型名");
      } else {
        result.put("ok", false);
        result.put("status", status);
        result.put("message", withoutKey("服务返回 HTTP " + status + "：" + brief(response.body()),
            apiKey));
      }
    } catch (java.net.http.HttpTimeoutException ex) {
      result.put("ok", false);
      result.put("message", "网关超时：获取模型列表超过 " + timeoutSeconds
          + "s，请检查网络可达性后重试");
    } catch (java.net.ConnectException ex) {
      result.put("ok", false);
      result.put("message", "连接失败：地址不可达（目标拒绝连接或网络不通），请检查接口地址");
    } catch (IllegalArgumentException ex) {
      result.put("ok", false);
      result.put("message", withoutKey("端点地址不合法：" + ex.getMessage(), apiKey));
    } catch (Exception ex) {
      log.warn("AI 模型列表拉取失败: {}", ex.toString());
      result.put("ok", false);
      result.put("message", withoutKey("获取模型列表失败：" + brief(String.valueOf(ex.getMessage())),
          apiKey));
    }

    // 审计只记端点（归一化后的 models URL）与数量，不记密钥
    int listedCount = models == null ? 0 : models.size();
    auditService.record(actor != null ? actor.username() : "system",
        "AI_MODELS_LISTED", "ai_config", "-",
        Map.of("endpoint", modelsUrl, "count", String.valueOf(listedCount)));
    return result;
  }

  /**
   * 从 OpenAI 兼容响应解析模型 id 列表：{@code {data:[{id:"…"}]}}。
   *
   * @return 字母序去重、上限 {@value #MAX_MODELS_LISTED} 条的列表；
   *         响应不是合法 JSON 或缺 data 数组时返回 {@code null}（格式错误）
   */
  private List<String> parseModelIds(String body) {
    try {
      JsonNode node = objectMapper.readTree(body);
      JsonNode data = node.path("data");
      if (!data.isArray()) {
        return null;
      }
      java.util.LinkedHashSet<String> unique = new java.util.LinkedHashSet<>();
      for (JsonNode item : data) {
        String id = item.path("id").asText("").trim();
        if (!id.isEmpty()) {
          unique.add(id);
        }
      }
      List<String> sorted = new java.util.ArrayList<>(unique);
      java.util.Collections.sort(sorted);
      return sorted.size() > MAX_MODELS_LISTED
          ? new java.util.ArrayList<>(sorted.subList(0, MAX_MODELS_LISTED))
          : sorted;
    } catch (Exception ignored) {
      return null;
    }
  }

  /** 失败消息兜底：万一上游回显了密钥，从这里剥掉，保证任何 message 不含密钥。 */
  private static String withoutKey(String text, String apiKey) {
    if (apiKey == null || apiKey.isBlank() || text == null || !text.contains(apiKey)) {
      return text;
    }
    return text.replace(apiKey, "***");
  }

  /**
   * 端点归一化（与 python llm_gateway.normalize_endpoint 同语义）：
   * 去除尾斜杠；仅当以 /v1 结尾时补 /chat/completions，不破坏自定义路径。
   */
  static String normalizeEndpoint(String endpoint) {
    String text = (endpoint == null ? "" : endpoint).trim();
    while (text.endsWith("/")) {
      text = text.substring(0, text.length() - 1);
    }
    if (text.endsWith("/v1")) {
      text = text + "/chat/completions";
    }
    return text;
  }

  /**
   * 从（已归一化的）chat 端点派生 {@code /models} 基址：
   * {@code https://host[/sub]/v1/chat/completions → https://host[/sub]/v1/models}。
   *
   * <p>规则：已有 {@code /v1/models} 结尾 → 原样；{@code /v1/chat/completions} 结尾 →
   * 截掉后缀补 {@code /models}；{@code /v1} 结尾 → 补 {@code /models}；
   * 其余（无 {@code /v1} 根）→ 原样返回（部分网关把 {@code /models} 挂在根路径）。
   */
  static String deriveModelsBaseUrl(String endpoint) {
    String text = (endpoint == null ? "" : endpoint).trim();
    while (text.endsWith("/")) {
      text = text.substring(0, text.length() - 1);
    }
    if (text.endsWith("/models")) {
      return text;
    }
    int root = text.lastIndexOf("/v1");
    if (root < 0 || text.length() > root + 3 && !text.substring(root + 3).equals("/chat/completions")) {
      // 无 /v1 根，或 /v1 后还挂着其他自定义路径：尊重原样（不猜）
      return text;
    }
    return text.substring(0, root + 3) + "/models";
  }

  private int resolveTimeout(Object fromPayload, Object stored) {
    double value = -1;
    if (fromPayload instanceof Number number) {
      value = number.doubleValue();
    } else if (fromPayload != null) {
      try {
        value = Double.parseDouble(String.valueOf(fromPayload).trim());
      } catch (NumberFormatException ignored) {
        // 回退已存配置
      }
    }
    if (value <= 0 && stored instanceof Number number) {
      value = number.doubleValue();
    }
    if (value <= 0 && stored != null) {
      try {
        value = Double.parseDouble(String.valueOf(stored).trim());
      } catch (NumberFormatException ignored) {
        // 用默认值
      }
    }
    if (value <= 0) {
      value = 30;
    }
    return (int) Math.min(Math.max(value, 1), MAX_TEST_TIMEOUT_SECONDS);
  }

  private static String firstNonBlank(Object... candidates) {
    for (Object candidate : candidates) {
      if (candidate != null && !String.valueOf(candidate).isBlank()) {
        return String.valueOf(candidate);
      }
    }
    return "";
  }

  /** 从 200 响应里取实际模型名（部分网关会改写 model）。 */
  private String responseModel(String body, String fallback) {
    try {
      JsonNode node = objectMapper.readTree(body);
      if (node.hasNonNull("model")) {
        return node.get("model").asText();
      }
    } catch (Exception ignored) {
      // 非 JSON 响应按 fallback 处理
    }
    return fallback;
  }

  /** 从 200 响应里取首条 completion 文本（截断展示）。 */
  private String sampleReply(String body) {
    try {
      JsonNode node = objectMapper.readTree(body);
      JsonNode content = node.path("choices").path(0).path("message").path("content");
      if (content.isMissingNode()) {
        content = node.path("choices").path(0).path("text");
      }
      String text = content.asText("");
      return text.length() > MAX_SAMPLE_LENGTH ? text.substring(0, MAX_SAMPLE_LENGTH) + "…" : text;
    } catch (Exception ignored) {
      return "";
    }
  }

  /** 错误响应体摘要（截断，避免把上游大段 HTML 回给前端）。 */
  private String brief(String text) {
    if (text == null) {
      return "";
    }
    String cleaned = text.replaceAll("\\s+", " ").trim();
    return cleaned.length() > 160 ? cleaned.substring(0, 160) + "…" : cleaned;
  }

}

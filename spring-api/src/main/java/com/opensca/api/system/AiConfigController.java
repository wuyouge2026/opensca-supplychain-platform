package com.opensca.api.system;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * AI 大模型配置接口（单一前门架构）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成；管理员授权、字段白名单与密钥保护见
 * {@link AiConfigService}。前端对应「AI 大模型配置」独立功能入口。
 */
@RestController
@RequestMapping("/api/system")
public class AiConfigController {

  private final AiConfigService aiConfigService;
  private final AiConfigTestService aiConfigTestService;
  private final AiModelDirectoryService aiModelDirectoryService;

  public AiConfigController(
      AiConfigService aiConfigService,
      AiConfigTestService aiConfigTestService,
      AiModelDirectoryService aiModelDirectoryService) {
    this.aiConfigService = aiConfigService;
    this.aiConfigTestService = aiConfigTestService;
    this.aiModelDirectoryService = aiModelDirectoryService;
  }

  /**
   * 读取 AI 大模型配置（管理员）。
   *
   * @return 脱敏配置（密钥仅以 {@code hasLlmApiKey} 表示是否已配置）
   */
  @GetMapping("/ai-config")
  public Map<String, Object> get() {
    return aiConfigService.read();
  }

  /**
   * 更新 AI 大模型配置（管理员）。
   *
   * @param payload 待更新字段；{@code llm_api_key} 缺省=保持不变，空串=清除
   * @return 更新后的脱敏配置
   */
  @PutMapping("/ai-config")
  public Map<String, Object> update(@RequestBody Map<String, Object> payload) {
    return aiConfigService.update(payload);
  }

  /**
   * LLM 连接测试（管理员）。
   *
   * <p>请求体可空：缺省用已存配置；可携带表单未保存值（llm_endpoint/llm_model/
   * llm_api_key/llm_timeout_seconds）先测后存。返回 {@code {ok, latencyMs, model, error?}}。
   */
  @PostMapping("/ai-config/test")
  public Map<String, Object> test(@RequestBody(required = false) Map<String, Object> payload) {
    return aiConfigTestService.test(payload == null ? Map.of() : payload);
  }

  /**
   * 拉取 OpenAI 兼容网关的模型列表（管理员）。
   *
   * <p>请求体可空：缺省用已存配置；可携带表单未保存值（llm_endpoint/llm_api_key/
   * llm_timeout_seconds），或 {@code channelId} 指定模型通道（通道密钥缺省回落全局密钥）。
   * 返回 {@code {ok, models:[...], count, normalizedEndpoint}} 或 {@code {ok:false, message}}。
   */
  @PostMapping("/ai-config/models")
  public Map<String, Object> listModels(@RequestBody(required = false) Map<String, Object> payload) {
    return aiConfigTestService.listModels(payload == null ? Map.of() : payload);
  }

  /**
   * 列举容器内可用的 AI 模型目录（管理员）。
   *
   * <p>扫描模型根目录（{@code OPENSCA_AI_MODELS_ROOT}，缺省 {@code /models}）下含
   * {@code config.json} 的子目录，供「AI 大模型配置」页的模型路径下拉选择；
   * 根目录缺失时返回可读空清单（不 500）。管理员判权在 {@link AiModelDirectoryService}。
   */
  @GetMapping("/ai-models")
  public Map<String, Object> aiModels() {
    return aiModelDirectoryService.read();
  }
}

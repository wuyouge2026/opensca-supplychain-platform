package com.opensca.api.system;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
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

  public AiConfigController(AiConfigService aiConfigService) {
    this.aiConfigService = aiConfigService;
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
}

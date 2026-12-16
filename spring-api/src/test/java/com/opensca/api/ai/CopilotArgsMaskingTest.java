package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * SSE / 时间线里工具参数的凭据掩码：键名匹配 {@code key|token|secret|password}
 * （不区分大小写、含子串）的值一律替换成 {@code ***}，其余键原样保留。
 */
class CopilotArgsMaskingTest {

  @Test
  void 凭据键被替换为三颗星_其余键保留() {
    Map<String, Object> args = new LinkedHashMap<>();
    args.put("projectId", 3);
    args.put("llm_api_key", "sk-live-123");
    args.put("token", "tok-9");
    args.put("secret", "s3cr3t");
    args.put("password", "pw-1");
    args.put("keyword", "log4j");

    Map<String, Object> masked = CopilotArgsMasking.mask(args);

    assertThat(masked)
        .containsEntry("projectId", 3)
        .containsEntry("keyword", "log4j")
        .containsEntry("llm_api_key", "***")
        .containsEntry("token", "***")
        .containsEntry("secret", "***")
        .containsEntry("password", "***");
  }

  @Test
  void 匹配不区分大小写与分隔符() {
    Map<String, Object> args = Map.of(
        "ApiKey", "a",
        "ACCESS_TOKEN", "b",
        "clientSecret", "c",
        "userPassword", "d",
        "KEY", "e");

    Map<String, Object> masked = CopilotArgsMasking.mask(args);

    assertThat(masked).containsEntry("ApiKey", "***")
        .containsEntry("ACCESS_TOKEN", "***")
        .containsEntry("clientSecret", "***")
        .containsEntry("userPassword", "***")
        .containsEntry("KEY", "***");
  }

  @Test
  void 非凭据键即使值长得像密钥也保留() {
    Map<String, Object> args = Map.of("keyword", "sk-looks-like-a-key");

    assertThat(CopilotArgsMasking.mask(args)).containsEntry("keyword", "sk-looks-like-a-key");
  }

  @Test
  void 嵌套结构与列表里的凭据同样被掩码() {
    Map<String, Object> inner = Map.of("apiKey", "deep-secret", "limit", 5);
    Map<String, Object> args = Map.of(
        "options", inner,
        "ids", List.of(1, 2, 3),
        "token", "outer");

    Map<String, Object> masked = CopilotArgsMasking.mask(args);

    @SuppressWarnings("unchecked")
    Map<String, Object> maskedInner = (Map<String, Object>) masked.get("options");
    assertThat(maskedInner).containsEntry("apiKey", "***").containsEntry("limit", 5);
    assertThat(masked.get("ids")).isEqualTo(List.of(1, 2, 3));
    assertThat(masked.get("token")).isEqualTo("***");
  }

  @Test
  void 空参数与null安全() {
    assertThat(CopilotArgsMasking.mask(Map.of())).isEmpty();
    assertThat(CopilotArgsMasking.mask(null)).isEmpty();
  }
}

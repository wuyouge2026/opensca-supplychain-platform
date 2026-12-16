package com.opensca.api.ai;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 工具参数掩码（SSE 与过程时间线共用）。
 *
 * <p>为什么按<b>键名</b>掩码而不按值形状：凭据（{@code llm_api_key} 等）只会通过键名
 * 进入工具参数——模型从不发明新键，键名集合是有限且可枚举的；按值猜会把
 * {@code keyword="sk-..."} 这类业务数据误伤或漏放。掩码永不改变键序（LinkedHashMap
 * 透传），前端与时间线的摘要顺序保持稳定。
 */
final class CopilotArgsMasking {

  private static final String MASK = "***";

  private CopilotArgsMasking() {}

  /**
   * 返回掩码后的参数副本：键名（不区分大小写）包含 {@code key|token|secret|password}
   * 之一的值替换为 {@code ***}，嵌套 Map / List 递归处理，其余值原样保留。
   *
   * @param args 工具参数（可为 null）
   * @return 掩码后的副本；null 输入返回空 Map
   */
  static Map<String, Object> mask(Map<String, Object> args) {
    if (args == null || args.isEmpty()) {
      return Map.of();
    }
    Map<String, Object> masked = new LinkedHashMap<>();
    for (Map.Entry<String, Object> entry : args.entrySet()) {
      String key = entry.getKey() == null ? "" : entry.getKey();
      Object value = entry.getValue();
      if (isSensitiveKey(key)) {
        masked.put(key, MASK);
      } else if (value instanceof Map<?, ?> nested) {
        masked.put(key, mask(asObjectMap(nested)));
      } else if (value instanceof List<?> list) {
        masked.put(key, maskList(list));
      } else {
        masked.put(key, value);
      }
    }
    return masked;
  }

  /** 凭据词表：键名分词后（见 {@link #tokens}）与其中一项**整词相等**才算凭据键。 */
  private static final java.util.Set<String> SENSITIVE_TOKENS =
      java.util.Set.of("key", "token", "secret", "password");

  /**
   * 键名分词：按下划线/非字母数字切分 + 驼峰边界（{@code clientSecret → client, secret}）。
   *
   * <p>为什么整词匹配而不是 {@code contains}：{@code contains("key")} 会把业务键
   * {@code keyword} 误伤成凭据；整词匹配让 {@code llm_api_key / ApiKey / ACCESS_TOKEN /
   * clientSecret} 都命中，而 {@code keyword / tokenCount} 不命中。
   */
  private static boolean isSensitiveKey(String key) {
    // 分词三步：下划线/非字母数字切段 → 连续大写段拆成独立词（ACCESS_TOKEN → ACCESS|TOKEN）
    // → 小写后接大写处切驼峰（clientSecret → client|Secret），最后整词比对词表。
    // contains("key") 会把 keyword 误伤成凭据，所以必须整词相等。
    for (String segment : key.split("[^a-zA-Z0-9]+")) {
      if (segment.isEmpty()) {
        continue;
      }
      String normalized = segment
          .replaceAll("([A-Z]+)([A-Z][a-z])", "$1 $2")
          .replaceAll("([a-z])([A-Z])", "$1 $2");
      for (String token : normalized.split("[ _]+")) {
        if (SENSITIVE_TOKENS.contains(token.toLowerCase(java.util.Locale.ROOT))) {
          return true;
        }
      }
    }
    return false;
  }

  private static List<Object> maskList(List<?> list) {
    List<Object> masked = new ArrayList<>(list.size());
    for (Object item : list) {
      if (item instanceof Map<?, ?> nested) {
        masked.add(mask(asObjectMap(nested)));
      } else if (item instanceof List<?> nested) {
        masked.add(maskList(nested));
      } else {
        masked.add(item);
      }
    }
    return masked;
  }

  private static Map<String, Object> asObjectMap(Map<?, ?> map) {
    Map<String, Object> converted = new LinkedHashMap<>();
    for (Map.Entry<?, ?> entry : map.entrySet()) {
      converted.put(String.valueOf(entry.getKey()), entry.getValue());
    }
    return converted;
  }
}

package com.opensca.api.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.List;
import java.util.Map;

public class JsonSupport {
  private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};
  private static final TypeReference<List<String>> STRING_LIST_TYPE = new TypeReference<>() {};
  private static final TypeReference<List<Map<String, Object>>> MAP_LIST_TYPE =
      new TypeReference<>() {};

  private final ObjectMapper objectMapper;

  public JsonSupport(ObjectMapper objectMapper) {
    this.objectMapper = objectMapper;
  }

  public String write(Object value) {
    try {
      return objectMapper.writeValueAsString(value);
    } catch (Exception e) {
      throw new IllegalArgumentException("JSON serialization failed", e);
    }
  }

  public Map<String, Object> readMap(String json) {
    if (json == null || json.isBlank()) {
      return Map.of();
    }
    try {
      return objectMapper.readValue(json, MAP_TYPE);
    } catch (Exception e) {
      return Map.of();
    }
  }

  public List<String> readStringList(String json) {
    if (json == null || json.isBlank()) {
      return List.of();
    }
    try {
      return objectMapper.readValue(json, STRING_LIST_TYPE);
    } catch (Exception e) {
      return List.of();
    }
  }

  /** 读对象数组（如提案的 {@code preview_json}）；解析失败返回空列表，与其它读方法一致。 */
  public List<Map<String, Object>> readList(String json) {
    if (json == null || json.isBlank()) {
      return List.of();
    }
    try {
      return objectMapper.readValue(json, MAP_LIST_TYPE);
    } catch (Exception e) {
      return List.of();
    }
  }

  public Map<String, Object> readStream(InputStream stream) {
    try {
      return objectMapper.readValue(stream, MAP_TYPE);
    } catch (Exception e) {
      return null;
    }
  }
}

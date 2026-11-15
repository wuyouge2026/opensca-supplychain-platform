package com.opensca.api.rulehub;

import com.opensca.api.config.AppProperties;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * RuleHub（规则库/特征库中心）只读客户端。
 *
 * <p>平台各检测组件的规则/特征更新统一对接 RuleHub 服务（详见 rulehub 部署包
 * README）。本客户端只做<strong>只读转发</strong>：通道列表与各通道最新版本，
 * 供「系统设置 → 规则库与特征库」展示远端版本与本地生效版本的对比；
 * 发布类操作（上传/同步/删除）不走本服务，统一在 RuleHub 管理页/运维侧完成，
 * 避免 Web 用户凭据触达发布权限。
 */
@Component
public class RuleHubClient {
  private static final Logger log = LoggerFactory.getLogger(RuleHubClient.class);
  private static final ParameterizedTypeReference<Map<String, Object>> CHANNELS_TYPE =
      new ParameterizedTypeReference<>() {};

  private final RestClient restClient;
  private final AppProperties properties;

  public RuleHubClient(RestClient restClient, AppProperties properties) {
    this.restClient = restClient;
    this.properties = properties;
  }

  /** 是否已配置 RuleHub 连接。 */
  public boolean isConfigured() {
    AppProperties.Rulehub cfg = properties.getRulehub();
    return cfg != null
        && cfg.getBaseUrl() != null
        && !cfg.getBaseUrl().isBlank()
        && cfg.getToken() != null
        && !cfg.getToken().isBlank();
  }

  /**
   * 拉取通道列表（含各通道最新版本摘要）。
   *
   * @return RuleHub /api/v1/channels 响应原样（{"channels":[...]}）；未配置时返回未启用视图
   * @throws RuleHubUnavailableException 服务不可达或鉴权失败（调用方降级展示本地状态）
   */
  public Map<String, Object> listChannels() {
    if (!isConfigured()) {
      return Map.of("configured", false, "channels", List.of());
    }
    AppProperties.Rulehub cfg = properties.getRulehub();
    try {
      Map<String, Object> body =
          restClient
              .get()
              .uri(cfg.getBaseUrl() + "/api/v1/channels")
              .header("Authorization", "Bearer " + cfg.getToken())
              .accept(MediaType.APPLICATION_JSON)
              .retrieve()
              .body(CHANNELS_TYPE);
      Map<String, Object> out = new LinkedHashMap<>();
      out.put("configured", true);
      out.put("baseUrl", cfg.getBaseUrl());
      out.putAll(body == null ? Map.of() : body);
      return out;
    } catch (Exception ex) {
      log.warn("RuleHub 状态查询失败: {}", ex.getMessage());
      throw new RuleHubUnavailableException("RuleHub 服务不可达: " + ex.getMessage(), ex);
    }
  }

  /** 服务不可达时的受检语义异常：调用方应降级为本地 libpack 状态展示，而非 500。 */
  public static class RuleHubUnavailableException extends RuntimeException {
    public RuleHubUnavailableException(String message, Throwable cause) {
      super(message, cause);
    }
  }
}

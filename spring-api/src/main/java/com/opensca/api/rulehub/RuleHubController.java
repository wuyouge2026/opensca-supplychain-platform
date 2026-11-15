package com.opensca.api.rulehub;

import com.opensca.api.config.AppProperties;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.system.LibpackService;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

/**
 * 规则库/特征库中心（RuleHub）状态与人工触发接口（仅管理员）。
 *
 * <p>前端「系统设置 → 规则库与特征库」卡片：
 * <ul>
 *   <li>{@code GET  /api/system/rulehub/status} — 本地 libpack 生效信息 +
 *       RuleHub 各通道远端版本对比（RuleHub 下线时自动降级为本地状态）；</li>
 *   <li>{@code POST /api/system/rulehub/update} — 人工触发在线更新：经扫描服务
 *       {@code POST /api/rulehub/update} 异步执行 rulehub_client 拉取与原子应用，
 *       进度与结果通过 status 的 {@code updateState} 轮询。</li>
 * </ul>
 *
 * <p>发布类操作（上传规则包/服务端同步）不在本服务暴露，统一走 RuleHub 管理页，
 * 避免 Web 用户凭据触达发布权限。
 */
@RestController
@RequestMapping("/api/system/rulehub")
public class RuleHubController {

  private final RuleHubClient ruleHubClient;
  private final LibpackService libpackService;
  private final ScannerBusinessClient scannerBusiness;
  private final AppProperties properties;

  public RuleHubController(RuleHubClient ruleHubClient, LibpackService libpackService,
      ScannerBusinessClient scannerBusiness, AppProperties properties) {
    this.ruleHubClient = ruleHubClient;
    this.libpackService = libpackService;
    this.scannerBusiness = scannerBusiness;
    this.properties = properties;
  }

  /**
   * 人工触发一次规则/特征更新（仅管理员，异步执行）。
   *
   * <p>链路：本接口 → 扫描服务 {@code POST /api/rulehub/update}（异步）→
   * rulehub_client 从 RuleHub 拉取各通道最新包并原子应用。已有任务在运行时
   * 扫描服务返回 409，前端轮询 {@code GET /api/system/rulehub/status} 的
   * {@code updateState} 展示进度与结果。
   *
   * @param body 可选 {@code channels: ["platform",...]}（缺省更新全部有版本的通道）
   *             与 {@code force: true}（本地版本一致也重新应用）
   */
  @PostMapping("/update")
  public Map<String, Object> update(@RequestBody(required = false) Map<String, Object> body) {
    AdminGuard.requireAdmin();
    if (!scannerBusinessAvailable()) {
      throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
          "未配置扫描服务业务地址（SCANNER_BUSINESS_URL），无法触发规则更新");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    if (body != null) {
      Object channels = body.get("channels");
      if (channels instanceof List<?> items && !items.isEmpty()) {
        payload.put("channels",
            String.join(",", items.stream().map(String::valueOf).toList()));
      }
      if (Boolean.TRUE.equals(body.get("force"))) {
        payload.put("force", true);
      }
    }
    // 扫描服务业务前门 businessUrl 已含 /api 前缀，路由为 /api/rulehub/*
    return scannerBusiness.postMap("/rulehub/update", payload);
  }

  /**
   * 规则库中心状态：远端通道版本 + 本地 libpack 生效信息 + 更新任务状态（降级包容）。
   *
   * <p>RuleHub 未配置时 {@code configured=false}；服务不可达时 {@code hubReachable=false}
   * 并附 {@code error} 说明——本地状态与更新任务状态仍然返回，页面在规则中心下线时依旧可用。
   */
  @GetMapping("/status")
  public Map<String, Object> status() {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("local", libpackService.read());
    view.put("scanner", scannerStatus());
    if (!ruleHubClient.isConfigured()) {
      view.put("configured", false);
      view.put("hubReachable", false);
      view.put(
          "message",
          "未配置规则库中心（RuleHub）连接：规则更新仍走本地 libpack 应用流程；"
              + "配置 opensca.rulehub.base-url 与 token 后可展示远端版本对比");
      return view;
    }
    view.put("configured", true);
    try {
      Map<String, Object> remote = ruleHubClient.listChannels();
      view.put("hubReachable", true);
      view.put("channels", remote.getOrDefault("channels", List.of()));
    } catch (RuleHubClient.RuleHubUnavailableException ex) {
      view.put("hubReachable", false);
      view.put("error", ex.getMessage());
    }
    return view;
  }

  /** 扫描服务侧状态（rulehub status：本地已应用版本 + 更新任务状态）；失败时降级为空。 */
  private Map<String, Object> scannerStatus() {
    try {
      return scannerBusiness.getMap("/rulehub/status");
    } catch (Exception ex) {
      log.debug("扫描服务 rulehub 状态查询失败: {}", ex.getMessage());
      return Map.of("reachable", false, "error", String.valueOf(ex.getMessage()));
    }
  }

  private static final org.slf4j.Logger log =
      org.slf4j.LoggerFactory.getLogger(RuleHubController.class);

  /** 扫描服务业务地址是否可用（未配置时人工触发直接 503，并给出可读原因）。 */
  private boolean scannerBusinessAvailable() {
    String base = properties.getScanner().getBusinessUrl();
    return base != null && !base.isBlank();
  }
}

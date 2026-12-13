package com.opensca.api.system;

import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 漏洞情报采集管理（仅 ADMIN）。
 *
 * <p>为什么限管理员：采集会访问外部情报源并生成风险发现（写入 finding 表），
 * 属于有副作用的运维动作，不是普通用户能随手触发的。
 *
 * <p>接口语义：{@code POST} 只触发不等待（扫描服务侧耗时不可控，见
 * {@link IntelCollectService}）；前端轮询 {@code GET} 取进度与结果。
 */
@RestController
@RequestMapping("/api/system/intel")
public class IntelCollectController {

  private final IntelCollectService service;
  private final ScannerBusinessClient scanner;

  public IntelCollectController(IntelCollectService service, ScannerBusinessClient scanner) {
    this.service = service;
    this.scanner = scanner;
  }

  /** 触发一次采集（已有任务在跑时 409）。 */
  @PostMapping("/collect")
  public Map<String, Object> collect() {
    AdminGuard.requireAdmin();
    return service.trigger();
  }

  /**
   * 情报源清单（含运行期启用状态）。
   *
   * <p>为什么要暴露：国内源（CNNVD/CNVD）默认关闭、需要配置数据接口才启用，
   * 用户看不到清单就不知道"为什么没有国内情报"。
   */
  @GetMapping("/sources")
  public Map<String, Object> sources() {
    AdminGuard.requireAdmin();
    Map<String, Object> body = new LinkedHashMap<>();
    Object sources = null;
    try {
      Map<String, Object> raw = scanner.getMap("/intel/sources");
      sources = raw == null ? java.util.List.of() : raw.get("sources");
    } catch (RuntimeException e) {
      // 扫描服务不可用时降级：界面显示"源状态不可用"，而不是整个页面报错
      body.put("notice", "扫描服务暂不可用，无法获取情报源状态");
    }
    body.put("sources", sources == null ? java.util.List.of() : sources);
    return body;
  }

  /** 采集状态：running + 最近一次的起止时间与结果/失败原因。 */
  @GetMapping("/collect-status")
  public Map<String, Object> status() {
    AdminGuard.requireAdmin();
    Map<String, Object> body = new LinkedHashMap<>(service.status());
    body.put("available", true);
    return body;
  }
}

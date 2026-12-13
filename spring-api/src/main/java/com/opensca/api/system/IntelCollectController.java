package com.opensca.api.system;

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

  public IntelCollectController(IntelCollectService service) {
    this.service = service;
  }

  /** 触发一次采集（已有任务在跑时 409）。 */
  @PostMapping("/collect")
  public Map<String, Object> collect() {
    AdminGuard.requireAdmin();
    return service.trigger();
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

package com.opensca.api.system;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 离线库包信息接口（仅管理员）。
 *
 * <p>前端对应「系统设置 → 规则库与特征库」卡片：离线升级后可直接看到生效版本与数据日期。
 */
@RestController
@RequestMapping("/api/system")
public class LibpackController {

  private final LibpackService libpackService;

  public LibpackController(LibpackService libpackService) {
    this.libpackService = libpackService;
  }

  /** 读取当前生效的离线库包版本、各库数据日期与实际文件状态。 */
  @GetMapping("/libpack")
  public Map<String, Object> get() {
    return libpackService.read();
  }
}

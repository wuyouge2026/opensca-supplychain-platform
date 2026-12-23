package com.opensca.api.registry;

import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriUtils;

/**
 * 私有仓库配置/扫描公共入口：把 Go 内部 /api/registries/* 路由收口到 Spring 单一前门。
 *
 * <p>配置含仓库凭据，全部端点要求 ADMIN（AdminGuard），并由 Go 侧继续做
 * 出站 URL 校验、凭据不回显与扫描租约互斥。
 */
@RestController
@RequestMapping("/api/registries")
public class RegistryController {

  private final ScannerBusinessClient scanner;

  public RegistryController(ScannerBusinessClient scanner) {
    this.scanner = scanner;
  }

  @GetMapping("/configs")
  @NoPermissionRequired
  public List<Map<String, Object>> list() {
    AdminGuard.requireAdmin();
    return scanner.getList("/registries/configs");
  }

  @PostMapping("/configs")
  @NoPermissionRequired
  public Map<String, Object> upsert(@RequestBody Map<String, Object> body) {
    AdminGuard.requireAdmin();
    return scanner.postMap("/registries/configs", body == null ? Map.of() : body);
  }

  @DeleteMapping("/configs/{configId}")
  @NoPermissionRequired
  public Map<String, Object> delete(@PathVariable String configId) {
    AdminGuard.requireAdmin();
    return scanner.deleteMap("/registries/configs/" + encode(configId));
  }

  @PostMapping("/test-connection")
  @NoPermissionRequired
  public Map<String, Object> testConnection(@RequestBody Map<String, Object> body) {
    AdminGuard.requireAdmin();
    return scanner.postMap("/registries/test-connection", body == null ? Map.of() : body);
  }

  @PostMapping("/{configId}/scan")
  @NoPermissionRequired
  public Map<String, Object> scan(@PathVariable String configId) {
    AdminGuard.requireAdmin();
    return scanner.postMap("/registries/" + encode(configId) + "/scan", Map.of());
  }

  @GetMapping("/{configId}/history")
  @NoPermissionRequired
  public List<Map<String, Object>> history(@PathVariable String configId) {
    AdminGuard.requireAdmin();
    return scanner.getList("/registries/" + encode(configId) + "/history");
  }

  @GetMapping("/{configId}/state")
  @NoPermissionRequired
  public Map<String, Object> state(@PathVariable String configId) {
    AdminGuard.requireAdmin();
    return scanner.getMap("/registries/" + encode(configId) + "/state");
  }

  private static String encode(String value) {
    return UriUtils.encodePathSegment(value == null ? "" : value, StandardCharsets.UTF_8);
  }
}

package com.opensca.api.system;

import java.util.Map;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 自定义规则目录接口（单一前门架构）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成；管理员授权与路径安全（绝对路径、拒绝
 * {@code ..}）见 {@link CustomRuleDirectoryService}。前端对应「新建扫描 → 高级配置 →
 * 自定义规则目录」的选择器与「管理规则目录」对话框。
 */
@RestController
@RequestMapping("/api/system")
public class CustomRuleDirectoryController {

  private final CustomRuleDirectoryService service;

  public CustomRuleDirectoryController(CustomRuleDirectoryService service) {
    this.service = service;
  }

  /**
   * 列举可用的自定义规则目录（管理员）。
   *
   * <p>列表 = 注册表（system_config 键 {@code ai.scan.custom_rule_dirs}）∪ 规则根
   * （{@code OPENSCA_CUSTOM_RULES_ROOT}，缺省 {@code /app/data/custom-rules}）下
   * 含 ≥1 个规则文件的子目录；{@code source} 区分 registry / auto。
   */
  @GetMapping("/custom-rule-dirs")
  public Map<String, Object> list() {
    return service.read();
  }

  /**
   * 手动添加规则目录（管理员）。请求体 {@code {path}}：绝对路径，目录需存在且含
   * ≥1 个 .yaml/.yml/.json 规则文件；重复添加幂等（added=false）。
   */
  @PostMapping("/custom-rule-dirs")
  public Map<String, Object> add(@RequestBody Map<String, Object> payload) {
    return service.add(stringPath(payload));
  }

  /**
   * 从注册表移除规则目录（管理员）。请求体 {@code {path}}；只影响持久化注册表，
   * 自动发现（auto）的目录不在此列。
   */
  @DeleteMapping("/custom-rule-dirs")
  public Map<String, Object> remove(@RequestBody Map<String, Object> payload) {
    return service.remove(stringPath(payload));
  }

  private static String stringPath(Map<String, Object> payload) {
    Object value = payload == null ? null : payload.get("path");
    return value == null ? "" : String.valueOf(value);
  }
}

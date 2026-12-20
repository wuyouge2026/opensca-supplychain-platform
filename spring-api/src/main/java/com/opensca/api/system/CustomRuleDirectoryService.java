package com.opensca.api.system;

import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 自定义规则目录注册表（{@code /api/system/custom-rule-dirs}）。
 *
 * <p>职责两条：
 * <ol>
 *   <li><b>发现</b>：列举规则根目录（{@code OPENSCA_CUSTOM_RULES_ROOT}，缺省
 *       {@code /app/data/custom-rules}）下含 ≥1 个 .yaml/.yml/.json 文件的子目录；</li>
 *   <li><b>注册表</b>：手动添加的目录持久化到扫描服务 system_config 键
 *       {@code ai.scan.custom_rule_dirs}（JSON 数组，去重，上限 50）——与本服务其它
 *       {@code ai.*} 配置走同一条 ScannerBusinessClient 通道。</li>
 * </ol>
 *
 * <p>列表 = 注册表 ∪ 自动发现，{@code source} 标记来源（registry / auto），同名路径
 * 注册表优先（管理员显式登记过的信息比自动发现更有权威性）。
 *
 * <p>安全口径：仅管理员；手动添加只接受绝对路径且拒绝 {@code ..}（fail-closed），
 * 目录资格以「存在 ≥1 个规则文件」为准——既防止把任意目录登记进去，也保证下拉里
 * 的每一项都真的可用。
 */
@Service
public class CustomRuleDirectoryService {

  private static final Logger log = LoggerFactory.getLogger(CustomRuleDirectoryService.class);

  /** 容器内规则根目录（bind mount 挂载点）；可用环境变量覆盖。 */
  static final String DEFAULT_ROOT = "/app/data/custom-rules";

  /** 注册表在扫描服务 system_config 中的键（JSON 数组，元素为绝对路径）。 */
  public static final String REGISTRY_KEY = "ai.scan.custom_rule_dirs";

  /** 注册表容量上限：一份失控的清单不该写穿配置存储。 */
  static final int MAX_REGISTRY_ENTRIES = 50;

  /** 规则文件扩展名（小写比较）：任一命中即算「含规则文件」。 */
  private static final Set<String> RULE_EXTENSIONS = Set.of(".yaml", ".yml", ".json");

  private final ScannerBusinessClient scanner;

  public CustomRuleDirectoryService(ScannerBusinessClient scanner) {
    this.scanner = scanner;
  }

  /** 规则根目录（环境变量可覆盖）。 */
  static Path rulesRoot() {
    return Path.of(System.getenv().getOrDefault("OPENSCA_CUSTOM_RULES_ROOT", DEFAULT_ROOT));
  }

  /** 读取清单（仅管理员）。 */
  public Map<String, Object> read() {
    AdminGuard.requireAdmin();
    return listFrom(rulesRoot());
  }

  /** 手动添加（仅管理员）：校验通过后持久化进注册表；已存在时幂等返回。 */
  public Map<String, Object> add(String rawPath) {
    AdminGuard.requireAdmin();
    Path path = safePath(rawPath);
    requireRuleDirectory(path);

    List<String> registry = new ArrayList<>(storedRegistry());
    if (registry.contains(path.toString())) {
      Map<String, Object> result = new LinkedHashMap<>();
      result.put("added", false);
      result.put("message", "该目录已在注册表中");
      return result;
    }
    if (registry.size() >= MAX_REGISTRY_ENTRIES) {
      throw new IllegalArgumentException(
          "自定义规则目录注册表已满（上限 " + MAX_REGISTRY_ENTRIES + " 条），请先移除不再使用的目录");
    }
    registry.add(path.toString());
    persistRegistry(registry);
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("added", true);
    return result;
  }

  /** 从注册表移除（仅管理员）：只影响持久化清单，不在注册表中的路径返回 removed=false。 */
  public Map<String, Object> remove(String rawPath) {
    AdminGuard.requireAdmin();
    Path path = safePath(rawPath);
    List<String> registry = storedRegistry();
    if (!registry.contains(path.toString())) {
      Map<String, Object> result = new LinkedHashMap<>();
      result.put("removed", false);
      result.put("message", "该路径不在注册表中（自动发现的目录无需移除）");
      return result;
    }
    List<String> remaining = registry.stream()
        .filter(entry -> !path.toString().equals(entry))
        .toList();
    persistRegistry(remaining);
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("removed", true);
    return result;
  }

  /**
   * 列举指定根下的规则目录并合并注册表（管理员校验已在调用方完成；包级可见便于测试注入）。
   *
   * @param root 规则根目录（可能不存在）
   * @return {@code {root, items:[{name, path, ruleFiles, source}]}}，items 按 name 排序
   */
  Map<String, Object> listFrom(Path root) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("root", root.toString());

    // 注册表读取失败按空清单降级（配置存储抖动不该把列表打挂）；自动发现照常
    List<String> registry;
    try {
      registry = storedRegistry();
    } catch (Exception ex) {
      log.warn("读取自定义规则目录注册表失败，本次仅展示自动发现: {}", ex.getMessage());
      registry = List.of();
    }
    final Set<String> registered = Set.copyOf(registry);
    final List<String> registeredOrder = List.copyOf(registry);

    List<Map<String, Object>> items = new ArrayList<>();
    for (String entry : registeredOrder) {
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("name", fileNameOf(entry));
      item.put("path", entry);
      item.put("ruleFiles", countRuleFiles(safeResolve(entry)));
      item.put("source", "registry");
      items.add(item);
    }
    if (Files.isDirectory(root)) {
      try (Stream<Path> children = Files.list(root)) {
        children.filter(Files::isDirectory).forEach(dir -> {
          if (registered.contains(dir.toString())) {
            return; // 注册表优先：自动发现不重复展示同一路径
          }
          int ruleFiles = countRuleFiles(dir);
          if (ruleFiles == 0) {
            return;
          }
          Map<String, Object> item = new LinkedHashMap<>();
          item.put("name", dir.getFileName().toString());
          item.put("path", dir.toString());
          item.put("ruleFiles", ruleFiles);
          item.put("source", "auto");
          items.add(item);
        });
      } catch (IOException ex) {
        log.warn("列举规则目录失败 {}: {}", root, ex.getMessage());
      }
    }
    items.sort(Comparator.comparing(item -> String.valueOf(item.get("name"))));
    view.put("items", items);
    return view;
  }

  /** 读取持久化注册表（宽容读取：坏数据/非数组按空清单处理，与模型通道同口径）。 */
  private List<String> storedRegistry() {
    Map<String, Object> stored = scanner.getInternalMap("/internal/system/config");
    if (stored == null) {
      return List.of();
    }
    Object value = stored.get(REGISTRY_KEY);
    if (!(value instanceof List<?> list)) {
      return List.of();
    }
    // LinkedHashSet 保持插入顺序并去重；只保留非空字符串
    LinkedHashSet<String> entries = new LinkedHashSet<>();
    for (Object item : list) {
      if (item != null && !String.valueOf(item).isBlank()) {
        entries.add(String.valueOf(item));
      }
    }
    return List.copyOf(entries);
  }

  private void persistRegistry(List<String> entries) {
    scanner.putMap("/system/config", Map.of(REGISTRY_KEY, entries));
  }

  /**
   * 路径安全收敛：必须绝对路径且不含 {@code ..} 段（手动添加/移除共用这一道门）。
   *
   * <p>绝对路径用 {@link Path#isAbsolute()} 判定（POSIX 路径语义下与「以 {@code /} 开头」
   * 等价；服务在容器内运行，收到的都是容器路径）。另外拒绝 {@code ..} 段，配合
   * ADMIN-only 判权，手动添加不能成为任意目录遍历通道。
   */
  private static Path safePath(String rawPath) {
    String text = rawPath == null ? "" : rawPath.trim();
    if (text.isEmpty()) {
      throw new IllegalArgumentException("路径不能为空");
    }
    if (text.contains("..")) {
      throw new IllegalArgumentException("路径不允许包含 ..（拒绝路径穿越）");
    }
    Path path = Path.of(text);
    if (!path.isAbsolute()) {
      throw new IllegalArgumentException("只接受绝对路径（容器内路径），收到: " + text);
    }
    return path.normalize();
  }

  /** 目录必须存在且含 ≥1 个规则文件，否则拒绝登记。 */
  private static void requireRuleDirectory(Path path) {
    if (!Files.isDirectory(path)) {
      throw new IllegalArgumentException("目录不存在或不是目录: " + path);
    }
    if (countRuleFiles(path) == 0) {
      throw new IllegalArgumentException(
          "目录中没有规则文件（需要至少一个 .yaml/.yml/.json）: " + path);
    }
  }

  /** 统计目录（一层）内规则文件数；读取失败按 0 处理。 */
  private static int countRuleFiles(Path dir) {
    if (dir == null || !Files.isDirectory(dir)) {
      return 0;
    }
    try (Stream<Path> children = Files.list(dir)) {
      return (int) children
          .filter(Files::isRegularFile)
          .filter(file -> {
            String name = file.getFileName().toString().toLowerCase();
            return RULE_EXTENSIONS.stream().anyMatch(name::endsWith);
          })
          .count();
    } catch (IOException ex) {
      log.warn("统计规则文件失败 {}: {}", dir, ex.getMessage());
      return 0;
    }
  }

  /** 注册表项的展示名（取路径末段；解析失败回退整串）。 */
  private static String fileNameOf(String path) {
    try {
      Path normalized = Path.of(path).normalize();
      Path fileName = normalized.getFileName();
      return fileName == null ? path : fileName.toString();
    } catch (Exception ex) {
      return path;
    }
  }

  /** 注册表项转 Path（容错：坏数据返回 null，由计数降级为 0）。 */
  private static Path safeResolve(String entry) {
    try {
      return Path.of(entry);
    } catch (Exception ex) {
      return null;
    }
  }
}

package com.opensca.api.system;

import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.AdminGuard;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 离线库包（libpack）信息：版本、数据日期与实际文件状态。
 *
 * <p>为什么要有这个接口：离线升级后运维最关心的是「现在生效的是哪一版、数据是哪天的」，
 * 以前只能进容器敲命令。这里读 libpack 的 manifest + 目录实测（体积/修改时间）+ 应用历史，
 * 把「声明的事实」和「磁盘上的事实」一起给出来——两者不一致时（例如手工替换过文件）能立刻看出来。
 *
 * <p>只读，且**仅管理员**可见（与系统设置其它接口一致）。
 */
@Service
public class LibpackService {

  private static final Logger log = LoggerFactory.getLogger(LibpackService.class);
  private static final int HISTORY_TAIL_LINES = 5;
  private static final int MAX_DIAGNOSIS_ENTRIES = 20;
  private static final String DEFAULT_ROOT = "/opt/opensca/libpack/current";

  private final JsonSupport json;

  public LibpackService(JsonSupport json) {
    this.json = json;
  }

  /**
   * 读取离线库包信息（仅管理员）。
   *
   * @return 配置状态、库包版本与每个库的实测状态；未安装时 exists=false 并带可读说明
   */
  public Map<String, Object> read() {
    AdminGuard.requireAdmin();
    return readFrom(Path.of(System.getenv().getOrDefault("OPENSCA_LIBPACK_ROOT", DEFAULT_ROOT)));
  }

  /**
   * 读取指定根目录下的库包信息（管理员校验已在 {@link #read()} 完成；包级可见便于测试注入临时目录）。
   *
   * @param root libpack 当前版本目录
   * @return 库包信息视图
   */
  Map<String, Object> readFrom(Path root) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("networkMode", System.getenv().getOrDefault("OPENSCA_NETWORK_MODE", "online"));
    view.put("libpackRoot", root.toString());

    Path manifest = root.resolve("manifest.json");
    if (!Files.isRegularFile(manifest)) {
      Map<String, Object> diagnosis = diagnose(root);
      view.put("exists", false);
      view.put("diagnosis", diagnosis);
      view.put("message", missingManifestMessage(diagnosis));
      return view;
    }
    view.put("exists", true);

    Map<String, Object> declared;
    try {
      declared = json.readMap(Files.readString(manifest));
    } catch (IOException ex) {
      throw new UncheckedIOException("读取 manifest.json 失败: " + ex.getMessage(), ex);
    }
    view.put("packageVersion", declared.get("packageVersion"));
    view.put("generatedAt", declared.get("generatedAt"));

    List<Map<String, Object>> components = new ArrayList<>();
    Object declaredItems = declared.get("components");
    if (declaredItems instanceof List<?> items) {
      for (Object item : items) {
        if (item instanceof Map<?, ?> raw) {
          components.add(describeComponent(root, raw));
        }
      }
    }
    view.put("components", components);
    view.put("history", readHistoryTail(root));
    return view;
  }

  /** 单个库：声明信息 + 磁盘实测（存在性、体积、最新修改时间）。 */
  private Map<String, Object> describeComponent(Path root, Map<?, ?> declared) {
    Map<String, Object> component = new LinkedHashMap<>();
    String path = stringOf(declared.get("path"));
    component.put("name", stringOf(declared.get("name")));
    component.put("version", stringOf(declared.get("version")));
    component.put("dataDate", stringOf(declared.get("dataDate")));
    component.put("path", path);

    Path target = path.isBlank() ? null : root.resolve(path);
    if (target == null || !Files.exists(target)) {
      component.put("present", false);
      return component;
    }
    component.put("present", true);
    try {
      if (Files.isDirectory(target)) {
        try (Stream<Path> walk = Files.walk(target)) {
          List<Path> files = walk.filter(Files::isRegularFile).toList();
          long size = files.stream().mapToLong(this::safeSize).sum();
          component.put("sizeBytes", size);
          component.put("fileCount", files.size());
          files.stream()
              .map(this::lastModified)
              .filter(value -> value != null)
              .max(Comparator.naturalOrder())
              .ifPresent(value -> component.put("modifiedAt", value));
        }
      } else {
        component.put("sizeBytes", Files.size(target));
        component.put("modifiedAt", lastModified(target));
      }
    } catch (IOException ex) {
      log.warn("读取 libpack 文件状态失败 {}: {}", target, ex.getMessage());
      component.put("present", false);
      component.put("error", ex.getMessage());
    }
    return component;
  }

  private long safeSize(Path path) {
    try {
      return Files.size(path);
    } catch (IOException ex) {
      return 0L;
    }
  }

  private String lastModified(Path path) {
    try {
      return Files.getLastModifiedTime(path).toInstant().toString();
    } catch (IOException ex) {
      return null;
    }
  }

  /** 取应用历史最后几行，便于页面看到"谁在什么时候切到哪一版"。 */
  private List<String> readHistoryTail(Path root) {
    Path parent = root.getParent() == null ? root : root.getParent();
    Path history = parent.resolve("apply-history.log");
    if (!Files.isRegularFile(history)) {
      return List.of();
    }
    try {
      List<String> lines = Files.readAllLines(history);
      int from = Math.max(0, lines.size() - HISTORY_TAIL_LINES);
      return lines.subList(from, lines.size());
    } catch (IOException ex) {
      log.warn("读取 apply-history.log 失败: {}", ex.getMessage());
      return List.of();
    }
  }

  /**
   * 诊断「为什么读不到 manifest.json」：软链指向哪里、链是否断、同级还有哪些可用版本。
   *
   * <p>为什么不只回一句「未安装」：现场最常见的故障不是「没装」，而是「装了但没接上」——
   * 例如 apply 脚本用绝对路径建的 current 软链，换到别的挂载点就指向一个容器里不存在的路径。
   * 只报「未安装」会把人追去重装一遍，白折腾；把软链与同级版本一并给出来，一眼就能定位。
   *
   * @param root libpack 当前版本目录（可能是不存在的路径或悬空软链）
   * @return 只读诊断信息；任何子项读取失败都不抛异常，避免诊断本身把接口打挂
   */
  private Map<String, Object> diagnose(Path root) {
    Map<String, Object> diagnosis = new LinkedHashMap<>();
    boolean isSymlink = Files.isSymbolicLink(root);
    boolean resolved = Files.exists(root);
    diagnosis.put("path", root.toString());
    diagnosis.put("exists", resolved);
    diagnosis.put("isSymlink", isSymlink);
    if (isSymlink) {
      diagnosis.put("linkTarget", linkTarget(root));
      diagnosis.put("linkResolved", resolved);
    }
    Path parent = root.getParent();
    if (parent != null) {
      diagnosis.put("parent", parent.toString());
      diagnosis.put("availableVersions", listVersionsWithManifest(parent));
    }
    if (resolved && Files.isDirectory(root)) {
      diagnosis.put("manifestCandidates", listManifestCandidates(root));
    }
    return diagnosis;
  }

  /** 读软链目标（不解析）；读不到就返回空串。 */
  private String linkTarget(Path path) {
    try {
      return Files.readSymbolicLink(path).toString();
    } catch (IOException ex) {
      log.warn("读取软链目标失败 {}: {}", path, ex.getMessage());
      return "";
    }
  }

  /** 同级目录里带着清单的版本，按名称倒序（最新在前）。 */
  private List<String> listVersionsWithManifest(Path parent) {
    if (!Files.isDirectory(parent)) {
      return List.of();
    }
    try (Stream<Path> children = Files.list(parent)) {
      return children
          .filter(Files::isDirectory)
          .filter(dir -> Files.isRegularFile(dir.resolve("manifest.json")))
          .map(dir -> dir.getFileName().toString())
          .sorted(Comparator.reverseOrder())
          .limit(MAX_DIAGNOSIS_ENTRIES)
          .toList();
    } catch (IOException ex) {
      log.warn("列出库包版本失败 {}: {}", parent, ex.getMessage());
      return List.of();
    }
  }

  /** 目录下长得像清单却不叫 manifest.json 的文件（现场真的踩过 libpack-manifest.json 这个坑）。 */
  private List<String> listManifestCandidates(Path root) {
    try (Stream<Path> children = Files.list(root)) {
      return children
          .filter(Files::isRegularFile)
          .map(path -> path.getFileName().toString())
          .filter(name -> name.endsWith("manifest.json") && !"manifest.json".equals(name))
          .sorted()
          .limit(MAX_DIAGNOSIS_ENTRIES)
          .toList();
    } catch (IOException ex) {
      log.warn("列出清单候选失败 {}: {}", root, ex.getMessage());
      return List.of();
    }
  }

  /** 把「未安装」拆成可行动的一句话：断链就告诉它链在哪、同级还有哪版。 */
  private String missingManifestMessage(Map<String, Object> diagnosis) {
    List<String> versions = stringList(diagnosis.get("availableVersions"));
    if (Boolean.TRUE.equals(diagnosis.get("isSymlink")) && !Boolean.TRUE.equals(diagnosis.get("exists"))) {
      return "未安装离线库包：软链 " + diagnosis.get("path") + " 指向 " + diagnosis.get("linkTarget")
          + "，但该目标不存在（软链写了绝对路径时，换个容器挂载点就会失效）。"
          + (versions.isEmpty() ? "" : "同级可用版本：" + String.join("、", versions) + "，可把 current 指回去。");
    }
    List<String> candidates = stringList(diagnosis.get("manifestCandidates"));
    return "未安装离线库包（未找到 manifest.json）；联网模式下引擎会自行更新漏洞库。"
        + (candidates.isEmpty() ? "" : "目录下存在 " + String.join("、", candidates) + "，清单文件名应为 manifest.json。");
  }

  private List<String> stringList(Object value) {
    if (!(value instanceof List<?> items)) {
      return List.of();
    }
    List<String> result = new ArrayList<>();
    for (Object item : items) {
      result.add(String.valueOf(item));
    }
    return result;
  }

  private String stringOf(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }
}
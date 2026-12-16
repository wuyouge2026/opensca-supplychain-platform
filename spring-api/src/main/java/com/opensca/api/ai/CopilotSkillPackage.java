package com.opensca.api.ai;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * 技能包：一个技能子目录的内存表示（解析 + 校验）。
 *
 * <p>形态（CyberStrikeAI 渐进式披露的适配版）：每个技能一个子目录，根文件
 * {@code SKILL.md} 用 YAML front matter 声明元数据，正文是给模型看的操作指令；
 * 可选的 {@code scripts/}（可执行脚本）与 {@code refs/}（参考材料）随目录走。
 *
 * <p><b>为什么 front matter 只允许 name/description 两个键：</b>front matter 会被
 * 拼进系统提示的技能目录（每行一条 {@code - name: description}），多出来的键等于给了
 * 技能作者一条改变提示词结构的通道（例如 {@code allowed-tools} 看起来很合理，但它
 * 会诱导系统提示与工具白名单分叉）。未知键在解析期直接拒绝，错误信息列出键名。
 *
 * <p><b>校验口径：</b>name 非空且 {@code [a-z0-9-]+}（与目录名一致，可作 URL 路径段）；
 * description 一行、非空、≤200 字符；SKILL.md ≤200KB（防一个技能把工具回灌的 8000
 * 字符上限瞬间吃满）。
 */
public final class CopilotSkillPackage {

  /** 技能名规范：小写字母/数字/连字符（与目录名一致）。 */
  public static final Pattern NAME_PATTERN = Pattern.compile("[a-z0-9-]+");

  /** description 字符上限。 */
  public static final int MAX_DESCRIPTION_CHARS = 200;

  /** SKILL.md 字节上限。 */
  public static final int MAX_SKILL_MD_BYTES = 200 * 1024;

  /** front matter 允许的键（恰好两个；顺序不敏感）。 */
  private static final Set<String> ALLOWED_KEYS = Set.of("name", "description");

  /** 脚本扩展名白名单（与 {@code CopilotSkillScriptRunner} 的解释器映射同源）。 */
  private static final Set<String> SCRIPT_EXTENSIONS = Set.of(".ps1", ".sh", ".py", ".bat", ".cmd");

  private final Path dir;
  private final String raw;
  private final String name;
  private final String description;
  private final String body;
  private final List<Section> sections;
  private final List<FileEntry> files;

  private CopilotSkillPackage(Path dir, String raw, String name, String description,
      String body, List<Section> sections, List<FileEntry> files) {
    this.dir = dir;
    this.raw = raw;
    this.name = name;
    this.description = description;
    this.body = body;
    this.sections = sections;
    this.files = files;
  }

  /**
   * 解析并校验一个技能包。
   *
   * @param dir 技能子目录（文件清单从这里扫描）
   * @param skillMd SKILL.md 的完整文本
   * @return 解析后的技能包
   * @throws IllegalArgumentException front matter 缺失 / 键不合法 / 值超限 / 缺 SKILL.md 内容
   * @throws UncheckedIOException 目录扫描失败
   */
  public static CopilotSkillPackage parse(Path dir, String skillMd) {
    String raw = skillMd == null ? "" : skillMd.replace("\r\n", "\n");
    if (raw.isBlank()) {
      throw new IllegalArgumentException("SKILL.md 内容不能为空");
    }
    if (raw.getBytes(StandardCharsets.UTF_8).length > MAX_SKILL_MD_BYTES) {
      throw new IllegalArgumentException(
          "SKILL.md 超过 " + (MAX_SKILL_MD_BYTES / 1024) + "KB 上限：技能正文会被整体回灌给模型，"
              + "过大会撑爆工具结果；请拆成 refs/ 下的参考文件");
    }

    // front matter：首行必须是 ---，闭合 --- 可缺（容错到文件尾），键值行只能出现 name/description
    String trimmed = raw.stripLeading();
    if (!trimmed.startsWith("---")) {
      throw new IllegalArgumentException("SKILL.md 缺少 front matter（首行必须是 ---）");
    }
    int newline = trimmed.indexOf('\n');
    if (newline < 0) {
      throw new IllegalArgumentException("SKILL.md front matter 不完整");
    }
    String rest = trimmed.substring(newline + 1);
    int close = findClosingFence(rest);
    String header = close < 0 ? rest : rest.substring(0, close);
    String body = close < 0 ? "" : rest.substring(rest.indexOf('\n', close) + 1).strip();

    String name = null;
    String description = null;
    List<String> unknownKeys = new ArrayList<>();
    for (String line : header.split("\n", -1)) {
      String entry = line.trim();
      if (entry.isEmpty()) {
        continue;
      }
      int colon = entry.indexOf(':');
      if (colon <= 0) {
        throw new IllegalArgumentException("SKILL.md front matter 行不合法（应为 key: value）：" + entry);
      }
      String key = entry.substring(0, colon).trim();
      String value = entry.substring(colon + 1).trim();
      if (!ALLOWED_KEYS.contains(key)) {
        unknownKeys.add(key);
        continue;
      }
      if ("name".equals(key)) {
        name = value;
      } else {
        description = value;
      }
    }
    if (!unknownKeys.isEmpty()) {
      throw new IllegalArgumentException(
          "SKILL.md front matter 出现未知键（" + String.join("、", unknownKeys)
              + "）：只允许 name 与 description 两个键，多余键会被拼进系统提示，等于给了"
              + "技能作者一条改变提示词结构的通道");
    }
    validateName(name);
    validateDescription(description);

    return new CopilotSkillPackage(dir, raw, name, description, body,
        splitSections(body), scanFiles(dir));
  }

  /** 校验技能名：非空 + [a-z0-9-]+（与目录名一致，可直接作 URL 路径段）。 */
  public static void validateName(String name) {
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("SKILL.md front matter 缺少 name（技能名不能为空）");
    }
    if (!NAME_PATTERN.matcher(name).matches()) {
      throw new IllegalArgumentException(
          "SKILL.md 的 name 不合法（" + name + "）：只允许小写字母、数字与连字符");
    }
  }

  /** 校验描述：非空一行、≤200 字符。 */
  public static void validateDescription(String description) {
    if (description == null || description.isBlank()) {
      throw new IllegalArgumentException("SKILL.md front matter 缺少 description（技能描述不能为空）");
    }
    if (description.length() > MAX_DESCRIPTION_CHARS) {
      throw new IllegalArgumentException(
          "SKILL.md 的 description 超过 " + MAX_DESCRIPTION_CHARS + " 字符（当前 "
              + description.length() + "）：描述会逐条进入系统提示的技能目录，必须一行说完");
    }
  }

  /** 定位闭合的 --- 行（只在行首匹配；没有闭合时返回 -1，正文按空处理）。 */
  private static int findClosingFence(String text) {
    int from = 0;
    while (from <= text.length()) {
      int end = text.indexOf('\n', from);
      String line = end < 0 ? text.substring(from) : text.substring(from, end);
      if ("---".equals(line.trim())) {
        return from;
      }
      if (end < 0) {
        return -1;
      }
      from = end + 1;
    }
    return -1;
  }

  /**
   * 正文按 {@code ## } 标题分节（截断预览的最小单元）。
   *
   * <p>首个 {@code ## } 之前的引言不作为节（它属于开篇导语，回灌时跟正文一起出现）。
   */
  static List<Section> splitSections(String body) {
    List<Section> sections = new ArrayList<>();
    if (body == null || body.isBlank()) {
      return sections;
    }
    String currentTitle = null;
    StringBuilder currentText = new StringBuilder();
    for (String line : body.split("\n", -1)) {
      if (line.startsWith("## ")) {
        if (currentTitle != null) {
          sections.add(new Section(currentTitle, currentText.toString().strip()));
        }
        currentTitle = line.substring(3).trim();
        currentText.setLength(0);
        continue;
      }
      if (currentTitle != null) {
        currentText.append(line).append('\n');
      }
    }
    if (currentTitle != null) {
      sections.add(new Section(currentTitle, currentText.toString().strip()));
    }
    return sections;
  }

  /**
   * 扫描技能目录下的附件清单（不含 SKILL.md 本身），按路径排序。
   *
   * <p>{@code scripts/} 下且扩展名在白名单内的文件标记为脚本（可被 {@code skill_script}
   * 执行）；其余是参考资料。目录扫描失败按 UncheckedIOException 抛出——那是部署问题，
   * 不是技能内容校验错误。
   */
  static List<FileEntry> scanFiles(Path dir) {
    if (dir == null || !Files.isDirectory(dir)) {
      return List.of();
    }
    List<FileEntry> entries = new ArrayList<>();
    try (Stream<Path> stream = Files.walk(dir)) {
      stream.filter(Files::isRegularFile)
          .filter(path -> !path.getFileName().toString().equals("SKILL.md"))
          .forEach(path -> {
            String relative = dir.relativize(path).toString().replace('\\', '/');
            try {
              entries.add(new FileEntry(relative, Files.size(path), isScript(relative)));
            } catch (IOException e) {
              throw new UncheckedIOException(e);
            }
          });
    } catch (IOException e) {
      throw new UncheckedIOException("扫描技能目录失败: " + dir, e);
    }
    entries.sort(Comparator.comparing(FileEntry::path));
    return List.copyOf(entries);
  }

  /** 是否可执行脚本：scripts/ 目录下且扩展名在白名单内。 */
  static boolean isScript(String relativePath) {
    if (!relativePath.startsWith("scripts/")) {
      return false;
    }
    int dot = relativePath.lastIndexOf('.');
    if (dot < 0) {
      return false;
    }
    return SCRIPT_EXTENSIONS.contains(relativePath.substring(dot).toLowerCase(Locale.ROOT));
  }

  /**
   * 派生一个携带真实目录的副本（{@code parse(null, md)} 校验场景后，执行器需要目录时用）。
   *
   * @param dir 技能子目录（非空）
   * @return 同内容、目录已设置的技能包
   */
  public CopilotSkillPackage withDir(Path dir) {
    return new CopilotSkillPackage(dir, raw, name, description, body, sections, files);
  }

  // ── 只读数据 ─────────────────────────────────────────────────────────

  public Path dir() {
    return dir;
  }

  /** SKILL.md 原文（管理接口与 {@code skill} 工具返回完整文本）。 */
  public String raw() {
    return raw;
  }

  public String name() {
    return name;
  }

  public String description() {
    return description;
  }

  /** front matter 之后的正文（剥离 front matter）。 */
  public String body() {
    return body;
  }

  /** {@code ## } 分节（顺序保持原文）。 */
  public List<Section> sections() {
    return sections;
  }

  /** 附件清单（不含 SKILL.md，按相对路径排序）。 */
  public List<FileEntry> files() {
    return files;
  }

  /** 脚本子集（{@code scripts/} 下且扩展名白名单内）。 */
  public List<FileEntry> scripts() {
    return files.stream().filter(FileEntry::script).toList();
  }

  /** 列表摘要（技能目录与 GET /skills 用）。 */
  public Map<String, Object> summary(String updatedAt) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("name", name);
    map.put("description", description);
    map.put("fileCount", files.size());
    map.put("scriptCount", scripts().size());
    map.put("updatedAt", updatedAt == null ? "" : updatedAt);
    return map;
  }

  /** 完整包（{@code skill} 工具与 GET /skills/{name} 用）。 */
  public Map<String, Object> full(String updatedAt) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("name", name);
    map.put("description", description);
    map.put("updatedAt", updatedAt == null ? "" : updatedAt);
    map.put("skillMd", raw);
    map.put("body", body);
    List<Map<String, Object>> sectionRows = new ArrayList<>();
    for (Section section : sections) {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("title", section.title());
      row.put("text", section.text());
      sectionRows.add(row);
    }
    map.put("sections", sectionRows);
    List<Map<String, Object>> fileRows = new ArrayList<>();
    for (FileEntry file : files) {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("path", file.path());
      row.put("size", file.size());
      row.put("script", file.script());
      fileRows.add(row);
    }
    map.put("files", fileRows);
    map.put("scripts", scripts().stream().map(FileEntry::path).toList());
    return map;
  }

  /**
   * 正文分节。
   *
   * @param title {@code ## } 标题文本
   * @param text 节内正文（首尾空白已剥离）
   */
  public record Section(String title, String text) {}

  /**
   * 附件条目。
   *
   * @param path 相对技能根目录的路径（{@code /} 分隔）
   * @param size 字节数
   * @param script 是否为可执行脚本（scripts/ 下且扩展名白名单内）
   */
  public record FileEntry(String path, long size, boolean script) {}
}

package com.opensca.api.ai;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/**
 * Copilot 技能服务（渐进式披露的后端存储层）。
 *
 * <p><b>存储形态：</b>目录即真相源——默认 {@code <workdir>/copilot-skills/}（配置
 * {@code opensca.copilot.skills-dir}），每个技能一个子目录：{@code SKILL.md}
 *（YAML front matter 只有 name/description 两个键）+ 可选 {@code scripts/}、{@code refs/}。
 * 与 {@link CopilotKnowledge} 同一「部署零配置」哲学：出厂技能在首次访问时自动落盘，
 * 已存在的不覆盖（管理员改过的内容不能被升级悄悄抹掉）。
 *
 * <p><b>安全设计：</b>
 * <ul>
 *   <li>技能名先过 {@link #requireSkillName}（{@code [a-z0-9-]+}），再做 canonical path
 *       归一：附件读取与脚本执行的落点必须仍在技能目录内，穿越/符号链接一律可读拒绝；</li>
 *   <li>写操作（创建/更新/删除）仅 ADMIN（{@link AdminGuard#requireAdmin}，控制器调用），
 *       并写审计 {@code COPILOT_SKILL_CREATED/UPDATED/DELETED}（target_type=copilot_skill）；</li>
 *   <li>损坏的技能包（front matter 不合法等）在列表里标记 {@code valid=false} 而不是让整页 500
 *       ——目录是可编辑的，一个手滑不应拖垮所有助手。</li>
 * </ul>
 *
 * <p>本类不解析 front matter 之外的内容语义；解析与校验在 {@link CopilotSkillPackage}。
 */
@Service
public class CopilotSkillService {

  private static final Logger log = LoggerFactory.getLogger(CopilotSkillService.class);

  /** 审计动作名（常量集中于 AuditService 的惯例在 Copilot 场景放宽：仅本类使用）。 */
  public static final String AUDIT_CREATED = "COPILOT_SKILL_CREATED";
  public static final String AUDIT_UPDATED = "COPILOT_SKILL_UPDATED";
  public static final String AUDIT_DELETED = "COPILOT_SKILL_DELETED";
  public static final String AUDIT_SCRIPT_EXEC = "COPILOT_SKILL_SCRIPT_EXEC";

  /** 出厂技能（部署零配置）：目录缺失时由 {@link #ensureDefaultSkillsDeployed()} 落盘。 */
  static final List<String> DEFAULT_SKILLS = List.of(
      "platform-operations",
      "dengbao-baseline-guide",
      "license-compliance-playbook",
      "finding-triage-playbook");

  /** 附件单文件字节上限（脚本/参考资料都算；一个技能包是整体回灌的对象，单文件必须有界）。 */
  static final int MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024;

  private static final DateTimeFormatter RUN_DIR_FORMAT =
      DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

  private final Path skillsRoot;
  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public CopilotSkillService(
      @Value("${opensca.copilot.skills-dir:copilot-skills}") String skillsDir,
      JdbcTemplate jdbcTemplate,
      AuditService auditService) {
    // 相对路径按进程工作目录解析（Spring Boot 的默认工作目录即部署根）
    this.skillsRoot = Paths.get(skillsDir).toAbsolutePath().normalize();
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  /** 技能根目录（供脚本执行器与控制器展示）。 */
  public Path root() {
    return skillsRoot;
  }

  // ── 列表与读取 ───────────────────────────────────────────────────────

  /**
   * 技能摘要列表（按名称排序）。
   *
   * <p>损坏的技能包标记 {@code valid=false} + {@code error}，不让一个坏目录拖垮整页。
   */
  public List<Map<String, Object>> list() {
    ensureDefaultSkillsDeployed();
    List<Map<String, Object>> items = new ArrayList<>();
    if (!Files.isDirectory(skillsRoot)) {
      return items;
    }
    try (var stream = Files.list(skillsRoot)) {
      stream.filter(Files::isDirectory).sorted(java.util.Comparator.comparing(Path::getFileName))
          .forEach(dir -> {
            String name = dir.getFileName().toString();
            Map<String, Object> item = skillSummary(dir, name);
            if (item != null) {
              items.add(item);
            }
          });
    } catch (IOException e) {
      throw new UncheckedIOException("扫描技能目录失败: " + skillsRoot, e);
    }
    return items;
  }

  /** 单个技能的摘要；目录损坏时返回 {@code valid=false} 条目而不是抛错。 */
  private Map<String, Object> skillSummary(Path dir, String name) {
    Map<String, Object> item = new LinkedHashMap<>();
    item.put("name", name);
    item.put("updatedAt", lastUpdated(dir));
    Path skillMd = dir.resolve("SKILL.md");
    if (!Files.isRegularFile(skillMd)) {
      item.put("valid", false);
      item.put("error", "缺少 SKILL.md");
      return item;
    }
    try {
      String text = Files.readString(skillMd, StandardCharsets.UTF_8);
      CopilotSkillPackage pkg = CopilotSkillPackage.parse(dir, text);
      item.putAll(pkg.summary(item.get("updatedAt") == null ? "" : String.valueOf(item.get("updatedAt"))));
      item.put("valid", true);
    } catch (IllegalArgumentException ex) {
      item.put("valid", false);
      item.put("error", ex.getMessage() == null ? "技能包校验失败" : ex.getMessage());
    } catch (IOException ex) {
      item.put("valid", false);
      item.put("error", "SKILL.md 读取失败: " + ex.getMessage());
    }
    return item;
  }

  /**
   * 完整技能包（{@code skill} 工具与 GET /skills/{name} 的返回）。
   *
   * @throws NotFoundException 目录不存在（或名字非法导致无法解析出合法目录）
   * @throws IllegalArgumentException 技能包校验失败（front matter 非法等）
   */
  public Map<String, Object> get(String name) {
    Path dir = requireSkillDir(name);
    String text = readSkillMd(dir);
    CopilotSkillPackage pkg = CopilotSkillPackage.parse(dir, text);
    Map<String, Object> full = pkg.full(lastUpdated(dir));
    full.put("updatedAt", lastUpdated(dir));
    return full;
  }

  /** 列表视图用的轻量包（仅解析，不组装完整 JSON）。 */
  public CopilotSkillPackage load(String name) {
    Path dir = requireSkillDir(name);
    CopilotSkillPackage pkg = CopilotSkillPackage.parse(dir, readSkillMd(dir));
    return pkg.withDir(dir);
  }

  /**
   * 读取技能附件（脚本 / 参考资料共用一条守卫）。
   *
   * <p><b>路径守卫（三条，全部在触碰文件系统前生效）：</b>
   * ① 名字必须是合法技能名；② 相对路径不得含 {@code ..}、不得以 {@code /} 或 {@code \}
   * 开头（绝对路径直接拒绝）；③ 归一后的 canonical path 必须仍在技能目录内（兜住符号链接
   * 与大小写诡计）。违反任意一条都是可读的 400。
   *
   * @throws NotFoundException 技能不存在或文件不存在
   * @throws IllegalArgumentException 路径不合法（可读 400）
   */
  public byte[] readFile(String skillName, String relativePath) {
    Path dir = requireSkillDir(skillName);
    Path target = resolveInside(dir, relativePath, "技能附件路径不合法");
    if (!Files.isRegularFile(target)) {
      throw new NotFoundException("技能文件不存在: " + skillName + "/" + relativePath);
    }
    try {
      return Files.readAllBytes(target);
    } catch (IOException e) {
      throw new UncheckedIOException("读取技能文件失败: " + relativePath, e);
    }
  }

  // ── CRUD（仅 ADMIN，控制器先调 AdminGuard）────────────────────────────

  /**
   * 创建技能（multipart 上传入口）。
   *
   * @param name 目录名与 front matter 的 name（两者必须一致）
   * @param skillMd SKILL.md 全文
   * @param attachments 附件（path + content，UTF-8 文本；二进制附件走 PUT 后的文件系统同步，
   *     接口层先落文本类附件）
   * @throws IllegalArgumentException 目录已存在 / name 不一致 / 附件路径非法 / 包校验失败
   */
  public Map<String, Object> create(String name, String skillMd,
      List<Map<String, String>> attachments) {
    requireSkillName(name);
    Path dir = skillsRoot.resolve(name);
    if (Files.exists(dir)) {
      throw new IllegalArgumentException("技能已存在: " + name + "（要更新请用 PUT）");
    }
    CopilotSkillPackage parsed = CopilotSkillPackage.parse(null, skillMd);
    if (!parsed.name().equals(name)) {
      throw new IllegalArgumentException(
          "SKILL.md front matter 的 name（" + parsed.name() + "）与目录名（" + name
              + "）不一致：技能名必须唯一真相，二者必须相同");
    }
    // 先全部校验再落盘：附件路径非法时整包拒绝，不留半成品目录
    validateAttachmentPaths(dir, attachments);
    writePackage(dir, skillMd, attachments);
    audit(actor(), AUDIT_CREATED, name, Map.of("attachments", attachments == null ? 0 : attachments.size()));
    return get(name);
  }

  /**
   * 更新技能（覆盖 SKILL.md 与附件）。
   *
   * <p>先全部校验再落盘：附件路径非法时整包拒绝，绝不留半成品目录。
   *
   * @throws NotFoundException 技能不存在
   */
  public Map<String, Object> update(String name, String skillMd,
      List<Map<String, String>> attachments) {
    requireSkillName(name);
    Path dir = skillsRoot.resolve(name);
    if (!Files.isDirectory(dir)) {
      throw new NotFoundException("技能不存在: " + name);
    }
    CopilotSkillPackage parsed = CopilotSkillPackage.parse(null, skillMd);
    if (!parsed.name().equals(name)) {
      throw new IllegalArgumentException(
          "SKILL.md front matter 的 name（" + parsed.name() + "）与目录名（" + name + "）不一致");
    }
    // 校验附件路径（全部合法才落盘）
    validateAttachmentPaths(dir, attachments);
    writePackage(dir, skillMd, attachments);
    audit(actor(), AUDIT_UPDATED, name, Map.of("attachments", attachments == null ? 0 : attachments.size()));
    return get(name);
  }

  /**
   * 删除技能（目录整体移除，脚本随目录一起消失）。
   *
   * @throws NotFoundException 技能不存在
   */
  public Map<String, Object> delete(String name) {
    requireSkillName(name);
    Path dir = skillsRoot.resolve(name);
    if (!Files.isDirectory(dir)) {
      throw new NotFoundException("技能不存在: " + name);
    }
    try (var walk = Files.walk(dir)) {
      walk.sorted(java.util.Comparator.reverseOrder()).forEach(path -> {
        try {
          Files.delete(path);
        } catch (IOException e) {
          throw new UncheckedIOException("删除技能文件失败: " + path, e);
        }
      });
    } catch (IOException e) {
      throw new UncheckedIOException("删除技能目录失败: " + dir, e);
    }
    audit(actor(), AUDIT_DELETED, name, Map.of());
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("deleted", true);
    result.put("name", name);
    return result;
  }

  /** 校验全部附件路径（一个非法即整包拒绝；先校验后落盘，不留半成品）。 */
  private static void validateAttachmentPaths(Path dir, List<Map<String, String>> attachments) {
    if (attachments == null) {
      return;
    }
    for (Map<String, String> file : attachments) {
      String relative = file == null ? "" : file.getOrDefault("path", "");
      resolveInside(dir, relative, "附件路径不合法");
    }
  }

  /** 落盘一个技能包（SKILL.md + 附件；目录已存在时先清空附件再写入）。 */
  private void writePackage(Path dir, String skillMd, List<Map<String, String>> attachments) {
    try {
      Files.createDirectories(dir);
      Files.writeString(dir.resolve("SKILL.md"),
          skillMd == null ? "" : skillMd.replace("\r\n", "\n"), StandardCharsets.UTF_8);
      if (attachments != null) {
        for (Map<String, String> file : attachments) {
          String relative = file.getOrDefault("path", "");
          Path target = resolveInside(dir, relative, "附件路径不合法");
          String content = file.getOrDefault("content", "");
          byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
          if (bytes.length > MAX_ATTACHMENT_BYTES) {
            throw new IllegalArgumentException(
                "附件 " + relative + " 超过 " + (MAX_ATTACHMENT_BYTES / 1024 / 1024) + "MB 上限");
          }
          Files.createDirectories(target.getParent());
          Files.write(target, bytes);
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException("写入技能目录失败: " + dir, e);
    }
  }

  // ── 出厂技能部署（零配置）────────────────────────────────────────────

  /**
   * 出厂技能部署：目录缺失的技能自动落盘，已存在的不覆盖。
   *
   * <p>幂等且廉价（存在性检查是 O(1)），每次 list/get 前调用，与
   * {@code CopilotKnowledge} 的「打包默认」同一哲学：装上就能用，不要求先跑管理动作。
   */
  public void ensureDefaultSkillsDeployed() {
    for (String name : DEFAULT_SKILLS) {
      Path dir = skillsRoot.resolve(name);
      if (Files.exists(dir)) {
        continue;
      }
      try {
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("SKILL.md"),
            CopilotDefaultSkills.skillMd(name), StandardCharsets.UTF_8);
        log.info("Copilot 出厂技能已部署: {}（{}）", name, dir);
      } catch (IOException e) {
        // 部署失败不让对话瘫掉：日志留痕，列表里看不到该技能即可见
        log.warn("Copilot 出厂技能部署失败: {}（{}）", name, e.getMessage());
      }
    }
  }

  // ── 脚本执行产物目录（CyberStrikeAI 的 spool 概念）────────────────────

  /**
   * 新建一次脚本执行的产物目录 {@code copilot-skills/.runs/<timestamp>-<随机>/}。
   *
   * <p>超长输出先落盘再截断返回（head+tail），spool 路径写进工具结果，排障时可以取全文。
   *
   * @return 产物目录；创建失败返回 null（spool 是尽力而为，不是执行的前提）
   */
  Path newRunDirectory() {
    String dirName = RUN_DIR_FORMAT.format(LocalDateTime.now()) + "-"
        + Long.toHexString(System.nanoTime() & 0xffff);
    try {
      Path dir = skillsRoot.resolve(".runs").resolve(dirName);
      Files.createDirectories(dir);
      return dir;
    } catch (IOException e) {
      log.warn("脚本输出 spool 目录创建失败: {}", e.getMessage());
      return null;
    }
  }

  // ── 守卫 ─────────────────────────────────────────────────────────────

  /**
   * 从 SKILL.md 文本里只取 front matter 的 name（multipart 上传入口用：目录名由内容推导）。
   *
   * @return name；front matter 缺失或没有 name 时返回 null（不抛——由调用方给出可读错误）
   */
  static String parseNameOnly(String skillMd) {
    if (skillMd == null) {
      return null;
    }
    String trimmed = skillMd.replace("\r\n", "\n").stripLeading();
    if (!trimmed.startsWith("---")) {
      return null;
    }
    int close = trimmed.indexOf("\n---", 3);
    if (close < 0) {
      return null;
    }
    for (String line : trimmed.substring(3, close).split("\n")) {
      int colon = line.indexOf(':');
      if (colon > 0 && "name".equals(line.substring(0, colon).trim())) {
        return line.substring(colon + 1).trim();
      }
    }
    return null;
  }

  /**
   * 技能名校验（URL 段 + 目录名的共同闸门）。
   *
   * @throws IllegalArgumentException 空白 / 不符合 {@code [a-z0-9-]+}
   */
  public static void requireSkillName(String name) {
    if (name == null || name.isBlank()
        || !CopilotSkillPackage.NAME_PATTERN.matcher(name.trim()).matches()) {
      throw new IllegalArgumentException(
          "技能名不合法（须为小写字母、数字与连字符，如 dengbao-baseline-guide）");
    }
  }

  /** 技能目录（名字校验 + 存在性）；不存在时 404（区分「不存在」与「路径非法」两种拒绝）。 */
  private Path requireSkillDir(String name) {
    requireSkillName(name);
    ensureDefaultSkillsDeployed();
    Path dir = skillsRoot.resolve(name);
    if (!Files.isDirectory(dir)) {
      throw new NotFoundException("技能不存在: " + name);
    }
    return dir;
  }

  /**
   * 把相对路径解析到「必须落在 base 目录内」的绝对路径（附件读取与脚本执行共用）。
   *
   * @throws IllegalArgumentException {@code ..} / 绝对路径 / 归一后逃出 base（含符号链接）
   */
  static Path resolveInside(Path base, String relativePath, String message) {
    if (relativePath == null || relativePath.isBlank()) {
      throw new IllegalArgumentException(message + "：路径为空");
    }
    String normalized = relativePath.trim().replace('\\', '/');
    if (normalized.startsWith("/") || normalized.contains("..")) {
      throw new IllegalArgumentException(message + "：" + relativePath);
    }
    Path target = base.resolve(normalized).normalize();
    Path baseCanonical = toCanonical(base);
    Path targetCanonical = toCanonical(target);
    if (!targetCanonical.startsWith(baseCanonical)) {
      throw new IllegalArgumentException(message + "：" + relativePath);
    }
    return target;
  }

  private static Path toCanonical(Path path) {
    try {
      return path.toRealPath();
    } catch (IOException e) {
      // 目标尚不存在（新建技能/新 spool 目录）：对已存在的最近祖先做 canonical 归一
      Path current = path.toAbsolutePath().normalize();
      Path parent = current;
      while (parent != null && !Files.exists(parent)) {
        parent = parent.getParent();
      }
      if (parent == null) {
        return current;
      }
      try {
        Path canonicalParent = parent.toRealPath();
        return canonicalParent.resolve(parent.relativize(current));
      } catch (IOException ex) {
        return current;
      }
    }
  }

  private static String readSkillMd(Path dir) {
    Path skillMd = dir.resolve("SKILL.md");
    if (!Files.isRegularFile(skillMd)) {
      throw new NotFoundException("技能缺少 SKILL.md: " + dir.getFileName());
    }
    try {
      return Files.readString(skillMd, StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException("读取 SKILL.md 失败: " + skillMd, e);
    }
  }

  private static String lastUpdated(Path dir) {
    try {
      Path skillMd = dir.resolve("SKILL.md");
      Instant instant = Files.getLastModifiedTime(
          Files.exists(skillMd) ? skillMd : dir).toInstant();
      return DateTimeFormatter.ISO_LOCAL_DATE_TIME.format(
          LocalDateTime.ofInstant(instant, ZoneId.systemDefault()));
    } catch (IOException e) {
      return "";
    }
  }

  private static String actor() {
    AuthService.SessionUser user = TenantContext.get();
    return user == null || user.username() == null || user.username().isBlank()
        ? "system" : user.username();
  }

  private void audit(String username, String action, String skillName, Map<String, Object> detail) {
    auditService.record(username, action, "copilot_skill", skillName, detail);
  }
}

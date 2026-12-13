package com.opensca.api.ai;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Copilot 的知识库（平台口径 + 界面地图）。
 *
 * <p>为什么从代码里搬成资源文件：产品口径会变（例如「可达性 UNREACHABLE 不得判为无需修复」
 * 这类判读规则），写在 Java 常量里意味着每改一句都要重新编译发版；更要紧的是**回答错了无法
 * 归因** —— 到底是哪一版口径教错了。version 写在正文里、随 {@code /ai/copilot/status}
 * 暴露，**改内容必须改 version**。
 *
 * <p>2026-12-13 起支持**在线编辑**（不再只能改代码发版）：
 * <ul>
 *   <li>正文优先读 {@code system_config} 的 {@code ai.copilot.knowledge}，没有记录时
 *       回退到打包内的 {@code ai/copilot-knowledge.md}（出厂默认）——部署零配置，且
 *       老环境升级后行为不变；</li>
 *   <li>每次读取都查库（单行主键查询，代价可忽略），因此保存后**即时生效**、无需重启；</li>
 *   <li>保存校验「内容变了但版本号没变就拒绝」——否则事后无法按版本归因，这条是硬约束。</li>
 * </ul>
 *
 * <p>边界：本类**只提供文本**，不参与任何权限或数据判断；权限与上下文裁剪仍在
 * {@link CopilotService}（那里才有租户过滤）。
 */
@Component
public class CopilotKnowledge {

  /** 知识库大小上限：超出即拒绝保存（截断会让"看到的"和"生效的"不一致）。 */
  static final int MAX_CHARS = 12_000;

  /** system_config 里的键名。 */
  static final String CONFIG_KEY = "ai.copilot.knowledge";

  private static final String RESOURCE_PATH = "ai/copilot-knowledge.md";
  private static final String VERSION_PREFIX = "version:";

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public CopilotKnowledge(JdbcTemplate jdbcTemplate, AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  /** 知识库正文（在线编辑版优先，回退打包默认）。 */
  public String text() {
    return current().get("content");
  }

  /** 知识库版本（正文里的 version 行；取不到时为 unknown，好让问题可见）。 */
  public String version() {
    return current().get("version");
  }

  /** 正文来源：{@code db} 在线编辑版 / {@code packaged} 打包默认。 */
  public String source() {
    return current().get("source");
  }

  /** 当前生效内容（含来源与更新时间），供管理接口与状态接口展示。 */
  @SuppressWarnings("unchecked")
  public Map<String, String> current() {
    List<Map<String, Object>> rows = jdbcTemplate.queryForList(
        "SELECT config_value, updated_at FROM system_config WHERE config_key = ?", CONFIG_KEY);
    if (!rows.isEmpty()) {
      Map<String, Object> row = rows.get(0);
      String stored = row.get("config_value") == null ? "" : String.valueOf(row.get("config_value"));
      if (!stored.isBlank()) {
        Map<String, String> result = new LinkedHashMap<>();
        result.put("content", cap(stored));
        result.put("version", parseVersion(stored));
        result.put("source", "db");
        result.put("updatedAt", row.get("updated_at") == null ? "" : String.valueOf(row.get("updated_at")));
        return result;
      }
    }
    String packaged = readPackaged();
    Map<String, String> result = new LinkedHashMap<>();
    result.put("content", cap(packaged));
    result.put("version", parseVersion(packaged));
    result.put("source", "packaged");
    result.put("updatedAt", "");
    return result;
  }

  /**
   * 保存在线编辑版。
   *
   * @param content 新正文（必须含 {@code version:} 行）
   * @return 保存后的当前内容（含新版本号）
   * @throws IllegalArgumentException 内容为空 / 超长 / 缺 version / 改了内容没改版本
   */
  public Map<String, String> save(String content) {
    String raw = content == null ? "" : content.replace("\r\n", "\n").trim();
    if (raw.isEmpty()) {
      throw new IllegalArgumentException("知识库内容不能为空");
    }
    if (raw.length() > MAX_CHARS) {
      throw new IllegalArgumentException(
          "知识库内容超长（" + raw.length() + " 字符，上限 " + MAX_CHARS + "）；超长会被截断，"
              + "导致界面显示与实际生效不一致。请拆分或精简后再保存");
    }
    String newVersion = parseVersion(raw);
    if ("unknown".equals(newVersion)) {
      throw new IllegalArgumentException(
          "内容里缺少 version: 行。版本号用于归因「回答是按哪一版口径给出的」，必须保留");
    }

    Map<String, String> before = current();
    String previousVersion = before.get("version");
    // 硬约束：内容变了但版本号没变 → 拒绝（否则事后无法归因是哪一版教错了）
    if (!normalize(before.get("content")).equals(normalize(raw))
        && newVersion.equals(previousVersion)) {
      throw new IllegalArgumentException(
          "内容已修改但版本号未变（仍为 " + previousVersion + "）。请同时更新 version: 行"
              + "（如 " + suggestVersion(previousVersion) + "），否则回答错误时无法归因");
    }

    jdbcTemplate.update(
        """
        INSERT INTO system_config (config_key, config_value, description)
        VALUES (?, ?, ?)
        ON DUPLICATE KEY UPDATE config_value = VALUES(config_value), description = VALUES(description)
        """,
        CONFIG_KEY, raw, "Copilot 知识库（在线编辑版，改内容必须改 version 行）");

    auditService.record("system", "UPDATE_COPILOT_KNOWLEDGE", "system_config", CONFIG_KEY,
        Map.of("previousVersion", previousVersion == null ? "" : previousVersion,
            "newVersion", newVersion,
            "chars", raw.length()));
    return current();
  }

  /** 恢复打包默认（删除在线编辑版，回到出厂内容）。 */
  public Map<String, String> restoreDefault() {
    Map<String, String> before = current();
    if ("packaged".equals(before.get("source"))) {
      throw new IllegalArgumentException("当前已使用打包默认知识库，无需恢复");
    }
    jdbcTemplate.update("DELETE FROM system_config WHERE config_key = ?", CONFIG_KEY);
    auditService.record("system", "RESET_COPILOT_KNOWLEDGE", "system_config", CONFIG_KEY,
        Map.of("removedVersion", String.valueOf(before.get("version"))));
    return current();
  }

  // ── 内部 ─────────────────────────────────────────────────────────────

  private static String cap(String raw) {
    String text = raw == null ? "" : raw;
    return text.length() > MAX_CHARS ? text.substring(0, MAX_CHARS) : text;
  }

  /** 比较时忽略行尾空白与末尾空行，避免「只多一个换行」被当成内容变更。 */
  private static String normalize(String raw) {
    if (raw == null) {
      return "";
    }
    StringBuilder builder = new StringBuilder();
    for (String line : raw.replace("\r\n", "\n").split("\n", -1)) {
      builder.append(line.stripTrailing()).append('\n');
    }
    return builder.toString().stripTrailing();
  }

  private static String suggestVersion(String previous) {
    if (previous == null || previous.isBlank() || "unknown".equals(previous)) {
      return "2026-12-13a";
    }
    // 形如 2026-11-05b → 2026-11-05c；无法识别时退回当天日期 + a
    if (previous.length() > 1) {
      char last = previous.charAt(previous.length() - 1);
      if (Character.isLetter(last) && last < 'z') {
        return previous.substring(0, previous.length() - 1) + (char) (last + 1);
      }
    }
    return "2026-12-13a";
  }

  private static String readPackaged() {
    try (InputStream in = new ClassPathResource(RESOURCE_PATH).getInputStream()) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      // 不抛：知识库缺失不该让整个服务起不来；但也不装正常 —— version 会变成 unknown，
      // 由状态接口暴露出来（问题可见优于静默降级）。
      return "";
    } catch (EmptyResultDataAccessException e) {
      return "";
    }
  }

  private static String parseVersion(String raw) {
    if (raw == null) {
      return "unknown";
    }
    for (String line : raw.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.startsWith(VERSION_PREFIX)) {
        return trimmed.substring(VERSION_PREFIX.length()).trim();
      }
    }
    return "unknown";
  }
}

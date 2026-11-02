package com.opensca.api.ai;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

/**
 * Copilot 的知识库（平台口径 + 界面地图）。
 *
 * <p>为什么从代码里搬成资源文件：产品口径会变（例如「可达性 UNREACHABLE 不得判为无需修复」
 * 这类判读规则），写在 Java 常量里意味着每改一句都要重新编译发版；更要紧的是**回答错了无法
 * 归因** —— 到底是哪一版口径教错了。现在 version 写在文件里、随 {@code /ai/copilot/status}
 * 暴露，**改内容必须改 version**。
 *
 * <p>边界：本类**只提供文本**，不参与任何权限或数据判断；权限与上下文裁剪仍在
 * {@link CopilotService}（那里才有租户过滤）。
 */
@Component
public class CopilotKnowledge {

  private static final Logger log = LoggerFactory.getLogger(CopilotKnowledge.class);

  /** 知识库大小上限：超出即截断，避免把上下文撑爆、白烧额度。 */
  static final int MAX_CHARS = 12_000;

  private static final String RESOURCE_PATH = "ai/copilot-knowledge.md";
  private static final String VERSION_PREFIX = "version:";

  /** 单节正文上限：模型取一节时的硬上限，防止“取一节”反而挤爆上下文。 */
  static final int MAX_SECTION_CHARS = 4_000;

  /** 常驻标记：写在标题行尾，表示该节随每条请求下发；其余节按需取。 */
  static final String RESIDENT_MARKER = "<!-- resident -->";

  private static final String INDEX_TITLE =
      "## 需要细节时的章节（用 knowledge.read 取整节，不要凭记忆答）";

  private final String text;
  private final String version;
  private final boolean truncated;
  private final Map<String, String> sections;
  private final String brief;

  public CopilotKnowledge() {
    String raw = read();
    this.version = parseVersion(raw);
    this.truncated = raw.length() > MAX_CHARS;
    this.text = this.truncated ? raw.substring(0, MAX_CHARS) : raw;
    this.sections = parseSections(this.text);
    this.brief = buildBrief(sections);
    if (this.truncated) {
      // 截断是**必须可见**的：被切掉的多半是后半段口径（处置套路、硬规则），
      // 模型不会报错，只会照着残缺的口径答。留 ERROR 日志 + status 暴露标志。
      log.error("Copilot 知识库超出上限被截断：{} > {} 字符，后半段口径已丢失，请精简或扩容",
          raw.length(), MAX_CHARS);
    }
  }

  /** 是否发生了截断（截断即口径残缺，需在状态接口可见，见 {@link CopilotService#status()}）。 */
  public boolean truncated() {
    return truncated;
  }

  /** 知识库正文（已按上限截断）。 */
  public String text() {
    return text;
  }
  /** 知识库版本（文件里的 version 行；取不到时为 unknown，好让问题可见）。 */
  public String version() {
    return version;
  }

  private static String read() {
    try (InputStream in = new ClassPathResource(RESOURCE_PATH).getInputStream()) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      // 不抛：知识库缺失不该让整个服务起不来；但也不装正常 —— version 会变成 unknown，
      // 由状态接口暴露出来（问题可见优于静默降级）。
      return "";
    }
  }

  /**
   * 常驻部分：被 {@link #RESIDENT_MARKER} 标记的章节 + 全部章节索引。
   *
   * <p>为什么不再把整本知识库塞进系统消息：扫描服务的 LLM 网关按「单条消息 ≤ 8000 字符」
   * 校验（internal_copilot.MAX_MESSAGE_CHARS），而系统消息 = 固定提示 + 知识库 + 工具协议。
   * 知识库长到 6436 字符时已经贴顶：再加一条规则就实测 HTTP 400「第 1 条消息过长」——
   * 助手直接不可用，而且报错离「知识库写胖了」这个真因很远。现在常驻只留硬规则与最容易
   * 答错的平台口径，其余章节由模型用 knowledge.read 按需取。
   */
  public String brief() {
    return brief;
  }

  /** 全部章节：键 = 标题（去掉 # 与常驻标记），值 = 标题行 + 正文。 */
  public Map<String, String> sections() {
    return sections;
  }

  /**
   * 按标题取一节正文：支持完整标题、编号（如 {@code 5.4}）与标题子串。
   *
   * @return 正文（含标题行）；找不到时返回空串，由调用方给出可用章节清单
   */
  public String section(String key) {
    if (key == null || key.isBlank()) {
      return "";
    }
    String wanted = key.strip().replaceFirst("^#{2,3}\\s*", "").strip();
    for (Map.Entry<String, String> entry : sections.entrySet()) {
      String title = entry.getKey();
      String number = title.split("\\s+")[0];
      if (title.equals(wanted) || title.contains(wanted)
          || number.equals(wanted) || number.replace(".", "").equals(wanted)) {
        return clipSection(stripMarker(entry.getValue()));
      }
    }
    return "";
  }

  private static String stripMarker(String value) {
    return value.startsWith(RESIDENT_MARKER)
        ? value.substring(RESIDENT_MARKER.length()).strip()
        : value;
  }

  private static String clipSection(String body) {
    return body.length() <= MAX_SECTION_CHARS
        ? body
        : body.substring(0, MAX_SECTION_CHARS) + "\n…（本节已截断）";
  }

  /**
   * 切章节：按 {@code ##} / {@code ###} 标题切，标题行尾的常驻标记决定它是否随每条请求下发。
   *
   * <p>为什么三级标题也算独立章节：5.1–5.4 加起来体量很大，但 5.4「读结果的三条硬规矩」
   * 是必须常驻的小节——若只能整节（§5）常驻，要么挤爆预算，要么把硬规矩丢掉。
   */
  private static Map<String, String> parseSections(String raw) {
    Map<String, String> result = new LinkedHashMap<>();
    String heading = null;
    boolean resident = false;
    StringBuilder body = new StringBuilder();
    for (String line : raw.split("\n")) {
      String trimmed = line.strip();
      if (trimmed.startsWith("## ") || trimmed.startsWith("### ")) {
        collect(result, heading, resident, body);
        resident = trimmed.endsWith(RESIDENT_MARKER);
        heading = resident
            ? trimmed.substring(0, trimmed.length() - RESIDENT_MARKER.length()).strip()
            : trimmed;
        body.setLength(0);
      } else if (heading != null) {
        body.append(line).append('\n');
      }
    }
    collect(result, heading, resident, body);
    return result;
  }

  private static void collect(
      Map<String, String> result, String heading, boolean resident, StringBuilder body) {
    if (heading == null) {
      return;
    }
    String key = heading.replaceFirst("^#{2,3}\\s*", "").strip();
    result.put(key, (resident ? RESIDENT_MARKER : "") + heading + "\n" + body.toString().strip());
  }

  /** 常驻章节全文 + 其它章节的索引（索引只列可按需取的章，避免重复占位）。 */
  private static String buildBrief(Map<String, String> sections) {
    StringBuilder resident = new StringBuilder();
    StringBuilder index = new StringBuilder();
    for (Map.Entry<String, String> entry : sections.entrySet()) {
      String value = entry.getValue();
      if (value.startsWith(RESIDENT_MARKER)) {
        resident.append(stripMarker(value)).append("\n\n");
      } else {
        index.append("- ").append(entry.getKey()).append('\n');
      }
    }
    return resident + INDEX_TITLE + "\n" + index;
  }

  private static String parseVersion(String raw) {
    for (String line : raw.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.startsWith(VERSION_PREFIX)) {
        return trimmed.substring(VERSION_PREFIX.length()).trim();
      }
    }
    return "unknown";
  }
}

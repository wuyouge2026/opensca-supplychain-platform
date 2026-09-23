package com.opensca.api.ai;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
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

  private final String text;
  private final String version;
  private final boolean truncated;

  public CopilotKnowledge() {
    String raw = read();
    this.version = parseVersion(raw);
    this.truncated = raw.length() > MAX_CHARS;
    this.text = this.truncated ? raw.substring(0, MAX_CHARS) : raw;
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

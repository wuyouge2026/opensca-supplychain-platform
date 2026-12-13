package com.opensca.api.ai;

import com.opensca.api.security.AdminGuard;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Copilot 知识库管理（仅 ADMIN）。
 *
 * <p>为什么只给 ADMIN：知识库直接进入每次对话的 system 消息，改它等于改助手的
 * 行为边界——这比改配置更敏感（可以对所有用户的回答施加影响）。
 *
 * <p>保存校验在 {@link CopilotKnowledge#save(String)} 里：内容变更必须同时改
 * version 行，否则拒绝——保证「回答是按哪一版口径给出的」永远可归因。
 */
@RestController
@RequestMapping("/api/system/copilot-knowledge")
public class CopilotKnowledgeController {

  private final CopilotKnowledge knowledge;

  public CopilotKnowledgeController(CopilotKnowledge knowledge) {
    this.knowledge = knowledge;
  }

  /** 读取当前生效的知识库（正文 + 版本 + 来源 + 上限）。 */
  @GetMapping
  public Map<String, Object> read() {
    AdminGuard.requireAdmin();
    Map<String, String> current = knowledge.current();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("content", current.get("content"));
    body.put("version", current.get("version"));
    body.put("source", current.get("source"));
    body.put("updatedAt", current.get("updatedAt"));
    body.put("maxChars", CopilotKnowledge.MAX_CHARS);
    return body;
  }

  /** 保存在线编辑版（版本号从正文的 version: 行解析）。 */
  @PutMapping
  public Map<String, Object> save(@RequestBody SaveRequest request) {
    AdminGuard.requireAdmin();
    Map<String, String> saved = knowledge.save(request == null ? null : request.content());
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("content", saved.get("content"));
    body.put("version", saved.get("version"));
    body.put("source", saved.get("source"));
    body.put("updatedAt", saved.get("updatedAt"));
    body.put("saved", true);
    return body;
  }

  /** 恢复打包默认（删除在线编辑版）。 */
  @PostMapping("/restore")
  public Map<String, Object> restore() {
    AdminGuard.requireAdmin();
    Map<String, String> current = knowledge.restoreDefault();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("version", current.get("version"));
    body.put("source", current.get("source"));
    body.put("restored", true);
    return body;
  }

  /** 请求体：只收正文，版本号在正文里（避免两个版本来源不一致）。 */
  public record SaveRequest(String content) {}
}

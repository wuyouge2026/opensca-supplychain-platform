package com.opensca.api.ai;

import com.opensca.api.security.AdminGuard;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * Copilot 技能管理端点（渐进式披露）。
 *
 * <p>权限口径与 {@code CopilotKnowledgeController} 一致：
 * <ul>
 *   <li>读（列表 / 详情 / 附件 / 统计）：只要求登录（{@code AuthInterceptor} 保证）——
 *       技能是教学内容，所有会话都通过 {@code skill} 工具读它，管理页读它不构成越权；</li>
 *   <li>写（创建 / 更新 / 删除）：仅 ADMIN（{@link AdminGuard#requireAdmin()}）——
 *       SKILL.md 正文会进入模型的工具回灌（进而影响回答），写它等于改助手的行为边界；</li>
 *   <li>写操作全部写审计（{@code COPILOT_SKILL_CREATED/UPDATED/DELETED}，见
 *       {@link CopilotSkillService}）。</li>
 * </ul>
 *
 * <p>路径穿越守卫在 {@link CopilotSkillService#readFile}：附件路径必须落在技能目录内，
 * 违规是可读的 400（{@code IllegalArgumentException} → 全局处理器）。
 */
@RestController
@RequestMapping("/api/ai/copilot/skills")
public class CopilotSkillController {

  private final CopilotSkillService skills;
  private final CopilotSkillStats stats;

  public CopilotSkillController(CopilotSkillService skills, CopilotSkillStats stats) {
    this.skills = skills;
    this.stats = stats;
  }

  /** 技能摘要列表（含文件/脚本计数与 updatedAt；目录缺失时自动部署出厂技能）。 */
  @GetMapping
  public Map<String, Object> list() {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("items", skills.list());
    return body;
  }

  /** 完整技能包（manifest + SKILL.md 全文 + 分节 + 文件清单）——管理页与 skill 工具同源。 */
  @GetMapping("/{name}")
  public Map<String, Object> get(@PathVariable("name") String name) {
    return skills.get(name);
  }

  /**
   * 读取技能附件（脚本 / 参考资料共用；前端排障面板直接展示文本内容）。
   *
   * @return 200 + 原始字节；路径穿越 → 400；文件不存在 → 404
   */
  @GetMapping("/{name}/files/{*path}")
  public ResponseEntity<byte[]> readFile(
      @PathVariable("name") String name,
      @PathVariable("path") String path) {
    // Spring 的 {*path} 捕获带前导斜杠；服务端守卫按相对路径处理，先剥掉
    String relative = path == null ? "" : path.replaceFirst("^/", "");
    byte[] content = skills.readFile(name, relative);
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_OCTET_STREAM)
        .body(content);
  }

  /** 技能使用统计（前端技能页渲染热度与健康度；表缺失返回空列表）。 */
  @GetMapping("/stats")
  public Map<String, Object> stats() {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("items", stats.list());
    return body;
  }

  /** 创建技能（JSON 形态：SKILL.md 文本 + 附件文本；管理页编辑器用）。 */
  @PostMapping
  public Map<String, Object> create(@RequestBody CreateSkillRequest request) {
    AdminGuard.requireAdmin();
    requireSkillPayload(request);
    return skills.create(request.name(), request.skillMd(), files(request));
  }

  /**
   * 创建技能（multipart 形态：SKILL.md 必传，附件可选；管理页上传用）。
   *
   * <p>附件文件名即相对路径（如 {@code scripts/check.py} / {@code refs/baseline.md}）；
   * SKILL.md 的 front matter name 必须与请求的 {@code name} 一致（服务端校验）。
   */
  @PostMapping(value = "/multipart", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  public Map<String, Object> createMultipart(
      @RequestPart("SKILL.md") MultipartFile skillMd,
      @RequestPart(name = "files", required = false) MultipartFile[] files) {
    AdminGuard.requireAdmin();
    return skills.create(multipartName(skillMd, files), multipartSkillMd(skillMd),
        multipartFiles(files));
  }

  /** 更新技能（覆盖 SKILL.md 与附件；先全部校验再落盘）。 */
  @PutMapping("/{name}")
  public Map<String, Object> update(
      @PathVariable("name") String name,
      @RequestBody CreateSkillRequest request) {
    AdminGuard.requireAdmin();
    requireSkillPayload(request);
    return skills.update(name, request.skillMd(), files(request));
  }

  /** 删除技能（目录整体移除；脚本随目录消失；审计留痕）。 */
  @DeleteMapping("/{name}")
  public Map<String, Object> delete(@PathVariable("name") String name) {
    AdminGuard.requireAdmin();
    return skills.delete(name);
  }

  // ── 请求装配 ─────────────────────────────────────────────────────────

  /** JSON 请求体：name + skillMd + 可选附件（path + UTF-8 文本 content）。 */
  public record CreateSkillRequest(String name, String skillMd, List<Map<String, String>> files) {}

  private static void requireSkillPayload(CreateSkillRequest request) {
    if (request == null || request.name() == null || request.name().isBlank()) {
      throw new IllegalArgumentException("缺少技能名 name");
    }
    if (request.skillMd() == null || request.skillMd().isBlank()) {
      throw new IllegalArgumentException("缺少 SKILL.md 内容");
    }
  }

  private static List<Map<String, String>> files(CreateSkillRequest request) {
    return request.files() == null ? List.of() : request.files();
  }

  /** multipart 的技能名：front matter 是唯一真相（服务端 create 里校验一致性）；目录名暂取占位。 */
  private static String multipartName(MultipartFile skillMd, MultipartFile[] files) {
    // 服务端 create/update 都要求 front matter.name 与目录名一致；上传形态里目录名
    // 由 front matter 推导（MultipartFile 上没有目录概念），先按文件名占位再由服务端校验
    String skillMdText = multipartSkillMd(skillMd);
    String name = CopilotSkillService.parseNameOnly(skillMdText);
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("SKILL.md 缺少 front matter name，无法确定技能名");
    }
    return name;
  }

  private static String multipartSkillMd(MultipartFile skillMd) {
    try {
      return new String(skillMd.getBytes(), StandardCharsets.UTF_8);
    } catch (java.io.IOException e) {
      throw new IllegalArgumentException("SKILL.md 读取失败");
    }
  }

  private static List<Map<String, String>> multipartFiles(MultipartFile[] files) {
    List<Map<String, String>> result = new ArrayList<>();
    if (files != null) {
      for (MultipartFile file : files) {
        if (file == null || file.getOriginalFilename() == null || file.getOriginalFilename().isBlank()) {
          continue;
        }
        try {
          result.add(Map.of(
              "path", file.getOriginalFilename(),
              "content", new String(file.getBytes(), StandardCharsets.UTF_8)));
        } catch (java.io.IOException e) {
          throw new IllegalArgumentException("附件读取失败: " + file.getOriginalFilename());
        }
      }
    }
    return result;
  }
}

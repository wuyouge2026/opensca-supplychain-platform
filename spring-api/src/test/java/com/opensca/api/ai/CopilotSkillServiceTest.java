package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 技能服务（目录存储 + 列表/读取/CRUD + 首次部署四个出厂技能）的契约。
 *
 * <p>锁定：
 * <ul>
 *   <li>目录即真相源：目录里没有的技能一律 NotFound（不缓存陈旧清单）；</li>
 *   <li>读取附件的路径穿越守卫（canonical path 必须落在技能目录内，否则可读拒绝）；</li>
 *   <li>CRUD 写审计 COPILOT_SKILL_CREATED/UPDATED/DELETED（仅 ADMIN 的守卫在控制器）；</li>
 *   <li>出厂技能部署零配置：目录缺失的技能在首次访问时自动落盘，已存在的不覆盖。</li>
 * </ul>
 */
class CopilotSkillServiceTest {

  @TempDir
  Path root;

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private CopilotSkillService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    service = new CopilotSkillService(root.toString(), jdbcTemplate, auditService);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  private Path writeSkill(String name, String body) throws IOException {
    Path dir = root.resolve(name);
    Files.createDirectories(dir);
    Files.writeString(dir.resolve("SKILL.md"), body, StandardCharsets.UTF_8);
    return dir;
  }

  private static final String MINIMAL_MD = """
      ---
      name: demo-skill
      description: 演示技能
      ---
      ## 步骤
      做事。
      """;

  /** list() 会触发出厂技能自动部署；断言清单时把它过滤掉（只看测试自建的技能）。 */
  private static List<String> testNames(List<Map<String, Object>> items) {
    List<String> defaults = List.of("platform-operations", "dengbao-baseline-guide",
        "license-compliance-playbook", "finding-triage-playbook");
    return items.stream()
        .map(item -> String.valueOf(item.get("name")))
        .filter(name -> !defaults.contains(name))
        .toList();
  }

  @Test
  void 列表_按名称排序并带文件脚本计数() throws Exception {
    writeSkill("b-skill", MINIMAL_MD.replace("demo-skill", "b-skill"));
    writeSkill("a-skill", MINIMAL_MD.replace("demo-skill", "a-skill"));
    Path dir = root.resolve("b-skill");
    Files.createDirectories(dir.resolve("scripts"));
    Files.writeString(dir.resolve("scripts/run.py"), "print(1)");

    List<Map<String, Object>> items = service.list();

    assertThat(testNames(items)).containsExactly("a-skill", "b-skill");
    Map<String, Object> b = items.stream()
        .filter(item -> "b-skill".equals(item.get("name"))).findFirst().orElseThrow();
    assertThat(b.get("fileCount")).isEqualTo(1);
    assertThat(b.get("scriptCount")).isEqualTo(1);
  }

  @Test
  void 列表_损坏技能不阻塞整页并标记invalid() throws Exception {
    writeSkill("good-skill", MINIMAL_MD.replace("demo-skill", "good-skill"));
    writeSkill("bad-skill", "---\nname: bad-skill\n---\n缺少 description");
    // 与技能无关的散落文件：不是技能，直接忽略
    Files.writeString(root.resolve("stray.txt"), "x");

    List<Map<String, Object>> items = service.list();

    assertThat(testNames(items)).containsExactly("bad-skill", "good-skill");
    Map<String, Object> bad = items.stream()
        .filter(item -> "bad-skill".equals(item.get("name"))).findFirst().orElseThrow();
    Map<String, Object> good = items.stream()
        .filter(item -> "good-skill".equals(item.get("name"))).findFirst().orElseThrow();
    assertThat(bad.get("valid")).isEqualTo(false);
    assertThat(good.get("valid")).isEqualTo(true);
    assertThat(bad.get("error")).as("损坏技能要给出一眼可读的原因").toString()
        .contains("description");
  }

  @Test
  void 读取_返回完整包并包含正文与文件清单() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);
    Files.createDirectories(root.resolve("demo-skill").resolve("refs"));
    Files.writeString(root.resolve("demo-skill").resolve("refs/guide.md"), "# 指南");

    Map<String, Object> full = service.get("demo-skill");

    assertThat(full.get("name")).isEqualTo("demo-skill");
    assertThat(full.get("body")).isEqualTo("## 步骤\n做事。");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> files = (List<Map<String, Object>>) full.get("files");
    assertThat(files).extracting(row -> row.get("path")).containsExactly("refs/guide.md");
  }

  @Test
  void 读取_不存在或名字非法时被拒绝() {
    // 目录名合法但不存在：404 语义
    assertThatThrownBy(() -> service.get("no-such-skill-here"))
        .isInstanceOf(com.opensca.api.common.NotFoundException.class);
    // 名字本身不合法（含中文）：可读 400 语义
    assertThatThrownBy(() -> service.get("不存在目录"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("技能名");
  }

  @Test
  void 附件_正常路径可读_中文文件名可读() throws Exception {
    Path dir = root.resolve("demo-skill");
    Files.createDirectories(dir.resolve("refs"));
    Files.writeString(dir.resolve("refs/基线说明.md"), "# 中文文件名内容", StandardCharsets.UTF_8);
    writeSkill("demo-skill", MINIMAL_MD);

    byte[] content = service.readFile("demo-skill", "refs/基线说明.md");

    assertThat(new String(content, StandardCharsets.UTF_8)).contains("中文文件名内容");
  }

  @Test
  void 附件_路径穿越被拒绝且错误可读() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);
    // 放一个受害者文件在技能目录外，穿越成功就等于读到它
    Path outside = root.resolve("secret.txt");
    Files.writeString(outside, "机密");

    assertThatThrownBy(() -> service.readFile("demo-skill", "../secret.txt"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
    assertThatThrownBy(() -> service.readFile("demo-skill", "..\\secret.txt"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
    // 绝对路径同样拒绝
    assertThatThrownBy(() -> service.readFile("demo-skill", outside.toString()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
    // 符号链接指向外部：canonical path 校验必须兜住。
    // Windows 上创建符号链接需要开发者模式/管理员特权；系统不允许时跳过该子断言
    try {
      Path link = root.resolve("demo-skill").resolve("refs");
      Files.createDirectories(link);
      Path victim = root.resolve("victim.txt");
      Files.writeString(victim, "机密");
      Files.createSymbolicLink(link.resolve("innocent.md"), victim.toAbsolutePath());
      assertThatThrownBy(() -> service.readFile("demo-skill", "refs/innocent.md"))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("路径不合法");
    } catch (IOException | UnsupportedOperationException expected) {
      // 环境不允许创建符号链接：canonical 防线由实现保证，本环境跳过
    }
  }

  @Test
  void 附件_文件不存在返回NotFound() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);

    assertThatThrownBy(() -> service.readFile("demo-skill", "refs/missing.md"))
        .isInstanceOf(com.opensca.api.common.NotFoundException.class);
  }

  // ── CRUD ─────────────────────────────────────────────────────────────

  @Test
  void 创建_写入SKILL_MD与附件并写审计() throws Exception {
    Map<String, Object> result = service.create("new-skill",
        "---\nname: new-skill\ndescription: 新技能\n---\n## 用法\n直接用。",
        List.of(Map.of("path", "scripts/run.py", "content", "print('hi')")));

    assertThat(result.get("name")).isEqualTo("new-skill");
    Path dir = root.resolve("new-skill");
    assertThat(Files.readString(dir.resolve("SKILL.md"), StandardCharsets.UTF_8))
        .contains("description: 新技能");
    assertThat(Files.readString(dir.resolve("scripts/run.py"), StandardCharsets.UTF_8))
        .isEqualTo("print('hi')");
    ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
    verify(auditService).record(anyString(), action.capture(), eq("copilot_skill"),
        eq("new-skill"), any());
    assertThat(action.getValue()).isEqualTo("COPILOT_SKILL_CREATED");
  }

  @Test
  void 创建_SKILL_MD与name键不一致时拒绝() {
    assertThatThrownBy(() -> service.create("other-name",
        "---\nname: new-skill\ndescription: 新技能\n---\n正文", List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("name");
  }

  @Test
  void 创建_已存在同名技能时拒绝() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);

    assertThatThrownBy(() -> service.create("demo-skill",
        "---\nname: demo-skill\ndescription: 另一份\n---\n正文", List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("已存在");
  }

  @Test
  void 创建_附件路径穿越或绝对路径拒绝() {
    assertThatThrownBy(() -> service.create("new-skill",
        "---\nname: new-skill\ndescription: 新技能\n---\n正文",
        List.of(Map.of("path", "../evil.py", "content", "x"))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
    assertThatThrownBy(() -> service.create("new-skill",
        "---\nname: new-skill\ndescription: 新技能\n---\n正文",
        List.of(Map.of("path", "scripts/../evil.py", "content", "x"))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
  }

  @Test
  void 更新_覆盖SKILL_MD并写审计() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);

    Map<String, Object> result = service.update("demo-skill",
        "---\nname: demo-skill\ndescription: 改过的描述\n---\n## 新步骤\n新正文。",
        List.of());

    assertThat(result.get("name")).isEqualTo("demo-skill");
    assertThat(Files.readString(root.resolve("demo-skill").resolve("SKILL.md"),
            StandardCharsets.UTF_8))
        .contains("改过的描述");
    verify(auditService).record(anyString(), eq("COPILOT_SKILL_UPDATED"),
        eq("copilot_skill"), eq("demo-skill"), any());
  }

  @Test
  void 更新_不存在的技能抛NotFound() {
    assertThatThrownBy(() -> service.update("missing-skill",
        "---\nname: missing-skill\ndescription: x\n---\n正文", List.of()))
        .isInstanceOf(com.opensca.api.common.NotFoundException.class);
  }

  @Test
  void 更新_附件路径非法时整包拒绝_不产生半成品() throws Exception {
    writeSkill("demo-skill", MINIMAL_MD);

    assertThatThrownBy(() -> service.update("demo-skill",
        "---\nname: demo-skill\ndescription: 新描述\n---\n正文",
        List.of(Map.of("path", "../evil.py", "content", "x"))))
        .isInstanceOf(IllegalArgumentException.class);
    // SKILL.md 必须未被覆盖（先全部校验，再落盘）
    assertThat(Files.readString(root.resolve("demo-skill").resolve("SKILL.md"),
            StandardCharsets.UTF_8)).contains("演示技能");
  }

  @Test
  void 删除_移除目录并写审计() throws Exception {
    Path dir = writeSkill("demo-skill", MINIMAL_MD);
    Files.createDirectories(dir.resolve("scripts"));
    Files.writeString(dir.resolve("scripts/a.py"), "x");

    Map<String, Object> result = service.delete("demo-skill");

    assertThat(result.get("deleted")).isEqualTo(true);
    assertThat(Files.notExists(root.resolve("demo-skill")))
        .as("技能目录整体移除（脚本随目录一起消失）").isTrue();
    verify(auditService).record(anyString(), eq("COPILOT_SKILL_DELETED"),
        eq("copilot_skill"), eq("demo-skill"), any());
  }

  @Test
  void 删除_不存在时抛NotFound() {
    assertThatThrownBy(() -> service.delete("missing-skill"))
        .isInstanceOf(com.opensca.api.common.NotFoundException.class);
  }

  // ── 出厂技能部署 ─────────────────────────────────────────────────────

  @Test
  void 出厂技能_目录缺失时自动部署_已存在时不覆盖() throws Exception {
    service.ensureDefaultSkillsDeployed();

    // 四个出厂技能全部落盘，且 SKILL.md 的 name 与目录名一致
    for (String name : List.of("platform-operations", "dengbao-baseline-guide",
        "license-compliance-playbook", "finding-triage-playbook")) {
      Path dir = root.resolve(name);
      String md = Files.readString(dir.resolve("SKILL.md"), StandardCharsets.UTF_8);
      assertThat(md).as(name + " 的 SKILL.md 应已落盘").isNotBlank();
      assertThat(md).contains("name: " + name);
    }

    // 修改一个已部署技能再重新部署：不得被出厂内容覆盖（部署只在缺失时生效）
    Files.writeString(root.resolve("platform-operations").resolve("SKILL.md"),
        "---\nname: platform-operations\ndescription: 用户改过\n---\n正文",
        StandardCharsets.UTF_8);
    service.ensureDefaultSkillsDeployed();
    assertThat(Files.readString(root.resolve("platform-operations").resolve("SKILL.md"),
            StandardCharsets.UTF_8)).contains("用户改过");
  }

  @Test
  void 出厂技能_每个都通过技能包校验且不超过6KB() throws Exception {
    service.ensureDefaultSkillsDeployed();

    for (String name : List.of("platform-operations", "dengbao-baseline-guide",
        "license-compliance-playbook", "finding-triage-playbook")) {
      CopilotSkillPackage pkg = CopilotSkillPackage.parse(
          root.resolve(name),
          Files.readString(root.resolve(name).resolve("SKILL.md"), StandardCharsets.UTF_8));
      assertThat(pkg.name()).isEqualTo(name);
      assertThat(pkg.description().length()).isLessThanOrEqualTo(200);
      assertThat(pkg.raw().getBytes(StandardCharsets.UTF_8).length)
          .as(name + " 的 SKILL.md 必须 ≤6KB")
          .isLessThanOrEqualTo(6 * 1024);
    }
  }

  // ── 名字守卫 ─────────────────────────────────────────────────────────

  @Test
  void 技能名URL段校验_拒绝穿越与非小写规范名() {
    assertThatThrownBy(() -> CopilotSkillService.requireSkillName("../x"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("技能名");
    assertThatThrownBy(() -> CopilotSkillService.requireSkillName("Bad_Name"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("技能名");
    assertThatThrownBy(() -> CopilotSkillService.requireSkillName(null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("技能名");
  }
}

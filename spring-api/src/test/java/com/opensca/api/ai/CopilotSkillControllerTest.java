package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantContext;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.multipart.MultipartFile;

/**
 * 技能管理端点的契约（列表 / 读取 / 附件 / CRUD / 统计）。
 *
 * <p>权限口径与 {@code CopilotKnowledgeController} 一致：CRUD 仅 ADMIN
 * （{@code AdminGuard.requireAdmin()}），读接口只要求登录；无 Spring 上下文，
 * 直接构造控制器验证委托与守卫。
 */
class CopilotSkillControllerTest {

  @TempDir
  java.nio.file.Path root;

  private CopilotSkillService skillService;
  private CopilotSkillStats stats;
  private CopilotSkillController controller;

  @BeforeEach
  void setUp() {
    skillService = new CopilotSkillService(root.toString(),
        mock(JdbcTemplate.class), mock(AuditService.class));
    stats = mock(CopilotSkillStats.class);
    controller = new CopilotSkillController(skillService, stats);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 列表_返回items与出厂技能() {
    Map<String, Object> body = controller.list();

    assertThat(body).containsKey("items");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
    assertThat(items).extracting(item -> item.get("name"))
        .contains("platform-operations", "finding-triage-playbook");
  }

  @Test
  void 详情_完整包() {
    Map<String, Object> full = controller.get("platform-operations");

    assertThat(full.get("name")).isEqualTo("platform-operations");
    assertThat(full.get("skillMd")).isNotNull();
    assertThat(full.get("sections")).isInstanceOf(List.class);
  }

  @Test
  void 附件_中文路径可读_内容正确() throws Exception {
    java.nio.file.Path dir = root.resolve("platform-operations");
    java.nio.file.Files.createDirectories(dir.resolve("refs"));
    java.nio.file.Files.writeString(dir.resolve("refs/基线.md"), "# 中文内容",
        StandardCharsets.UTF_8);

    var response = controller.readFile("platform-operations", "/refs/基线.md");

    assertThat(response.getStatusCode().value()).isEqualTo(200);
    assertThat(new String((byte[]) response.getBody(), StandardCharsets.UTF_8))
        .contains("中文内容");
  }

  @Test
  void 附件_路径穿越返回400() {
    assertThatThrownBy(() -> controller.readFile("platform-operations", "/../escape.md"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("路径不合法");
  }

  @Test
  void 创建_非ADMIN被拒绝() {
    TenantContext.set(new AuthService.SessionUser(2L, "user", "User", "USER", 0L, 1L));

    assertThatThrownBy(() -> controller.create(
        new CopilotSkillController.CreateSkillRequest(
            "new-skill",
            "---\nname: new-skill\ndescription: 描述\n---\n正文",
            List.of())))
        .isInstanceOf(ForbiddenException.class);
  }

  @Test
  void 创建_ADMIN可创建_走multipart辅助方法() throws Exception {
    MultipartFile skillMd = mock(MultipartFile.class);
    when(skillMd.getBytes()).thenReturn(
        "---\nname: from-upload\ndescription: 上传技能\n---\n## 用法\n内容。"
            .getBytes(StandardCharsets.UTF_8));
    when(skillMd.getOriginalFilename()).thenReturn("SKILL.md");

    Map<String, Object> result = controller.createMultipart(skillMd, new MultipartFile[0]);

    assertThat(result.get("name")).isEqualTo("from-upload");
    assertThat(java.nio.file.Files.readString(
        root.resolve("from-upload").resolve("SKILL.md"), StandardCharsets.UTF_8))
        .contains("description: 上传技能");
  }

  @Test
  void 更新与删除_委托服务层并要求ADMIN() throws Exception {
    // update/delete 不触发出厂部署（部署只在 list/get 的读路径）：先创建一个可更新的技能
    skillService.create("updatable-skill",
        "---\nname: updatable-skill\ndescription: 待更新\n---\n正文", List.of());

    Map<String, Object> updated = controller.update("updatable-skill",
        new CopilotSkillController.CreateSkillRequest("updatable-skill",
            "---\nname: updatable-skill\ndescription: 改过\n---\n正文", List.of()));
    assertThat(updated.get("name")).isEqualTo("updatable-skill");

    Map<String, Object> deleted = controller.delete("updatable-skill");
    assertThat(deleted.get("deleted")).isEqualTo(true);
  }

  @Test
  void 统计_包装items() {
    when(stats.list()).thenReturn(List.of(
        Map.of("name", "a", "total", 3L, "success", 3L, "failed", 0L)));

    Map<String, Object> body = controller.stats();

    assertThat((List<?>) body.get("items")).hasSize(1);
    org.mockito.Mockito.verify(stats).list();
  }

  @Test
  void 列表_非ADMIN也可读_登录即可() {
    TenantContext.set(new AuthService.SessionUser(2L, "user", "User", "USER", 0L, 1L));

    assertThat(controller.list()).containsKey("items");
    assertThat(controller.get("platform-operations")).containsKey("name");
  }
}

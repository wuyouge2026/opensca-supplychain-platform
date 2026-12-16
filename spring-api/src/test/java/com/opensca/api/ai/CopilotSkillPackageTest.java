package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 技能包解析（SKILL.md front matter + 正文分节 + 文件清单）的契约。
 *
 * <p>技能目录形态（CyberStrikeAI 渐进式披露的适配版）：每个技能一个子目录，
 * {@code SKILL.md} 用 YAML front matter 声明 {@code name} 与 {@code description}
 *（**恰好两个键**，多一个都拒绝——多余键意味着技能作者想注入提示词结构），
 * 正文按 {@code ## } 标题分节（供目录截断预览），可选 {@code scripts/} 与 {@code refs/}。
 */
class CopilotSkillPackageTest {

  private static final String VALID_SKILL_MD = """
      ---
      name: finding-triage-playbook
      description: 风险研判口径：CONFIRMED 不等于已修复，复测通过才关闭
      ---

      # 风险研判

      ## 第一步：核对状态

      CONFIRMED 只表示人工确认过风险存在，不代表已经修复。

      ## 第二步：发起复测

      复测通过后才允许关闭。
      """;

  @TempDir
  Path dir;

  @Test
  void 解析_合法技能包_frontMatter与分节与文件清单() throws Exception {
    Files.writeString(dir.resolve("SKILL.md"), VALID_SKILL_MD, StandardCharsets.UTF_8);
    Files.createDirectories(dir.resolve("scripts"));
    Files.createDirectories(dir.resolve("refs"));
    Files.writeString(dir.resolve("scripts/check.ps1"), "Write-Output ok");
    Files.writeString(dir.resolve("refs/baseline.md"), "# 基线");
    Files.writeString(dir.resolve("README.txt"), "根目录杂项文件");

    CopilotSkillPackage pkg = CopilotSkillPackage.parse(dir, VALID_SKILL_MD);

    assertThat(pkg.name()).isEqualTo("finding-triage-playbook");
    assertThat(pkg.description())
        .isEqualTo("风险研判口径：CONFIRMED 不等于已修复，复测通过才关闭");
    assertThat(pkg.body()).contains("# 风险研判").doesNotContain("name:");
    assertThat(pkg.sections()).hasSize(2);
    assertThat(pkg.sections().get(0).title()).isEqualTo("第一步：核对状态");
    assertThat(pkg.sections().get(0).text()).contains("CONFIRMED 只表示人工确认过");
    // 文件清单：SKILL.md 之外的相对路径 + 大小；scripts/ 下的必须被标记为脚本
    assertThat(pkg.files()).extracting(CopilotSkillPackage.FileEntry::path)
        .containsExactlyInAnyOrder("scripts/check.ps1", "refs/baseline.md", "README.txt");
    CopilotSkillPackage.FileEntry script = pkg.files().stream()
        .filter(f -> f.path().equals("scripts/check.ps1")).findFirst().orElseThrow();
    assertThat(script.script()).isTrue();
    assertThat(script.size()).isEqualTo("Write-Output ok".getBytes(StandardCharsets.UTF_8).length);
    CopilotSkillPackage.FileEntry ref = pkg.files().stream()
        .filter(f -> f.path().equals("refs/baseline.md")).findFirst().orElseThrow();
    assertThat(ref.script()).isFalse();
  }

  @Test
  void 解析_未知front_matter键被拒绝且列出键名() {
    String illegal = """
        ---
        name: some-skill
        description: 合法描述
        allowed-tools: bash, python
        ---
        正文
        """;

    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, illegal))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("allowed-tools")
        .hasMessageContaining("只允许 name 与 description");
  }

  @Test
  void 解析_名字不符合a_z0_9连字符规范被拒绝() {
    String illegal = """
        ---
        name: Some_Skill
        description: 合法描述
        ---
        正文
        """;

    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, illegal))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("name");
  }

  @Test
  void 解析_描述超过200字符被拒绝() {
    String illegal = "---\nname: some-skill\ndescription: " + "长".repeat(201) + "\n---\n正文";

    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, illegal))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("200");
  }

  @Test
  void 解析_超过200KB的正文被拒绝() {
    String huge = "---\nname: some-skill\ndescription: ok\n---\n" + "字".repeat(110_000);

    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, huge))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("200KB");
  }

  @Test
  void 解析_缺少name或description被拒绝() {
    String noName = "---\ndescription: 合法描述\n---\n正文";
    String noDesc = "---\nname: some-skill\n---\n正文";

    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, noName))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("name");
    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, noDesc))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("description");
  }

  @Test
  void 解析_空正文或front_matter缺失被拒绝() {
    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("SKILL.md");
    assertThatThrownBy(() -> CopilotSkillPackage.parse(dir, "没有 front matter 的正文"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("front matter");
  }
}

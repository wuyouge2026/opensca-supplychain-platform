package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * 风险标题清洗。
 *
 * <p>回归背景：扫描器把整段描述当标题，OSV-Scanner 尤其明显——标题里是多行 Markdown
 * （`### Impact`、空行、正文），列表页渲染成一大段无法扫读的文本。这里只收敛展示标题，
 * 完整原文仍进 raw_json。
 */
class FindingTitleNormalizeTest {

  @Test
  void 多行Markdown只取首个有意义的行() {
    String raw = "### Impact\n\nThe `_.unset` functions are vulnerable...\n\n### Patches\nUpgrade.";
    assertThat(FindingService.normalizeTitle(raw)).isEqualTo("Impact");
  }

  @Test
  void 去掉列表与引用记号并压缩空白() {
    assertThat(FindingService.normalizeTitle("-   ReDoS   in   is-url  ")).isEqualTo("ReDoS in is-url");
    assertThat(FindingService.normalizeTitle("> 引用块内容")).isEqualTo("引用块内容");
  }

  @Test
  void 空行开头的描述也能取到正文() {
    assertThat(FindingService.normalizeTitle("\n\n  真实标题在这里  \n后续正文")).isEqualTo("真实标题在这里");
  }

  @Test
  void 全空白或空值返回空串() {
    assertThat(FindingService.normalizeTitle("")).isEmpty();
    assertThat(FindingService.normalizeTitle("   \n\t\n")).isEmpty();
    assertThat(FindingService.normalizeTitle(null)).isEmpty();
  }

  @Test
  void 只有Markdown记号时继续找下一行() {
    assertThat(FindingService.normalizeTitle("#\n##\n真正的标题")).isEqualTo("真正的标题");
  }
}

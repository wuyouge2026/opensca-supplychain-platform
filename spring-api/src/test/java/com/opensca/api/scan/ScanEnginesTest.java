package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * 引擎勾选契约（2026-12-14）：缺省不变、空拒绝、未知名拒绝并列合法值。
 *
 * <p>纯 JUnit + AssertJ，不起 Spring 上下文：这是纯函数校验，起上下文只会变慢。
 */
class ScanEnginesTest {

  @Test
  void nullMeansUnspecifiedAndStaysNull() {
    // 关键：null 透传，绝不能替换成"全量列表"——service/controller 都靠 null 判断"未指定"
    assertThat(ScanEngines.normalize(null)).isNull();
  }

  @Test
  void legalListIsKeptInOrder() {
    assertThat(ScanEngines.normalize(List.of("trivy", "semgrep")))
        .containsExactly("trivy", "semgrep");
  }

  @Test
  void commaSeparatedSingleValueIsSplit() {
    // 兼容单值里带逗号的写法（multipart/JSON 两种入参都走这里）
    assertThat(ScanEngines.normalize(List.of("trivy, semgrep")))
        .containsExactly("trivy", "semgrep");
  }

  @Test
  void blanksDroppedAndDuplicatesRemoved() {
    assertThat(ScanEngines.normalize(List.of(" trivy ", "", "trivy", "zizmor")))
        .containsExactly("trivy", "zizmor");
  }

  @Test
  void emptyListRejectedWithLegalValues() {
    assertThatThrownBy(() -> ScanEngines.normalize(List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能为空")
        .hasMessageContaining("trivy")
        .hasMessageContaining("zizmor");
  }

  @Test
  void unknownEngineRejectedWithNameAndLegalValues() {
    assertThatThrownBy(() -> ScanEngines.normalize(List.of("trivy", "nope")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("未知的扫描引擎")
        .hasMessageContaining("nope")
        // 合法值必须一起给出，否则调用方只能猜
        .hasMessageContaining("trivy")
        .hasMessageContaining("semgrep")
        .hasMessageContaining("depreach")
        .hasMessageContaining("osvscanner")
        .hasMessageContaining("dast")
        .hasMessageContaining("provenance")
        .hasMessageContaining("code_clone")
        .hasMessageContaining("zizmor");
  }

  @Test
  void guarddogIsNotSelectableBecauseItHasNoStage() {
    // guarddog 只在 supported_engines 声明、没有 Stage：勾了也不会跑，故不在名单里
    assertThat(ScanEngines.ALL).doesNotContain("guarddog");
    assertThatThrownBy(() -> ScanEngines.normalize(List.of("guarddog")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("guarddog");
  }
}

package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.ai.action.CopilotActionRegistry;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * 线上名（下划线）与内部名（点号）的映射契约。
 *
 * <p>为什么必须有这一层：OpenAI 的 function name 规范是 {@code [a-zA-Z0-9_-]{1,64}}，
 * 点号不在其中；而本平台的工具名与动作 id 都是 {@code findings.stats} / {@code finding.review}
 * 这种点号形式（提示词、白名单、动作注册表都用它）。所以发给模型前换成下划线，收回后再换回点号——
 * 两侧必须是同一份实现，否则「工具有定义却永远匹配不上」。
 *
 * <p>本组用例把三件事钉死：往返一致、线上名合法、内部名不含下划线（否则映射不是单射，
 * 换回来会有歧义）。
 */
class CopilotToolNamesTest {

  /** 与 scanner 的 {@code _TOOL_NAME_PATTERN} 同一条规范。 */
  private static final Pattern OPENAI_FUNCTION_NAME = Pattern.compile("[a-zA-Z0-9_-]{1,64}");

  @Test
  void 点号名与线上名双向映射() {
    assertThat(CopilotToolNames.toWire("findings.stats")).isEqualTo("findings_stats");
    assertThat(CopilotToolNames.fromWire("findings_stats")).isEqualTo("findings.stats");
    assertThat(CopilotToolNames.toWire("finding.review")).isEqualTo("finding_review");
    assertThat(CopilotToolNames.fromWire("finding_review")).isEqualTo("finding.review");
  }

  @Test
  void 空值不抛异常且映射成空串() {
    assertThat(CopilotToolNames.toWire(null)).isEmpty();
    assertThat(CopilotToolNames.fromWire(null)).isEmpty();
    assertThat(CopilotToolNames.toWire("  findings.stats  ")).isEqualTo("findings_stats");
    assertThat(CopilotToolNames.fromWire("  findings_stats  ")).isEqualTo("findings.stats");
  }

  @Test
  void 全部工具名与动作id往返一致且线上名合法() {
    List<String> names = new ArrayList<>(CopilotTools.names());
    CopilotActionRegistry.all().forEach(action -> names.add(action.id()));

    List<String> problems = new ArrayList<>();
    for (String name : names) {
      String wire = CopilotToolNames.toWire(name);
      if (!OPENAI_FUNCTION_NAME.matcher(wire).matches()) {
        problems.add(name + " -> " + wire + " 不符合 [a-zA-Z0-9_-]{1,64}");
      }
      if (!CopilotToolNames.fromWire(wire).equals(name)) {
        problems.add(name + " -> " + wire + " 无法还原");
      }
      if (name.contains("_")) {
        // 内部名一旦带下划线，toWire/fromWire 就不再是单射：收回来的名字可能不是发出去的那个
        problems.add(name + " 含下划线，与线上名无法一一对应");
      }
    }
    assertThat(problems).as("工具名/动作 id 必须能无损地换成线上名再换回来").isEmpty();
  }

  @Test
  void 非法线上名被识别出来() {
    assertThat(CopilotToolNames.isWireName("findings_stats")).isTrue();
    assertThat(CopilotToolNames.isWireName("findings.stats")).as("点号不符合 OpenAI 规范").isFalse();
    assertThat(CopilotToolNames.isWireName("findings stats")).isFalse();
    assertThat(CopilotToolNames.isWireName("")).isFalse();
    assertThat(CopilotToolNames.isWireName(null)).isFalse();
    assertThat(CopilotToolNames.isWireName("x".repeat(65))).as("名字长度上限是 64").isFalse();
  }

  @Test
  void 可解析名容忍网关原样回传点号名() {
    // 少数网关会把点号名原样回传；这类名字仍应能解析（fromWire 对点号是幂等的），
    // 但不属于「合规线上名」。两个判断分开，避免把能用的名字当垃圾丢掉。
    assertThat(CopilotToolNames.isResolvable("findings_stats")).isTrue();
    assertThat(CopilotToolNames.isResolvable("findings.stats")).isTrue();
    assertThat(CopilotToolNames.isResolvable("findings stats!")).isFalse();
    assertThat(CopilotToolNames.isResolvable(null)).isFalse();
  }
}

package com.opensca.api.ai.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.ai.CopilotToolNames;
import com.opensca.api.ai.action.CopilotActionRegistry.ActionDef;
import com.opensca.api.config.JsonSupport;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * 动作注册表的纯逻辑契约。
 *
 * <p>为什么没有 Spring 上下文：注册表不碰数据库、不读配置、不依赖任何 Bean——它只是
 * 「有哪些写动作 / 哪个角色能提案 / 哪些复核状态合法」这三张白名单的代码化。纯 JUnit 5 +
 * AssertJ 就能把契约钉死，起一个 {@code @SpringBootTest} 只会让这几条断言变慢。
 *
 * <p>这组测试守的是**拒绝**：v1 只开放一个动作、未知动作不得回退默认、角色必须收敛、
 * 未知复核状态必须报错而不是被下游静默吞掉。放行一条不该放行的动作，代价是改错数据。
 */
class CopilotActionRegistryTest {

  @Test
  void v2有两个动作_review与retest() {
    assertThat(CopilotActionRegistry.all())
        .as("v2 的动作白名单：review（复核）与 retest（复测）")
        .extracting(ActionDef::id)
        .containsExactly("finding.review", "finding.retest");
    assertThat(CopilotActionRegistry.all().get(0).riskLevel())
        .as("finding.review 是低风险动作（只改复核状态，可再次复核覆盖）")
        .isEqualTo("LOW");
    assertThat(CopilotActionRegistry.all().get(1).riskLevel())
        .as("finding.retest 同样是低风险（复测只是发起验证，可撤销重发）")
        .isEqualTo("LOW");
  }

  @Test
  void 未知动作返回null而不是回退默认() {
    assertThat(CopilotActionRegistry.find("finding.delete"))
        .as("未知动作必须返回 null：回退默认会把一个删除/拼错的意图当成复核执行")
        .isNull();
    assertThat(CopilotActionRegistry.find(null)).as("null 动作 id 同样不得猜成默认动作").isNull();
    assertThat(CopilotActionRegistry.belongsToAgent("remediation", "finding.delete"))
        .as("未知动作不属于任何角色，否则角色校验就形同虚设")
        .isFalse();
  }

  @Test
  void 只有修复与跟踪助手可以提案复核() {
    assertThat(CopilotActionRegistry.belongsToAgent("remediation", "finding.review")).isTrue();
      assertThat(CopilotActionRegistry.belongsToAgent("tracking", "finding.retest")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("tracking", "finding.review")).isTrue();

    // 其余八个角色只做只读问答：让它们提案复核会把「解释风险」误变成「改风险状态」。
    List<String> readOnlyAgents =
        List.of("risk", "compliance", "license", "scan", "supplier", "asset", "dependency", "report");
    assertThat(readOnlyAgents)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "finding.review"))
                    .as("只读角色 %s 不得提案 finding.review", agent)
                    .isFalse());
  }

  @Test
  void 复核状态白名单() {
    for (String legal : List.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX")) {
      assertThatCode(() -> CopilotActionRegistry.requireValidReviewStatus(legal))
          .as("合法复核状态 %s 不应被拒", legal)
          .doesNotThrowAnyException();
    }

    assertThatCode(() -> CopilotActionRegistry.requireValidReviewStatus("confirmed"))
        .as("大小写不敏感：下游 submitReview 会 toUpperCase，小写是用户真实会写的形式")
        .doesNotThrowAnyException();

    // FindingService.submitReview 的 switch 对未知状态走 default -> 保留旧状态：
    // 不在这里拦住，用户会拿到「已提交」但状态没变的静默失败。
    assertThatThrownBy(() -> CopilotActionRegistry.requireValidReviewStatus("DELETED"))
        .as("未知复核状态必须在校验层就抛异常，而不是留给下游静默吞掉")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("DELETED");
    assertThatThrownBy(() -> CopilotActionRegistry.requireValidReviewStatus("CONFIRMED "))
        .as("尾随空格必须拒绝：下游 toUpperCase() 不 trim，\"CONFIRMED \" 会落到 default 静默不改状态")
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> CopilotActionRegistry.requireValidReviewStatus(" CONFIRMED"))
        .as("前导空格同理：规范化吞掉空白就等于放行一次静默 no-op")
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> CopilotActionRegistry.requireValidReviewStatus("   "))
        .as("纯空白不是合法状态，不能被 trim 成空串后绕过白名单")
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> CopilotActionRegistry.requireValidReviewStatus(null))
        .as("null 状态同样非法，不能被当成「不修改」")
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void 批次上限是5() {
    ActionDef review = CopilotActionRegistry.find("finding.review");
    assertThat(review).as("finding.review 必须存在，否则本测试无意义").isNotNull();
    assertThat(review.maxBatch())
        .as("单批最多 5 条：确认卡片一屏能看全，超量应拒绝而不是截断")
        .isEqualTo(5);
  }

  // ── 结构化 tool calling：动作 schema（2026-12-14）──────────────────────

  @Test
  void 动作openAiTools给出结构化参数schema() {
    List<Map<String, Object>> entries = CopilotActionRegistry.openAiTools();
    assertThat(entries).as("两个动作都要作为函数提供给模型").hasSize(2);
    assertThat(entries)
        .extracting(entry -> String.valueOf(((Map<?, ?>) entry.get("function")).get("name")))
        .as("动作 id 的点号要换成下划线（OpenAI function name 规范）")
        .containsExactly("finding_review", "finding_retest");

    for (Map<String, Object> entry : entries) {
      assertThat(entry).containsEntry("type", "function");
      @SuppressWarnings("unchecked")
      Map<String, Object> function = (Map<String, Object>) entry.get("function");
      assertThat(CopilotToolNames.isWireName(String.valueOf(function.get("name")))).isTrue();
      assertThat(String.valueOf(function.get("description")))
          .as("动作是写操作：描述里必须写清「用户确认后才执行」，否则模型会声称已执行")
          .contains("确认");
      @SuppressWarnings("unchecked")
      Map<String, Object> parameters = (Map<String, Object>) function.get("parameters");
      assertThat(parameters).containsEntry("type", "object");
      assertThat((Map<?, ?>) parameters.get("properties")).isNotEmpty();
      assertThat((List<?>) parameters.get("required")).isNotNull();
    }
  }

  /** 动作的 schema 与提示词里的 {@code argsSchema} 是同一份语义，不能各说一套。 */
  @Test
  void 动作schema与argsSchema一致() {
    JsonSupport json = new JsonSupport(new ObjectMapper());

    ActionDef review = CopilotActionRegistry.find(CopilotActionRegistry.FINDING_REVIEW);
    Map<String, Object> reviewSchema = json.readMap(review.argsSchema());
    @SuppressWarnings("unchecked")
    Map<String, Object> reviewProperties =
        (Map<String, Object>) review.params().get("properties");
    assertThat(reviewProperties.keySet())
        .as("review 的 params 必须与 argsSchema 的 properties 同名")
        .isEqualTo(((Map<String, Object>) reviewSchema.get("properties")).keySet());
    assertThat((List<?>) review.params().get("required"))
        .isEqualTo(reviewSchema.get("required"));

    // retest 的 argsSchema 是人读文本（{key（必填）、...}）：参数名集合必须与结构化 schema 一致
    ActionDef retest = CopilotActionRegistry.find(CopilotActionRegistry.FINDING_RETEST);
    @SuppressWarnings("unchecked")
    Map<String, Object> retestProperties = (Map<String, Object>) retest.params().get("properties");
    assertThat(new LinkedHashSet<>(retestProperties.keySet()))
        .isEqualTo(new LinkedHashSet<>(paramNamesInArgsText(retest.argsSchema())));
  }

  /** 从 {@code {a（必填）、b（可选）}} 这类文本里抽参数名（与 CopilotTools 的 args 文本同一种写法）。 */
  private static Set<String> paramNamesInArgsText(String argsText) {
    Set<String> names = new LinkedHashSet<>();
    Matcher matcher = Pattern.compile("([A-Za-z][A-Za-z0-9]*)（").matcher(argsText);
    while (matcher.find()) {
      names.add(matcher.group(1));
    }
    return names;
  }
}

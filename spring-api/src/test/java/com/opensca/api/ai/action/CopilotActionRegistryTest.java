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
  void 批次4新增上传扫描动作_共十个动作() {
    assertThat(CopilotActionRegistry.all())
        .as("附件对话通道新增 scan.create.upload（上传制品扫描，提案闸门后执行）")
        .extracting(ActionDef::id)
        .containsExactly(
            "finding.review",
            "finding.retest",
            "report.generate",
            "scan.create.repo",
            "scan.cancel",
            "scan.create.upload",
            "customer.create",
            "project.create",
            "remediation.generate",
            "asset.create");
    assertThat(CopilotActionRegistry.all().get(0).riskLevel())
        .as("finding.review 是低风险动作（只改复核状态，可再次复核覆盖）")
        .isEqualTo("LOW");
    assertThat(CopilotActionRegistry.all().get(1).riskLevel())
        .as("finding.retest 同样是低风险（复测只是发起验证，可撤销重发）")
        .isEqualTo("LOW");
    assertThat(CopilotActionRegistry.all().get(2).riskLevel())
        .as("report.generate 是低风险（只生成报告文件，不改业务数据）")
        .isEqualTo("LOW");
    assertThat(CopilotActionRegistry.all().get(3).riskLevel())
        .as("scan.create.repo 消耗扫描器资源（clone + 全量检测），标 MEDIUM 提醒模型谨慎")
        .isEqualTo("MEDIUM");
    assertThat(CopilotActionRegistry.all().get(4).riskLevel())
        .as("scan.cancel 终止运行中的任务，标 MEDIUM")
        .isEqualTo("MEDIUM");
    assertThat(CopilotActionRegistry.all().get(5).riskLevel())
        .as("scan.create.upload 与仓库扫描同为消耗配额的扫描发起动作，标 MEDIUM")
        .isEqualTo("MEDIUM");
    for (int i = 6; i < 10; i++) {
      assertThat(CopilotActionRegistry.all().get(i).riskLevel())
          .as("建档/草稿四个动作都只新增记录、不改既有数据，标 LOW")
          .isEqualTo("LOW");
    }
  }

  @Test
  void 批次3动作的权限码_客户建档复用project_edit() {
    assertThat(CopilotActionRegistry.find("customer.create").permission())
        .as("权限表（V23）没有 customer:edit：客户与项目同属建档语义，复用 project:edit，零新迁移")
        .isEqualTo("project:edit");
    assertThat(CopilotActionRegistry.find("project.create").permission()).isEqualTo("project:edit");
    assertThat(CopilotActionRegistry.find("remediation.generate").permission())
        .isEqualTo("remediation:draft");
    assertThat(CopilotActionRegistry.find("asset.create").permission()).isEqualTo("asset:edit");
  }

  @Test
  void 批次3动作的角色收敛() {
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "customer.create")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "project.create")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("remediation", "remediation.generate")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("asset", "asset.create")).isTrue();

    // 跨域写操作要被角色收敛拦住：报告助手建客户、资产助手生成草稿都会把「解释」误变成「改数据」
    List<String> notRiskAgents =
        List.of("compliance", "remediation", "license", "scan", "supplier", "asset",
            "dependency", "tracking", "report",
            "sbom", "provenance", "triage", "upstream", "stages", "vex");
    assertThat(notRiskAgents)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "customer.create"))
                    .as("非默认角色 %s 不得提案 customer.create", agent)
                    .isFalse());
    assertThat(List.of("risk", "tracking", "asset", "report"))
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "remediation.generate"))
                    .as("非修复助手角色 %s 不得提案 remediation.generate", agent)
                    .isFalse());
    assertThat(List.of("risk", "remediation", "dependency"))
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "asset.create"))
                    .as("非资产助手角色 %s 不得提案 asset.create", agent)
                    .isFalse());
  }

  @Test
  void 批次2动作的权限码与确认端点同一口径() {
    assertThat(CopilotActionRegistry.find("finding.review").permission()).isEqualTo("finding:review");
    assertThat(CopilotActionRegistry.find("finding.retest").permission()).isEqualTo("finding:retest");
    assertThat(CopilotActionRegistry.find("report.generate").permission()).isEqualTo("report:export");
    assertThat(CopilotActionRegistry.find("scan.create.repo").permission()).isEqualTo("scan:create");
    assertThat(CopilotActionRegistry.find("scan.cancel").permission()).isEqualTo("scan:cancel");
  }

  @Test
  void 批次2动作的角色收敛() {
    // risk（默认角色）自本次扩展起同样可以提案这三个扫描动作：用户在默认会话里说「帮我执行扫描」
    // 就能出提案卡，不必切助手；scan 保留（仍是扫描诊断的职责面），两者并列。
    assertThat(CopilotActionRegistry.belongsToAgent("report", "report.generate")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("scan", "scan.create.repo")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "scan.create.repo")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("scan", "scan.cancel")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "scan.cancel")).isTrue();

    // 不存在 scan.create 动作 id
    assertThat(CopilotActionRegistry.find("scan.create")).isNull();

    // 其余角色不得提案这三个动作：跨域写操作（报告助手取消扫描等）会把「解释」误变成「改数据」
    List<String> others = List.of("compliance", "license", "supplier", "asset", "dependency");
    assertThat(others)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "report.generate"))
                    .as("非报告角色 %s 不得提案 report.generate", agent)
                    .isFalse());
    assertThat(List.of("remediation", "tracking", "report", "license", "supplier"))
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "scan.cancel"))
                    .as("非扫描/风险角色 %s 不得提案 scan.cancel", agent)
                    .isFalse());
    assertThat(List.of("compliance", "remediation", "license", "supplier", "asset",
            "dependency", "tracking", "report"))
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "scan.create.repo"))
                    .as("非扫描/风险角色 %s 不得提案 scan.create.repo", agent)
                    .isFalse());
  }

  @Test
  void 报告格式白名单与默认值() {
    // 缺省与报告中心默认一致：html + json
    assertThat(CopilotActionRegistry.normalizeFormats(null)).containsExactly("html", "json");
    assertThat(CopilotActionRegistry.normalizeFormats(List.of())).containsExactly("html", "json");
    // 大小写不敏感、逐个规范化（下游渲染服务按小写格式名分派）
    assertThat(CopilotActionRegistry.normalizeFormats(List.of("HTML", "PDF")))
        .containsExactly("html", "pdf");
    // 模型可能把数组写成 CSV 字符串：接受并拆分
    assertThat(CopilotActionRegistry.normalizeFormats("html,json")).containsExactly("html", "json");

    assertThatThrownBy(() -> CopilotActionRegistry.normalizeFormats(List.of("xlsx")))
        .as("非法格式必须在提案阶段拒绝并说清支持哪些，而不是确认后由渲染服务报错")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("xlsx")
        .hasMessageContaining("html/json/pdf");
    assertThatThrownBy(() -> CopilotActionRegistry.normalizeFormats(List.of("html", "")))
        .as("空串不是格式：不能被静默丢掉或当成默认")
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void 批次2与批次3动作的schema与argsSchema一致() {
    JsonSupport json = new JsonSupport(new ObjectMapper());
    for (String id :
        List.of("report.generate", "scan.create.repo", "scan.cancel",
            "customer.create", "project.create", "remediation.generate", "asset.create")) {
      ActionDef action = CopilotActionRegistry.find(id);
      Map<String, Object> schema = json.readMap(action.argsSchema());
      @SuppressWarnings("unchecked")
      Map<String, Object> properties = (Map<String, Object>) action.params().get("properties");
      assertThat(properties.keySet())
          .as("%s 的 params 必须与 argsSchema 的 properties 同名，否则模型会按另一个名字填参数", id)
          .isEqualTo(((Map<String, Object>) schema.get("properties")).keySet());
      assertThat((List<?>) action.params().get("required")).isEqualTo(schema.get("required"));
    }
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
        List.of("risk", "compliance", "license", "scan", "supplier", "asset", "dependency", "report",
            "sbom", "provenance", "triage", "upstream", "stages", "vex");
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
    assertThat(entries).as("十个动作都要作为函数提供给模型").hasSize(10);
    assertThat(entries)
        .extracting(entry -> String.valueOf(((Map<?, ?>) entry.get("function")).get("name")))
        .as("动作 id 的点号要换成下划线（OpenAI function name 规范）")
        .containsExactly(
            "finding_review",
            "finding_retest",
            "report_generate",
            "scan_create_repo",
            "scan_cancel",
            "scan_create_upload",
            "customer_create",
            "project_create",
            "remediation_generate",
            "asset_create");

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

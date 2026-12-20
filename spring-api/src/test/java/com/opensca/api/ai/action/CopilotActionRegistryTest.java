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
  void 批次5新增三动作与批次6撤销动作_共十四个动作() {
    // 2026-12-19 阶段编排助手：动作总数 10 → 13（stage.transition / evidence.add / exception.create
    // 三个 ActionDef 追加在既有 List.of(...) 顺序之后），方法名与计数同步更新。
    // 2026-12-20 收尾批（批次⑥）：追加第 14 个动作 exception.revoke（对话内撤销例外审批），
    // 仍按追加顺序排在 List.of(...) 末尾。
    assertThat(CopilotActionRegistry.all())
        .as("阶段编排三动作（提案后需用户在确认卡上确认执行）+ exception.revoke")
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
            "asset.create",
            "stage.transition",
            "evidence.add",
            "exception.create",
            "exception.revoke");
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
    assertThat(CopilotActionRegistry.all().get(10).riskLevel())
        .as("stage.transition 改阶段状态并在 COMPLETED 触发服务端门禁校验，标 MEDIUM")
        .isEqualTo("MEDIUM");
    assertThat(CopilotActionRegistry.all().get(11).riskLevel())
        .as("evidence.add 只登记阶段证据（链接或附件落位），标 LOW")
        .isEqualTo("LOW");
    assertThat(CopilotActionRegistry.all().get(12).riskLevel())
        .as("exception.create 起草例外审批提案、豁免门禁，标 HIGH")
        .isEqualTo("HIGH");
    assertThat(CopilotActionRegistry.all().get(13).riskLevel())
        .as("exception.revoke 撤销 ACTIVE 例外（恢复门禁拦截、改既有数据），标 MEDIUM")
        .isEqualTo("MEDIUM");
    assertThat(CopilotActionRegistry.find("exception.revoke").maxBatch())
        .as("exception.revoke 单条例例撤销，maxBatch=1")
        .isEqualTo(1);
    assertThat(CopilotActionRegistry.find("exception.revoke").permission())
        .as("exception.revoke 与 exception.create 同码 project:edit（真正闸门在服务层 AdminGuard）")
        .isEqualTo("project:edit");
    assertThat(CopilotActionRegistry.find("exception.revoke").description())
        .as("描述必须告诉模型 id 从哪来、确认语义是什么")
        .contains("exceptions.list")
        .contains("确认");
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
  void 批次5动作的权限码与上限_阶段编排三动作() {
    // 权限码逐字与端点 @RequirePermission("project:edit") 一致（阶段/证据/例外端点同码）
    assertThat(CopilotActionRegistry.find("stage.transition").permission())
        .as("stage.transition 与阶段端点同一权限码 project:edit")
        .isEqualTo("project:edit");
    assertThat(CopilotActionRegistry.find("evidence.add").permission())
        .as("evidence.add 与证据端点同一权限码 project:edit")
        .isEqualTo("project:edit");
    assertThat(CopilotActionRegistry.find("exception.create").permission())
        .as("exception.create 与例外端点同一权限码 project:edit（ADMIN 闸门在服务层，Task 3/4 处理）")
        .isEqualTo("project:edit");
    // 单动作语义：一律单批 1，不做批量
    assertThat(CopilotActionRegistry.find("stage.transition").maxBatch())
        .as("stage.transition 单阶段流转，maxBatch=1")
        .isEqualTo(1);
    assertThat(CopilotActionRegistry.find("evidence.add").maxBatch())
        .as("evidence.add 单条证据登记，maxBatch=1")
        .isEqualTo(1);
    assertThat(CopilotActionRegistry.find("exception.create").maxBatch())
        .as("exception.create 单条例外提案，maxBatch=1")
        .isEqualTo(1);
  }

  @Test
  @SuppressWarnings("unchecked")
  void stage_transition参数status枚举白名单() {
    ActionDef stage = CopilotActionRegistry.find("stage.transition");
    assertThat(stage).as("stage.transition 必须已注册").isNotNull();
    Map<String, Object> status =
        (Map<String, Object>) ((Map<?, ?>) stage.params().get("properties")).get("status");
    assertThat(status).as("status 是枚举参数").containsEntry("type", "string");
    assertThat((List<String>) status.get("enum"))
        .as("状态白名单：PENDING / IN_PROGRESS / COMPLETED / BLOCKED（没有 NOT_STARTED）")
        .containsExactly("PENDING", "IN_PROGRESS", "COMPLETED", "BLOCKED");
    // 必填集：projectId / stageNo / status
    assertThat((List<String>) stage.params().get("required"))
        .as("stage.transition 必填 projectId/stageNo/status")
        .containsExactlyInAnyOrder("projectId", "stageNo", "status");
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
  void 批次5动作的角色收敛_stages三动作矩阵() {
    // stages（阶段编排助手）：三个阶段编排动作全部可提案
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "stage.transition")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "evidence.add")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "exception.create")).isTrue();
    // vex 单列（例外 true、其余两动作 false）；其余 14 角色 × 3 动作全 false
    assertThat(CopilotActionRegistry.belongsToAgent("vex", "exception.create")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("vex", "stage.transition")).isFalse();
    assertThat(CopilotActionRegistry.belongsToAgent("vex", "evidence.add")).isFalse();

    // 跨域写操作（风险助手改阶段状态等）会把「解释」误变成「改数据」
    List<String> otherAgents =
        List.of("risk", "compliance", "remediation", "license", "scan", "supplier",
            "asset", "dependency", "tracking", "report", "sbom", "provenance", "triage",
            "upstream");
    for (String agent : otherAgents) {
      assertThat(CopilotActionRegistry.belongsToAgent(agent, "stage.transition"))
          .as("非 stages 角色 %s 不得提案 stage.transition", agent)
          .isFalse();
      assertThat(CopilotActionRegistry.belongsToAgent(agent, "evidence.add"))
          .as("非 stages 角色 %s 不得提案 evidence.add", agent)
          .isFalse();
      assertThat(CopilotActionRegistry.belongsToAgent(agent, "exception.create"))
          .as("例外审批仅 stages/vex 可提案，角色 %s 不得提案 exception.create", agent)
          .isFalse();
    }
  }

  @Test
  void 批次6撤销动作的角色收敛_vex单授权() {
    // exception.revoke（2026-12-20 收尾批）：起草与撤销同属例外处置职责面，只授 vex——
    // stages 在编排会话里起草例外并引导用户找管理员，撤销是管理员在例外页面的收口动作，
    // 对话内入口收敛到例外与 VEX 助手，动作面不继续膨胀。
    assertThat(CopilotActionRegistry.belongsToAgent("vex", "exception.revoke")).isTrue();

    List<String> otherAgents =
        List.of("stages", "risk", "compliance", "remediation", "license", "scan", "supplier",
            "asset", "dependency", "tracking", "report", "sbom", "provenance", "triage",
            "upstream");
    assertThat(otherAgents)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "exception.revoke"))
                    .as("撤销例外仅 vex 可提案，角色 %s 不得提案 exception.revoke", agent)
                    .isFalse());
  }

  @Test
  void 批次5既有四动作扩授权_stages加入且原授权角色不变() {
    // 用户拍板（2026-12-19）：四个既有动作的授权 Set 各追加 "stages"，
    // 让阶段编排助手能沿评估主线提案扫描/复测/报告；原授权角色一律不动。
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "finding.retest")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "report.generate")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "scan.create.repo")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("stages", "scan.create.upload")).isTrue();

    // 原授权角色不变：逐动作重申既有授权（照 批次2/复核 测试的既有正例）
    assertThat(CopilotActionRegistry.belongsToAgent("remediation", "finding.retest")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("tracking", "finding.retest")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("report", "report.generate")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("scan", "scan.create.repo")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "scan.create.repo")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("scan", "scan.create.upload")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "scan.create.upload")).isTrue();

    // 扩授权只加 stages：vex 与其余角色对既有四动作仍然全 false
    // （逐动作负例 = 16 角色去掉 {stages + 该动作原授权角色}）
    List<String> notRetest =
        List.of("vex", "risk", "compliance", "license", "scan", "supplier", "asset",
            "dependency", "report", "sbom", "provenance", "triage", "upstream");
    assertThat(notRetest)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "finding.retest"))
                    .as("角色 %s 不得提案 finding.retest（扩授权只加 stages）", agent)
                    .isFalse());
    List<String> notReport =
        List.of("vex", "risk", "compliance", "remediation", "license", "scan", "supplier",
            "asset", "dependency", "tracking", "sbom", "provenance", "triage", "upstream");
    assertThat(notReport)
        .allSatisfy(
            agent ->
                assertThat(CopilotActionRegistry.belongsToAgent(agent, "report.generate"))
                    .as("角色 %s 不得提案 report.generate（扩授权只加 stages）", agent)
                    .isFalse());
    List<String> notScanCreate =
        List.of("vex", "compliance", "remediation", "license", "supplier", "asset",
            "dependency", "tracking", "report", "sbom", "provenance", "triage", "upstream");
    assertThat(notScanCreate)
        .allSatisfy(
            agent -> {
              assertThat(CopilotActionRegistry.belongsToAgent(agent, "scan.create.repo"))
                  .as("角色 %s 不得提案 scan.create.repo（扩授权只加 stages）", agent)
                  .isFalse();
              assertThat(CopilotActionRegistry.belongsToAgent(agent, "scan.create.upload"))
                  .as("角色 %s 不得提案 scan.create.upload（扩授权只加 stages）", agent)
                  .isFalse();
            });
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
            "customer.create", "project.create", "remediation.generate", "asset.create",
            "stage.transition", "evidence.add", "exception.create", "exception.revoke")) {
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
    assertThat(entries).as("十四个动作都要作为函数提供给模型（10 + 阶段编排 3 + 撤销 1）").hasSize(14);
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
            "asset_create",
            "stage_transition",
            "evidence_add",
            "exception_create",
            "exception_revoke");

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

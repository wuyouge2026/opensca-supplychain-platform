package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 智能体注册表（2026-12-13）行为锁定。
 *
 * <p>关键契约：默认角色向后兼容（risk=改造前的单一助手）；角色工具集是
 * CopilotTools.DEFINITIONS 的子集（不能声明不存在的工具）；未知 id 回退
 * 默认角色而不是报错（前端传旧值时对话仍可用）。
 */
class CopilotAgentsTest {

  @Test
  void 十六个预置角色齐全() {
    List<Map<String, Object>> all = CopilotAgents.all();
    assertThat(all).hasSize(16);
    assertThat(all).extracting(m -> m.get("id"))
        .containsExactly("risk", "compliance", "remediation", "license",
            "scan", "supplier", "asset", "dependency", "tracking", "report",
            "sbom", "provenance", "triage", "upstream", "stages", "vex");
  }

  @Test
  void 每个角色都落在三个分组之一() {
    for (Map<String, Object> agent : CopilotAgents.all()) {
      assertThat(CopilotAgents.GROUPS).containsKey(String.valueOf(agent.get("group")));
    }
    // 分组本身有中文名（前端直接渲染，不在前端硬编码翻译）
    assertThat(CopilotAgents.GROUPS.get("analysis")).isEqualTo("分析类");
    assertThat(CopilotAgents.GROUPS.get("remediation")).isEqualTo("处置类");
    assertThat(CopilotAgents.GROUPS.get("operations")).isEqualTo("运维类");
  }

  @Test
  void 新增角色工具面独立() {
    // 许可证助手不拿扫描/检查表工具；报告助手不拿检查表工具（但拿证据清单）
    assertThat(CopilotAgents.find("license").tools())
        .containsExactly("license.policy", "projects.search");
    assertThat(CopilotAgents.find("report").tools())
        .containsExactly("reports.list", "findings.stats", "projects.search", "evidence.list");
    // 诊断助手拿诊断工具 + 任务列表 + 历史制品清单 + 项目搜索（不拿 findings/检查表）
    assertThat(CopilotAgents.find("scan").tools())
        .containsExactly("scan.diagnose", "scans.recent", "scans.recentUploads",
            "projects.search");
    // 供应商助手查供应商聚合；资产助手查组件（含按资产查风险与 SBOM）；跟踪助手查复核进展与草稿
    assertThat(CopilotAgents.find("supplier").tools())
        .containsExactly("supplier.risk", "projects.search", "findings.stats");
    assertThat(CopilotAgents.find("asset").tools())
        .containsExactly("assets.list", "projects.search", "findings.stats",
            "findings.byAsset", "sbom.list");
    assertThat(CopilotAgents.find("tracking").tools())
        .containsExactly("review.status", "projects.search", "findings.stats", "remediation.list");
    // 依赖链路助手：依赖工具 + 资产清单 + 项目搜索 + 按资产查风险
    assertThat(CopilotAgents.find("dependency").tools())
        .containsExactly("graph.deps", "assets.list", "projects.search", "findings.byAsset");
    // 修复助手补了 findings.top（明细），仍不拿检查表工具
    assertThat(CopilotAgents.find("remediation").tools())
        .containsExactly("findings.stats", "findings.top", "projects.search");
    // 批次 ①：风险助手拿统一评分与趋势；合规助手拿基线/控制项/合规检查
    assertThat(CopilotAgents.find("risk").tools())
        .containsExactly("findings.stats", "scans.recent", "scans.recentUploads",
            "projects.search", "risk.score", "risk.scoreHistory");
    assertThat(CopilotAgents.find("compliance").tools())
        .containsExactly("checklist.summary", "projects.search",
            "compliance.baselines", "compliance.controls", "compliance.check");
    // 2026-12-19 新增（按 Dependency-Track / SLSA / OpenSSF Scorecard 实践）：
    // SBOM 透明化（sbom）、溯源与可信验证（provenance）、漏洞研判（triage）、上游健康度（upstream）
    assertThat(CopilotAgents.find("sbom").tools())
        .containsExactly("sbom.list", "assets.list", "findings.byAsset", "projects.search",
            "evidence.list");
    assertThat(CopilotAgents.find("provenance").tools())
        .containsExactly("findings.stats", "findings.top", "scans.recent", "projects.search",
            "evidence.list");
    assertThat(CopilotAgents.find("triage").tools())
        .containsExactly("findings.top", "findings.stats", "review.status", "risk.score",
            "projects.search");
    assertThat(CopilotAgents.find("upstream").tools())
        .containsExactly("supplier.risk", "assets.list", "graph.deps", "findings.stats",
            "projects.search");
    // 2026-12-19 七阶段编排（P0–P3）：阶段编排助手查进度/门禁/证据缺口并可推进编排链路；
    // 例外与 VEX 助手查例外清单与 VEX 判定口径
    assertThat(CopilotAgents.find("stages").tools())
        .containsExactly("stages.list", "projects.search", "evidence.list");
    assertThat(CopilotAgents.find("vex").tools())
        .containsExactly("exceptions.list", "projects.search", "findings.top");
  }

  @Test
  void 默认角色是risk_与改造前行为一致() {
    assertThat(CopilotAgents.DEFAULT_ID).isEqualTo("risk");
    assertThat(CopilotAgents.find(null).id()).isEqualTo("risk");
    assertThat(CopilotAgents.find("").id()).isEqualTo("risk");
    assertThat(CopilotAgents.find("unknown-agent").id()).isEqualTo("risk");
  }

  @Test
  void 大小写不敏感匹配() {
    assertThat(CopilotAgents.find("COMPLIANCE").id()).isEqualTo("compliance");
    assertThat(CopilotAgents.find(" Remediation ").id()).isEqualTo("remediation");
  }

  @Test
  void 角色工具集必须是已定义工具的子集() {
    List<String> defined = CopilotTools.names();
    for (Map<String, Object> agent : CopilotAgents.all()) {
      @SuppressWarnings("unchecked")
      List<String> tools = (List<String>) agent.get("tools");
      assertThat(tools).isNotEmpty();
      assertThat(defined).containsAll(tools);
    }
  }

  @Test
  void 工具授权校验_越界工具拒绝() {
    CopilotAgents.Definition compliance = CopilotAgents.find("compliance");
    assertThat(CopilotAgents.allows(compliance, "checklist.summary")).isTrue();
    // 合规助手不需要扫描工具：越界必须被拒
    assertThat(CopilotAgents.allows(compliance, "scans.recent")).isFalse();
    assertThat(CopilotAgents.allows(compliance, null)).isFalse();
    assertThat(CopilotAgents.allows(null, "checklist.summary")).isFalse();
  }

  /**
   * scans.recentUploads 只发给 scan 与 risk 角色（2026-12-18）。
   *
   * <p>历史制品清单是「为重扫提案取 objectKey」的专用取数面：scan 用它处理「之前上传过的 X 重扫」；
   * risk 自获准提案扫描动作（scan.create.repo / scan.create.upload / scan.cancel）起同样需要它——
   * 没有它，risk 面对口头引用的历史制品拿不到真实 objectKey，只能拒绝。其余角色拿到它只会
   * 平白增加提示长度与选错工具的概率（与角色收敛的初衷一致）。skill/script 这类
   * 元能力才走 PRIVILEGED_TOOLS 全角色开放。
   */
  @Test
  void 历史制品清单工具只属于scan与risk角色() {
    assertThat(CopilotAgents.allows(CopilotAgents.find("scan"), "scans.recentUploads")).isTrue();
    assertThat(CopilotAgents.allows(CopilotAgents.find("risk"), "scans.recentUploads")).isTrue();
    for (String id : List.of("compliance", "remediation", "license",
        "supplier", "asset", "dependency", "tracking", "report",
        "sbom", "provenance", "triage", "upstream", "stages", "vex")) {
      assertThat(CopilotAgents.allows(CopilotAgents.find(id), "scans.recentUploads"))
          .as("%s 角色不应持有 scans.recentUploads", id)
          .isFalse();
    }
  }

  /**
   * risk 角色提示必须教「引用历史制品重扫」的完整取数链路（2026-12-18）。
   *
   * <p>risk 获准提案扫描动作后，与 scan 同一条链路：先查 objectKey、逐字引用查得的键生成提案、
   * 查不到时才引导 📎 重传——没有取数指引，risk 只会复述「旧对象键无法口头引用」然后卡住用户。
   */
  @Test
  void risk角色提示包含历史制品重扫的取数指引() {
    assertThat(CopilotAgents.find("risk").focus())
        .contains("scans.recentUploads")
        .contains("scan.create.upload")
        .contains("重新上传");
  }

  /**
   * risk 角色提示必须钉住模糊扫描请求的示例句（2026-12-18）。
   *
   * <p>risk 现在能提案扫描，但「帮我执行扫描」这类模糊请求仍需引导成可提案的具体形式：
   * 仓库扫描要拿到仓库地址、制品扫描要 📎 附件或历史 objectKey。示例句与 scan 角色同款。
   */
  @Test
  void risk角色提示包含扫描提案的引导示例() {
    assertThat(CopilotAgents.find("risk").focus())
        .contains("仓库扫描示例")
        .contains("请为项目 <id> 发起对 <仓库地址> 的仓库扫描")
        .contains("制品扫描示例")
        .contains("请评估我刚上传的制品，项目用 <id>");
  }

  /**
   * scan 角色提示必须教「引用历史制品重扫」的完整取数链路（2026-12-18）。
   *
   * <p>实测缺口：用户说「用我之前上传过的 DSRA-Go 重扫」→ 模型因拿不到 objectKey 而拒绝
   * （「旧对象键无法口头引用」）。接上 scans.recentUploads 后，提示必须钉住三件事：
   * 先查 objectKey、逐字引用查得的键生成提案、查不到时才引导 📎 重传。
   */
  @Test
  void scan角色提示包含历史制品重扫的取数指引() {
    assertThat(CopilotAgents.find("scan").focus())
        .contains("scans.recentUploads")
        .contains("scan.create.upload")
        .contains("禁止拼造")
        .contains("重新上传");
  }

  @Test
  void 每个角色都有非空角色提示() {
    for (CopilotAgents.Definition agent : List.of(
        CopilotAgents.find("risk"), CopilotAgents.find("compliance"),
        CopilotAgents.find("remediation"), CopilotAgents.find("license"),
        CopilotAgents.find("scan"), CopilotAgents.find("supplier"),
        CopilotAgents.find("asset"), CopilotAgents.find("dependency"),
        CopilotAgents.find("tracking"), CopilotAgents.find("report"),
        CopilotAgents.find("sbom"), CopilotAgents.find("provenance"),
        CopilotAgents.find("triage"), CopilotAgents.find("upstream"),
        CopilotAgents.find("stages"), CopilotAgents.find("vex"))) {
      assertThat(agent.focus()).isNotBlank();
      assertThat(agent.name()).isNotBlank();
      assertThat(agent.description()).isNotBlank();
    }
  }

  /**
   * stages 角色更名为「阶段编排助手」并钉住编排链路（Task 5，2026-12-19）。
   *
   * <p>阶段编排助手不再只「看」进度：注册表三动作（stage.transition / evidence.add /
   * exception.create）已授权给 stages，focus 必须教完整编排链路——先看进度与门禁失败，
   * 缺证据补证据、豁免场景提例外、调度扫描/复测/报告、最后推进阶段。同时钉住写动作的
   * 安全边界：提案≠执行（需用户确认）与 BLOCKED 标卡（卡住原因写进 note）。
   */
  @Test
  void stages角色提示包含阶段编排链路() {
    assertThat(CopilotAgents.find("stages").focus())
        .contains("阶段编排助手")
        .contains("stages.list")
        .contains("stage.transition")
        .contains("evidence.add")
        .contains("exception.create")
        .contains("提案≠执行")
        .contains("BLOCKED")
        .contains("objectKey")
        .contains("scan.create.repo")
        .contains("scan.create.upload")
        .contains("finding.retest")
        .contains("report.generate");
  }

  /**
   * stages 角色展示名与 description 同步更名（Task 5）。
   *
   * <p>description 必须含写动作语义（补证据/提例外/调度扫描复测报告），否则前端选择器
   * 副标题仍停留在「只读门禁查看」的旧口径。
   */
  @Test
  void stages角色展示名与描述已更名() {
    CopilotAgents.Definition stages = CopilotAgents.find("stages");
    assertThat(stages.name()).isEqualTo("阶段编排助手");
    assertThat(stages.description())
        .contains("推进")
        .contains("证据")
        .contains("例外");
  }

  /**
   * vex 角色提示必须修正「助手不代做」矛盾句（Task 5，2026-12-19）。
   *
   * <p>exception.create 动作已上线：vex 与 stages 都可在对话内起草例外提案（管理员确认执行；
   * 非管理员引导找管理员）。旧 focus 里「创建/撤销例外由管理员在界面推进，助手不代做」
   * 与动作事实矛盾，会让模型拒绝起草。红线保留：VEX 权威判定口径不变。
   */
  @Test
  void vex角色提示包含例外起草口径且无矛盾句() {
    assertThat(CopilotAgents.find("vex").focus())
        .contains("exception.create")
        .contains("管理员")
        .doesNotContain("助手不代做");
  }
}

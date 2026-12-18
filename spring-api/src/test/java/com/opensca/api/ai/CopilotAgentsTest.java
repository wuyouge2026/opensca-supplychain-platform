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
  void 十个预置角色齐全() {
    List<Map<String, Object>> all = CopilotAgents.all();
    assertThat(all).hasSize(10);
    assertThat(all).extracting(m -> m.get("id"))
        .containsExactly("risk", "compliance", "remediation", "license",
            "scan", "supplier", "asset", "dependency", "tracking", "report");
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
        .containsExactly("findings.stats", "scans.recent", "projects.search",
            "risk.score", "risk.scoreHistory");
    assertThat(CopilotAgents.find("compliance").tools())
        .containsExactly("checklist.summary", "projects.search",
            "compliance.baselines", "compliance.controls", "compliance.check");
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
   * scans.recentUploads 只发给 scan 角色（2026-12-18）。
   *
   * <p>历史制品清单是「为重扫提案取 objectKey」的专用取数面：其他角色拿到它只会
   * 平白增加提示长度与选错工具的概率（与角色收敛的初衷一致）。skill/script 这类
   * 元能力才走 PRIVILEGED_TOOLS 全角色开放。
   */
  @Test
  void 历史制品清单工具只属于scan角色() {
    assertThat(CopilotAgents.allows(CopilotAgents.find("scan"), "scans.recentUploads")).isTrue();
    for (String id : List.of("risk", "compliance", "remediation", "license",
        "supplier", "asset", "dependency", "tracking", "report")) {
      assertThat(CopilotAgents.allows(CopilotAgents.find(id), "scans.recentUploads"))
          .as("%s 角色不应持有 scans.recentUploads", id)
          .isFalse();
    }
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
        CopilotAgents.find("tracking"), CopilotAgents.find("report"))) {
      assertThat(agent.focus()).isNotBlank();
      assertThat(agent.name()).isNotBlank();
      assertThat(agent.description()).isNotBlank();
    }
  }
}
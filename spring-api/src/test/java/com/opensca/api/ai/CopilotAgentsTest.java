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
  void 九个预置角色齐全() {
    List<Map<String, Object>> all = CopilotAgents.all();
    assertThat(all).hasSize(9);
    assertThat(all).extracting(m -> m.get("id"))
        .containsExactly("risk", "compliance", "remediation", "license",
            "scan", "supplier", "asset", "tracking", "report");
  }

  @Test
  void 新增角色工具面独立() {
    // 许可证助手不拿扫描/检查表工具；报告助手不拿检查表工具
    assertThat(CopilotAgents.find("license").tools())
        .containsExactly("license.policy", "projects.search");
    assertThat(CopilotAgents.find("report").tools())
        .containsExactly("reports.list", "findings.stats", "projects.search");
    // 诊断助手拿诊断工具 + 任务列表 + 项目搜索（不拿 findings/检查表）
    assertThat(CopilotAgents.find("scan").tools())
        .containsExactly("scan.diagnose", "scans.recent", "projects.search");
    // 供应商助手查供应商聚合；资产助手查组件；跟踪助手查复核进展
    assertThat(CopilotAgents.find("supplier").tools())
        .containsExactly("supplier.risk", "projects.search", "findings.stats");
    assertThat(CopilotAgents.find("asset").tools())
        .containsExactly("assets.list", "projects.search", "findings.stats");
    assertThat(CopilotAgents.find("tracking").tools())
        .containsExactly("review.status", "projects.search", "findings.stats");
    // 修复助手补了 findings.top（明细），仍不拿检查表工具
    assertThat(CopilotAgents.find("remediation").tools())
        .containsExactly("findings.stats", "findings.top", "projects.search");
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

  @Test
  void 每个角色都有非空角色提示() {
    for (CopilotAgents.Definition agent : List.of(
        CopilotAgents.find("risk"), CopilotAgents.find("compliance"),
        CopilotAgents.find("remediation"), CopilotAgents.find("license"),
        CopilotAgents.find("scan"), CopilotAgents.find("supplier"),
        CopilotAgents.find("asset"), CopilotAgents.find("tracking"),
        CopilotAgents.find("report"))) {
      assertThat(agent.focus()).isNotBlank();
      assertThat(agent.name()).isNotBlank();
      assertThat(agent.description()).isNotBlank();
    }
  }
}
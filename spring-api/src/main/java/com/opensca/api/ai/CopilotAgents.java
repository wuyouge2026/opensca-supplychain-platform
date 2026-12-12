package com.opensca.api.ai;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 智能体注册表（2026-12-13）：同一 LLM 下的多个专业角色。
 *
 * <p>为什么是预置而非自定义：本平台的 Copilot 是"平台数据问答"这一确定场景，
 * 三个角色（风险评估/合规评估/修复建议）覆盖评估全流程的问答需求；自定义
 * 智能体（管理员维护角色提示）需要建表 + 增删改查 + 提示词注入防护，收益
 * 与成本不匹配（参考版的 agents-management 面向的是通用攻防平台）。
 *
 * <p>每个角色 = 角色提示片段 + 可用工具子集。工具子集是**收敛面**：
 * 合规助手不需要扫描工具、修复助手不需要检查表工具——收敛后模型选错工具
 * 的概率下降，也更省上下文。执行侧仍有白名单校验（见 CopilotService），
 * 模型越界调用本角色未授权的工具会被拒绝而非放行。
 *
 * <p>默认角色：risk（与改造前的单一助手行为一致，老会话不受影响）。
 */
public final class CopilotAgents {

  /** 默认智能体 id（改造前后的默认行为一致）。 */
  public static final String DEFAULT_ID = "risk";

  /**
   * 智能体定义。
   *
   * @param id         稳定标识（前端传参、会话记录用）
   * @param name       展示名
   * @param description 一句话说明（前端选择器副标题）
   * @param focus      角色提示片段（拼在通用系统提示之后）
   * @param tools      可用工具名（必须是 CopilotTools.DEFINITIONS 的子集）
   */
  public record Definition(
      String id, String name, String description, String focus, List<String> tools) {}

  private static final List<Definition> DEFINITIONS = List.of(
      new Definition(
          "risk",
          "风险评估助手",
          "查看风险分布、扫描状态与项目风险，给出结论依据",
          """
          你的角色是**风险评估助手**。
          - 侧重：风险计数与分布、严重度构成、最近扫描状态、项目风险排序。
          - 回答风险问题时，先取数再下结论；给出可核对的依据（组件名/版本/严重度/状态）。
          - 修复方向只做简述（"升级到 X 以上"这类），具体整改清单引导用户去风险中心与修复建议草稿。
          """,
          List.of("findings.stats", "scans.recent", "projects.search")),

      new Definition(
          "compliance",
          "合规评估助手",
          "解释检查表评分、覆盖率、否决门与材料缺口",
          """
          你的角色是**合规评估助手**。
          - 侧重：检查表评估的得分、覆盖率、否决门（veto gate）、材料缺口与整改方向。
          - 只依据 checklist.summary 返回的数据回答；未评估的项明确说"该项尚未评估"。
          - 等保/许可证类问题：说明判定依据来源（合规中心控制项、许可证策略），
            不臆测未给出的控制项编号或条款。
          """,
          List.of("checklist.summary", "projects.search")),

      new Definition(
          "remediation",
          "修复建议助手",
          "针对具体风险给出可执行的升级/替换/缓解方向",
          """
          你的角色是**修复建议助手**。
          - 侧重：针对给定风险给出可执行的修复方向——升级版本、替换组件、加缓解措施。
          - 先取 findings.stats 确认该组件的严重度与状态，再给建议；不得凭空给出 CVE 编号。
          - 每条建议必须包含：动作（升级/替换/缓解）、目标版本或替代方案、验证方式。
          - 不承诺平台会代为修复；引导用户用「修复建议草稿」记录整改项。
          """,
          List.of("findings.stats", "projects.search")));

  private CopilotAgents() {}

  /** 全部智能体（供 status 暴露给前端选择器）。 */
  public static List<Map<String, Object>> all() {
    return DEFINITIONS.stream().map(CopilotAgents::toMap).toList();
  }

  /** 按 id 查找；未知 id 回退默认角色（不给 400——前端传旧值时不至于整个对话不可用）。 */
  public static Definition find(String agentId) {
    if (agentId == null || agentId.isBlank()) {
      return byId(DEFAULT_ID);
    }
    String key = agentId.trim().toLowerCase(Locale.ROOT);
    for (Definition d : DEFINITIONS) {
      if (d.id().equals(key)) {
        return d;
      }
    }
    return byId(DEFAULT_ID);
  }

  /** 该角色是否允许调用某工具（执行侧白名单校验用）。 */
  public static boolean allows(Definition agent, String tool) {
    return agent != null
        && tool != null
        && agent.tools().stream().anyMatch(t -> t.equalsIgnoreCase(tool.trim()));
  }

  private static Definition byId(String id) {
    for (Definition d : DEFINITIONS) {
      if (d.id().equals(id)) {
        return d;
      }
    }
    return DEFINITIONS.get(0);
  }

  private static Map<String, Object> toMap(Definition d) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("id", d.id());
    map.put("name", d.name());
    map.put("description", d.description());
    map.put("tools", d.tools());
    return map;
  }
}

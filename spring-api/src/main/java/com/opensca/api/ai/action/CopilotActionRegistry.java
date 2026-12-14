package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotToolNames;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Copilot 可执行动作注册表（v1，纯逻辑）。
 *
 * <p><b>唯一真相（R2）：</b>本类是「哪个智能体能提案哪个动作」的唯一声明处。
 * {@code CopilotAgents} 只定义角色提示与只读工具，不再重复声明可用动作——若两边各写一份，
 * 迟早出现「提示词说能做、服务端拒绝」的分叉，而写操作上的分叉意味着用户点了确认才发现
 * 提案非法。提示词里的动作清单由 {@link #all()} + {@link #belongsToAgent} 现算。
 *
 * <p>为什么是纯逻辑：动作清单、角色收敛、状态白名单都不依赖数据库或配置，因此这里没有
 * Spring 注入、没有状态、没有 IO。提案落库与确认执行分别由 CopilotActionService 负责。
 *
 * <p>为什么未知动作返回 {@code null} 而不是回退默认：角色回退默认是安全的（只读问答，最多
 * 答偏），动作回退默认不安全——会把「删除 / 拼错的意图」当成某个合法动作去改数据。调用方
 * 必须显式处理 null 并拒绝提案；这里不提供任何默认动作。
 *
 * <p>为什么复核状态要在这里拦：{@code FindingService.submitReview} 的 switch 对未知状态走
 * default 分支、静默保留旧状态。模型若输出 DELETED，用户会看到「已提交」但数据没变。在提案
 * 前抛 {@link IllegalArgumentException}，让失败发生在用户确认之前。
 */
public final class CopilotActionRegistry {

  /** 复核动作 id：v1 唯一开放的写动作。 */
  public static final String FINDING_REVIEW = "finding.review";

  /** v1 只允许这两个角色提案复核：修复助手给整改建议，跟踪助手看复核进度。 */
  private static final Set<String> FINDING_REVIEW_AGENTS = Set.of("remediation", "tracking");

  /** 复测动作 id（v2）。 */
  public static final String FINDING_RETEST = "finding.retest";

  /** 允许提案复测的角色：修复与跟踪。 */
  private static final Set<String> FINDING_RETEST_AGENTS =
      Set.of("remediation", "tracking");

  /** 合法复核状态：与 FindingService.submitReview 的四个 case 严格对应。 */
  private static final Set<String> VALID_REVIEW_STATUSES =
      Set.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX");

  /** 单批最多影响的条数：超出即拒绝，不截断（截断会让用户误以为全部改完）。 */
  private static final int MAX_BATCH = 5;

  /** 参数说明（随动作清单进系统提示，告诉模型该给哪些字段）。 */
  private static final String FINDING_REVIEW_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "projectId":{"type":"integer","description":"项目 id，与 projectKeyword 二选一"},
        "severity":{"type":"string","enum":["critical","high","medium","low","info"],"description":"按严重度缩小范围（可选）"},
        "status":{"type":"string","enum":["CONFIRMED","FALSE_POSITIVE","FIXED","WONT_FIX"]},
        "comment":{"type":"string","description":"复核备注（可选）"}
      },"required":["status"]}
      """;

  /**
   * 复核动作的结构化参数 schema（发给模型用）。
   *
   * <p>与 {@link #FINDING_REVIEW_ARGS_SCHEMA} 是同一份语义的两种形态：文本形态进系统提示（人读、
   * 省 token），结构化形态进 {@code tools[].function.parameters}（模型照它填参数）。
   * {@code CopilotActionRegistryTest} 断言两者的参数名/必填集合一致——写错一处就会让模型按
   * 另一个名字填参数，实测表现是「提案总是命中 0 条」。
   */
  private static final Map<String, Object> FINDING_REVIEW_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "projectId", integerProperty("项目 id，与 projectKeyword 二选一"),
          "severity", enumProperty(
              List.of("critical", "high", "medium", "low", "info"), "按严重度缩小范围（可选）"),
          "status", enumProperty(
              List.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX"), "目标复核状态（必填）"),
          "comment", stringProperty("复核备注（可选）")),
      "required", List.of("status"));

  /** 复测动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> FINDING_RETEST_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id（可由 projects.search 解析）"),
          "severity", enumProperty(
              List.of("critical", "high", "medium", "low", "info"), "按严重度缩小范围（可选）"),
          "comment", stringProperty("复测说明（可选）")),
      "required", List.of("projectId"));

  /**
   * 动作定义。
   *
   * @param id 稳定标识（模型输出与提案表 action_id 都用它）
   * @param name 展示名（确认卡片标题）
   * @param riskLevel 风险等级：LOW / MEDIUM（进入提示词，帮助模型谨慎使用）
   * @param maxBatch 单批最多影响的条数
   * @param description 给模型看的语义说明
   * @param argsSchema 参数说明（进入提示词，人读）
   * @param params 结构化参数 schema（JSON Schema object，进入 {@code tools[].function.parameters}）
   */
  public record ActionDef(
      String id,
      String name,
      String riskLevel,
      int maxBatch,
      String description,
      String argsSchema,
      Map<String, Object> params) {}

  private static final List<ActionDef> ACTIONS =
      List.of(
          new ActionDef(
              FINDING_REVIEW,
              "风险复核",
              "LOW",
              MAX_BATCH,
              "把符合筛选条件的一批风险复核为确认 / 误报 / 已修复 / 不修复，并附备注；"
                  + "单批最多 5 条，超出应缩小范围而不是自动截断。",
              FINDING_REVIEW_ARGS_SCHEMA,
              FINDING_REVIEW_PARAMS),
          new ActionDef(
              FINDING_RETEST,
              "发起复测",
              "LOW",
              MAX_BATCH,
              "对一批已处置的风险发起复测验证（复测中心跟踪进度）；单批最多 5 条。"
                  + "只能对已处置（确认/已修复/不修复）的风险发起，未处置的会被跳过。",
              "{projectId（必填）、severity（可选）、comment（可选：复测说明）}",
              FINDING_RETEST_PARAMS));

  private CopilotActionRegistry() {}

  /**
   * 全部动作转成 OpenAI {@code tools} 数组（结构化 tool calling）。
   *
   * <p>动作与只读工具**同处一个 tools 列表**：模型只发一次 {@code tool_calls}，Spring 侧按名字
   * 分派——命中本注册表即动作提案（终态），否则才执行只读工具。因此动作的 name 也必须换成
   * 线上名（{@link CopilotToolNames#toWire}），回来时再还原。
   *
   * <p>描述里显式写明「用户确认后才执行」：写动作与只读工具混在一个列表里，若不点明这一点，
   * 模型很容易把提案说成「已执行」，而这是本功能最不能出的错。
   *
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools() {
    return openAiTools(id -> true);
  }

  /**
   * 按许可过滤后转成 OpenAI {@code tools} 数组（过滤条件即 {@link #belongsToAgent}）。
   *
   * @param allow 动作 id 是否下发；null 表示全部
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools(Predicate<String> allow) {
    List<Map<String, Object>> entries = new ArrayList<>();
    for (ActionDef action : ACTIONS) {
      if (allow != null && !allow.test(action.id())) {
        continue;
      }
      Map<String, Object> function = new LinkedHashMap<>();
      function.put("name", CopilotToolNames.toWire(action.id()));
      function.put(
          "description",
          "写动作「" + action.name() + "」（风险等级 " + action.riskLevel()
              + "，单批最多 " + action.maxBatch() + " 条）：" + action.description()
              + " 调用后本轮结束、等待用户在界面上确认，不要声称已经执行。");
      function.put("parameters", action.params());
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("type", "function");
      entry.put("function", function);
      entries.add(entry);
    }
    return entries;
  }

  /** 保持参数出现顺序的 map（与 argsSchema 的字段顺序一致，便于人读与测试比对）。 */
  private static Map<String, Object> orderedMap(Object... nameThenSchema) {
    Map<String, Object> properties = new LinkedHashMap<>();
    for (int i = 0; i + 1 < nameThenSchema.length; i += 2) {
      properties.put(String.valueOf(nameThenSchema[i]), nameThenSchema[i + 1]);
    }
    return properties;
  }

  private static Map<String, Object> stringProperty(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "string");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> integerProperty(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "integer");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> enumProperty(List<String> values, String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "string");
    property.put("enum", values);
    property.put("description", description);
    return property;
  }

  /**
   * 全部动作定义（供提示词与 /status 暴露）。
   *
   * @return 不可变列表；v1 只有 {@code finding.review}
   */
  public static List<ActionDef> all() {
    return ACTIONS;
  }

  /**
   * 按 id 查找动作。
   *
   * <p>未知（含 null）一律返回 {@code null}，绝不回退到某个默认动作：动作会改数据，猜错的
   * 代价是「用户以为在复核、实际执行了别的写操作」，不可接受。调用方必须显式判空并拒绝。
   *
   * @param id 模型输出的动作 id
   * @return 命中定义；未知或 null 时为 {@code null}
   */
  public static ActionDef find(String id) {
    if (id == null) {
      return null;
    }
    String key = id.trim();
    for (ActionDef action : ACTIONS) {
      if (action.id().equals(key)) {
        return action;
      }
    }
    return null;
  }

  /**
   * 该角色是否允许提案该动作（角色收敛）。
   *
   * <p>v1 只有 {@code finding.review}：仅 remediation / tracking 可以提案。其余八个角色只做
   * 只读问答——让风险 / 合规助手提案复核，会把「解释风险」误变成「改风险状态」。
   *
   * <p>动作 id 必须是已登记的那一个；未知动作不属于任何角色，不能靠角色名单蒙混过关。
   *
   * @param agentId 角色 id（大小写与首尾空白不敏感，与 {@code CopilotAgents.find} 一致）
   * @param actionId 动作 id
   * @return 允许提案为 true；未知角色、未知动作或角色无权均为 false
   */
  public static boolean belongsToAgent(String agentId, String actionId) {
    if (agentId == null || actionId == null) {
      return false;
    }
    String key = actionId.trim();
    Set<String> allowed =
        FINDING_REVIEW.equals(key) ? FINDING_REVIEW_AGENTS
        : FINDING_RETEST.equals(key) ? FINDING_RETEST_AGENTS
        : null;
    return allowed != null && allowed.contains(agentId.trim().toLowerCase(Locale.ROOT));
  }

  /**
   * 校验复核状态是否合法，非法即抛 {@link IllegalArgumentException}。
   *
   * <p>白名单与 {@code FindingService.submitReview} 的四个 case 严格一致。之所以要在提案阶段
   * 拦截：下游 switch 对未知值走 default、静默保留旧状态，用户会以为复核成功。
   *
   * <p>大小写不敏感（"confirmed" 合法）：下游自己会 {@code toUpperCase()}，这里对齐的是
   * 「大小写不构成非法值」。但本方法**比下游更严格**——不做 {@code trim}，任何首尾空白一律
   * 拒绝。原因是下游 {@code toUpperCase()} 不 trim："CONFIRMED " 会错过全部 case、落到 default
   * 分支，finding 状态不变，而原始带空格的值照旧写进 finding_review 与审计。校验层若先把
   * 空白规范化掉，就等于放行一次「用户看到已提交、数据却没变」的静默失败；且本方法返回 void，
   * 无法把规范化后的值交还调用方。宁可在这里拒绝并让用户去掉空白。
   *
   * @param status 模型给出的复核状态（原样校验，不做空白规范化）
   * @throws IllegalArgumentException 状态为 null / 仅空白 / 不在白名单内（含首尾空白）
   */
  public static void requireValidReviewStatus(String status) {
    if (status == null || status.isBlank()) {
      throw new IllegalArgumentException(
          "复核状态不能为空，必须是 CONFIRMED / FALSE_POSITIVE / FIXED / WONT_FIX 之一");
    }
    String normalized = status.toUpperCase(Locale.ROOT);
    if (!VALID_REVIEW_STATUSES.contains(normalized)) {
      throw new IllegalArgumentException(
          "不支持的复核状态：\""
              + status
              + "\"，必须是 CONFIRMED / FALSE_POSITIVE / FIXED / WONT_FIX 之一");
    }
  }
}

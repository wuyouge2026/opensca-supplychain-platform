package com.opensca.api.enterprise;

import com.opensca.api.ai.CopilotKnowledge;
import com.opensca.api.auth.AuthService;
import com.opensca.api.ai.CopilotService;
import com.opensca.api.ai.CopilotTools;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 能力中心聚合端点（2026-12-12，参考版 capabilities 三域按本平台数据源落地）。
 *
 * <p>GET /api/enterprise/capabilities 返回三域状态，供能力中心页一次拉取：
 * <ul>
 *   <li>agent —— 智能体：Copilot 可用性 / 模型 / 知识库版本 / 内置工具清单</li>
 *   <li>knowledge —— 知识资产：漏洞情报库刷新时间（scanner /intel/state 转发）、
 *       许可策略数、检查表模板数、Copilot 知识库版本</li>
 *   <li>skills —— 技能：内置 Copilot 工具数 + 通道覆盖说明（引擎卡片在前端
 *       由 TOOL_INVENTORY + rulehub/status 渲染，不在此重复）</li>
 * </ul>
 *
 * <p>权限与租户：customerScope 校验当前会话；intel 状态经 ScannerBusinessClient
 * 内部凭据转发（不对外暴露 scanner 端口）。
 */
@RestController
@RequestMapping("/api/enterprise")
public class CapabilityCenterController {
  private final CopilotService copilotService;
  private final CopilotKnowledge copilotKnowledge;
  private final ScannerBusinessClient scannerClient;
  private final JdbcTemplate jdbcTemplate;
  private final CustomerScope customerScope;

  public CapabilityCenterController(CopilotService copilotService,
      CopilotKnowledge copilotKnowledge, ScannerBusinessClient scannerClient,
      JdbcTemplate jdbcTemplate, CustomerScope customerScope) {
    this.copilotService = copilotService;
    this.copilotKnowledge = copilotKnowledge;
    this.scannerClient = scannerClient;
    this.jdbcTemplate = jdbcTemplate;
    this.customerScope = customerScope;
  }

  @GetMapping("/capabilities")
  public Map<String, Object> capabilities() {
    customerScope.requireOwnedCustomer(null);
    AuthService.SessionUser user = com.opensca.api.security.TenantContext.get();
    Long tenantId = user == null ? null : user.tenantId();
    if (tenantId == null) {
      throw new com.opensca.api.common.ForbiddenException("未识别到登录租户，拒绝访问能力中心");
    }

    Map<String, Object> result = new LinkedHashMap<>();

    // ── 智能体（Copilot）──
    Map<String, Object> status = copilotService.status();
    Map<String, Object> agent = new LinkedHashMap<>();
    agent.put("available", status.get("available"));
    agent.put("enabled", status.get("enabled"));
    agent.put("model", status.get("model"));
    agent.put("historyEnabled", status.get("historyEnabled"));
    agent.put("knowledgeVersion", copilotKnowledge.version());
    agent.put("tools", CopilotTools.names());
    // 智能体清单（含各自可用工具）：能力中心 → 智能体页展示
    agent.put("agents", status.get("agents"));
    agent.put("defaultAgent", status.get("defaultAgent"));
    agent.put("groups", status.get("agentGroups"));
    result.put("agent", agent);

    // ── 知识资产 ──
    Map<String, Object> knowledge = new LinkedHashMap<>();
    knowledge.put("copilotKnowledgeVersion", copilotKnowledge.version());
    // 正文来源：db（在线编辑版）/ packaged（内置默认）——普通用户也可见
    knowledge.put("copilotKnowledgeSource", copilotKnowledge.source());
    // 情报库：scanner /intel/state 转发（内部凭据；不可用时置空，页面显示 —）
    Map<String, Object> intelState = safeIntelState();
    knowledge.put("intelLastCollect", intelState.get("last_collect_time"));
    // 已知漏洞去重条数：扫描服务已改为只回 count（不再回传整份 id 列表，
    // 5 万条 id 会让每 60 秒一次的刷新白白拉近 1MB）
    Object knownCount = intelState.get("known_ids_count");
    knowledge.put("intelVulnCount", knownCount instanceof Number n ? n.longValue() : 0L);
    knowledge.put("intelKnownIdsLimit", intelState.get("known_ids_limit"));
    knowledge.put("licensePolicyCount",
        getCount("SELECT COUNT(*) FROM license_policy WHERE tenant_id = ?", tenantId));
    knowledge.put("checklistTemplateCount",
        getCount("SELECT COUNT(*) FROM checklist_template WHERE tenant_id = ?", tenantId));
    result.put("knowledge", knowledge);

    // ── 技能（内置 Copilot 工具即智能体的技能面）──
    Map<String, Object> skills = new LinkedHashMap<>();
    skills.put("copilotToolCount", CopilotTools.names().size());
    skills.put("copilotTools", CopilotTools.names());
    result.put("skills", skills);

    return result;
  }

  /** 情报库状态转发：scanner 不可用/未配置时返回空结构（页面显示 —，不 500）。 */
  private Map<String, Object> safeIntelState() {
    try {
      return scannerClient.getMap("/intel/state");
    } catch (Exception ex) {
      return new java.util.HashMap<>(java.util.Map.of("last_vuln_ids", java.util.List.of()));
    }
  }

  private int getCount(String sql, Object... args) {
    Integer count = jdbcTemplate.queryForObject(sql, Integer.class, args);
    return count != null ? count : 0;
  }
}

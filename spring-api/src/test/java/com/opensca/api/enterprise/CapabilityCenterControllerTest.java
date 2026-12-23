package com.opensca.api.enterprise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.ai.CopilotKnowledge;
import com.opensca.api.auth.AuthService;
import com.opensca.api.ai.CopilotService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 能力中心聚合端点（三域）行为锁定。
 *
 * <p>回归要点：intel 状态转发在 scanner 不可用时降级为空结构（不 500）；
 * 智能体域透传 Copilot 状态与知识库版本；知识域含许可策略/模板计数。
 */
class CapabilityCenterControllerTest {

  private JdbcTemplate jdbcTemplate;
  private ScannerBusinessClient scannerClient;
  private CapabilityCenterController controller;

  @org.junit.jupiter.api.AfterEach
  void tearDown() {
    com.opensca.api.security.TenantContext.clear();
  }

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    scannerClient = mock(ScannerBusinessClient.class);
    CopilotService copilotService = mock(CopilotService.class);
    when(copilotService.status()).thenReturn(Map.of(
        "available", true, "enabled", true, "model", "Qwen3.8-27B", "historyEnabled", true));
    CopilotKnowledge knowledge = mock(CopilotKnowledge.class);
    when(knowledge.version()).thenReturn("2026-11-05b");
    CustomerScope customerScope = mock(CustomerScope.class);
    Mockito.lenient().when(customerScope.requireOwnedCustomer(org.mockito.ArgumentMatchers.isNull()))
        .thenReturn(null);
    com.opensca.api.security.TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "Administrator", java.util.Set.of("ADMIN"), 0L, 1L));

    controller = new CapabilityCenterController(
        copilotService, knowledge, scannerClient, jdbcTemplate, customerScope);
  }

  @Test
  void 三域齐全_智能体知识技能() {
    when(jdbcTemplate.queryForObject(anyString(), org.mockito.ArgumentMatchers.eq(Integer.class),
        org.mockito.ArgumentMatchers.any(Object[].class))).thenReturn(15);
    when(scannerClient.getMap(anyString()))
        .thenReturn(Map.of("last_collect_time", "2026-12-12T08:00:00Z", "last_vuln_ids", new String[1200]));

    Map<String, Object> result = controller.capabilities();

    assertThat(result).containsKeys("agent", "knowledge", "skills");
    Map<?, ?> agent = (Map<?, ?>) result.get("agent");
    assertThat(agent.get("model")).isEqualTo("Qwen3.8-27B");
    assertThat(agent.get("knowledgeVersion")).isEqualTo("2026-11-05b");
    Map<?, ?> knowledge = (Map<?, ?>) result.get("knowledge");
    assertThat(knowledge.get("licensePolicyCount")).isEqualTo(15);
    assertThat(knowledge.get("intelLastCollect")).isEqualTo("2026-12-12T08:00:00Z");
    Map<?, ?> skills = (Map<?, ?>) result.get("skills");
    // 工具总数随角色扩面（2026-12-13：4 → 7 → 12；批次 ① 新增 9 个只读查询工具 → 21；
    // 2026-12-16 技能机制新增 skill / skill_script → 23；
    // 2026-12-18 scan 角色接历史制品重扫只读工具 scans.recentUploads → 24；
    // 2026-12-19 七阶段编排新增 stages.list / exceptions.list → 26）
    assertThat((List<?>) skills.get("copilotTools")).hasSize(26);
  }

  @Test
  void scanner不可用时_情报域降级为空结构_不抛异常() {
    when(scannerClient.getMap(anyString()))
        .thenThrow(new IllegalStateException("scanner down"));

    Map<String, Object> result = controller.capabilities();

    Map<?, ?> knowledge = (Map<?, ?>) result.get("knowledge");
    assertThat(knowledge.get("intelLastCollect")).isNull();
    // 按数值比较而非 isEqualTo(0)：该字段是 long（count），直接与 Integer 0 比
    // 会因 Integer.equals(Long) 恒为 false 而误报
    assertThat(((Number) knowledge.get("intelVulnCount")).longValue()).isZero();
  }
}

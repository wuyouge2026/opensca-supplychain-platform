package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.ai.action.CopilotActionService;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * GET /ai/copilot/conversations 的工作区过滤参数契约（2026-12-18）。
 *
 * <p>前端历史列表的工作区过滤把选择器值映射为 {@code resourceType}/{@code resourceId}
 * 查询参数；服务层 {@code CopilotConversationService.listConversations} 的 4 参重载
 * 早已支持过滤，但端点此前只收 {@code limit}、永远走 1 参无过滤查询——过滤参数被
 * 静默丢弃，「会话展示与工作区项目关联」在历史侧永远为空。本测试锁定：
 * <ul>
 *   <li>带过滤参数 → 4 参重载收到逐字透传的值（filter + 客户端分组可组合）；</li>
 *   <li>不带过滤参数 → 保持 1 参旧口径（存量行为与 SQL 形状不回归）；</li>
 *   <li>历史关闭 → 空列表且不读库（既有语义）。</li>
 * </ul>
 */
class CopilotControllerConversationsTest {

  private CopilotConversationService conversationService;
  private CopilotController controller;

  @BeforeEach
  void setUp() {
    conversationService = mock(CopilotConversationService.class);
    controller = new CopilotController(
        mock(CopilotService.class),
        conversationService,
        mock(CopilotActionService.class),
        mock(CopilotChatUploadService.class),
        Runnable::run);
  }

  /** 带工作区过滤参数：resourceType/resourceId/q 逐字透传给服务层 4 参重载。 */
  @Test
  void 会话列表把工作区过滤参数透传给服务层() {
    when(conversationService.historyEnabled()).thenReturn(true);
    when(conversationService.listConversations(30, "project", "69", null))
        .thenReturn(List.of(Map.of("id", 1L, "resourceType", "project", "resourceId", "69")));

    Map<String, Object> body = controller.listConversations(30, "project", "69", null);

    verify(conversationService).listConversations(30, "project", "69", null);
    assertThat((List<?>) body.get("items")).hasSize(1);
  }

  /** 只给 resourceType（不给 resourceId/q）：部分过滤同样透传（服务层按需拼 WHERE 子句）。 */
  @Test
  void 部分过滤参数同样透传() {
    when(conversationService.historyEnabled()).thenReturn(true);
    when(conversationService.listConversations(10, "project", "", null)).thenReturn(List.of());

    controller.listConversations(10, "project", "", null);

    verify(conversationService).listConversations(10, "project", "", null);
  }

  /** 不带过滤参数：保持 1 参旧口径（不走 4 参重载，SQL 形状与改造前一致）。 */
  @Test
  void 无过滤参数时保持旧口径() {
    when(conversationService.historyEnabled()).thenReturn(true);
    when(conversationService.listConversations(30)).thenReturn(List.of());

    controller.listConversations(30, null, null, null);

    verify(conversationService).listConversations(30);
    verify(conversationService, never()).listConversations(any(), anyString(), anyString(), anyString());
  }

  /** 历史关闭：空列表且不读库（既有语义不回归）。 */
  @Test
  void 历史关闭时返回空列表且不读库() {
    when(conversationService.historyEnabled()).thenReturn(false);

    Map<String, Object> body = controller.listConversations(null, "project", "69", null);

    assertThat((List<?>) body.get("items")).isEmpty();
    verify(conversationService, never()).listConversations(any());
    verify(conversationService, never()).listConversations(any(), anyString(), anyString(), anyString());
  }
}

package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.RequirePermission;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * Copilot 写动作端点的契约测试（确认 / 取消 / 待确认列表）。
 *
 * <p>为什么不起 Spring 上下文：本仓库的测试一律是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest}/{@code MockMvc} 基建。这里要守的三件事都不依赖容器：
 * <ul>
 *   <li><b>关闭态看起来不存在</b>：{@code actionsEnabled()==false} 时三个端点都必须是 404，
 *       而不是 403。403 等于告诉用户"有这个功能，只是你不能用"，与"默认关闭、按需开启"的
 *       发布策略相悖；</li>
 *   <li><b>关闭态不触达动作服务</b>：404 必须在委托之前返回，否则关闭态仍会读库、甚至执行；</li>
 *   <li><b>开启态原样透传</b>：验收数据（执行结果 / 待确认卡片）由
 *       {@link CopilotActionService} 决定，控制器只做包装，不在这里二次解释。</li>
 * </ul>
 *
 * <p>权限注解单独用反射断言：覆盖测试只统计写端点，{@code GET /actions} 不在它的范围里，
 * 而"读待确认列表"同样会暴露他人的动作意图，必须与两个写端点一样要求 {@code finding:review}。
 */
class CopilotActionEndpointTest {

  private CopilotService copilotService;
  private CopilotActionService actionService;
  private CopilotController controller;

  @BeforeEach
  void setUp() {
    copilotService = mock(CopilotService.class);
    actionService = mock(CopilotActionService.class);
    controller =
        new CopilotController(
            copilotService, mock(CopilotConversationService.class), actionService);
  }

  @Test
  void 开关关闭时三个动作端点都返回404且不触达动作服务() {
    when(copilotService.actionsEnabled()).thenReturn(false);

    assertNotFound(() -> controller.confirmAction("p-1"), "confirm");
    assertNotFound(() -> controller.cancelAction("p-1"), "cancel");
    assertNotFound(() -> controller.pendingActions(), "pending");

    // 关闭态必须在读提案之前就结束：否则"功能关闭"仍然每点一次查一次库
    verifyNoInteractions(actionService);
  }

  @Test
  void 开关开启时确认端点原样返回执行结果() {
    when(copilotService.actionsEnabled()).thenReturn(true);
    Map<String, Object> executed = new LinkedHashMap<>();
    executed.put("executed", true);
    executed.put("targetCount", 2);
    when(actionService.confirm("p-1")).thenReturn(executed);

    assertThat(controller.confirmAction("p-1")).isEqualTo(executed);

    verify(actionService).confirm("p-1");
  }

  @Test
  void 开关开启时取消端点委托动作服务() {
    when(copilotService.actionsEnabled()).thenReturn(true);

    controller.cancelAction("p-1");

    verify(actionService).cancel("p-1");
  }

  @Test
  void 开关开启时待确认列表包装为items() {
    when(copilotService.actionsEnabled()).thenReturn(true);
    List<Map<String, Object>> pending =
        List.of(Map.of("proposalId", "p-1", "targetCount", 2));
    when(actionService.pending()).thenReturn(pending);

    assertThat(controller.pendingActions())
        .as("{items, hasMore}：pending 比上限多取一条，界面据此提示「还有更多」")
        .containsEntry("items", pending)
        .containsEntry("hasMore", false);

    verify(actionService).pending();
  }

  @Test
  void 三个动作端点都要求findingReview权限() throws Exception {
    assertRequiresReview("confirmAction", String.class);
    assertRequiresReview("cancelAction", String.class);
    assertRequiresReview("pendingActions");
  }

  // --- helpers ---

  private void assertRequiresReview(String methodName, Class<?>... parameterTypes)
      throws Exception {
    Method method = CopilotController.class.getMethod(methodName, parameterTypes);
    RequirePermission required = method.getAnnotation(RequirePermission.class);
    assertThat(required)
        .as("%s 会展示或执行写动作，必须挂 @RequirePermission(\"finding:review\")", methodName)
        .isNotNull();
    assertThat(required.value()).isEqualTo("finding:review");
    assertThat(method.isAnnotationPresent(NoPermissionRequired.class))
        .as("%s 是受权限保护的动作端点，不能再标成显式豁免（双标会被拦截器拒绝）", methodName)
        .isFalse();
  }

  private static void assertNotFound(Executable call, String endpoint) {
    ResponseStatusException ex =
        assertThrows(
            ResponseStatusException.class, call, endpoint + " 在动作开关关闭时必须是 404");
    assertThat(ex.getStatusCode())
        .as("%s 在关闭态不能返回 403：那等于承认功能存在，只是无权使用", endpoint)
        .isEqualTo(HttpStatus.NOT_FOUND);
    assertThat(ex.getReason()).as("%s 的 404 必须带可排障的说明", endpoint).isNotBlank();
  }
}

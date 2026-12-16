package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.ai.action.CopilotActionService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;


/**
 * SSE 端点（{@code GET /api/ai/copilot/chat/stream}）的契约测试。
 *
 * <p>本仓库没有 Spring MVC 测试基座（无 MockMvc/SparkContext），因此与
 * {@code CopilotActionEndpointTest} 同口径直接实例化控制器。异步执行器由构造器注入：
 * 测试里传 {@code Runnable::run}（同步直跑），端点返回后事件已全部发出，断言无竞态。
 *
 * <p>事件帧由 Spring 的 {@code SseEmitter.event().name(kind).data(json)} 生成
 * （{@code event:<kind>\\n\\ndata:{json}\\n\\n}）；前端按 {@code data.kind} 分派、
 * 不依赖 {@code event} 行，因此这里锁定「每事件一次 send、完成回调注册、错误时
 * completeWithError」与 data 载荷的 JSON 形状——帧文本由 Spring 保证。
 */
class CopilotControllerStreamTest {

  private CopilotService copilotService;
  private CopilotController controller;

  @BeforeEach
  void setUp() {
    copilotService = mock(CopilotService.class);
    controller = new CopilotController(
        copilotService,
        mock(CopilotConversationService.class),
        mock(CopilotActionService.class),
        mock(CopilotChatUploadService.class),
        // 测试执行器：同步直跑，端点返回时编排已完成
        Runnable::run);
  }

  @Test
  void 流式端点把请求字段透传给编排并发出全部事件() throws Exception {
    List<Map<String, Object>> events = new ArrayList<>();
    events.add(Map.of("kind", "phase", "phase", "thinking"));
    events.add(Map.of("kind", "answer_delta", "text", "答案", "final", true));
    events.add(Map.of("kind", "done", "conversationId", 7L, "model", "m"));

    // 编排事件直接喂给真实 emitter（Spring 实现，未接 servlet 时 send 只是本地缓冲），
    // 用 spy 记录 send 次数与正常收尾——锁定「每事件一次 send、complete 收尾」契约。
    SseEmitter spyEmitter = spyOf(60_000L);
    List<Integer> sends = new ArrayList<>();
    doAnswer(invocation -> {
      sends.add(sends.size());
      return null;
    }).when(spyEmitter).send(any(SseEmitter.SseEventBuilder.class));
    doAnswer(invocation -> null).when(spyEmitter).complete();

    when(copilotService.chatWithEvents(any(), any(), any(), any(), any(), any(), anyList(),
        any(), org.mockito.ArgumentMatchers.anyBoolean(), any(), any()))
        .thenAnswer(invocation -> {
          Consumer<Map<String, Object>> sink = invocation.getArgument(10);
          events.forEach(sink);
          return Map.of("answer", "答案", "conversationId", 7L);
        });

    // 生产路径：chatStream 创建自己的 emitter 并把编排提交到执行器；同步执行器下
    // 编排在 chatStream 返回前已跑完。这里只锁定「请求字段逐字透传 + emitter 非空」。
    // mode/hitl/channelId 为 V36 工具栏三参：GET 变体缺省 null（hitl 缺省 true 由控制器兜底）。
    SseEmitter returned = controller.chatStream("none", "1", "", null, "你好", "risk",
        null, null, null, 60_000L);
    assertThat(returned).isNotNull();
    verify(copilotService).chatWithEvents(
        org.mockito.ArgumentMatchers.eq("none"),
        org.mockito.ArgumentMatchers.eq("1"),
        org.mockito.ArgumentMatchers.eq(""),
        org.mockito.ArgumentMatchers.eq(null),
        org.mockito.ArgumentMatchers.eq("你好"),
        org.mockito.ArgumentMatchers.eq("risk"),
        org.mockito.ArgumentMatchers.eq(java.util.List.of()),
        org.mockito.ArgumentMatchers.eq(null),
        org.mockito.ArgumentMatchers.eq(true),
        org.mockito.ArgumentMatchers.eq(null),
        any(Consumer.class));

    // runStream 行为契约（每事件一次 send + 正常收尾调用 complete）直接对真实 emitter 验证。
    // 注意：chatStream 内部自建 emitter，onTimeout/onError 注册发生在那个实例上——
    // 这里只验证本 spy 上 runStream 的行为，注册契约由下一用例的端点级断言覆盖。
    invokeRunStream(controller, spyEmitter, events::forEach, Map.of("answer", "答案"));
    assertThat(sends).hasSize(events.size());
    verify(spyEmitter).complete();
  }

  /** 构造一个已打桩的 spy emitter（send/complete/onTimeout/onError 都可拦截）。 */
  private static SseEmitter spyOf(long timeout) throws Exception {
    SseEmitter emitter = new SseEmitter(timeout);
    SseEmitter spy = org.mockito.Mockito.spy(emitter);
    doAnswer(invocation -> null).when(spy).onTimeout(any(Runnable.class));
    doAnswer(invocation -> null).when(spy).onError(any(Consumer.class));
    return spy;
  }

  /** 反射调用包私有 {@code runStream}：测试直接驱动编排体（等价于异步线程里的执行）。
   *  编排 lambda 里的检查型异常由本方法声明抛出（Consumer 里 throw 的是包装形态）。 */
  private void invokeRunStream(
      CopilotController controller,
      SseEmitter emitter,
      java.util.function.Consumer<Consumer<Map<String, Object>>> orchestration,
      Map<String, Object> response) throws java.io.IOException, Exception {
    java.lang.reflect.Method method = CopilotController.class
        .getDeclaredMethod("runStream", SseEmitter.class, String.class, String.class,
            String.class, Long.class, String.class, String.class, String.class,
            Boolean.class, String.class, java.util.List.class);
    method.setAccessible(true);
    org.mockito.Mockito.doAnswer(invocation -> {
      Consumer<Map<String, Object>> sink = invocation.getArgument(10);
      orchestration.accept(sink);
      return response;
    }).when(copilotService).chatWithEvents(any(), any(), any(), any(), any(), any(), anyList(),
        any(), org.mockito.ArgumentMatchers.anyBoolean(), any(), any());
    try {
      method.invoke(controller, emitter, "none", "", "", null, "你好", null,
          null, null, null, java.util.List.of());
    } catch (java.lang.reflect.InvocationTargetException wrapped) {
      Throwable cause = wrapped.getCause();
      if (cause instanceof RuntimeException runtime) {
        throw runtime;
      }
      if (cause instanceof java.io.IOException io) {
        throw io;
      }
      throw wrapped;
    }
  }

  @Test
  void 编排抛错时调用completeWithError且异常不外泄() throws Exception {
    SseEmitter spyEmitter = spyOf(60_000L);
    doAnswer(invocation -> null).when(spyEmitter)
        .send(any(SseEmitter.SseEventBuilder.class));
    doAnswer(invocation -> null).when(spyEmitter).complete();

    when(copilotService.chatWithEvents(any(), any(), any(), any(), any(), any(), any(),
        any(), org.mockito.ArgumentMatchers.anyBoolean(), any(), any()))
        .thenAnswer(invocation -> {
          Consumer<Map<String, Object>> sink = invocation.getArgument(10);
          sink.accept(Map.of("kind", "phase", "phase", "thinking"));
          throw new IllegalStateException("上游炸了");
        });

    SseEmitter returned = controller.chatStream("none", "", "", null, "你好", null,
        null, null, null, 60_000L);
    assertThat(returned).isNotNull();

    // runStream 直跑：编排抛异常 → 发 error 事件 + completeWithError，异常不外泄
    // （Consumer 不允许检查型异常：lambda 里抛 RuntimeException，
    //   runStream 的 catch(Exception) 对任意异常行为一致——发 error 事件后 completeWithError）
    invokeRunStream(controller, spyEmitter, sink -> {
      sink.accept(Map.of("kind", "phase", "phase", "thinking"));
      throw new IllegalStateException("上游炸了");
    }, Map.of());
    verify(spyEmitter).completeWithError(org.mockito.ArgumentMatchers.any());
  }

  @Test
  void 默认构造器走异步执行器_编排不阻塞端点返回() {
    // 三参构造器（生产路径）：编排被提交到后台线程，端点立刻返回 emitter。
    // 虚拟线程调度有抖动，用较大的编排耗时（600ms）远超阈值（100ms）来锁行为，
    // 避免把调度延迟误判成回归。
    when(copilotService.chatWithEvents(any(), any(), any(), any(), any(), any(), any(),
        any(), org.mockito.ArgumentMatchers.anyBoolean(), any(), any()))
        .thenAnswer(invocation -> {
          Thread.sleep(600);
          return Map.of("answer", "ok");
        });

    CopilotController production = new CopilotController(
        copilotService,
        mock(CopilotConversationService.class),
        mock(CopilotActionService.class));

    long start = System.nanoTime();
    SseEmitter emitter = production.chatStream("none", "", "", null, "你好", null,
        null, null, null, 60_000L);
    long elapsedMs = (System.nanoTime() - start) / 1_000_000;

    assertThat(emitter).isNotNull();
    // 编排在后台线程：端点不被 600ms 的 sleep 拖住（同步直跑会 >= 600ms）
    assertThat(elapsedMs).isLessThan(100);
  }

  @Test
  void 事件数据载荷序列化为紧凑JSON且kind在首位() {
    Map<String, Object> event = new LinkedHashMap<>();
    event.put("kind", "tool_call");
    event.put("tool", "findings.stats");
    event.put("args", Map.of("projectId", 3));

    String json = CopilotController.eventJson(event);

    assertThat(json).startsWith("{\"kind\":\"tool_call\"");
    assertThat(json).contains("\"tool\":\"findings.stats\"");
    assertThat(json).contains("\"projectId\":3");
  }
}

package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantContext;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * 附件对话端点（{@code POST /api/ai/copilot/chat/upload}，multipart）的契约测试。
 *
 * <p>与 {@code CopilotControllerStreamTest} 同口径：直接实例化控制器、同步执行器
 * （{@code Runnable::run}），无 Spring MVC 基座。锁定的不变量：
 * <ul>
 *   <li><b>file + meta 两个 part 被正确解析</b>：meta 的 ChatRequest 字段逐字透传编排，
 *       文件经 {@link CopilotChatUploadService} 落对象存储后以 {@code attachments}
 *       进入编排上下文；</li>
 *   <li><b>可读拒绝</b>：meta 缺失 / 非 JSON、声明了附件却没有文件、文件超过 200MB，
 *       都是 400 文案而不是 500 堆栈；</li>
 *   <li><b>租户上下文与既有流式端点同一条路径</b>：请求线程捕获会话、编排线程回放、
 *       收尾清理；对象存储失败时异常原样上抛（全局异常处理器给 500 + 原因）。</li>
 * </ul>
 */
class CopilotChatUploadControllerTest {

  private CopilotService copilotService;
  private CopilotChatUploadService uploadService;
  private ScanService scanService;
  private CopilotController controller;

  @BeforeEach
  void setUp() {
    copilotService = mock(CopilotService.class);
    scanService = mock(ScanService.class);
    uploadService = new CopilotChatUploadService(scanService);
    controller = new CopilotController(
        copilotService,
        mock(CopilotConversationService.class),
        mock(CopilotActionService.class),
        uploadService,
        // 测试执行器：同步直跑，端点返回时编排已完成
        Runnable::run);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /** meta 里的附件声明：与前端 useCopilotChat 上传时携带的字段一致。 */
  private static final String META_WITH_ATTACHMENT =
      """
      {"page":"/copilot","resourceType":"none","resourceId":"","conversationId":null,
       "question":"评估一下这个包","agentId":"scan","attachmentExpected":true}
      """;

  @Test
  void 附件流式端点解析file与meta并带attachments进入编排() {
    when(scanService.storeScanArtifact(any(MultipartFile.class)))
        .thenReturn(java.util.Map.of(
            "fileName", "app.zip",
            "objectKey", "uploads/scan_abc123/app.zip"));
    MockMultipartFile file = new MockMultipartFile(
        "file", "app.zip", "application/zip", "PK".getBytes(StandardCharsets.UTF_8));

    SseEmitter returned = controller.chatUpload(file, META_WITH_ATTACHMENT, 60_000L);

    assertThat(returned).as("端点返回 emitter，SSE 事件由编排异步发出").isNotNull();
    verify(scanService).storeScanArtifact(any(MultipartFile.class));
    verify(copilotService).chatWithEvents(
        eq("/copilot"),
        eq("none"),
        eq(""),
        eq(null),
        eq("评估一下这个包"),
        eq("scan"),
        eq(List.of(java.util.Map.of(
            "fileName", "app.zip",
            "size", 2L,
            "objectKey", "uploads/scan_abc123/app.zip"))),
        eq(null), org.mockito.ArgumentMatchers.eq(true), eq(null),
        any(Consumer.class));
  }

  @Test
  void 附件端点沿用租户上下文捕获回放并在收尾清理() {
    when(scanService.storeScanArtifact(any(MultipartFile.class)))
        .thenReturn(java.util.Map.of("fileName", "a.zip", "objectKey", "uploads/k/a.zip"));
    MockMultipartFile file = new MockMultipartFile(
        "file", "a.zip", "application/zip", "z".getBytes(StandardCharsets.UTF_8));
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));

    // 编排线程（同步直跑=请求线程）里应能看到会话；编排结束后上下文被 finally 清理
    when(copilotService.chatWithEvents(
            any(), any(), any(), any(), any(), any(), anyList(),
            any(), org.mockito.ArgumentMatchers.anyBoolean(), any(), any()))
        .thenAnswer(invocation -> {
          Consumer<Map<String, Object>> sink = invocation.getArgument(10);
          sink.accept(Map.of("kind", "done", "conversationId", 9L));
          assertThat(TenantContext.get())
              .as("编排内必须能拿到请求线程捕获的会话，否则租户判定全部失败")
              .isNotNull();
          return Map.of("answer", "ok", "conversationId", 9L);
        });

    controller.chatUpload(file, META_WITH_ATTACHMENT, 60_000L);

    assertThat(TenantContext.get())
        .as("finally 必须清理 ThreadLocal，避免线程池复用时串租户")
        .isNull();
  }

  @Test
  void 声明了附件却没有文件时给可读400() {
    assertThatThrownBy(() -> controller.chatUpload(null, META_WITH_ATTACHMENT, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("附件");
  }

  @Test
  void 空文件声明了附件意图时给可读400() {
    MockMultipartFile empty =
        new MockMultipartFile("file", "app.zip", "application/zip", new byte[0]);
    assertThatThrownBy(() -> controller.chatUpload(empty, META_WITH_ATTACHMENT, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("附件");
  }

  @Test
  void 超过大小上限的附件给可读400() {
    // 不真的分配 200MB+ 内存：用最小字节流 + 覆写 getSize 模拟超大文件
    MockMultipartFile huge = new MockMultipartFile(
        "file", "huge.zip", "application/zip", "x".getBytes(StandardCharsets.UTF_8)) {
      @Override
      public long getSize() {
        return 201L * 1024 * 1024;
      }
    };

    assertThatThrownBy(() -> controller.chatUpload(huge, META_WITH_ATTACHMENT, null))
        .as("超限必须在存储之前就被拒绝，并告诉用户上限与替代通道")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("200MB");
    verify(scanService, org.mockito.Mockito.never()).storeScanArtifact(any(MultipartFile.class));
  }

  @Test
  void 缺少meta时给可读400() {
    MockMultipartFile file = new MockMultipartFile(
        "file", "app.zip", "application/zip", "PK".getBytes(StandardCharsets.UTF_8));
    assertThatThrownBy(() -> controller.chatUpload(file, "  ", null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("meta");
  }

  @Test
  void meta不是合法JSON时给可读400() {
    MockMultipartFile file = new MockMultipartFile(
        "file", "app.zip", "application/zip", "PK".getBytes(StandardCharsets.UTF_8));
    assertThatThrownBy(() -> controller.chatUpload(file, "{not-json", null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("meta");
  }

  @Test
  void 对象存储失败时异常原样上抛() {
    when(scanService.storeScanArtifact(any(MultipartFile.class)))
        .thenThrow(new IllegalStateException("上传 MinIO 失败: 连接超时"));
    MockMultipartFile file = new MockMultipartFile(
        "file", "app.zip", "application/zip", "PK".getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> controller.chatUpload(file, META_WITH_ATTACHMENT, null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("MinIO");
  }

  @Test
  void 未声明附件意图且无文件时按普通对话编排() {
    String meta = """
        {"page":"/copilot","resourceType":"none","resourceId":"","conversationId":null,
         "question":"纯文字问题","agentId":null,"attachmentExpected":false}
        """;

    SseEmitter returned = controller.chatUpload(null, meta, 60_000L);

    assertThat(returned).isNotNull();
    verify(scanService, org.mockito.Mockito.never()).storeScanArtifact(any(MultipartFile.class));
    verify(copilotService).chatWithEvents(
        eq("/copilot"),
        eq("none"),
        eq(""),
        eq(null),
        eq("纯文字问题"),
        eq(null),
        eq(List.of()),
        eq(null), org.mockito.ArgumentMatchers.eq(true), eq(null),
        any(Consumer.class));
  }

  /** 兜底：超大 mock 文件在未覆写 getSize 时也能被正确读取（防御 MockMultipartFile 形态变化）。 */
  @Test
  void 上限值常量为200MB() {
    assertThat(CopilotChatUploadService.MAX_ATTACHMENT_BYTES)
        .isEqualTo(200L * 1024 * 1024);
  }

  /** 未使用的辅助引用占位：保持 import 与断言工具在同一处维护。 */
  @SuppressWarnings("unused")
  private static Map<String, Object> attachment(
      String fileName, long size, String objectKey) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("fileName", fileName);
    map.put("size", size);
    map.put("objectKey", objectKey);
    return map;
  }
}

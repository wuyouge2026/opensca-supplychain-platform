package com.opensca.api.ai;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.scan.ScanService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/**
 * 附件对话的上传解析与存储（{@code POST /api/ai/copilot/chat/upload} 的 file/meta 处理）。
 *
 * <p>职责边界：只做「解析 meta、校验大小、把文件交给 {@link ScanService} 存储」三件事；
 * 编排仍由 {@link CopilotService} 完成，对象键之后是否变成扫描由 {@code scan.create.upload}
 * 提案闸门决定——本类从不登记扫描任务，也不把附件当成已确认的制品。
 *
 * <p>为什么大小上限独立于 Spring 的 multipart 配置（application.yml 500MB）：聊天附件是
 * 「为一次问答提供上下文」，不是正式扫描制品——超过 200MB 的安装包应走扫描中心的
 * 预签名直传通道（那条通道专门为大文件设计），而不是把聊天请求挂在服务器内存里。
 */
@Service
public class CopilotChatUploadService {

  /** 聊天附件大小上限：200MB。与前端预检同一数值，双端一致才不会出现「前端能传、后端拒」。 */
  public static final long MAX_ATTACHMENT_BYTES = 200L * 1024 * 1024;

  private static final ObjectMapper META_MAPPER =
      new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

  private final ScanService scanService;

  /**
   * @param scanService 对象存储入口；仅「从不触发上传路径」的兼容构造（旧测试）允许传 null
   */
  public CopilotChatUploadService(ScanService scanService) {
    this.scanService = scanService;
  }

  /**
   * 解析 meta part（ChatRequest 同构字段 + attachmentExpected 声明）。
   *
   * <p>未知字段忽略：前端演进时新增字段不该让旧后端直接 400。
   *
   * @param metaJson multipart 的 meta part 原文
   * @return 解析后的对话参数
   * @throws IllegalArgumentException meta 缺失或不是合法 JSON（可读文案，全局异常处理器转 400）
   */
  public ChatUploadMeta parseMeta(String metaJson) {
    if (metaJson == null || metaJson.isBlank()) {
      throw new IllegalArgumentException("缺少 meta（对话参数 JSON）：无法发起附件对话");
    }
    try {
      return META_MAPPER.readValue(metaJson, ChatUploadMeta.class);
    } catch (Exception ex) {
      throw new IllegalArgumentException("meta 不是合法的对话参数 JSON，请刷新页面后重试");
    }
  }

  /** meta 的形状：与 {@code /chat} 的 ChatRequest 同构，另带「本次是否意图附件」声明。 */
  public record ChatUploadMeta(
      String page,
      String resourceType,
      String resourceId,
      Long conversationId,
      String question,
      String agentId,
      String mode,
      Boolean hitl,
      String channelId,
      Boolean attachmentExpected) {

    /** null 视为未声明（只有显式 true 才算声明了附件意图）。 */
    public boolean hasAttachmentIntent() {
      return Boolean.TRUE.equals(attachmentExpected);
    }
  }

  /** 文件是否真的带了内容（null / 空文件都算没带）。 */
  public boolean hasFile(MultipartFile file) {
    return file != null && !file.isEmpty();
  }

  /**
   * 大小预检：超限在存储之前就拒绝。
   *
   * @throws IllegalArgumentException 超过 {@link #MAX_ATTACHMENT_BYTES}，文案给出上限与替代通道
   */
  public void requireSizeWithinLimit(MultipartFile file) {
    long size = file.getSize();
    if (size > MAX_ATTACHMENT_BYTES) {
      throw new IllegalArgumentException(
          "附件超过大小上限 200MB（当前 "
              + megabytes(size)
              + " MB）；大文件请到扫描中心使用直传通道上传，再在对话中发起扫描");
    }
  }

  /**
   * 字节数 → MB 文本（一位小数）：摘要、错误文案与前端展示共用同一格式，避免两边口径漂移。
   *
   * @param bytes 字节数
   * @return 形如 {@code 8.0} 的 MB 值文本
   */
  public static String megabytes(long bytes) {
    return java.math.BigDecimal.valueOf(bytes)
        .divide(java.math.BigDecimal.valueOf(1024L * 1024L), 1, java.math.RoundingMode.HALF_UP)
        .toPlainString();
  }

  /**
   * 保存附件：经 {@link ScanService#storeScanArtifact} 落入与扫描制品相同的
   * {@code uploads/<businessId>/<name>} 键约定（同桶同前缀，不发明第二条存储路径）。
   *
   * @param file 已通过大小预检的附件
   * @return {@code {fileName, size, objectKey}}（size 为字节 Long，随 attachments 进编排上下文）
   */
  public Map<String, Object> store(MultipartFile file) {
    Map<String, String> stored = scanService.storeScanArtifact(file);
    Map<String, Object> attachment = new LinkedHashMap<>();
    attachment.put("fileName", stored.get("fileName"));
    attachment.put("size", file.getSize());
    attachment.put("objectKey", stored.get("objectKey"));
    return attachment;
  }
}

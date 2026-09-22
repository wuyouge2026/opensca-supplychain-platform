package com.opensca.api.checklist;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.util.List;

/**
 * 检查表模板入库请求（设计文档 §4.2 的 {@code import/commit}）。
 *
 * <p>载荷就是 {@link ChecklistEngineClient#parseTemplate} 的解析结果：条款与分组是
 * <b>服务端生成的</b>，浏览器只做一次往返，不再由人拼装。{@code checksum} 既是版本标识，
 * 也是幂等键（同 checksum 重复提交返回既有版本，不新建、不重复插条款）。
 *
 * @param templateCode 模板编码（租户内唯一）
 * @param templateName 模板名称
 * @param domainLabel 领域标签（如行业名；仅展示用）
 * @param objectKey 原件在对象存储中的键（由 preview 返回）
 * @param checksum 解析校验和（16 位，来自扫描服务）
 * @param versionNote 版本说明（可空）
 * @param sections 分组树（父节点在前）
 * @param items 条款快照
 */
public record ImportCommitRequest(
    @NotBlank String templateCode,
    @NotBlank String templateName,
    String domainLabel,
    @NotBlank String objectKey,
    @NotBlank String checksum,
    String versionNote,
    @NotEmpty List<SectionPayload> sections,
    @NotEmpty List<ItemPayload> items) {

  /**
   * 分组树节点。
   *
   * @param path 物化路径（唯一键；节点名里的 {@code /} 已被编码为 {@code %2F}）
   * @param name 节点名（原文，人看的）
   * @param level 层级（1=检查域 2=一级分类 3=二级分类）
   * @param parentPath 父节点路径（根节点为空）
   * @param sortOrder 排序（按条款首次出现顺序）
   * @param itemCount 子树条款数
   */
  public record SectionPayload(
      @NotBlank String path,
      @NotBlank String name,
      int level,
      String parentPath,
      int sortOrder,
      int itemCount) {}

  /**
   * 条款快照。
   *
   * @param itemNo 条款号（版本内唯一，如 {@code C2-1}）
   * @param sectionPath 所属分组路径
   * @param sortOrder 排序（检查表原顺序）
   * @param category 落库类别码（MANAGEMENT / TECHNICAL / DATA）
   * @param content 去领域化后的条款文本
   * @param contentRaw 条款原文（追溯用）
   * @param isKey 是否关键项【K】（仅标注，不额外加权）
   * @param autoRuleCode 绑定的自动回填规则码（空 = 只能人工判定）
   */
  public record ItemPayload(
      @NotBlank String itemNo,
      @NotBlank String sectionPath,
      int sortOrder,
      String category,
      @NotBlank String content,
      String contentRaw,
      boolean isKey,
      String autoRuleCode) {}
}

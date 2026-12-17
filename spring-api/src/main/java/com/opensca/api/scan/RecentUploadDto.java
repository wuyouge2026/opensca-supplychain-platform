package com.opensca.api.scan;

import java.time.Instant;

/**
 * 「选择已上传制品」（方案 A）的单条最近上传记录。
 *
 * <p>数据源是 {@code scan_task} 表本身（同一对象被多次扫描时按 input_object_key 去重、
 * 保留最新一次），因此 {@code lastScanTaskId/lastScanStatus/uploadedAt} 描述的是
 * <b>最新一次扫描</b>，而不是 MinIO 对象的元数据（表里没有对象大小/ETag，也不需要）。
 *
 * @param objectKey MinIO 对象键（uploads/&lt;businessTaskId&gt;/&lt;fileName&gt;），再次发起扫描时
 *                  作为 {@code inputObjectKey} 回传 {@code POST /api/scans}（JSON 通道）
 * @param fileName  上传时的原始文件名（{@code source_object_name}），展示与回传两用
 * @param projectId 关联项目（无项目的临时扫描为 null）
 * @param projectName 关联项目名（冗余存储在 scan_task.project_name）
 * @param lastScanTaskId 最新一次扫描的任务 id
 * @param lastScanStatus 最新一次扫描的状态（COMPLETED/FAILED/…）
 * @param uploadedAt 最新一次扫描任务的创建时间（对象首次上传即落任务，近似上传时间）
 */
public record RecentUploadDto(
    String objectKey,
    String fileName,
    Long projectId,
    String projectName,
    Long lastScanTaskId,
    String lastScanStatus,
    Instant uploadedAt) {}

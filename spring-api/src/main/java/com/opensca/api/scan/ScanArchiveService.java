package com.opensca.api.scan;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantScope;
import com.opensca.api.security.TenantScope;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 扫描任务事后归档（R4）：把无项目的历史任务补挂到指定项目，并触发资产补跑。
 *
 * <p>业务背景：2026-12-08 修复扫描创建不带 projectId 的缺陷前，大量任务
 * {@code project_id = NULL}（当前 18 个 COMPLETED 任务、424 条 finding）——
 * 报告归因断链、资产自动同步失效。修复只对新扫描生效，历史数据靠本服务补挂。
 *
 * <p>权限：仅 ADMIN（影响风险清单内容与资产归属的运维动作）。项目必须属于
 * 当前租户；跨客户补挂允许（ADMIN 数据治理），但审计留痕。
 *
 * <p>补跑内容：finding.project_id 同步更新 + 资产组件按新项目重放（复用
 * AssetService.syncComponentsFromScan）。报告归因链无需重放——report 的
 * customer_id 由查询时 JOIN 推导（ReportService 三链），不落列。
 */
@Service
public class ScanArchiveService {
  private static final Logger log = LoggerFactory.getLogger(ScanArchiveService.class);
  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AssetService assetService;
  private final AuditService auditService;

  public ScanArchiveService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AssetService assetService, AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.assetService = assetService;
    this.auditService = auditService;
  }

  /**
   * 把无项目的已完成任务挂到指定项目，并补跑资产同步。
   *
   * @param taskId    扫描任务 id（必须 COMPLETED 且 project_id 为空）
   * @param projectId 目标项目 id（必须属于当前租户）
   * @return 补挂后更新归属的 finding 条数与同步的资产条数
   */
  @Transactional
  public Map<String, Object> attachProject(long taskId, long projectId) {
    AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();

    var task = queryTask(taskId, tenantId);
    String status = String.valueOf(task.get("status"));
    if (!"COMPLETED".equals(status)) {
      throw new StateConflictException("仅已完成的任务可归档（当前 " + status + "）");
    }
    Object existing = task.get("project_id");
    if (existing != null) {
      throw new StateConflictException("任务 " + taskId + " 已关联项目（id=" + existing + "），无需重复归档");
    }

    // 目标项目校验：本租户内存在
    Map<String, Object> project = queryProject(projectId, tenantId);
    String projectName = String.valueOf(project.get("name"));

    // 1) 任务挂项目（project_name 同步，保证任务列表显示一致）
    jdbcTemplate.update(
        "UPDATE scan_task SET project_id = ?, project_name = ? WHERE id = ? AND tenant_id = ?",
        projectId, projectName, taskId, tenantId);

    // 2) findings 补挂（归属由任务间接推导；直接更新行避免逐条 JOIN）
    int findingsMoved = jdbcTemplate.update(
        "UPDATE finding SET project_id = ? WHERE scan_task_id = ? AND project_id IS NULL",
        projectId, taskId);

    // 3) 资产补跑：从 MinIO 明细 JSON 重放组件（与扫描回调同源）
    int assetsSynced = syncAssetsFromDetail(taskId, projectId);

    auditService.record("system", "ARCHIVE_SCAN", "scan_task", String.valueOf(taskId),
        Map.of("projectId", projectId, "projectName", projectName,
            "findingsMoved", findingsMoved, "assetsSynced", assetsSynced));
    log.info("任务 {} 归档到项目 {}({})：finding 补挂 {} 条，资产同步 {} 条",
        taskId, projectId, projectName, findingsMoved, assetsSynced);

    return Map.of(
        "taskId", taskId,
        "projectId", projectId,
        "projectName", projectName,
        "findingsMoved", findingsMoved,
        "assetsSynced", assetsSynced);
  }

  private Map<String, Object> queryTask(long taskId, Long tenantId) {
    try {
      return jdbcTemplate.queryForMap(
          "SELECT status, project_id FROM scan_task WHERE id = ? AND tenant_id = ?",
          taskId, tenantId);
    } catch (org.springframework.dao.EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + taskId);
    }
  }

  private Map<String, Object> queryProject(long projectId, Long tenantId) {
    try {
      return jdbcTemplate.queryForMap(
          "SELECT id, name FROM project WHERE id = ? AND tenant_id = ?",
          projectId, tenantId);
    } catch (org.springframework.dao.EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
  }

  /**
   * 资产补跑：优先复用 ScanService.reingestFindings 的明细读取路径（report.json），
   * 但为避免服务环依赖，这里只做组件重放——读取 MinIO 明细由调用方传入的
   * ScanService 完成会引入循环；改为直接读 scan_result.summary 无法还原组件清单，
   * 因此资产补跑走「组件名从 finding 反推」的轻量路径：finding 行已含组件名/版本，
   * 直接按 (名称, 版本) 对去重同步。
   */
  private int syncAssetsFromDetail(long taskId, long projectId) {
    var rows = jdbcTemplate.queryForList(
        "SELECT component_name, component_version FROM finding "
            + "WHERE scan_task_id = ? AND component_name <> ''",
        taskId);
    // 按 (名称, 版本) 去重后逐条同步（复用资产服务的组件同步逻辑）
    java.util.Set<String> seen = new java.util.HashSet<>();
    int synced = 0;
    for (var row : rows) {
      String name = String.valueOf(row.get("component_name"));
      String version = String.valueOf(row.get("component_version"));
      String key = name + "\u0000" + version;
      if (!seen.add(key)) {
        continue;
      }
      java.util.List<java.util.Map<String, Object>> components = java.util.List.of(
          java.util.Collections.<String, Object>unmodifiableMap(java.util.Map.of("name", name, "version", version)));
      synced += assetService.syncComponentsFromScan(projectId, components);
    }
    return synced;
  }
}

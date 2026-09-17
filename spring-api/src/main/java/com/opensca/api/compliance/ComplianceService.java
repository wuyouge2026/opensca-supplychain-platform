package com.opensca.api.compliance;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantScope;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 合规检查的租户归属判定。
 *
 * <p>合规检查以「扫描任务」为输入；扫描任务经 project 归属租户。此处把「归属判定」与
 * 「取扫描服务侧任务 id」合并为一次查询：任务不存在、或不属于当前租户（含 project 为空
 * 的历史数据）一律视为不存在（fail-closed），不泄露跨租户资源是否存在。
 */
@Service
public class ComplianceService {

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;

  public ComplianceService(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
  }

  /**
   * 校验扫描任务归属当前租户，并返回扫描服务侧的任务 id。
   *
   * @param scanTaskId 本服务（MySQL）侧的扫描任务 id
   * @return 扫描服务侧任务 id（用于调用其合规检查接口）
   * @throws NotFoundException 任务不存在或不属于当前租户
   */
  public String scannerTaskIdForTenant(long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT st.scanner_task_id
          FROM scan_task st
          WHERE st.id = ?
            AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
          """,
          String.class,
          scanTaskId,
          tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + scanTaskId);
    }
  }
}

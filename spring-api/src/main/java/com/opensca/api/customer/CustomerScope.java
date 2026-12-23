package com.opensca.api.customer;

import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.ArrayList;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * 客户归属判定的统一入口（fail-closed），与 {@link TenantScope} 组成两层过滤：
 * tenant 是平台隔离维度，customer 是业务视角维度（"数据随客户走"）。
 *
 * <p>规则：传入 customerId 时必须确认该客户属于当前租户，否则 404（不泄露跨租户客户
 * 是否存在）；未传（null）时返回空过滤——兼容"全部客户"视角，行为与既有租户过滤一致。
 */
@Component
public class CustomerScope {

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;

  public CustomerScope(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
  }

  /**
   * 校验客户归属当前租户。
   *
   * @param customerId 客户 id；{@code null} 表示不按客户过滤
   * @return 校验通过的客户 id（原样返回）
   * @throws NotFoundException 客户不存在或不属于当前租户
   */
  public Long requireOwnedCustomer(Long customerId) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null && customerId != null && !sessionCustomerId.equals(customerId)) {
      throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
    }
    Long effective = sessionCustomerId != null ? sessionCustomerId : customerId;
    if (effective == null) {
      return null;
    }
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject(
          "SELECT id FROM customer WHERE id = ? AND tenant_id = ?",
          Long.class,
          effective,
          tenantId);
    } catch (org.springframework.dao.EmptyResultDataAccessException ex) {
      throw new NotFoundException("客户不存在: " + effective);
    }
  }

  /**
   * 生成经 project 关联的客户过滤子句，供 asset/sbom/finding/scan 等以
   * {@code project_id IN (...)} 关联 project 的查询复用。
   *
   * <p>无客户过滤时与现状 SQL 完全等价（仅 tenant 过滤）；有客户过滤时在子查询内
   * 叠加 {@code customer_id = ?}，不改变外层结构。
   *
   * @param customerId 已通过 {@link #requireOwnedCustomer} 校验的客户 id（可为 null）
   * @param column     外层关联列名（如 {@code a.project_id}）
   */
  public ProjectFilter projectFilter(Long customerId, String column) {
    if (customerId == null) {
      return new ProjectFilter(
          column + " IN (SELECT id FROM project WHERE tenant_id = ?)",
          List.of(tenantScope.requireTenantId()));
    }
    List<Object> params = new ArrayList<>();
    params.add(tenantScope.requireTenantId());
    params.add(customerId);
    return new ProjectFilter(
        column + " IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)",
        params);
  }

  /**
   * project 归属过滤片段：SQL 子句 + 按位参数。
   *
   * @param sql    形如 {@code a.project_id IN (SELECT id FROM project WHERE tenant_id = ? ...)}
   * @param params 与 SQL 中占位符按位对应的参数
   */
  public record ProjectFilter(String sql, List<Object> params) {}
}

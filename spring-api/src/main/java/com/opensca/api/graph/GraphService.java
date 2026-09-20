package com.opensca.api.graph;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 供应链拓扑（P1 ⑦）：从库里的节点/边 + 风险发现取数，交给扫描服务算图。
 *
 * <p>为什么算法留在扫描服务：`core/analysis/supply_chain_graph.py` 是唯一实现，
 * 这里重复一遍必然出现"页面算的关键路径和报告里的不一样"。本类只做三件事：
 * 取数（纯读库）、调接口、把"为什么图是空的"讲清楚。
 *
 * <p>诚实性约束：不做任何"猜"的动作——没有节点就说没有节点，没有依赖边就明确
 * 说明"只显示孤立节点"，绝不把孤儿节点渲染成一张看起来完整的拓扑。
 */
@Service
public class GraphService {

  private static final Logger log = LoggerFactory.getLogger(GraphService.class);

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final ScannerClient scannerClient;

  public GraphService(JdbcTemplate jdbcTemplate, TenantScope tenantScope, ScannerClient scannerClient) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.scannerClient = scannerClient;
  }

  /**
   * 计算某个项目的供应链拓扑。
   *
   * @param projectId 项目 ID（必须属于当前租户）
   * @param scanTaskId 指定用哪次扫描的图数据；为空则取最近一次有图数据的扫描
   * @return 扫描服务返回的图结构 + projectId/scanTaskId/notice
   */
  @Transactional(readOnly = true)
  public Map<String, Object> projectGraph(long projectId, Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    List<Map<String, Object>> projects =
        jdbcTemplate.queryForList(
            "SELECT id, name FROM project WHERE id = ? AND tenant_id = ?", projectId, tenantId);
    if (projects.isEmpty()) {
      // 越权与不存在返回同样的 404，避免被用来探测其它租户的项目
      throw new NotFoundException("项目不存在: " + projectId);
    }

    Long effectiveScanTaskId =
        scanTaskId != null ? scanTaskId : latestScanWithGraph(projectId, tenantId);
    List<Map<String, Object>> nodes = nodes(effectiveScanTaskId, projectId, tenantId);
    List<Map<String, Object>> edges = edges(effectiveScanTaskId, projectId, tenantId);

    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("components", nodes);
    payload.put("dependencies", edges);
    payload.put("findings", findings(effectiveScanTaskId, projectId, tenantId));
    payload.put("top_n", 8);

    Map<String, Object> graph = scannerClient.supplyChainGraph(payload);
    if (graph == null) {
      graph = new LinkedHashMap<>();
      graph.put("nodes", List.of());
      graph.put("edges", List.of());
      graph.put("criticalPath", List.of());
      graph.put("stats", Map.of());
      graph.put("summary", Map.of());
      graph.put("notice", "拓扑计算服务暂不可用，请稍后重试");
      return graph;
    }
    graph.put("projectId", projectId);
    graph.put("projectName", projects.get(0).get("name"));
    graph.put("scanTaskId", effectiveScanTaskId);
    graph.put("notice", notice(effectiveScanTaskId, nodes.size(), edges.size()));
    log.info(
        "供应链拓扑计算完成: projectId={}, scanTaskId={}, 节点={}, 边={}",
        projectId, effectiveScanTaskId, nodes.size(), edges.size());
    return graph;
  }

  /** 最近一次"有图数据"的扫描任务（没有则 null）。 */
  private Long latestScanWithGraph(long projectId, Long tenantId) {
    List<Long> ids =
        jdbcTemplate.queryForList(
            """
            SELECT MAX(scan_task_id) FROM component_node
            WHERE project_id = ? AND tenant_id = ?
            """,
            Long.class,
            projectId,
            tenantId);
    return ids.isEmpty() ? null : ids.get(0);
  }

  private List<Map<String, Object>> nodes(Long scanTaskId, long projectId, Long tenantId) {
    if (scanTaskId == null) {
      return List.of();
    }
    List<Map<String, Object>> rows =
        jdbcTemplate.queryForList(
            """
            SELECT node_ref, name, version, ecosystem, source
            FROM component_node
            WHERE project_id = ? AND tenant_id = ? AND scan_task_id = ?
            ORDER BY node_ref
            """,
            projectId,
            tenantId,
            scanTaskId);
    List<Map<String, Object>> components = new ArrayList<>();
    for (Map<String, Object> row : rows) {
      Map<String, Object> component = new LinkedHashMap<>();
      // 显式 id：坐标已由落库方定好，扫描服务侧直接采用（两端各算一遍就会连不上边）
      component.put("id", row.get("node_ref"));
      component.put("name", row.get("name"));
      component.put("version", row.get("version"));
      component.put("ecosystem", row.get("ecosystem"));
      component.put("source", row.get("source"));
      components.add(component);
    }
    return components;
  }

  private List<Map<String, Object>> edges(Long scanTaskId, long projectId, Long tenantId) {
    if (scanTaskId == null) {
      return List.of();
    }
    List<Map<String, Object>> rows =
        jdbcTemplate.queryForList(
            """
            SELECT from_ref, to_ref
            FROM component_edge
            WHERE project_id = ? AND tenant_id = ? AND scan_task_id = ?
            ORDER BY from_ref, to_ref
            """,
            projectId,
            tenantId,
            scanTaskId);
    List<Map<String, Object>> dependencies = new ArrayList<>();
    for (Map<String, Object> row : rows) {
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("ref", row.get("from_ref"));
      entry.put("dependsOn", List.of(String.valueOf(row.get("to_ref"))));
      dependencies.add(entry);
    }
    return dependencies;
  }

  /**
   * 与图节点对齐的发现：按「组件名（+版本）」把 finding 归到节点坐标上。
   *
   * <p>为什么在这里对齐而不是让扫描服务按名字猜：finding 里只有 component_name，
   * 而图节点的坐标是 SBOM 的 bom-ref/purl；join 一次（两边数据都在本库）比在算法侧
   * 做模糊匹配可靠，也避免"匹配不上就静默丢分"。
   */
  private List<Map<String, Object>> findings(Long scanTaskId, long projectId, Long tenantId) {
    if (scanTaskId == null) {
      return List.of();
    }
    return jdbcTemplate.queryForList(
        """
        SELECT DISTINCT n.node_ref AS component, f.severity AS severity
        FROM finding f
        JOIN component_node n
          ON n.project_id = f.project_id
         AND n.tenant_id = ?
         AND n.scan_task_id = ?
         AND n.name = f.component_name
         AND (f.component_version IS NULL OR f.component_version = '' OR n.version = f.component_version)
        WHERE f.project_id = ?
        """,
        tenantId,
        scanTaskId,
        projectId);
  }

  /** 把"图为什么是空的"讲清楚——比返回一张空图有用得多。 */
  private String notice(Long scanTaskId, int nodeCount, int edgeCount) {
    if (scanTaskId == null || nodeCount == 0) {
      return "该项目还没有依赖拓扑数据：需要先完成一次能产出 SBOM 的扫描（SBOM 在扫描回调时入库）。";
    }
    if (edgeCount == 0) {
      return "已解析 "
          + nodeCount
          + " 个组件，但 SBOM 中没有依赖关系（当前部分引擎产不出依赖边），因此只能显示孤立节点；"
          + "补齐依赖边后可看到关键路径。";
    }
    return "";
  }
}

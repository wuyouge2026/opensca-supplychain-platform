package com.opensca.api.graph;

import com.opensca.api.security.AdminGuard;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 供应链拓扑接口（P1 ⑦）。
 *
 * <p>单一前门：浏览器只访问本服务，由本服务校验租户归属后，再以内部凭据把
 * 节点/边/发现交给扫描服务算图（算法只有一份实现）。
 */
@RestController
@RequestMapping("/api/projects")
public class GraphController {

  private final GraphService graphService;

  public GraphController(GraphService graphService) {
    this.graphService = graphService;
  }

  /**
   * 项目级供应链拓扑（依赖图 + 节点评分 + 关键路径）。
   *
   * @param id 项目 ID
   * @param scanTaskId 可选，指定用哪次扫描的图数据；缺省用最近一次有图数据的扫描
   * @return 图结构（nodes / edges / criticalPath / stats / summary）+ notice（数据缺失时说明原因）
   */
  @GetMapping("/{id}/supply-chain-graph")
  public Map<String, Object> projectGraph(
      @PathVariable long id, @RequestParam(required = false) Long scanTaskId) {
    return graphService.projectGraph(id, scanTaskId);
  }

  /**
   * 供应链拓扑附录（HTML，含关键路径 / Top 风险节点 / 边明细，仅管理员）。
   *
   * <p>为什么是独立附录而不是主报告里的一节：主报告由扫描服务在扫描时生成，依赖拓扑是
   * 「回调落库 → 平台按需计算」的产物，两者时间上不可能一致；与 VEX 附录同一取舍。
   * 数据不完整时（例如 SBOM 无依赖边）附录会原样写明原因，不让人把孤立节点读成"很干净"。
   */
  @GetMapping(value = "/{id}/supply-chain-graph/appendix", produces = "text/html;charset=UTF-8")
  public ResponseEntity<byte[]> topologyAppendix(
      @PathVariable long id, @RequestParam(required = false) Long scanTaskId) {
    var actor = AdminGuard.requireAdmin();
    Map<String, Object> graph = graphService.projectGraph(id, scanTaskId);
    String username =
        actor == null || actor.username() == null || actor.username().isBlank()
            ? "anonymous"
            : actor.username();
    byte[] body = TopologyAppendix.render(graph, username).getBytes(StandardCharsets.UTF_8);
    return ResponseEntity.ok()
        .header(
            HttpHeaders.CONTENT_DISPOSITION,
            "attachment; filename=\"" + TopologyAppendix.fileName() + "\"")
        .contentType(MediaType.valueOf("text/html;charset=UTF-8"))
        .body(body);
  }
}
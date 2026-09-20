package com.opensca.api.graph;

import java.util.Map;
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
}

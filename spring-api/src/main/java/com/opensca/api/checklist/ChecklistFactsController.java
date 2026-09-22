package com.opensca.api.checklist;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 技术事实快照的只读查询（第 ① 段用于自证：事实聚合必须能被独立核对，而不是只藏在回填流程里）。
 *
 * <p>用途：
 * <ul>
 *   <li>核对该项目的事实数字与平台既有接口是否一致（发现 53 / 组件 13 / SBOM 1）；</li>
 *   <li>前端「技术事实」卡与"重新回填"前的预览；</li>
 *   <li>排查"为什么某条条款没有被自动判定"——先看事实里有没有这项数据。</li>
 * </ul>
 *
 * <p>只读、无副作用：不落库、不触发回填（回填在 ② 段随作业一起做）。
 * 租户归属由服务层强制（{@code TenantScope.requireTenantId()}），越权与不存在返回同一错误。
 */
@RestController
@RequestMapping("/api/checklist")
public class ChecklistFactsController {

  private final ChecklistFactAssembler factAssembler;

  public ChecklistFactsController(ChecklistFactAssembler factAssembler) {
    this.factAssembler = factAssembler;
  }

  /**
   * 取某个项目的技术事实快照。
   *
   * @param projectId 项目 ID（必填）
   * @param scanTaskId 绑定的扫描任务 ID（可空；默认取该项目最近一次成功扫描）
   * @return 事实快照（字段名与扫描服务侧 {@code Facts} 同契约）
   */
  @GetMapping("/facts")
  public ChecklistFacts facts(
      @RequestParam long projectId,
      @RequestParam(required = false) Long scanTaskId) {
    // 直接返回 record：字段名与 @JsonProperty 就是契约本身，不在控制器里再映射一道
    // （多一层映射 = 多一个漂移点）
    return factAssembler.assemble(projectId, scanTaskId);
  }
}